//! Issue #189 integration & property-based test suite: persistent snapshot restore history
//! (`version_restores`) and offline read-only inspection (`list_version_restore_history`)
//! (`docs/specs/state.md` §7.2, `docs/specs/runner.md` §8.4, `docs/specs/cli.md` §11.4,
//! Invariants I2, I3, I12).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use sumsync_model::{
    ContentHash, EndpointCapabilities, ExpectedEntryState, FileEntry, HashAlgorithm, JobConfig,
    RelPath, RootInfo, Side, VerifyPolicy,
};
use sumsync_runner::{
    EndpointConfig, ListVersionRestoreHistoryOptions, OsJobLock, RestoreStatus,
    RestoreVersionOptions, RunnerError, SyncOptions, list_job_conflicts,
    list_version_restore_history, restore_endpoint_version, restore_job_version, sync_job,
};
use sumsync_state::{DEFAULT_LEASE_TTL_MS, JobRecord, NewJob, StateError, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempWorkspace {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-i189-{tag}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let db_path = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(StateStore::open(&self.db_path).unwrap()))
    }

    fn create_local_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        config: JobConfig,
    ) -> JobRecord {
        let new_job = NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            config,
            left_endpoint_json: EndpointConfig::local(&self.left).to_json().unwrap(),
            right_endpoint_json: EndpointConfig::local(&self.right).to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        };
        store.lock().unwrap().create_job(&new_job).unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn rp(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

fn seed_local_version_file(
    root: &Path,
    version_folder: &str,
    bucket: &str,
    op_id: &str,
    rel: &str,
    bytes: &[u8],
) -> PathBuf {
    let full = root.join(version_folder).join(bucket).join(op_id).join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, bytes).unwrap();
    full
}

fn create_mem_job(store: &Arc<Mutex<StateStore>>, name: &str) -> JobRecord {
    let new_job = NewJob {
        job_id: Uuid::new_v4().to_string(),
        name: name.to_owned(),
        config: JobConfig::default(),
        left_endpoint_json: EndpointConfig::local("/virtual/left").to_json().unwrap(),
        right_endpoint_json: EndpointConfig::local("/virtual/right").to_json().unwrap(),
        now_ms: 1_700_000_000_000,
    };
    store.lock().unwrap().create_job(&new_job).unwrap()
}

/// Wrapper over `MemoryEndpoint` that can inject controlled restore faults:
/// secret-bearing transient I/O errors, verification hash mismatches, mid-read cancellation,
/// mid-read lease takeover (I12), or failed rollback moves.
struct FaultyRestoreEndpoint {
    inner: Arc<MemoryEndpoint>,
    fail_write_error: Mutex<Option<StorageError>>,
    corrupt_verified_hash: AtomicBool,
    omit_receipt_verified_hash: AtomicBool,
    cancel_on_read: Mutex<Option<CancellationToken>>,
    cancel_on_compute_hash: Mutex<Option<CancellationToken>>,
    steal_lease_on_read: Mutex<Option<(Arc<Mutex<StateStore>>, String)>>,
    steal_lease_on_write_error: Mutex<Option<(Arc<Mutex<StateStore>>, String)>>,
    fail_rollback_moves: AtomicBool,
    fail_deletes: AtomicBool,
}

impl FaultyRestoreEndpoint {
    fn new(inner: Arc<MemoryEndpoint>) -> Self {
        Self {
            inner,
            fail_write_error: Mutex::new(None),
            corrupt_verified_hash: AtomicBool::new(false),
            omit_receipt_verified_hash: AtomicBool::new(false),
            cancel_on_read: Mutex::new(None),
            cancel_on_compute_hash: Mutex::new(None),
            steal_lease_on_read: Mutex::new(None),
            steal_lease_on_write_error: Mutex::new(None),
            fail_rollback_moves: AtomicBool::new(false),
            fail_deletes: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl StorageEndpoint for FaultyRestoreEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.inner.scan(cursor).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        if let Some(cancel) = self.cancel_on_read.lock().unwrap().take() {
            cancel.cancel();
        }
        if let Some((store, job_id)) = self.steal_lease_on_read.lock().unwrap().take() {
            let mut guard = store.lock().unwrap();
            let _ = guard.acquire_lease(
                &job_id,
                "foreign-thief:999:uuid",
                DEFAULT_LEASE_TTL_MS,
                9_999_999,
            );
        }
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        if let Some(err) = self.fail_write_error.lock().unwrap().take() {
            if let Some((store, job_id)) = self.steal_lease_on_write_error.lock().unwrap().take() {
                let mut guard = store.lock().unwrap();
                let _ = guard.acquire_lease(
                    &job_id,
                    "foreign-on-write-err:1:uuid",
                    DEFAULT_LEASE_TTL_MS,
                    9_999_999,
                );
            }
            return Err(err);
        }
        let mut receipt = self
            .inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await?;
        if self.corrupt_verified_hash.swap(false, Ordering::SeqCst) {
            receipt.verified_hash =
                Some(ContentHash::new(HashAlgorithm::Blake3, "0".repeat(64)).unwrap());
        } else if !path.as_str().starts_with(".sumsync-versions/")
            && self
                .omit_receipt_verified_hash
                .swap(false, Ordering::SeqCst)
        {
            receipt.verified_hash = None;
        }
        Ok(receipt)
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if self.fail_rollback_moves.load(Ordering::SeqCst)
            && from.as_str().starts_with(".sumsync-versions/")
        {
            return Err(StorageError::Transient(
                "injected rollback failure".to_owned(),
            ));
        }
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        if self.fail_deletes.load(Ordering::SeqCst) {
            return Err(StorageError::Transient(
                "injected delete cleanup failure".to_owned(),
            ));
        }
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        if let Some(cancel) = self.cancel_on_compute_hash.lock().unwrap().take() {
            cancel.cancel();
            return Err(StorageError::Transient(
                "cancelled during read-back verification".to_owned(),
            ));
        }
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }

    async fn cleanup_temp_files(&self, op_id: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id).await
    }
}

#[tokio::test]
async fn successful_local_inplace_to_and_vacating_restores_persist_history_and_isolate_baseline() {
    let ws = TempWorkspace::new("success-modes");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "Docs", JobConfig::default());

    // Initial sync establishes baseline + latest_run.
    write_file(&ws.left, "docs/report.txt", b"v1-original");
    let sync_out = sync_job(Arc::clone(&store), "Docs", SyncOptions::default())
        .await
        .expect("initial sync");
    let baseline_before = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let latest_run_before = sync_out.run.run_id.clone();

    // Seed a version snapshot on right side.
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2026-01-10_12-00-00_sync-run-1",
        "op-snap-1",
        "docs/report.txt",
        b"v1-snapshot-bytes",
    );

    // 1. Restore via `--to` (no-clobber alternate destination).
    let mut to_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    to_opts.side = Some(Side::Right);
    to_opts.to = Some(rp("restored/report-copy.txt"));
    to_opts.now_ms_override = Some(2_000_000);
    let to_out = restore_job_version(Arc::clone(&store), "Docs", to_opts)
        .await
        .expect("restore --to");
    assert_ne!(to_out.restore_id, "");
    assert!(!to_out.overwritten);
    assert_eq!(to_out.preserved_existing_path, None);

    // 2. Restore in-place with `--overwrite` over existing regular file (atomic, non-vacating).
    let mut ow_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    ow_opts.side = Some(Side::Right);
    ow_opts.overwrite = true;
    ow_opts.now_ms_override = Some(3_000_000);
    let ow_out = restore_job_version(Arc::clone(&store), "Docs", ow_opts)
        .await
        .expect("restore --overwrite in-place");
    assert_ne!(ow_out.restore_id, "");
    assert_ne!(ow_out.restore_id, to_out.restore_id);
    assert!(ow_out.overwritten);
    assert!(ow_out.preserved_existing_path.is_some());

    // 3. Vacating overwrite: replace an existing directory at `--to dir-target` with a file snapshot.
    write_file(&ws.right, "dir-target/nested.txt", b"dir-content");
    let mut vac_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    vac_opts.side = Some(Side::Right);
    vac_opts.to = Some(rp("dir-target"));
    vac_opts.overwrite = true;
    vac_opts.now_ms_override = Some(4_000_000);
    let vac_out = restore_job_version(Arc::clone(&store), "Docs", vac_opts)
        .await
        .expect("vacating directory overwrite restore");
    assert!(vac_out.overwritten);
    assert!(vac_out.preserved_existing_path.is_some());

    // Query persisted history via `list_version_restore_history` (by name and by job_id).
    let guard = store.lock().unwrap();
    let history =
        list_version_restore_history(&guard, "Docs", &ListVersionRestoreHistoryOptions::default())
            .expect("list restore history");
    assert_eq!(history.restores.len(), 3);
    // Newest-first order: vac_out (4M) -> ow_out (3M) -> to_out (2M).
    assert_eq!(history.restores[0].restore_id, vac_out.restore_id);
    assert_eq!(history.restores[1].restore_id, ow_out.restore_id);
    assert_eq!(history.restores[2].restore_id, to_out.restore_id);

    // Vacating restore has a `journal_run_id` prefixed `restore-`; non-vacating restores have `None`.
    assert!(
        history.restores[0]
            .journal_run_id
            .as_deref()
            .is_some_and(|id| id.starts_with("restore-"))
    );
    assert_eq!(history.restores[1].journal_run_id, None);
    assert_eq!(history.restores[2].journal_run_id, None);

    // Verify full provenance & verified hash on in-place overwrite record.
    let ow_rec = &history.restores[1];
    assert_eq!(ow_rec.side, Side::Right);
    assert_eq!(ow_rec.version_folder, ".sumsync-versions");
    assert_eq!(ow_rec.source_run_id, "sync-run-1");
    assert_eq!(ow_rec.source_op_id, "op-snap-1");
    assert_eq!(ow_rec.source_rel_path, rp("docs/report.txt"));
    assert_eq!(ow_rec.dest_rel_path, rp("docs/report.txt"));
    assert_eq!(ow_rec.status, RestoreStatus::Completed);
    assert!(ow_rec.overwritten);
    assert_eq!(
        ow_rec.preserved_existing_path,
        ow_out.preserved_existing_path
    );
    assert_eq!(ow_rec.bytes_written, b"v1-snapshot-bytes".len() as u64);
    assert_eq!(ow_rec.verified_hash, ow_out.verified_hash);
    assert_eq!(ow_rec.error_summary, None);

    // Baseline isolation: `baseline_entries`, `latest_run` (non-restore), and `conflicts list` unchanged.
    assert_eq!(guard.load_baseline(&job.job_id).unwrap(), baseline_before);
    let latest_non_restore = guard
        .list_sync_runs(&job.job_id, None)
        .unwrap()
        .into_iter()
        .find(|r| !r.run_id.starts_with("restore-"))
        .map(|r| r.run_id);
    assert_eq!(
        latest_non_restore.as_deref(),
        Some(latest_run_before.as_str())
    );
    let conflicts = list_job_conflicts(&guard, &job.job_id, None).unwrap();
    assert_eq!(
        conflicts.run_id.as_deref(),
        Some(latest_run_before.as_str())
    );
    assert_eq!(conflicts.conflicts.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn non_atomic_endpoint_vacating_overwrite_cancelled_failed_and_i12_exclusions() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "RemoteJob");
    let job_other = create_mem_job(&store, "OtherJob");

    let mut non_atomic_caps = EndpointCapabilities::linux_ext4();
    non_atomic_caps.supports_atomic_rename = false;
    let mem = Arc::new(MemoryEndpoint::new("remote-right", non_atomic_caps));
    let faulty = Arc::new(FaultyRestoreEndpoint::new(Arc::clone(&mem)));

    // Seed version snapshot and live target on mock remote endpoint.
    mem.seed_file(
        &rp(".sumsync-versions/2026-02-01_10-00-00_run-r1/op-r1/notes/a.txt"),
        &b"snapshot-v1"[..],
        1_700_000_001_000,
    )
    .unwrap();
    mem.seed_file(&rp("notes/a.txt"), &b"live-v2"[..], 1_700_000_002_000)
        .unwrap();

    // 1. Pre-execution refusal: `DestinationExists` without `--overwrite` -> ZERO rows recorded.
    let mut no_ow = RestoreVersionOptions::new(rp("notes/a.txt"));
    no_ow.side = Some(Side::Right);
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        no_ow,
    )
    .await
    .expect_err("must fail closed with DestinationExists");
    assert!(matches!(err, RunnerError::DestinationExists { .. }));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_version_restores(&job.job_id)
            .unwrap(),
        0
    );

    // 2. Cooperative cancellation mid-restore (clean vacating rollback) -> `aborted`.
    let cancel = CancellationToken::new();
    *faulty.cancel_on_read.lock().unwrap() = Some(cancel.clone());
    let mut cancel_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    cancel_opts.side = Some(Side::Right);
    cancel_opts.overwrite = true;
    cancel_opts.cancel = cancel;
    cancel_opts.now_ms_override = Some(10_000);
    let cancel_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        cancel_opts,
    )
    .await
    .expect_err("must abort on cancellation");
    assert!(matches!(cancel_err, RunnerError::Cancelled));

    // 3. I/O failure with secret-bearing error text -> `failed` with sanitized, secret-free summary.
    *faulty.fail_write_error.lock().unwrap() = Some(StorageError::Transient(
        "PUT https://alice:top-secret-pw@dav.example.com/notes/a.txt?sig=secret-sig failed: Bearer eyJsecretToken password=mysecret".to_owned(),
    ));
    let mut io_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    io_opts.side = Some(Side::Right);
    io_opts.overwrite = true;
    io_opts.now_ms_override = Some(20_000);
    let io_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        io_opts,
    )
    .await
    .expect_err("must fail on injected transient write error");
    assert!(matches!(
        io_err,
        RunnerError::Storage(StorageError::Transient(_))
    ));

    // 4. Verification failure (`VerificationMismatch`) -> `failed`.
    faulty.corrupt_verified_hash.store(true, Ordering::SeqCst);
    let mut ver_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    ver_opts.side = Some(Side::Right);
    ver_opts.overwrite = true;
    ver_opts.now_ms_override = Some(30_000);
    let ver_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        ver_opts,
    )
    .await
    .expect_err("must fail on verification mismatch");
    assert!(matches!(
        ver_err,
        RunnerError::Storage(StorageError::VerificationMismatch { .. })
    ));

    // 5. Incomplete vacating rollback -> `failed` with `preserved_existing_path` kept and `journal_run_id` set.
    *faulty.fail_write_error.lock().unwrap() = Some(StorageError::Transient(
        "stream dropped mid-write".to_owned(),
    ));
    faulty.fail_rollback_moves.store(true, Ordering::SeqCst);
    let mut inc_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    inc_opts.side = Some(Side::Right);
    inc_opts.overwrite = true;
    inc_opts.now_ms_override = Some(40_000);
    let _ = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        inc_opts,
    )
    .await
    .expect_err("must fail with incomplete rollback");
    faulty.fail_rollback_moves.store(false, Ordering::SeqCst);

    // 6. I12: Lease takeover mid-restore (`LeaseLost`) MUST write ZERO new `version_restores` rows!
    let count_before_lease_lost = store
        .lock()
        .unwrap()
        .count_version_restores(&job.job_id)
        .unwrap();
    assert_eq!(count_before_lease_lost, 4);

    // Restore live file so vacating overwrite starts cleanly, then steal lease on `read_stream`.
    mem.seed_file(&rp("notes/a.txt"), &b"live-v3"[..], 1_700_000_003_000)
        .unwrap();
    *faulty.steal_lease_on_read.lock().unwrap() = Some((Arc::clone(&store), job.job_id.clone()));
    let mut lost_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    lost_opts.side = Some(Side::Right);
    lost_opts.overwrite = true;
    lost_opts.now_ms_override = Some(50_000);
    let lease_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        lost_opts,
    )
    .await
    .expect_err("must abort with LeaseLost when lease stolen");
    assert!(matches!(lease_err, RunnerError::LeaseLost { .. }));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_version_restores(&job.job_id)
            .unwrap(),
        count_before_lease_lost,
        "I12: LeaseLost MUST NOT write to version_restores"
    );

    // Also verify foreign active SQLite lease (`JobLocked`) upfront writes ZERO rows.
    let mut locked_opts = RestoreVersionOptions::new(rp("notes/a.txt"));
    locked_opts.side = Some(Side::Right);
    locked_opts.overwrite = true;
    let locked_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        locked_opts,
    )
    .await
    .expect_err("foreign active lease must fail with JobLocked");
    assert!(matches!(
        locked_err,
        RunnerError::State(StateError::JobLocked { .. })
    ));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_version_restores(&job.job_id)
            .unwrap(),
        count_before_lease_lost
    );

    // Inspect recorded rows & secret redaction.
    let guard = store.lock().unwrap();
    let history = list_version_restore_history(
        &guard,
        "RemoteJob",
        &ListVersionRestoreHistoryOptions::default(),
    )
    .unwrap();
    assert_eq!(history.restores.len(), 4);

    // Newest-first: incomplete rollback (40k) -> verification (30k) -> io-secret (20k) -> cancelled (10k).
    assert_eq!(history.restores[0].status, RestoreStatus::Failed);
    assert!(history.restores[0].preserved_existing_path.is_some());
    assert!(history.restores[0].journal_run_id.is_some());

    assert_eq!(history.restores[1].status, RestoreStatus::Failed);
    assert_eq!(history.restores[1].preserved_existing_path, None);

    assert_eq!(history.restores[2].status, RestoreStatus::Failed);
    let io_summary = history.restores[2].error_summary.as_deref().unwrap();
    assert!(
        !io_summary.contains("top-secret-pw"),
        "leaked pw: {io_summary}"
    );
    assert!(
        !io_summary.contains("secret-sig"),
        "leaked sig: {io_summary}"
    );
    assert!(
        !io_summary.contains("eyJsecretToken"),
        "leaked bearer: {io_summary}"
    );
    assert!(
        !io_summary.contains("mysecret"),
        "leaked kv secret: {io_summary}"
    );

    assert_eq!(history.restores[3].status, RestoreStatus::Aborted);
    assert_eq!(history.restores[3].preserved_existing_path, None);

    // `list_version_restore_history` with `--restore-id` enforces RestoreNotFound & RestoreJobMismatch.
    let missing_err = list_version_restore_history(
        &guard,
        "RemoteJob",
        &ListVersionRestoreHistoryOptions {
            restore_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
            ..Default::default()
        },
    )
    .expect_err("unknown restore_id must return RestoreNotFound");
    assert!(matches!(missing_err, RunnerError::RestoreNotFound(_)));

    let mismatch_err = list_version_restore_history(
        &guard,
        &job_other.name,
        &ListVersionRestoreHistoryOptions {
            restore_id: Some(history.restores[0].restore_id.clone()),
            ..Default::default()
        },
    )
    .expect_err("foreign job restore_id must return RestoreJobMismatch");
    assert!(matches!(
        mismatch_err,
        RunnerError::RestoreJobMismatch {
            expected_job_id,
            actual_job_id,
            ..
        } if expected_job_id == job_other.job_id && actual_job_id == job.job_id
    ));
}

#[tokio::test]
async fn pre_execution_refusals_write_zero_version_restores_rows() {
    let ws = TempWorkspace::new("pre-exec-refusals");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "Refusals", JobConfig::default());

    // Seed identical path on BOTH sides so omitted `--side` triggers `AmbiguousVersionSide`.
    seed_local_version_file(
        &ws.left,
        ".sumsync-versions",
        "2026-01-01_00-00-00_run-1",
        "op-1",
        "shared.txt",
        b"left-snap",
    );
    seed_local_version_file(
        &ws.right,
        ".sumsync-versions",
        "2026-01-01_00-00-00_run-1",
        "op-1",
        "shared.txt",
        b"right-snap",
    );
    // Seed empty dir snapshot so restoring it triggers `UnsupportedSnapshotKind`.
    fs::create_dir_all(
        ws.left
            .join(".sumsync-versions/2026-01-01_00-00-00_run-2/op-2/empty-dir"),
    )
    .unwrap();

    // JobNotFound
    assert!(matches!(
        restore_job_version(
            Arc::clone(&store),
            "MissingJob",
            RestoreVersionOptions::new(rp("shared.txt")),
        )
        .await,
        Err(RunnerError::JobNotFound(_))
    ));

    // VersionNotFound
    assert!(matches!(
        restore_job_version(
            Arc::clone(&store),
            "Refusals",
            RestoreVersionOptions::new(rp("missing.txt")),
        )
        .await,
        Err(RunnerError::VersionNotFound { .. })
    ));

    // AmbiguousVersionSide
    assert!(matches!(
        restore_job_version(
            Arc::clone(&store),
            "Refusals",
            RestoreVersionOptions::new(rp("shared.txt")),
        )
        .await,
        Err(RunnerError::AmbiguousVersionSide { .. })
    ));

    // UnsupportedSnapshotKind
    let mut dir_opts = RestoreVersionOptions::new(rp("empty-dir"));
    dir_opts.side = Some(Side::Left);
    assert!(matches!(
        restore_job_version(Arc::clone(&store), "Refusals", dir_opts).await,
        Err(RunnerError::UnsupportedSnapshotKind { .. })
    ));

    // InvalidFlags (reserved destination path)
    let mut bad_opts = RestoreVersionOptions::new(rp("shared.txt"));
    bad_opts.side = Some(Side::Left);
    bad_opts.to = Some(rp(".sumsync-versions/evil.txt"));
    assert!(matches!(
        restore_job_version(Arc::clone(&store), "Refusals", bad_opts).await,
        Err(RunnerError::InvalidFlags(_))
    ));

    // JobAlreadyRunning (OS lock held)
    let os_lock = {
        let guard = store.lock().unwrap();
        OsJobLock::acquire_for_store(&guard, &job.job_id).unwrap()
    };
    let mut locked_opts = RestoreVersionOptions::new(rp("shared.txt"));
    locked_opts.side = Some(Side::Left);
    assert!(matches!(
        restore_job_version(Arc::clone(&store), "Refusals", locked_opts).await,
        Err(RunnerError::JobAlreadyRunning { .. })
    ));
    drop(os_lock);

    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_version_restores(&job.job_id)
            .unwrap(),
        0,
        "all pre-execution refusals MUST write zero version_restores rows"
    );
}

#[tokio::test]
async fn committed_readback_cancel_with_failed_rollback_or_cleanup_records_failed_not_aborted() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "CommittedRollbackJob");

    let mem = Arc::new(MemoryEndpoint::new(
        "atomic-right",
        EndpointCapabilities::linux_ext4(),
    ));
    let faulty = Arc::new(FaultyRestoreEndpoint::new(Arc::clone(&mem)));

    mem.seed_file(
        &rp(".sumsync-versions/2026-02-01_10-00-00_run-1/op-1/doc.txt"),
        &b"snapshot-v1"[..],
        1_700_000_001_000,
    )
    .unwrap();
    mem.seed_file(&rp("doc.txt"), &b"live-v2"[..], 1_700_000_002_000)
        .unwrap();

    // 1. In-place `--overwrite`: write commits (`write_committed = true`), read-back verification
    //    is cancelled, AND `restore_in_place_from_backup` fails (`fail_rollback_moves = true`).
    //    Incomplete rollback MUST record `RestoreStatus::Failed` (never `Aborted`) and keep
    //    `preserved_existing_path = Some(...)`.
    faulty
        .omit_receipt_verified_hash
        .store(true, Ordering::SeqCst);
    faulty.fail_rollback_moves.store(true, Ordering::SeqCst);
    let cancel1 = CancellationToken::new();
    *faulty.cancel_on_compute_hash.lock().unwrap() = Some(cancel1.clone());
    let mut opts1 = RestoreVersionOptions::new(rp("doc.txt"));
    opts1.side = Some(Side::Right);
    opts1.overwrite = true;
    opts1.cancel = cancel1;
    opts1.now_ms_override = Some(10_000);
    let err1 = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        opts1,
    )
    .await
    .expect_err("must return Cancelled");
    assert!(matches!(err1, RunnerError::Cancelled));
    faulty.fail_rollback_moves.store(false, Ordering::SeqCst);

    // 2. Committed no-clobber (`--to`): write commits, read-back verification is cancelled, AND
    //    `cleanup_unverified_restored_target` fails (`fail_deletes = true`).
    //    Incomplete cleanup of committed target MUST record `RestoreStatus::Failed` (never `Aborted`).
    faulty
        .omit_receipt_verified_hash
        .store(true, Ordering::SeqCst);
    faulty.fail_deletes.store(true, Ordering::SeqCst);
    let cancel2 = CancellationToken::new();
    *faulty.cancel_on_compute_hash.lock().unwrap() = Some(cancel2.clone());
    let mut opts2 = RestoreVersionOptions::new(rp("doc.txt"));
    opts2.side = Some(Side::Right);
    opts2.to = Some(rp("alt/doc-copy.txt"));
    opts2.cancel = cancel2;
    opts2.now_ms_override = Some(20_000);
    let err2 = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        opts2,
    )
    .await
    .expect_err("must return Cancelled");
    assert!(matches!(err2, RunnerError::Cancelled));
    faulty.fail_deletes.store(false, Ordering::SeqCst);

    let guard = store.lock().unwrap();
    let history = list_version_restore_history(
        &guard,
        "CommittedRollbackJob",
        &ListVersionRestoreHistoryOptions::default(),
    )
    .unwrap();
    assert_eq!(history.restores.len(), 2);
    // Newest-first: no-clobber (20k), then in-place overwrite (10k).
    assert_eq!(history.restores[0].status, RestoreStatus::Failed);
    assert_eq!(history.restores[0].dest_rel_path, rp("alt/doc-copy.txt"));
    assert_eq!(history.restores[1].status, RestoreStatus::Failed);
    assert!(history.restores[1].preserved_existing_path.is_some());
}

#[tokio::test]
async fn foreign_lease_detected_first_in_error_cleanup_suppresses_history_and_returns_job_locked() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, "CleanupLeaseJob");

    let mem = Arc::new(MemoryEndpoint::new(
        "atomic-right",
        EndpointCapabilities::linux_ext4(),
    ));
    let faulty = Arc::new(FaultyRestoreEndpoint::new(Arc::clone(&mem)));

    mem.seed_file(
        &rp(".sumsync-versions/2026-02-01_10-00-00_run-1/op-1/doc.txt"),
        &b"snapshot-v1"[..],
        1_700_000_001_000,
    )
    .unwrap();

    // Inject a `write_stream` failure (so `before_commit` never runs and `lease_err_cell` stays
    // None) that acquires a foreign SQLite lease right before returning `StorageError::Transient`.
    // The error-cleanup guard MUST detect the foreign lease, skip SQLite history writes, and
    // return `StateError::JobLocked` (I12).
    *faulty.fail_write_error.lock().unwrap() = Some(StorageError::Transient(
        "network drop during write".to_owned(),
    ));
    *faulty.steal_lease_on_write_error.lock().unwrap() =
        Some((Arc::clone(&store), job.job_id.clone()));

    let mut opts = RestoreVersionOptions::new(rp("doc.txt"));
    opts.side = Some(Side::Right);
    opts.now_ms_override = Some(30_000);
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&faulty) as Arc<dyn StorageEndpoint>),
        opts,
    )
    .await
    .expect_err("must return JobLocked when foreign lease detected in error-cleanup guard");
    assert!(
        matches!(err, RunnerError::State(StateError::JobLocked { .. })),
        "expected JobLocked, got: {err:?}"
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_version_restores(&job.job_id)
            .unwrap(),
        0,
        "I12: foreign lease detected in error-cleanup guard MUST write zero version_restores rows"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn proptest_restore_history_matches_completed_restores_and_preserves_baseline_isolation(
        ops in prop::collection::vec((any::<bool>(), any::<bool>(), 0u8..3), 1..8)
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_mem_job(&store, "PropJob");
            let ep = Arc::new(MemoryEndpoint::new("mem-left", EndpointCapabilities::linux_ext4()));

            let names = ["alpha.txt", "sub/beta.txt", "sub/gamma.txt"];
            for (idx, name) in names.iter().enumerate() {
                ep.seed_file(
                    &rp(&format!(".sumsync-versions/2026-03-01_00-00-0{idx}_run-{idx}/op-{idx}/{name}")),
                    format!("snap-body-{idx}").into_bytes(),
                    1_700_000_000_000 + i64::try_from(idx).unwrap() * 1_000,
                )
                .unwrap();
            }

            let mut expected_ids: Vec<String> = Vec::new();
            let mut now = 5_000_000i64;

            for (step, (overwrite, use_alt_dest, name_idx)) in ops.into_iter().enumerate() {
                now += 1_000;
                let src = rp(names[usize::from(name_idx)]);
                let mut opts = RestoreVersionOptions::new(src);
                opts.side = Some(Side::Left);
                opts.overwrite = overwrite;
                opts.now_ms_override = Some(now);
                if use_alt_dest {
                    opts.to = Some(rp(&format!("out/step-{step}.txt")));
                }

                match restore_endpoint_version(
                    Arc::clone(&store),
                    &job,
                    Some(Arc::clone(&ep) as Arc<dyn StorageEndpoint>),
                    None,
                    opts,
                )
                .await
                {
                    Ok(outcome) => {
                        expected_ids.push(outcome.restore_id);
                    }
                    Err(RunnerError::DestinationExists { .. }) => {
                        // Pre-execution refusal: MUST NOT add any row.
                    }
                    Err(other) => panic!("unexpected restore error: {other}"),
                }
            }

            let guard = store.lock().unwrap();
            let history = list_version_restore_history(
                &guard,
                &job.job_id,
                &ListVersionRestoreHistoryOptions::default(),
            )
            .unwrap();
            expected_ids.reverse(); // Newest-first
            let actual_ids: Vec<String> = history
                .restores
                .iter()
                .map(|r| r.restore_id.clone())
                .collect();
            assert_eq!(actual_ids, expected_ids);
            // Baseline isolation (I2): versions restore never mutates baseline_entries.
            assert_eq!(guard.load_baseline(&job.job_id).unwrap().len(), 0);
        });
    }
}
