//! Remote & OneDrive version snapshot listing and atomic restore tests (Issue #187,
//! `docs/specs/runner.md` §8.4, `docs/specs/storage.md` §4).
//!
//! Verifies that `list_endpoint_versions` and `restore_endpoint_version`:
//! 1. Walk **only** `<version_folder>` via `stat` + `list_dir` with **zero** full-root `scan(None)` calls.
//! 2. Check case-aliasing destination containment via `list_root_dir` + `list_dir` with **zero** `scan(None)` calls.
//! 3. Work end-to-end on delta-capable [`OneDriveEndpoint`] (`StatefulMockGraphServer`, both drive root
//!    and subfolder `root_path`).
//! 4. Preserve all safety invariants (`I2`, `I3`, `I6`, `I12`): `--overwrite` protection & safe
//!    victim preservation/rollback, custom `--to` validation, intact original snapshots, baseline
//!    isolation, cooperative cancellation, and `OsJobLock` + SQLite lease contention.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, JobConfig, RelPath, RootInfo, Side, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_onedrive::mock::StatefulMockGraphServer;
use sumsync_runner::{
    EndpointConfig, ListVersionsOptions, OsJobLock, RestoreVersionOptions, RunnerError,
    SyncOptions, list_endpoint_versions, restore_endpoint_version, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanOptions, ScanResult, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn rp(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

struct TempWorkspace {
    root: PathBuf,
    local: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sumsync_issue187_{tag}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let local = root.join("local");
        fs::create_dir_all(&local).expect("create local dir");
        let db_path = root.join("state.db");
        Self {
            root,
            local,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(
            StateStore::open(&self.db_path).expect("open state db"),
        ))
    }

    fn create_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        right_cfg: &EndpointConfig,
    ) -> JobRecord {
        let job_id = Uuid::new_v4().to_string();
        let left_cfg = EndpointConfig::local(&self.local);
        let config = JobConfig {
            mode: SyncMode::TwoWay,
            versioning: VersioningPolicy::MoveToTrashFolder {
                folder_name: ".sumsync-versions".to_owned(),
                retention_days: 30,
            },
            ..JobConfig::default()
        };
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id,
                name: name.to_owned(),
                left_endpoint_json: left_cfg.to_json().unwrap(),
                right_endpoint_json: right_cfg.to_json().unwrap(),
                config,
                now_ms: 1_765_000_000_000,
            })
            .expect("create job")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Wrapper that records and **forbids** any full-root `scan` / `scan_with_options` call,
/// proving that `list_endpoint_versions` and `restore_endpoint_version` operate purely via
/// scoped `stat` + `list_dir` + `list_root_dir`.
struct ForbidScanEndpoint {
    inner: Arc<dyn StorageEndpoint>,
    scan_calls: Arc<AtomicUsize>,
    list_dir_calls: Arc<AtomicUsize>,
    list_root_calls: Arc<AtomicUsize>,
}

impl ForbidScanEndpoint {
    fn new(inner: Arc<dyn StorageEndpoint>) -> Self {
        Self {
            inner,
            scan_calls: Arc::new(AtomicUsize::new(0)),
            list_dir_calls: Arc::new(AtomicUsize::new(0)),
            list_root_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn scan_calls(&self) -> usize {
        self.scan_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl StorageEndpoint for ForbidScanEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, _cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_calls.fetch_add(1, Ordering::SeqCst);
        panic!("ForbidScanEndpoint::scan MUST NOT be called during version list/restore");
    }

    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        _options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        self.scan_calls.fetch_add(1, Ordering::SeqCst);
        panic!(
            "ForbidScanEndpoint::scan_with_options MUST NOT be called during version list/restore"
        );
    }

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.inner.stat(path).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.list_dir_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_dir(path).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.list_root_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_root_dir().await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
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
        self.inner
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
            .await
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
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn cleanup_temp_file(
        &self,
        target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        self.inner.cleanup_temp_file(target_path, op_id).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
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
}

async fn read_all(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut rd = ep.read_stream(path, 0).await.expect("open read_stream");
    let mut out = Vec::new();
    rd.read_to_end(&mut out).await.expect("read_to_end");
    out
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn list_and_restore_never_call_full_root_scan_and_enforce_scoped_case_aliasing() {
    let ws = TempWorkspace::new("no-scan");
    let store = ws.open_store();
    let job = ws.create_job(&store, "NoScan-Job", &EndpointConfig::local(&ws.local));

    let mem = Arc::new(MemoryEndpoint::windows_ntfs("right"));
    // Seed large unrelated subtree outside `.sumsync-versions` that must never be listed.
    for i in 0..20 {
        mem.seed_file(
            &rp(&format!("unrelated/sub_{i}/file.txt")),
            b"do-not-scan".as_slice(),
            1_765_000_000_000,
        )
        .unwrap();
    }
    mem.seed_file(
        &rp("docs/live.txt"),
        b"live-v2".as_slice(),
        1_765_000_010_000,
    )
    .unwrap();
    mem.seed_file(
        &rp(".sumsync-versions/2025-12-06_12-00-00_run-1/op-1/docs/live.txt"),
        b"snap-v1".as_slice(),
        1_765_000_001_000,
    )
    .unwrap();
    mem.seed_file(
        &rp(".sumsync-versions/2025-12-06_12-00-00_run-1/op-2/Readme.txt"),
        b"snap-readme".as_slice(),
        1_765_000_002_000,
    )
    .unwrap();
    mem.seed_file(
        &rp("readme.txt"),
        b"lower-live".as_slice(),
        1_765_000_003_000,
    )
    .unwrap();

    let guarded = Arc::new(ForbidScanEndpoint::new(
        Arc::clone(&mem) as Arc<dyn StorageEndpoint>
    ));

    // 1. Listing succeeds with ZERO `scan(None)` calls.
    let listed = list_endpoint_versions(
        store.as_ref(),
        &job,
        None,
        Some(guarded.as_ref()),
        &ListVersionsOptions {
            side: Some(Side::Right),
            ..ListVersionsOptions::default()
        },
    )
    .await
    .expect("list_endpoint_versions succeeds without scan");
    assert_eq!(guarded.scan_calls(), 0);
    assert_eq!(listed.snapshots.len(), 2);

    // 2. Root-level leaf case-aliasing (`Readme.txt` vs `readme.txt`) fails closed via `list_root_dir`.
    let mut alias_leaf = RestoreVersionOptions::new(rp("Readme.txt"));
    alias_leaf.side = Some(Side::Right);
    alias_leaf.overwrite = true;
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
        alias_leaf,
    )
    .await
    .expect_err("root leaf case-alias must fail closed");
    assert!(matches!(
        err,
        RunnerError::Storage(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(guarded.scan_calls(), 0);
    assert_eq!(
        read_all(mem.as_ref(), &rp("readme.txt")).await,
        b"lower-live"
    );

    // 3. Ancestor case-aliasing (`DOCS/out.txt` vs `docs/`) fails closed via `list_root_dir`.
    let mut alias_anc = RestoreVersionOptions::new(rp("docs/live.txt"));
    alias_anc.side = Some(Side::Right);
    alias_anc.to = Some(rp("DOCS/out.txt"));
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
        alias_anc,
    )
    .await
    .expect_err("ancestor case-alias must fail closed");
    assert!(matches!(
        err,
        RunnerError::Storage(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(guarded.scan_calls(), 0);

    // 4. Nested leaf case-aliasing (`docs/LIVE.txt` vs `docs/live.txt`) fails closed via `list_dir`.
    let mut alias_nested = RestoreVersionOptions::new(rp("docs/live.txt"));
    alias_nested.side = Some(Side::Right);
    alias_nested.to = Some(rp("docs/LIVE.txt"));
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
        alias_nested,
    )
    .await
    .expect_err("nested leaf case-alias must fail closed");
    assert!(matches!(
        err,
        RunnerError::Storage(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(guarded.scan_calls(), 0);

    // 5. Verified `--overwrite` restore succeeds with ZERO `scan(None)` calls, preserves victim,
    //    and leaves the original snapshot intact.
    let mut overwrite_opts = RestoreVersionOptions::new(rp("docs/live.txt"));
    overwrite_opts.side = Some(Side::Right);
    overwrite_opts.overwrite = true;
    let outcome = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
        overwrite_opts,
    )
    .await
    .expect("overwrite restore succeeds");
    assert_eq!(guarded.scan_calls(), 0);
    assert!(outcome.overwritten);
    assert!(outcome.original_snapshot_intact);
    let preserved_path = outcome
        .preserved_existing_path
        .expect("prior live file preserved in version slot");
    assert_eq!(
        read_all(mem.as_ref(), &rp("docs/live.txt")).await,
        b"snap-v1"
    );
    assert_eq!(read_all(mem.as_ref(), &preserved_path).await, b"live-v2");
    assert_eq!(
        read_all(
            mem.as_ref(),
            &rp(".sumsync-versions/2025-12-06_12-00-00_run-1/op-1/docs/live.txt")
        )
        .await,
        b"snap-v1"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn onedrive_delta_endpoint_versions_list_restore_overwrite_locks_and_cancel() {
    let ws = TempWorkspace::new("onedrive-versions");
    let store = ws.open_store();

    let graph = StatefulMockGraphServer::start().await;
    graph.seed_dir(&rp("SyncRoot"), 1_765_000_000_000);
    let right_cfg = EndpointConfig::onedrive("home", Some(rp("SyncRoot")));
    let job = ws.create_job(&store, "OD-Versions", &right_cfg);

    let local_ep: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &ws.local)
            .unwrap()
            .with_job_id(&job.job_id),
    );
    let (od_raw, _sleeper) = graph.build_endpoint("right", Some(rp("SyncRoot")), 320 * 1024);
    let od_ep: Arc<dyn StorageEndpoint> = Arc::new(od_raw);

    // 1. Run 1: sync initial file `docs/report.txt` (v1) to OneDrive.
    fs::create_dir_all(ws.local.join("docs")).unwrap();
    fs::write(ws.local.join("docs/report.txt"), b"report-v1-content").unwrap();
    let r1 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&local_ep),
        Arc::clone(&od_ep),
        SyncOptions {
            now_ms_override: Some(1_765_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("run 1 sync");
    assert_eq!(r1.run.status, RunStatus::Completed);

    // 2. Run 2: overwrite `docs/report.txt` locally (v2) and sync -> OneDrive preserves v1 in `.sumsync-versions`.
    fs::write(
        ws.local.join("docs/report.txt"),
        b"report-v2-updated-content",
    )
    .unwrap();
    let r2 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&local_ep),
        Arc::clone(&od_ep),
        SyncOptions {
            now_ms_override: Some(1_765_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("run 2 sync");
    assert_eq!(r2.run.status, RunStatus::Completed);

    let baseline_before = {
        let guard = store.lock().unwrap();
        guard.load_baseline(&job.job_id).unwrap()
    };

    // 3. List versions on delta-capable OneDriveEndpoint (wrapping in ForbidScanEndpoint to prove 0 scans!).
    let guarded_od = Arc::new(ForbidScanEndpoint::new(Arc::clone(&od_ep)));
    let listed = list_endpoint_versions(
        store.as_ref(),
        &job,
        Some(local_ep.as_ref()),
        Some(guarded_od.as_ref()),
        &ListVersionsOptions::default(),
    )
    .await
    .expect("list_endpoint_versions on Local + OneDrive");
    assert_eq!(guarded_od.scan_calls(), 0);
    assert_eq!(listed.snapshots.len(), 1);
    let snap = &listed.snapshots[0];
    assert_eq!(snap.side, Side::Right);
    assert_eq!(snap.rel_path, rp("docs/report.txt"));
    assert_eq!(snap.kind, EntryKind::File);
    assert_eq!(snap.size, b"report-v1-content".len() as u64);

    // 4. Without `--overwrite`, restoring onto existing OneDrive file fails closed with `DestinationExists`.
    let mut no_ow = RestoreVersionOptions::new(rp("docs/report.txt"));
    no_ow.side = Some(Side::Right);
    let err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        no_ow,
    )
    .await
    .expect_err("restore without --overwrite must fail");
    assert!(matches!(
        err,
        RunnerError::DestinationExists {
            side: Side::Right,
            ..
        }
    ));
    assert_eq!(guarded_od.scan_calls(), 0);

    // 5. Custom `--to` case-aliasing collision (`DOCS/recovered.txt` vs `docs/`) fails closed on OneDrive.
    let mut alias_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    alias_opts.side = Some(Side::Right);
    alias_opts.to = Some(rp("DOCS/recovered.txt"));
    let alias_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        alias_opts,
    )
    .await
    .expect_err("case-aliasing --to must fail on OneDrive");
    assert!(matches!(
        alias_err,
        RunnerError::Storage(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(guarded_od.scan_calls(), 0);

    // 6. Custom `--to` restore succeeds with QuickXorHash verification and intact original snapshot.
    let mut custom_to = RestoreVersionOptions::new(rp("docs/report.txt"));
    custom_to.side = Some(Side::Right);
    custom_to.to = Some(rp("recovered/report-old.txt"));
    let to_outcome = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        custom_to,
    )
    .await
    .expect("custom --to restore on OneDrive");
    assert_eq!(guarded_od.scan_calls(), 0);
    assert!(!to_outcome.overwritten);
    assert!(to_outcome.original_snapshot_intact);
    assert_eq!(
        read_all(od_ep.as_ref(), &rp("recovered/report-old.txt")).await,
        b"report-v1-content"
    );

    // 7. `--overwrite` atomic restore on OneDrive preserves live v2 in `restore-*` slot, writes v1,
    //    keeps original snapshot intact, and leaves SQLite baseline untouched.
    let mut ow_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    ow_opts.side = Some(Side::Right);
    ow_opts.overwrite = true;
    ow_opts.now_ms_override = Some(1_765_000_030_000);
    let ow_outcome = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        ow_opts,
    )
    .await
    .expect("atomic overwrite restore on OneDrive");
    assert_eq!(guarded_od.scan_calls(), 0);
    assert!(ow_outcome.overwritten);
    assert!(ow_outcome.original_snapshot_intact);
    let backup_path = ow_outcome
        .preserved_existing_path
        .expect("live v2 preserved in restore backup slot");
    assert_eq!(
        read_all(od_ep.as_ref(), &rp("docs/report.txt")).await,
        b"report-v1-content"
    );
    assert_eq!(
        read_all(od_ep.as_ref(), &backup_path).await,
        b"report-v2-updated-content"
    );
    let baseline_after = {
        let guard = store.lock().unwrap();
        guard.load_baseline(&job.job_id).unwrap()
    };
    assert_eq!(
        baseline_before, baseline_after,
        "version restore must never mutate SQLite baseline_entries"
    );

    // 8. Layer-1 OsJobLock contention blocks restore cleanly.
    {
        let locks_dir = ws.root.join("locks");
        let _held = OsJobLock::acquire(&locks_dir, &job.job_id).expect("acquire os lock");
        let mut locked_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
        locked_opts.side = Some(Side::Right);
        locked_opts.to = Some(rp("blocked-by-os-lock.txt"));
        locked_opts.locks_dir_override = Some(locks_dir);
        let err = restore_endpoint_version(
            Arc::clone(&store),
            &job,
            None,
            Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
            locked_opts,
        )
        .await
        .expect_err("OsJobLock must block restore");
        assert!(matches!(err, RunnerError::JobAlreadyRunning { .. }));
    }

    // 9. Active SQLite `job_locks` lease blocks restore cleanly.
    {
        let lease = {
            let mut guard = store.lock().unwrap();
            guard
                .acquire_lease(&job.job_id, "other-sync", 60_000, 1_765_000_040_000)
                .expect("acquire lease")
        };
        let mut leased_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
        leased_opts.side = Some(Side::Right);
        leased_opts.to = Some(rp("blocked-by-lease.txt"));
        let err = restore_endpoint_version(
            Arc::clone(&store),
            &job,
            None,
            Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
            leased_opts,
        )
        .await
        .expect_err("SQLite lease must block restore");
        assert!(
            matches!(
                err,
                RunnerError::State(sumsync_state::StateError::JobLocked { .. })
            ),
            "expected State(JobLocked), got {err:?}"
        );
        let mut guard = store.lock().unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // 10. Pre-cancelled token cancels both `list_endpoint_versions` and `restore_endpoint_version`.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let list_cancel = list_endpoint_versions(
        store.as_ref(),
        &job,
        None,
        Some(guarded_od.as_ref()),
        &ListVersionsOptions {
            side: Some(Side::Right),
            cancel: cancelled.clone(),
            ..ListVersionsOptions::default()
        },
    )
    .await
    .expect_err("cancelled list must return Cancelled");
    assert!(matches!(list_cancel, RunnerError::Cancelled));

    let mut restore_cancel_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    restore_cancel_opts.side = Some(Side::Right);
    restore_cancel_opts.to = Some(rp("never-written.txt"));
    restore_cancel_opts.cancel = cancelled;
    let restore_cancel = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        restore_cancel_opts,
    )
    .await
    .expect_err("cancelled restore must return Cancelled");
    assert!(matches!(restore_cancel, RunnerError::Cancelled));
    assert!(
        od_ep
            .stat(&rp("never-written.txt"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn list_endpoint_versions_fails_closed_with_root_unavailable_on_missing_remote_root() {
    let ws = TempWorkspace::new("missing-remote-root");
    let store = ws.open_store();

    // 1. OneDrive endpoint configured with a missing/deleted subfolder `root_path` MUST fail
    //    closed with `StorageError::RootUnavailable` (Invariant I8) rather than silently returning
    //    0 snapshots, while still making zero full-root `scan` calls.
    let graph = StatefulMockGraphServer::start().await;
    let missing_root = rp("DeletedSyncRoot");
    let right_cfg = EndpointConfig::onedrive("home", Some(missing_root.clone()));
    let job = ws.create_job(&store, "Missing-OD-Root", &right_cfg);
    let (od_raw, _sleeper) = graph.build_endpoint("right", Some(missing_root), 320 * 1024);
    let guarded_od = Arc::new(ForbidScanEndpoint::new(Arc::new(od_raw)));

    let err = list_endpoint_versions(
        store.as_ref(),
        &job,
        None,
        Some(guarded_od.as_ref()),
        &ListVersionsOptions {
            side: Some(Side::Right),
            ..ListVersionsOptions::default()
        },
    )
    .await
    .expect_err("missing OneDrive subfolder root must fail closed with RootUnavailable");
    assert!(
        matches!(err, RunnerError::Storage(StorageError::RootUnavailable(_))),
        "expected RootUnavailable for missing OneDrive root_path, got {err:?}"
    );
    assert_eq!(guarded_od.scan_calls(), 0);

    // 2. Restore against the missing root also fails with `RootUnavailable` (not `VersionNotFound`).
    let mut restore_opts = RestoreVersionOptions::new(rp("docs/report.txt"));
    restore_opts.side = Some(Side::Right);
    let restore_err = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        None,
        Some(Arc::clone(&guarded_od) as Arc<dyn StorageEndpoint>),
        restore_opts,
    )
    .await
    .expect_err("restore against missing OneDrive root must fail closed with RootUnavailable");
    assert!(
        matches!(
            restore_err,
            RunnerError::Storage(StorageError::RootUnavailable(_))
        ),
        "expected RootUnavailable on restore, got {restore_err:?}"
    );
    assert_eq!(guarded_od.scan_calls(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Invariants I2 & I6: Scoped `list_endpoint_versions` / `restore_endpoint_version` NEVER call
    /// full-root `scan(None)`, always preserve original snapshot bytes and overwritten victims,
    /// and always reject case-aliasing restore destinations on case-insensitive endpoints.
    #[test]
    fn prop_scoped_versions_zero_scan_preserves_data_and_rejects_case_aliases(
        snap_bytes in proptest::collection::vec(any::<u8>(), 1..=256),
        live_bytes in proptest::collection::vec(any::<u8>(), 1..=256),
        stem in "[a-z]{3,8}",
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ws = TempWorkspace::new("prop-187");
            let store = ws.open_store();
            let job = ws.create_job(&store, "Prop187", &EndpointConfig::local(&ws.local));

            let lower_name = format!("{stem}.bin");
            let upper_name = format!("{}.bin", stem.to_ascii_uppercase());
            let snap_path = format!(".sumsync-versions/2025-12-06_12-00-00_run-p/op-p/{lower_name}");

            let mem = Arc::new(MemoryEndpoint::windows_ntfs("right"));
            mem.seed_file(&rp(&lower_name), live_bytes.clone(), 1_765_000_010_000).unwrap();
            mem.seed_file(&rp(&snap_path), snap_bytes.clone(), 1_765_000_001_000).unwrap();

            let guarded = Arc::new(ForbidScanEndpoint::new(Arc::clone(&mem) as Arc<dyn StorageEndpoint>));

            let listed = list_endpoint_versions(
                store.as_ref(),
                &job,
                None,
                Some(guarded.as_ref()),
                &ListVersionsOptions {
                    side: Some(Side::Right),
                    ..ListVersionsOptions::default()
                },
            )
            .await
            .unwrap();
            prop_assert_eq!(guarded.scan_calls(), 0);
            prop_assert_eq!(listed.snapshots.len(), 1);

            // Case-aliasing destination rejected (I6) with zero scan calls.
            let mut alias_opts = RestoreVersionOptions::new(rp(&lower_name));
            alias_opts.side = Some(Side::Right);
            alias_opts.to = Some(rp(&upper_name));
            alias_opts.overwrite = true;
            let alias_res = restore_endpoint_version(
                Arc::clone(&store),
                &job,
                None,
                Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
                alias_opts,
            )
            .await;
            let is_case_collision = matches!(
                alias_res,
                Err(RunnerError::Storage(StorageError::PreconditionFailed { .. }))
            );
            prop_assert!(is_case_collision, "expected PreconditionFailed, got {alias_res:?}");
            prop_assert_eq!(guarded.scan_calls(), 0);

            // Exact overwrite preserves `live_bytes`, writes `snap_bytes`, and keeps original snapshot intact (I2).
            let mut ow_opts = RestoreVersionOptions::new(rp(&lower_name));
            ow_opts.side = Some(Side::Right);
            ow_opts.overwrite = true;
            let outcome = restore_endpoint_version(
                Arc::clone(&store),
                &job,
                None,
                Some(Arc::clone(&guarded) as Arc<dyn StorageEndpoint>),
                ow_opts,
            )
            .await
            .unwrap();
            prop_assert_eq!(guarded.scan_calls(), 0);
            prop_assert!(outcome.overwritten);
            prop_assert!(outcome.original_snapshot_intact);
            let backup_p = outcome.preserved_existing_path.unwrap();
            prop_assert_eq!(read_all(mem.as_ref(), &rp(&lower_name)).await, snap_bytes.clone());
            prop_assert_eq!(read_all(mem.as_ref(), &backup_p).await, live_bytes);
            prop_assert_eq!(read_all(mem.as_ref(), &rp(&snap_path)).await, snap_bytes);
            Ok(())
        })?;
    }
}
