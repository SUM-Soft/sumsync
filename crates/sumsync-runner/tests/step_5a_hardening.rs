//! Integration tests for GitHub issue #38 (`v0.2` Step 5a):
//! - Fencing-token & heartbeat hardening (Invariant I12):
//!   - Persistent transient heartbeat errors `>= lease_ttl_ms` self-fence via `CancellationToken`,
//!     emit `ExecutionEvent::LeaseLost`, and return `RunnerError::LeaseLost` before mutating endpoints.
//!   - Pre-mutation lease verification immediately before endpoint mutation / versioning steps
//!     aborts stale tasks with `RunnerError::LeaseLost` before mutating endpoints.
//! - End-to-end `VerifyPolicy::VerifyReadBack` (§8.3):
//!   - Temp-based endpoint (`LocalEndpoint`) verifies temp file against `PreCommitHook` source hash
//!     before atomic rename; mismatch emits `ExecutionEvent::VerificationFailed`, leaves target
//!     intact, and skips `baseline_entries` commit.
//!   - Non-temp endpoint where `write_stream` returns `verified_hash: None` invokes `compute_hash`
//!     (or streaming read-back fallback when `compute_hash` is unsupported) before baseline commit;
//!     mismatch emits `ExecutionEvent::VerificationFailed`, cleans/restores target, and leaves
//!     `baseline_entries` consistent.
//! - Cooperative cancellation (`SPEC.md` §13):
//!   - Mid-run `CancellationToken` stops dispatching remaining actions, cleans up in-flight temp
//!     writes without corrupting targets, preserves valid unexpired `resumable` upload sessions
//!     without wiping `upload_session_url_enc`, finalizes `sync_runs` as `Aborted`, and releases
//!     SQLite lease -> OS exclusive lock in order.
//! - Post-run `StateStore::prune_history` (`SPEC.md` §13):
//!   - Runs only after clean `'completed'` runs using configurable `SyncOptions::history_retention`,
//!     pruning old completed/aborted/superseded runs while NEVER pruning active runs or runs with
//!     `in_progress`, `reconcile_required`, or `resumable` rows.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use sumsync_model::{
    Action, AuditOutcome, ContentHash, DecisionReason, EndpointCapabilities, ExecutionEvent,
    ExpectedEntryState, FileEntry, HashAlgorithm, JobConfig, JournalStatus, RelPath, RootInfo,
    Side, VerifyPolicy,
};
use sumsync_runner::{
    EndpointConfig, EventEmitter, OsJobLock, RetentionPolicy, RunnerError, SyncOptions,
    sync_endpoints, sync_job,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, JobRecord, NewAuditEvent, NewJob, NewJournalEntry, RunStatus, StateStore,
    SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt, job_prefix, temp_file_name,
};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempWorkspace {
    root: PathBuf,
    db_path: PathBuf,
    left_dir: PathBuf,
    right_dir: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-5a-{label}-{}", Uuid::new_v4()));
        let left_dir = root.join("left");
        let right_dir = root.join("right");
        fs::create_dir_all(&left_dir).unwrap();
        fs::create_dir_all(&right_dir).unwrap();
        let db_path = root.join("state.db");
        Self {
            root,
            db_path,
            left_dir,
            right_dir,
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
        let left_json = EndpointConfig::local(self.left_dir.clone())
            .to_json()
            .unwrap();
        let right_json = EndpointConfig::local(self.right_dir.clone())
            .to_json()
            .unwrap();
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: name.to_owned(),
                config,
                left_endpoint_json: left_json,
                right_endpoint_json: right_json,
                now_ms: 1_700_000_000_000,
            })
            .unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let p = base.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, bytes).unwrap();
}

fn has_any_tmp_files(root: &Path) -> bool {
    fn walk(dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".sumsync.tmp.") {
                return true;
            }
            if entry.path().is_dir() && walk(&entry.path()) {
                return true;
            }
        }
        false
    }
    walk(root)
}

// =============================================================================
// 1. Fencing-Token & Heartbeat Hardening (I12)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn persistent_transient_heartbeat_failure_self_fences_before_endpoint_mutation() {
    struct DelayedScanEndpoint {
        inner: Arc<MemoryEndpoint>,
        delay: Duration,
    }

    #[async_trait]
    impl StorageEndpoint for DelayedScanEndpoint {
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
            tokio::time::sleep(self.delay).await;
            self.inner.scan(cursor).await
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            self.inner.stat(path).await
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    let ws = TempWorkspace::new("hb-transient");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "hb-transient-job", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("must-not-copy.txt").unwrap(),
        b"payload".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    // Install a real SQLite trigger on `job_locks` that rejects heartbeat updates
    // (same fencing_token, non-NULL heartbeat_at_ms) with a transient SQLite error,
    // without disturbing `acquire_lease` or `release_lease` (`heartbeat_at_ms = NULL`).
    let admin_conn = rusqlite::Connection::open(&ws.db_path).unwrap();
    admin_conn
        .execute_batch(
            "CREATE TRIGGER fail_heartbeat_transient
             BEFORE UPDATE OF heartbeat_at_ms ON job_locks
             WHEN OLD.heartbeat_at_ms IS NOT NULL
              AND NEW.heartbeat_at_ms IS NOT NULL
              AND NEW.fencing_token = OLD.fencing_token
             BEGIN
                 SELECT RAISE(ABORT, 'simulated transient heartbeat error');
             END;",
        )
        .unwrap();

    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();

    let slow_left: Arc<dyn StorageEndpoint> = Arc::new(DelayedScanEndpoint {
        inner: left,
        delay: Duration::from_millis(300),
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        slow_left,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            lease_ttl_ms: 90, // heartbeat every 30ms -> self-fences once elapsed >= 90ms
            cancel: cancel.clone(),
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("persistent transient heartbeat errors >= lease_ttl_ms must self-fence");

    assert!(
        matches!(
            err,
            RunnerError::LeaseLost {
                fencing_token: 1,
                ..
            }
        ),
        "expected RunnerError::LeaseLost(token=1), got {err:?}"
    );
    assert!(
        cancel.is_cancelled(),
        "CancellationToken must be cancelled when heartbeat self-fences"
    );
    assert!(
        right
            .stat(&RelPath::new("must-not-copy.txt").unwrap())
            .await
            .unwrap()
            .is_none(),
        "target endpoint must NOT be mutated after heartbeat self-fencing"
    );

    let mut lease_lost_events = 0usize;
    while let Ok(ev) = rx.try_recv() {
        if matches!(
            ev,
            ExecutionEvent::LeaseLost {
                fencing_token: 1,
                ..
            }
        ) {
            lease_lost_events += 1;
        }
    }
    assert_eq!(
        lease_lost_events, 1,
        "ExecutionEvent::LeaseLost must be emitted exactly once"
    );

    // SQLite lease and Layer-1 OS lock must both be released cleanly after self-fencing.
    admin_conn
        .execute_batch("DROP TRIGGER fail_heartbeat_transient;")
        .unwrap();
    {
        let guard = store.lock().unwrap();
        let lock_row = guard.get_job_lock(&job.job_id).unwrap().unwrap();
        assert!(lock_row.owner_id.is_none());
        assert_eq!(lock_row.fencing_token, 1);
        let os_lock = OsJobLock::acquire_for_store(&guard, &job.job_id)
            .unwrap()
            .expect("OS lock must be immediately re-acquirable after self-fence exit");
        drop(os_lock);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pre_mutation_lease_verification_aborts_before_versioning_and_endpoint_writes() {
    type StatHook = Arc<dyn Fn(&RelPath) + Send + Sync>;

    /// Endpoint wrapper that fires a one-shot hook during `stat()` (right before `exec_copy`
    /// runs versioning + `write_stream`) and counts target mutation calls.
    struct HookedEndpoint {
        inner: Arc<MemoryEndpoint>,
        on_stat: Option<StatHook>,
        mutation_count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl StorageEndpoint for HookedEndpoint {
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
            if let Some(ref cb) = self.on_stat {
                cb(path);
            }
            self.inner.stat(path).await
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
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
            self.mutation_count.fetch_add(1, Ordering::AcqRel);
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
            self.mutation_count.fetch_add(1, Ordering::AcqRel);
            self.inner.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.mutation_count.fetch_add(1, Ordering::AcqRel);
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
            self.mutation_count.fetch_add(1, Ordering::AcqRel);
            self.inner
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &ExpectedEntryState,
        ) -> Result<(), StorageError> {
            self.mutation_count.fetch_add(1, Ordering::AcqRel);
            self.inner.delete_entry_if_unchanged(path, expected).await
        }
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    // Scenario A: Lease takeover happens while paused in `source.stat()` immediately before
    // an overwriting Copy would move target's existing `doc.txt` to `.sumsync-versions`.
    {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        let doc = RelPath::new("doc.txt").unwrap();
        left.seed_file(&doc, b"v1-bytes".as_slice(), 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "pre-mutation-copy".to_owned(),
                config: JobConfig::default(),
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        // Run 1 establishes baseline.
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions::default(),
        )
        .await
        .unwrap();

        // Update Left so Run 2 plans an overwriting Copy (which versions Right's `doc.txt` first).
        left.seed_file(&doc, b"v2-updated-bytes".as_slice(), 1_700_000_010_000)
            .unwrap();

        let stolen = Arc::new(AtomicBool::new(false));
        let target_mutations = Arc::new(AtomicUsize::new(0));
        let store_cb = Arc::clone(&store);
        let job_id_cb = job.job_id.clone();
        let stolen_cb = Arc::clone(&stolen);

        let hooked_left: Arc<dyn StorageEndpoint> = Arc::new(HookedEndpoint {
            inner: Arc::clone(&left),
            on_stat: Some(Arc::new(move |p: &RelPath| {
                if p.as_str() == "doc.txt" && !stolen_cb.swap(true, Ordering::AcqRel) {
                    let mut guard = store_cb.lock().unwrap();
                    let _ = guard.acquire_lease(
                        &job_id_cb,
                        "process-b-usurper",
                        DEFAULT_LEASE_TTL_MS,
                        1_700_000_020_000,
                    );
                }
            })),
            mutation_count: Arc::new(AtomicUsize::new(0)),
        });
        let hooked_right: Arc<dyn StorageEndpoint> = Arc::new(HookedEndpoint {
            inner: Arc::clone(&right),
            on_stat: None,
            mutation_count: Arc::clone(&target_mutations),
        });

        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            hooked_left,
            hooked_right,
            SyncOptions {
                cancel: cancel.clone(),
                emitter: EventEmitter::from_channel(tx),
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("stale task must abort with LeaseLost before versioning/writing target");

        assert!(matches!(err, RunnerError::LeaseLost { .. }), "got {err:?}");
        assert!(stolen.load(Ordering::Acquire));
        assert!(cancel.is_cancelled());
        assert_eq!(
            target_mutations.load(Ordering::Acquire),
            0,
            "stale task MUST NOT call versioning or write_stream on target after lease takeover"
        );
        // Target still holds intact v1 bytes and no `.sumsync-versions` folder exists.
        assert_eq!(
            right
                .read_raw_bytes(&["doc.txt"])
                .unwrap()
                .unwrap()
                .as_ref(),
            b"v1-bytes"
        );
        assert!(
            right
                .stat(&RelPath::new(".sumsync-versions").unwrap())
                .await
                .unwrap()
                .is_none()
        );

        let mut lease_lost_events = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, ExecutionEvent::LeaseLost { .. }) {
                lease_lost_events += 1;
            }
        }
        assert_eq!(lease_lost_events, 1);
    }

    // Scenario B: Lease takeover during `ActionStarted` immediately before `exec_delete`
    // must abort with `LeaseLost` before versioning or deleting the target file.
    {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        let victim = RelPath::new("victim.txt").unwrap();
        let keep = RelPath::new("keep.txt").unwrap();
        left.seed_file(&victim, b"precious".as_slice(), 1_700_000_000_000)
            .unwrap();
        left.seed_file(&keep, b"anchor".as_slice(), 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "pre-mutation-delete".to_owned(),
                config: JobConfig::default(),
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions::default(),
        )
        .await
        .unwrap();

        // Delete on Left so Run 2 plans Delete on Right.
        let left_entry = left.stat(&victim).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&victim, &ExpectedEntryState::from_entry(&left_entry))
            .await
            .unwrap();

        let target_mutations = Arc::new(AtomicUsize::new(0));
        let hooked_right: Arc<dyn StorageEndpoint> = Arc::new(HookedEndpoint {
            inner: Arc::clone(&right),
            on_stat: None,
            mutation_count: Arc::clone(&target_mutations),
        });

        let store_cb = Arc::clone(&store);
        let job_id_cb = job.job_id.clone();
        let stolen = Arc::new(AtomicBool::new(false));
        let stolen_cb = Arc::clone(&stolen);
        let lease_lost_events = Arc::new(AtomicUsize::new(0));
        let lease_lost_cb = Arc::clone(&lease_lost_events);

        let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| match ev {
            ExecutionEvent::ActionStarted { .. } => {
                if !stolen_cb.swap(true, Ordering::AcqRel) {
                    let mut guard = store_cb.lock().unwrap();
                    let _ = guard.acquire_lease(
                        &job_id_cb,
                        "process-b-delete-usurper",
                        DEFAULT_LEASE_TTL_MS,
                        1_700_000_030_000,
                    );
                }
            }
            ExecutionEvent::LeaseLost { .. } => {
                lease_lost_cb.fetch_add(1, Ordering::AcqRel);
            }
            _ => {}
        });

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            hooked_right,
            SyncOptions {
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("stale task must abort with LeaseLost before deleting/versioning target");

        assert!(matches!(err, RunnerError::LeaseLost { .. }), "got {err:?}");
        assert_eq!(target_mutations.load(Ordering::Acquire), 0);
        assert_eq!(
            right
                .read_raw_bytes(&["victim.txt"])
                .unwrap()
                .unwrap()
                .as_ref(),
            b"precious"
        );
        assert_eq!(lease_lost_events.load(Ordering::Acquire), 1);
    }
}

// =============================================================================
// 2. End-to-End VerifyPolicy::VerifyReadBack (§8.3)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn verify_read_back_temp_endpoint_mismatch_aborts_before_atomic_rename() {
    /// Wraps a real `LocalEndpoint` and corrupts `.sumsync.tmp.<job8>.<op_id>` on disk inside
    /// `before_commit` right after `source_hash` is computed, strictly before `LocalEndpoint`
    /// runs `VerifyReadBack` and atomic rename.
    struct TempCorruptingLocalEndpoint {
        inner: LocalEndpoint,
        root: PathBuf,
        job8: String,
    }

    #[async_trait]
    impl StorageEndpoint for TempCorruptingLocalEndpoint {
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
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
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
            let temp_name = temp_file_name(&self.job8, op_id);
            let temp_disk_path = match path.parent() {
                Some(parent) => self.root.join(parent.as_str()).join(temp_name),
                None => self.root.join(temp_name),
            };
            let wrapped_hook = PreCommitHook::new(move || async move {
                let source_hash = before_commit.run().await?;
                // Simulate silent disk corruption on the staged temp file AFTER EOF/PreCommitHook
                // and BEFORE `LocalEndpoint` runs `VerifyReadBack` + atomic rename.
                let mut bytes = fs::read(&temp_disk_path).expect("temp file must exist on disk");
                assert_ne!(bytes.len(), 0);
                bytes[0] ^= 0xFF;
                fs::write(&temp_disk_path, bytes).expect("corrupt temp file");
                Ok(source_hash)
            });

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
                    wrapped_hook,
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    let ws = TempWorkspace::new("verify-readback-local");
    let store = ws.open_store();
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "verify-local", cfg);

    // Seed initial file and sync cleanly so baseline holds v1.
    write_file(&ws.left_dir, "important.bin", b"v1-original-content");
    let first = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(first.run.status, RunStatus::Completed);
    let v1_baseline = store
        .lock()
        .unwrap()
        .load_baseline(&job.job_id)
        .unwrap()
        .get(&RelPath::new("important.bin").unwrap())
        .cloned()
        .unwrap();

    // Modify Left and run against the temp-corrupting LocalEndpoint on Right.
    write_file(&ws.left_dir, "important.bin", b"v2-new-content-payload");
    let left_ep: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &ws.left_dir)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    );
    let right_ep: Arc<dyn StorageEndpoint> = Arc::new(TempCorruptingLocalEndpoint {
        inner: LocalEndpoint::new("right", &ws.right_dir)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
        root: ws.right_dir.clone(),
        job8: job_prefix(&job.job_id),
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left_ep,
        right_ep,
        SyncOptions {
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.run.status, RunStatus::Failed);
    assert_eq!(outcome.actions_failed, 1);

    // Must emit `ExecutionEvent::VerificationFailed`.
    let mut saw_verify_failed = false;
    while let Ok(ev) = rx.try_recv() {
        if let ExecutionEvent::VerificationFailed { path, .. } = ev {
            assert_eq!(path.as_str(), "important.bin");
            saw_verify_failed = true;
        }
    }
    assert!(
        saw_verify_failed,
        "expected ExecutionEvent::VerificationFailed on temp VerifyReadBack mismatch"
    );

    // Target file must still hold original v1 bytes (never renamed corrupt temp!), no temp files
    // left behind, and baseline must remain unchanged at v1.
    assert_eq!(
        fs::read(ws.right_dir.join("important.bin")).unwrap(),
        b"v1-original-content"
    );
    assert!(!has_any_tmp_files(&ws.right_dir));

    let post_baseline = store
        .lock()
        .unwrap()
        .load_baseline(&job.job_id)
        .unwrap()
        .get(&RelPath::new("important.bin").unwrap())
        .cloned()
        .unwrap();
    assert_eq!(post_baseline.hash, v1_baseline.hash);
    assert_eq!(post_baseline.size, v1_baseline.size);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn verify_read_back_non_temp_endpoint_uses_compute_hash_and_keeps_target_consistent() {
    /// Non-temp remote endpoint simulator: `write_stream` writes directly without returning
    /// `verified_hash` (`verified_hash: None`), optionally corrupting the written payload, and
    /// counts `compute_hash` / `read_stream` read-back calls.
    struct NonTempEndpoint {
        inner: Arc<MemoryEndpoint>,
        corrupt_on_write: bool,
        compute_hash_calls: Arc<AtomicUsize>,
        read_stream_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl StorageEndpoint for NonTempEndpoint {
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
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.read_stream_calls.fetch_add(1, Ordering::AcqRel);
            self.inner.read_stream(path, offset).await
        }
        async fn write_stream(
            &self,
            _op_id: &str,
            path: &RelPath,
            total_size: u64,
            mtime_ms: i64,
            mut stream: BoxAsyncRead,
            _expected_target: Option<&ExpectedEntryState>,
            _verify: VerifyPolicy,
            _resume_ctx: Option<ResumeContext>,
            _on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            let mut data = Vec::new();
            stream
                .read_to_end(&mut data)
                .await
                .map_err(|err| StorageError::Transient(format!("failed reading stream: {err}")))?;
            let _ = before_commit.run().await?;
            if self.corrupt_on_write && !data.is_empty() {
                data[0] ^= 0xAA;
            }
            let entry = self
                .inner
                .seed_file(path, data, mtime_ms)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
            Ok(WriteReceipt {
                entry,
                bytes_written: total_size,
                // Non-temp endpoint does NOT return a read-back hash from write_stream.
                verified_hash: None,
            })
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            self.compute_hash_calls.fetch_add(1, Ordering::AcqRel);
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

    // Subcase A: Non-temp endpoint supporting `compute_hash(Blake3)` writes corrupt bytes ->
    // runner calls `compute_hash`, emits `VerificationFailed`, cleans up new file & restores
    // versioned overwrite victim, and leaves `baseline_entries` untouched.
    {
        let mut non_temp_caps = EndpointCapabilities::non_atomic_webdav();
        non_temp_caps.preferred_hash = Some(HashAlgorithm::Blake3);
        non_temp_caps.supported_hashes = vec![HashAlgorithm::Blake3];

        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right_inner = Arc::new(MemoryEndpoint::new("right", non_temp_caps));

        let existing = RelPath::new("existing.txt").unwrap();
        let brand_new = RelPath::new("brand_new.txt").unwrap();
        left.seed_file(&existing, b"v1-good".as_slice(), 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "verify-non-temp-hash".to_owned(),
                config: JobConfig {
                    verify_policy: VerifyPolicy::VerifyReadBack,
                    ..JobConfig::default()
                },
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        // Run 1: healthy non-temp endpoint -> runner calls `compute_hash`, succeeds & commits baseline.
        let hash_calls_ok = Arc::new(AtomicUsize::new(0));
        let right_ok: Arc<dyn StorageEndpoint> = Arc::new(NonTempEndpoint {
            inner: Arc::clone(&right_inner),
            corrupt_on_write: false,
            compute_hash_calls: Arc::clone(&hash_calls_ok),
            read_stream_calls: Arc::new(AtomicUsize::new(0)),
        });
        let ok_res = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right_ok,
            SyncOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(ok_res.run.status, RunStatus::Completed);
        assert!(
            hash_calls_ok.load(Ordering::Acquire) >= 1,
            "VerifyReadBack must invoke compute_hash when write_stream returns verified_hash: None"
        );
        let v1_base = store
            .lock()
            .unwrap()
            .load_baseline(&job.job_id)
            .unwrap()
            .get(&existing)
            .cloned()
            .unwrap();
        assert!(v1_base.hash.is_some());

        // Run 2: corrupting non-temp endpoint on both overwrite (`existing.txt`) and new file (`brand_new.txt`).
        left.seed_file(&existing, b"v2-updated".as_slice(), 1_700_000_010_000)
            .unwrap();
        left.seed_file(&brand_new, b"fresh-data".as_slice(), 1_700_000_010_000)
            .unwrap();

        let hash_calls_bad = Arc::new(AtomicUsize::new(0));
        let right_bad: Arc<dyn StorageEndpoint> = Arc::new(NonTempEndpoint {
            inner: Arc::clone(&right_inner),
            corrupt_on_write: true,
            compute_hash_calls: Arc::clone(&hash_calls_bad),
            read_stream_calls: Arc::new(AtomicUsize::new(0)),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let bad_res = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right_bad,
            SyncOptions {
                emitter: EventEmitter::from_channel(tx),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(bad_res.run.status, RunStatus::Failed);
        assert_eq!(bad_res.actions_failed, 2);
        assert!(hash_calls_bad.load(Ordering::Acquire) >= 2);

        let mut failed_paths = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let ExecutionEvent::VerificationFailed { path, .. } = ev {
                failed_paths.push(path.as_str().to_owned());
            }
        }
        failed_paths.sort();
        assert_eq!(failed_paths, vec!["brand_new.txt", "existing.txt"]);

        // Target and baseline MUST remain consistent:
        // - `brand_new.txt` was removed from target and absent from baseline.
        // - `existing.txt` was restored from `.sumsync-versions` to v1-good and baseline stays v1.
        assert!(right_inner.stat(&brand_new).await.unwrap().is_none());
        assert_eq!(
            right_inner
                .read_raw_bytes(&["existing.txt"])
                .unwrap()
                .unwrap()
                .as_ref(),
            b"v1-good"
        );

        let baseline_after = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert!(!baseline_after.contains_key(&brand_new));
        assert_eq!(baseline_after.get(&existing).unwrap().hash, v1_base.hash);
    }

    // Subcase B: Non-temp endpoint with empty `supported_hashes` (`compute_hash` unsupported) ->
    // runner falls back to streaming `read_stream` read-back verification and catches corruption.
    {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right_inner = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::non_atomic_webdav(),
        ));
        let path = RelPath::new("no-server-hash.bin").unwrap();
        left.seed_file(&path, b"exact-bytes-1234".as_slice(), 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "verify-non-temp-stream-fallback".to_owned(),
                config: JobConfig {
                    verify_policy: VerifyPolicy::VerifyReadBack,
                    ..JobConfig::default()
                },
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        let read_calls = Arc::new(AtomicUsize::new(0));
        let right_bad: Arc<dyn StorageEndpoint> = Arc::new(NonTempEndpoint {
            inner: Arc::clone(&right_inner),
            corrupt_on_write: true,
            compute_hash_calls: Arc::new(AtomicUsize::new(0)),
            read_stream_calls: Arc::clone(&read_calls),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let res = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right_bad,
            SyncOptions {
                emitter: EventEmitter::from_channel(tx),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(res.run.status, RunStatus::Failed);
        assert_eq!(res.actions_failed, 1);
        assert_eq!(read_calls.load(Ordering::Acquire), 1);
        assert!(right_inner.stat(&path).await.unwrap().is_none());
        assert!(
            store
                .lock()
                .unwrap()
                .load_baseline(&job.job_id)
                .unwrap()
                .is_empty()
        );

        let mut saw_verify_failed = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, ExecutionEvent::VerificationFailed { .. }) {
                saw_verify_failed = true;
            }
        }
        assert!(saw_verify_failed);
    }
}

// =============================================================================
// 3. Cooperative Cancellation (SPEC.md §13)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cooperative_cancellation_cleans_temps_restores_victim_and_releases_locks() {
    let ws = TempWorkspace::new("cancel-local");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "cancel-local-job", JobConfig::default());

    // Seed initial file `a_overwrite.bin` and sync to baseline.
    write_file(&ws.left_dir, "a_overwrite.bin", b"v1-safe-original");
    sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();

    // Update `a_overwrite.bin` to a 512 KiB payload (triggering multiple TransferProgress events)
    // and add two more files (`b_pending.bin`, `c_pending.bin`) that must NOT be dispatched once
    // cancellation fires mid-transfer on `a_overwrite.bin`.
    write_file(&ws.left_dir, "a_overwrite.bin", &vec![0x5Au8; 512 * 1024]);
    write_file(&ws.left_dir, "b_pending.bin", b"should-not-start");
    write_file(&ws.left_dir, "c_pending.bin", b"also-should-not-start");

    let cancel = CancellationToken::new();
    let cancel_cb = cancel.clone();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
        if matches!(ev, ExecutionEvent::TransferProgress { .. }) {
            cancel_cb.cancel();
        }
        let _ = tx.send(ev);
    });

    let err = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            cancel,
            emitter,
            // Exercise deterministic sequential dispatch stopping at `a_overwrite.bin` so
            // `b_pending.bin` and `c_pending.bin` are strictly queued behind it.
            max_concurrency: 1,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("mid-run cancellation must return RunnerError::Cancelled");

    assert!(
        matches!(err, RunnerError::Cancelled),
        "expected RunnerError::Cancelled, got {err:?}"
    );

    // No `.sumsync.tmp.*` remnants on target, target overwrite victim restored cleanly, and
    // unstarted actions never mutated target.
    assert!(!has_any_tmp_files(&ws.right_dir));
    assert_eq!(
        fs::read(ws.right_dir.join("a_overwrite.bin")).unwrap(),
        b"v1-safe-original",
        "in-flight overwritten target must remain uncorrupted on cancellation"
    );
    assert!(!ws.right_dir.join("b_pending.bin").exists());
    assert!(!ws.right_dir.join("c_pending.bin").exists());

    // `sync_runs` finalized cleanly as `Aborted` and `RunFinished(aborted)` emitted.
    let mut saw_aborted_finish = false;
    let mut started_paths = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ExecutionEvent::ActionStarted { path, .. } => {
                started_paths.push(path.as_str().to_owned());
            }
            ExecutionEvent::RunFinished { status, .. } if status == "aborted" => {
                saw_aborted_finish = true;
            }
            _ => {}
        }
    }
    assert!(saw_aborted_finish);
    assert_eq!(
        started_paths,
        vec!["a_overwrite.bin"],
        "must stop dispatching new actions after cancellation"
    );

    {
        let guard = store.lock().unwrap();
        let runs = guard.list_sync_runs(&job.job_id, Some(10)).unwrap();
        assert_eq!(runs[0].status, RunStatus::Aborted);
        assert!(runs[0].finished_at_ms.is_some());

        let ops = guard.list_journal_entries_for_run(&runs[0].run_id).unwrap();
        assert_eq!(ops.len(), 3);
        assert!(ops.iter().all(|op| op.status == JournalStatus::Aborted));

        // SQLite lease released (`owner_id = None`) while monotonic `fencing_token` preserved.
        let lock_row = guard.get_job_lock(&job.job_id).unwrap().unwrap();
        assert!(lock_row.owner_id.is_none());
        assert_eq!(lock_row.fencing_token, 2);

        // Layer-1 OS exclusive lock released cleanly.
        let os_lock = OsJobLock::acquire_for_store(&guard, &job.job_id)
            .unwrap()
            .expect("OS exclusive lock must be released after cancellation");
        drop(os_lock);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cooperative_cancellation_preserves_valid_unexpired_resumable_upload_sessions() {
    /// Target endpoint simulating a resumable chunked upload: invokes `on_checkpoint` after
    /// recording encrypted session metadata on the journal row, then waits for cancellation.
    struct ResumableUploadEndpoint {
        inner: Arc<MemoryEndpoint>,
        store: Arc<Mutex<StateStore>>,
        encrypted_envelope: Vec<u8>,
        session_expires_ms: i64,
        cancel_after_checkpoint: CancellationToken,
    }

    #[async_trait]
    impl StorageEndpoint for ResumableUploadEndpoint {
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
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.inner.read_stream(path, offset).await
        }
        async fn write_stream(
            &self,
            op_id: &str,
            path: &RelPath,
            _total_size: u64,
            _mtime_ms: i64,
            mut stream: BoxAsyncRead,
            _expected_target: Option<&ExpectedEntryState>,
            _verify: VerifyPolicy,
            _resume_ctx: Option<ResumeContext>,
            mut on_checkpoint: CheckpointCallback,
            _before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            // Read first chunk.
            let mut buf = vec![0u8; 4096];
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|err| StorageError::Transient(format!("stream read error: {err}")))?;
            assert!(n > 0);

            // Simulate encrypted AEAD session envelope already persisted on this in-flight row
            // (e.g., created at upload session initialization in Step 5c / OneDrive).
            {
                let mut guard = self.store.lock().unwrap();
                let op = guard.get_journal_entry(op_id).unwrap().unwrap();
                let lock = guard.get_job_lock(&op.job_id).unwrap().unwrap();
                let active_lease = sumsync_state::JobLease {
                    job_id: op.job_id,
                    owner_id: lock.owner_id.unwrap(),
                    fencing_token: lock.fencing_token,
                    acquired_at_ms: lock.acquired_at_ms.unwrap(),
                    lease_ttl_ms: lock.lease_ttl_ms,
                };
                guard
                    .checkpoint_upload_progress(
                        &active_lease,
                        op_id,
                        n as u64,
                        Some(&self.encrypted_envelope),
                        Some(self.session_expires_ms),
                        1_700_000_010_000,
                    )
                    .unwrap();
            }

            // Invoke runner's `on_checkpoint` callback (refreshes bytes + expiry without wiping
            // `upload_session_url_enc`), then trigger SIGINT/CancellationToken!
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: SecretString::from(
                        "https://graph.microsoft.com/upload/session/secret".to_owned(),
                    ),
                    bytes_transferred: (n as u64) + 1024,
                    session_expires_ms: self.session_expires_ms,
                })
                .await?;

            self.cancel_after_checkpoint.cancel();

            // Continue reading -> `HashingProgressStream` immediately returns Interrupted!
            let mut rest = vec![0u8; 4096];
            let _ = stream.read(&mut rest).await.map_err(|err| {
                StorageError::Transient(format!("cancelled reading '{path}': {err}"))
            })?;
            Err(StorageError::Transient("cancelled".to_owned()))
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    // Subcase A: Unexpired in-flight upload session + pre-existing resumable row are BOTH preserved.
    {
        let ws = TempWorkspace::new("cancel-resumable");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "cancel-resumable-job", JobConfig::default());
        let now_ms = 1_700_000_010_000_i64;
        let unexpired_ms = now_ms + 3_600_000;

        // Seed a pre-existing `resumable` row from an earlier aborted run.
        {
            let mut guard = store.lock().unwrap();
            let lease0 = guard
                .acquire_lease(
                    &job.job_id,
                    "prior-owner",
                    DEFAULT_LEASE_TTL_MS,
                    now_ms - 60_000,
                )
                .unwrap();
            guard
                .start_sync_run(&lease0, "prior-run", RunStatus::Running, now_ms - 60_000)
                .unwrap();
            let prior_path = RelPath::new("prior_big.bin").unwrap();
            guard
                .insert_journal_entries(
                    &lease0,
                    &[NewJournalEntry {
                        run_id: "prior-run".to_owned(),
                        op_index: 0,
                        op_id: "op-prior-resumable".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: prior_path.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: prior_path,
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(1_000_000),
                        expected_hash: None,
                        upload_session_url_enc: Some(b"aead-prior-envelope".to_vec()),
                        session_expires_ms: Some(unexpired_ms),
                        bytes_transferred: 327_680,
                        total_bytes: 1_000_000,
                        last_error: None,
                        updated_at_ms: now_ms - 60_000,
                    }],
                )
                .unwrap();
            guard
                .mark_journal_resumable(
                    &lease0,
                    "op-prior-resumable",
                    None,
                    unexpired_ms,
                    327_680,
                    Some("interrupted earlier"),
                    now_ms - 59_000,
                )
                .unwrap();
            guard
                .update_sync_run(
                    &lease0,
                    "prior-run",
                    RunStatus::Aborted,
                    SyncRunCounters::default(),
                    Some(now_ms - 59_000),
                    Some("cancelled"),
                )
                .unwrap();
            guard.release_lease(&lease0).unwrap();
        }

        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right_inner = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        left.seed_file(
            &RelPath::new("a_upload.bin").unwrap(),
            vec![0xABu8; 64 * 1024],
            now_ms,
        )
        .unwrap();
        left.seed_file(
            &RelPath::new("b_later.bin").unwrap(),
            b"later".as_slice(),
            now_ms,
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let right: Arc<dyn StorageEndpoint> = Arc::new(ResumableUploadEndpoint {
            inner: Arc::clone(&right_inner),
            store: Arc::clone(&store),
            encrypted_envelope: b"aead-inflight-envelope".to_vec(),
            session_expires_ms: unexpired_ms,
            cancel_after_checkpoint: cancel.clone(),
        });

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right,
            SyncOptions {
                now_ms_override: Some(now_ms),
                cancel,
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("cancelled upload must return RunnerError::Cancelled");
        assert!(matches!(err, RunnerError::Cancelled));

        let guard = store.lock().unwrap();
        // Pre-existing resumable row MUST stay untouched with encrypted envelope intact.
        let prior_row = guard
            .get_journal_entry("op-prior-resumable")
            .unwrap()
            .unwrap();
        assert_eq!(prior_row.status, JournalStatus::Resumable);
        assert_eq!(
            prior_row.upload_session_url_enc.as_deref(),
            Some(b"aead-prior-envelope".as_slice())
        );

        // Current run's in-flight op MUST be transitioned to `Resumable` WITHOUT wiping
        // `upload_session_url_enc`, and the second unstarted op MUST be `Aborted`.
        let runs = guard.list_sync_runs(&job.job_id, Some(10)).unwrap();
        assert_eq!(runs[0].status, RunStatus::Aborted);
        let ops = guard.list_journal_entries_for_run(&runs[0].run_id).unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].rel_path.as_str(), "a_upload.bin");
        assert_eq!(ops[0].status, JournalStatus::Resumable);
        assert_eq!(
            ops[0].upload_session_url_enc.as_deref(),
            Some(b"aead-inflight-envelope".as_slice())
        );
        assert_eq!(ops[0].session_expires_ms, Some(unexpired_ms));
        assert!(ops[0].bytes_transferred > 0);

        assert_eq!(ops[1].rel_path.as_str(), "b_later.bin");
        assert_eq!(ops[1].status, JournalStatus::Aborted);

        // SQLite lease & OS lock both cleanly released.
        let lock_row = guard.get_job_lock(&job.job_id).unwrap().unwrap();
        assert!(lock_row.owner_id.is_none());
        let os_lock = OsJobLock::acquire_for_store(&guard, &job.job_id)
            .unwrap()
            .expect("OS lock must be released");
        drop(os_lock);
    }

    // Subcase B: Expired in-flight upload session (`session_expires_ms <= now_ms`) MUST be
    // aborted and its `upload_session_url_enc` cleared on cancellation.
    {
        let ws = TempWorkspace::new("cancel-expired-session");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "cancel-expired-job", JobConfig::default());
        let now_ms = 1_700_000_010_000_i64;
        let expired_ms = now_ms - 1_000;

        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right_inner = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        left.seed_file(
            &RelPath::new("expired_upload.bin").unwrap(),
            vec![0xCDu8; 64 * 1024],
            now_ms,
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let right: Arc<dyn StorageEndpoint> = Arc::new(ResumableUploadEndpoint {
            inner: Arc::clone(&right_inner),
            store: Arc::clone(&store),
            encrypted_envelope: b"aead-expired-envelope".to_vec(),
            session_expires_ms: expired_ms,
            cancel_after_checkpoint: cancel.clone(),
        });

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right,
            SyncOptions {
                now_ms_override: Some(now_ms),
                cancel,
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("cancelled upload must return RunnerError::Cancelled");
        assert!(matches!(err, RunnerError::Cancelled));

        let guard = store.lock().unwrap();
        let runs = guard.list_sync_runs(&job.job_id, Some(10)).unwrap();
        let ops = guard.list_journal_entries_for_run(&runs[0].run_id).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].status, JournalStatus::Aborted);
        assert!(
            ops[0].upload_session_url_enc.is_none(),
            "expired upload session envelope MUST be cleared on Abort"
        );
    }
}

// =============================================================================
// 4. Post-Run `StateStore::prune_history` (SPEC.md §13)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn post_run_prune_history_prunes_old_terminal_runs_and_preserves_protected_rows() {
    const MS_PER_DAY: i64 = 86_400_000;

    let ws = TempWorkspace::new("prune-history");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "prune-history-job", JobConfig::default());

    let now_ms = 1_800_000_000_000_i64;
    let old_ts = now_ms - 120 * MS_PER_DAY; // 120 days old (> 90 day retention)
    let recent_ts = now_ms - 2 * MS_PER_DAY; // 2 days old (< 90 day retention)

    let dummy_action = |name: &str| {
        let p = RelPath::new(name).unwrap();
        Action::Copy {
            from: Side::Left,
            to: Side::Right,
            path: p,
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        }
    };

    // Seed historical runs:
    // 1. old_completed (120d old, Done journal + audit) -> PRUNED (age > 90d)
    // 2. old_aborted (120d old, Aborted journal + audit) -> PRUNED (age > 90d)
    // 3. old_superseded (120d old, Superseded journal) -> PRUNED (age > 90d)
    // 4. old_resumable (120d old, Resumable journal) -> PRESERVED (resumable row)
    // 5. recent_overflow (2d old, Done, outside max_runs=5) -> PRUNED (max_runs overflow)
    // 6. recent_kept (2d old, Done, within max_runs=5) -> PRESERVED (recent within max_runs)
    {
        let mut guard = store.lock().unwrap();
        let seed_run = |g: &mut StateStore,
                        run_id: &str,
                        ts: i64,
                        run_status: RunStatus,
                        op_id: &str,
                        op_status: JournalStatus| {
            let lease = g
                .acquire_lease(&job.job_id, "seeder", DEFAULT_LEASE_TTL_MS, ts)
                .unwrap();
            g.start_sync_run(&lease, run_id, RunStatus::Running, ts)
                .unwrap();
            let action = dummy_action(&format!("{op_id}.txt"));
            let rel_path = action.primary_path().clone();
            g.insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: run_id.to_owned(),
                    op_index: 0,
                    op_id: op_id.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel_path.clone(),
                    action,
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: None,
                    upload_session_url_enc: if matches!(
                        op_status,
                        JournalStatus::Resumable | JournalStatus::Superseded
                    ) {
                        Some(b"aead-seeded-envelope".to_vec())
                    } else {
                        None
                    },
                    session_expires_ms: if matches!(
                        op_status,
                        JournalStatus::Resumable | JournalStatus::Superseded
                    ) {
                        Some(now_ms + 3_600_000)
                    } else {
                        None
                    },
                    bytes_transferred: 5,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: ts,
                }],
            )
            .unwrap();
            match op_status {
                JournalStatus::Resumable => {
                    g.mark_journal_resumable(
                        &lease,
                        op_id,
                        None,
                        now_ms + 3_600_000,
                        5,
                        Some("paused"),
                        ts + 1,
                    )
                    .unwrap();
                }
                JournalStatus::Superseded => {
                    g.mark_journal_resumable(
                        &lease,
                        op_id,
                        None,
                        now_ms + 3_600_000,
                        5,
                        Some("paused"),
                        ts + 1,
                    )
                    .unwrap();
                    g.transition_journal_status(
                        &lease,
                        op_id,
                        JournalStatus::Superseded,
                        None,
                        ts + 2,
                    )
                    .unwrap();
                }
                other => {
                    g.transition_journal_status(&lease, op_id, other, None, ts + 1)
                        .unwrap();
                }
            }
            g.record_audit_events_default(
                &lease,
                run_id,
                &[NewAuditEvent {
                    seq: 1,
                    rel_path,
                    decision_reason: DecisionReason::ModifiedOnSource,
                    action_summary: Some("copy".to_owned()),
                    outcome: AuditOutcome::Executed,
                    detail_json: None,
                    timestamp_ms: ts + 1,
                }],
            )
            .unwrap();
            g.update_sync_run(
                &lease,
                run_id,
                run_status,
                SyncRunCounters::default(),
                Some(ts + 5),
                None,
            )
            .unwrap();
            g.release_lease(&lease).unwrap();
        };

        seed_run(
            &mut guard,
            "run-old-completed",
            old_ts,
            RunStatus::Completed,
            "op-old-done",
            JournalStatus::Done,
        );
        seed_run(
            &mut guard,
            "run-old-aborted",
            old_ts + 10,
            RunStatus::Aborted,
            "op-old-aborted",
            JournalStatus::Aborted,
        );
        seed_run(
            &mut guard,
            "run-old-superseded",
            old_ts + 20,
            RunStatus::Aborted,
            "op-old-superseded",
            JournalStatus::Superseded,
        );
        seed_run(
            &mut guard,
            "run-recent-overflow",
            recent_ts,
            RunStatus::Completed,
            "op-recent-overflow",
            JournalStatus::Done,
        );
        seed_run(
            &mut guard,
            "run-recent-kept",
            recent_ts + 10,
            RunStatus::Completed,
            "op-recent-kept",
            JournalStatus::Done,
        );
    }

    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("live.txt").unwrap(),
        b"live-content".as_slice(),
        now_ms,
    )
    .unwrap();

    let policy = RetentionPolicy {
        retention_days: 90,
        max_runs: 6,
    };

    // 1. Failed run MUST NOT run `prune_history` (all 5 seeded runs stay intact).
    right.fail_on_op_index(0);
    let failed_outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            history_retention: policy,
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(failed_outcome.run.status, RunStatus::Failed);
    assert_eq!(failed_outcome.history_runs_pruned, 0);
    assert!(
        store
            .lock()
            .unwrap()
            .get_sync_run("run-old-completed")
            .unwrap()
            .is_some(),
        "failed run MUST NOT prune historical runs"
    );

    // 2. Cancelled run MUST NOT run `prune_history`.
    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let cancel_err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            history_retention: policy,
            now_ms_override: Some(now_ms + 1_000),
            cancel: pre_cancelled,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(cancel_err, RunnerError::Cancelled));
    assert!(
        store
            .lock()
            .unwrap()
            .get_sync_run("run-old-completed")
            .unwrap()
            .is_some(),
        "cancelled run MUST NOT prune historical runs"
    );

    // 3. Clean `'completed'` run triggers `prune_history` with `SyncOptions::history_retention`.
    // Also inject a protected `reconcile_required` row on an old run and an active `Running` run
    // right when `RunFinished(completed)` fires (immediately before post-run `prune_history`) to
    // prove active + `reconcile_required` + `resumable` runs are NEVER pruned end-to-end!
    let store_for_cb = Arc::clone(&store);
    let job_id_for_cb = job.job_id.clone();
    let injected_protected = Arc::new(AtomicBool::new(false));
    let injected_cb = Arc::clone(&injected_protected);

    let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
        if matches!(ev, ExecutionEvent::RunFinished { ref status, .. } if status == "completed")
            && !injected_cb.swap(true, Ordering::AcqRel)
        {
            let mut guard = store_for_cb.lock().unwrap();
            let lock = guard.get_job_lock(&job_id_for_cb).unwrap().unwrap();
            let active_lease = sumsync_state::JobLease {
                job_id: job_id_for_cb.clone(),
                owner_id: lock.owner_id.unwrap(),
                fencing_token: lock.fencing_token,
                acquired_at_ms: lock.acquired_at_ms.unwrap(),
                lease_ttl_ms: lock.lease_ttl_ms,
            };
            // Seed an active `Running` run (must NEVER be pruned).
            guard
                .start_sync_run(
                    &active_lease,
                    "run-active-protected",
                    RunStatus::Running,
                    old_ts,
                )
                .unwrap();
            // Seed an old completed run containing a `reconcile_required` row (must NEVER be pruned).
            guard
                .start_sync_run(
                    &active_lease,
                    "run-reconcile-protected",
                    RunStatus::Running,
                    old_ts,
                )
                .unwrap();
            let p = RelPath::new("reconcile_me.txt").unwrap();
            guard
                .insert_journal_entries(
                    &active_lease,
                    &[NewJournalEntry {
                        run_id: "run-reconcile-protected".to_owned(),
                        op_index: 0,
                        op_id: "op-reconcile-protected".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: p,
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(4),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 4,
                        last_error: None,
                        updated_at_ms: old_ts,
                    }],
                )
                .unwrap();
            guard
                .transition_journal_status(
                    &active_lease,
                    "op-reconcile-protected",
                    JournalStatus::ReconcileRequired,
                    None,
                    old_ts + 1,
                )
                .unwrap();
            guard
                .update_sync_run(
                    &active_lease,
                    "run-reconcile-protected",
                    RunStatus::Aborted,
                    SyncRunCounters::default(),
                    Some(old_ts + 2),
                    Some("needs reconcile"),
                )
                .unwrap();
            // Seed an old terminal run still holding an `in_progress` row (must NEVER be pruned).
            guard
                .start_sync_run(
                    &active_lease,
                    "run-in-progress-protected",
                    RunStatus::Running,
                    old_ts,
                )
                .unwrap();
            let ip = RelPath::new("in_progress_me.txt").unwrap();
            guard
                .insert_journal_entries(
                    &active_lease,
                    &[NewJournalEntry {
                        run_id: "run-in-progress-protected".to_owned(),
                        op_index: 0,
                        op_id: "op-in-progress-protected".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: ip.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: ip,
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(4),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 4,
                        last_error: None,
                        updated_at_ms: old_ts,
                    }],
                )
                .unwrap();
            guard
                .update_sync_run(
                    &active_lease,
                    "run-in-progress-protected",
                    RunStatus::Aborted,
                    SyncRunCounters::default(),
                    Some(old_ts + 2),
                    Some("still has in_progress row"),
                )
                .unwrap();
            // Seed an old (>90d) terminal run still holding an active `resumable` row
            // right before `prune_history` runs (Step 5b otherwise aborts no-longer-planned
            // resumable rows prior to `RunFinished`); `prune_history` MUST NEVER prune it.
            guard
                .start_sync_run(
                    &active_lease,
                    "run-old-resumable",
                    RunStatus::Running,
                    old_ts + 30,
                )
                .unwrap();
            let rp = RelPath::new("run-old-resumable.txt").unwrap();
            guard
                .insert_journal_entries(
                    &active_lease,
                    &[NewJournalEntry {
                        run_id: "run-old-resumable".to_owned(),
                        op_index: 0,
                        op_id: "op-old-resumable".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rp.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rp,
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(10),
                        expected_hash: None,
                        upload_session_url_enc: Some(b"aead-seeded-envelope".to_vec()),
                        session_expires_ms: Some(now_ms + 3_600_000),
                        bytes_transferred: 5,
                        total_bytes: 10,
                        last_error: None,
                        updated_at_ms: old_ts + 30,
                    }],
                )
                .unwrap();
            guard
                .mark_journal_resumable(
                    &active_lease,
                    "op-old-resumable",
                    None,
                    now_ms + 3_600_000,
                    5,
                    Some("paused"),
                    old_ts + 31,
                )
                .unwrap();
            guard
                .update_sync_run(
                    &active_lease,
                    "run-old-resumable",
                    RunStatus::Aborted,
                    SyncRunCounters::default(),
                    Some(old_ts + 35),
                    Some("still has resumable row"),
                )
                .unwrap();
        }
    });

    let completed = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            history_retention: policy,
            now_ms_override: Some(now_ms + 2_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(completed.run.status, RunStatus::Completed);
    assert!(injected_protected.load(Ordering::Acquire));
    // Terminal runs ordered newest-first by `(fencing_token DESC, started_at_ms DESC, run_id DESC)`:
    // 1. `completed.run.run_id` (kept: top-6)
    // 2. `run-old-resumable` (PROTECTED: >90d old, saved ONLY by `resumable` op)
    // 3. `run-reconcile-protected` (PROTECTED: >90d old, saved ONLY by `reconcile_required` op)
    // 4. `run-in-progress-protected` (PROTECTED: >90d old, saved ONLY by `in_progress` op)
    // 5. `failed_outcome.run.run_id` (kept: top-6)
    // 6. `run-recent-kept` (kept: top-6, 2d old)
    // 7. `run-recent-overflow` (PRUNED: outside max_runs=6)
    // 8. `run-old-superseded` (PRUNED: >90d old + terminal `superseded`)
    // 9. `run-old-aborted` (PRUNED: >90d old + terminal `aborted`)
    // 10. `run-old-completed` (PRUNED: >90d old + terminal `done`)
    // Plus `run-active-protected` (PROTECTED: active `Running` status).
    assert_eq!(completed.history_runs_pruned, 4);

    let guard = store.lock().unwrap();
    // Pruned old/overflow terminal runs + cascaded journal & audit rows:
    for pruned_run in [
        "run-old-completed",
        "run-old-aborted",
        "run-old-superseded",
        "run-recent-overflow",
    ] {
        assert!(
            guard.get_sync_run(pruned_run).unwrap().is_none(),
            "expected {pruned_run} to be pruned"
        );
        assert_eq!(
            guard
                .list_journal_entries_for_run(pruned_run)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(guard.list_audit_events(pruned_run, None).unwrap().len(), 0);
    }

    // Protected & recent retained runs MUST all survive intact:
    assert!(guard.get_sync_run(&completed.run.run_id).unwrap().is_some());
    assert!(
        guard
            .get_sync_run(&failed_outcome.run.run_id)
            .unwrap()
            .is_some()
    );
    assert!(guard.get_sync_run("run-recent-kept").unwrap().is_some());
    assert!(guard.get_sync_run("run-old-resumable").unwrap().is_some());
    assert_eq!(
        guard
            .get_journal_entry("op-old-resumable")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Resumable
    );
    assert!(
        guard
            .get_sync_run("run-reconcile-protected")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        guard
            .get_journal_entry("op-reconcile-protected")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::ReconcileRequired
    );
    assert!(
        guard
            .get_sync_run("run-in-progress-protected")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        guard
            .get_journal_entry("op-in-progress-protected")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::InProgress
    );
    assert!(
        guard
            .get_sync_run("run-active-protected")
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn heartbeat_self_fence_blocks_sqlite_baseline_commit_even_when_db_still_holds_lease() {
    /// Target endpoint that pauses inside `create_dir_all` until heartbeat self-fencing triggers
    /// (via transient heartbeat errors >= `lease_ttl_ms`), then returns `Ok(())` while SQLite's
    /// `job_locks` STILL contains this run's `owner_id`. The runner MUST NOT commit `Done`,
    /// `baseline_entries`, `ActionCompleted`, or `RunFinished` after `ExecutionEvent::LeaseLost`.
    struct PauseUntilSelfFenceDirEndpoint {
        inner: Arc<MemoryEndpoint>,
        cancel: CancellationToken,
        db_path: PathBuf,
    }

    #[async_trait]
    impl StorageEndpoint for PauseUntilSelfFenceDirEndpoint {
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
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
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
            self.inner.create_dir_all(path).await?;
            // Wait for heartbeat self-fencing to cancel the token while DB still holds our lease.
            tokio::time::timeout(Duration::from_secs(2), self.cancel.cancelled())
                .await
                .expect("heartbeat must self-fence during create_dir_all");
            // Drop the trigger so SQLite is writable again; runner MUST still refuse SQLite commits!
            let conn = rusqlite::Connection::open(&self.db_path).unwrap();
            let _ = conn.execute_batch("DROP TRIGGER IF EXISTS fail_hb_commit_test;");
            Ok(())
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    let ws = TempWorkspace::new("hb-commit-fence");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "hb-commit-fence-job", JobConfig::default());

    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right_inner = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let dir = RelPath::new("sub").unwrap();
    left.create_dir_all(&dir).await.unwrap();

    let admin_conn = rusqlite::Connection::open(&ws.db_path).unwrap();
    admin_conn
        .execute_batch(
            "CREATE TRIGGER fail_hb_commit_test
             BEFORE UPDATE OF heartbeat_at_ms ON job_locks
             WHEN OLD.heartbeat_at_ms IS NOT NULL
              AND NEW.heartbeat_at_ms IS NOT NULL
              AND NEW.fencing_token = OLD.fencing_token
             BEGIN
                 SELECT RAISE(ABORT, 'simulated transient heartbeat error');
             END;",
        )
        .unwrap();

    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let right: Arc<dyn StorageEndpoint> = Arc::new(PauseUntilSelfFenceDirEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        db_path: ws.db_path.clone(),
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        right,
        SyncOptions {
            lease_ttl_ms: 90,
            cancel: cancel.clone(),
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("self-fenced run must abort with LeaseLost before committing baseline");

    assert!(matches!(err, RunnerError::LeaseLost { .. }), "got {err:?}");
    // Baseline MUST NOT have been committed after self-fencing!
    assert!(
        store
            .lock()
            .unwrap()
            .load_baseline(&job.job_id)
            .unwrap()
            .is_empty(),
        "self-fenced run MUST NOT commit baseline_entries even when SQLite still holds owner_id"
    );

    let mut saw_lease_lost = 0usize;
    let mut saw_action_completed = false;
    let mut saw_run_finished = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ExecutionEvent::LeaseLost { .. } => saw_lease_lost += 1,
            ExecutionEvent::ActionCompleted { .. } => saw_action_completed = true,
            ExecutionEvent::RunFinished { .. } => saw_run_finished = true,
            _ => {}
        }
    }
    assert_eq!(saw_lease_lost, 1);
    assert!(
        !saw_action_completed,
        "ActionCompleted must NOT be emitted after LeaseLost"
    );
    assert!(
        !saw_run_finished,
        "RunFinished must NOT be emitted after LeaseLost"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cooperative_cancellation_on_zero_action_plan_aborts_and_skips_pruning() {
    const MS_PER_DAY: i64 = 86_400_000;

    let ws = TempWorkspace::new("cancel-zero-action");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "cancel-zero-action-job", JobConfig::default());

    let now_ms = 1_800_000_000_000_i64;
    let old_ts = now_ms - 120 * MS_PER_DAY;

    // Seed an old completed run that WOULD be pruned if a 0-action sync erroneously completed.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "seeder", DEFAULT_LEASE_TTL_MS, old_ts)
            .unwrap();
        guard
            .start_sync_run(&lease, "run-old-should-survive", RunStatus::Running, old_ts)
            .unwrap();
        guard
            .update_sync_run(
                &lease,
                "run-old-should-survive",
                RunStatus::Completed,
                SyncRunCounters::default(),
                Some(old_ts + 5),
                None,
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    // Fire CancellationToken as soon as scanning finishes (right before planning / 0-action loop).
    let cancel = CancellationToken::new();
    let cancel_cb = cancel.clone();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
        if matches!(
            ev,
            ExecutionEvent::ScanProgress {
                side: Side::Right,
                in_progress: false,
                ..
            }
        ) {
            cancel_cb.cancel();
        }
        let _ = tx.send(ev);
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            history_retention: RetentionPolicy {
                retention_days: 90,
                max_runs: 1,
            },
            now_ms_override: Some(now_ms),
            cancel,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("cancelled 0-action sync must return RunnerError::Cancelled");

    assert!(matches!(err, RunnerError::Cancelled), "got {err:?}");

    let mut saw_aborted = false;
    let mut saw_completed = false;
    while let Ok(ev) = rx.try_recv() {
        if let ExecutionEvent::RunFinished { status, .. } = ev {
            if status == "aborted" {
                saw_aborted = true;
            } else if status == "completed" {
                saw_completed = true;
            }
        }
    }
    assert!(saw_aborted);
    assert!(!saw_completed);

    let guard = store.lock().unwrap();
    assert!(
        guard
            .get_sync_run("run-old-should-survive")
            .unwrap()
            .is_some(),
        "cancelled 0-action run MUST NOT prune historical runs"
    );
    let lock_row = guard.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(lock_row.owner_id.is_none());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn before_commit_re_verifies_lease_after_post_eof_source_stat() {
    /// Source endpoint wrapper that steals the SQLite lease on the 2nd `stat()` call
    /// (the post-EOF `source.stat()` inside `PreCommitHook::before_commit`).
    struct StealOnSecondStatEndpoint {
        inner: Arc<MemoryEndpoint>,
        stat_calls: Arc<AtomicUsize>,
        store: Arc<Mutex<StateStore>>,
        job_id: String,
    }

    #[async_trait]
    impl StorageEndpoint for StealOnSecondStatEndpoint {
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
            let res = self.inner.stat(path).await;
            let call_idx = self.stat_calls.fetch_add(1, Ordering::AcqRel);
            if call_idx == 1 {
                // 2nd stat is inside `before_commit` right after EOF; simulate Process B takeover!
                let mut guard = self.store.lock().unwrap();
                let _ = guard.acquire_lease(
                    &self.job_id,
                    "process-b-during-before-commit-stat",
                    DEFAULT_LEASE_TTL_MS,
                    1_700_000_050_000,
                );
            }
            res
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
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

    let left_inner = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let doc = RelPath::new("before_commit_race.bin").unwrap();
    left_inner
        .seed_file(&doc, b"must-not-rename".as_slice(), 1_700_000_000_000)
        .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "before-commit-stat-race".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let stat_calls = Arc::new(AtomicUsize::new(0));
    let left: Arc<dyn StorageEndpoint> = Arc::new(StealOnSecondStatEndpoint {
        inner: Arc::clone(&left_inner),
        stat_calls: Arc::clone(&stat_calls),
        store: Arc::clone(&store),
        job_id: job.job_id.clone(),
    });

    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            cancel: cancel.clone(),
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("lease loss during post-EOF source.stat() must abort before target rename");

    assert!(matches!(err, RunnerError::LeaseLost { .. }), "got {err:?}");
    assert_eq!(stat_calls.load(Ordering::Acquire), 2);
    assert!(cancel.is_cancelled());
    // Target MUST NOT have received the renamed file!
    assert!(
        right.stat(&doc).await.unwrap().is_none(),
        "target file MUST NOT be committed after lease loss during before_commit source.stat()"
    );

    let mut lease_lost_events = 0usize;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, ExecutionEvent::LeaseLost { .. }) {
            lease_lost_events += 1;
        }
    }
    assert_eq!(lease_lost_events, 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn verify_read_back_fails_closed_on_algorithm_mismatch_and_skipped_pre_commit() {
    #[derive(Clone, Copy)]
    enum Misbehavior {
        WrongHashAlgorithm,
        SkipBeforeCommit,
    }

    struct MisbehavingTargetEndpoint {
        inner: Arc<MemoryEndpoint>,
        mode: Misbehavior,
    }

    #[async_trait]
    impl StorageEndpoint for MisbehavingTargetEndpoint {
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
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.inner.read_stream(path, offset).await
        }
        async fn write_stream(
            &self,
            _op_id: &str,
            path: &RelPath,
            total_size: u64,
            mtime_ms: i64,
            mut stream: BoxAsyncRead,
            _expected_target: Option<&ExpectedEntryState>,
            _verify: VerifyPolicy,
            _resume_ctx: Option<ResumeContext>,
            _on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            let mut data = Vec::new();
            stream
                .read_to_end(&mut data)
                .await
                .map_err(|err| StorageError::Transient(err.to_string()))?;
            if matches!(self.mode, Misbehavior::WrongHashAlgorithm) {
                let _ = before_commit.run().await?;
            }
            let entry = self
                .inner
                .seed_file(path, data, mtime_ms)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
            Ok(WriteReceipt {
                entry,
                bytes_written: total_size,
                verified_hash: None,
            })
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
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            match self.mode {
                Misbehavior::WrongHashAlgorithm => {
                    // Return a mismatched algorithm (`Sha256` when `Blake3` was requested).
                    let wrong_alg = if alg == HashAlgorithm::Sha256 {
                        HashAlgorithm::Blake3
                    } else {
                        HashAlgorithm::Sha256
                    };
                    self.inner.compute_hash(path, wrong_alg).await
                }
                Misbehavior::SkipBeforeCommit => self.inner.compute_hash(path, alg).await,
            }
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

    for (label, mode) in [
        ("wrong-alg", Misbehavior::WrongHashAlgorithm),
        ("skip-before-commit", Misbehavior::SkipBeforeCommit),
    ] {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right_inner = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        let path = RelPath::new("strict.bin").unwrap();
        left.seed_file(&path, b"strict-payload".as_slice(), 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: format!("verify-fail-closed-{label}"),
                config: JobConfig {
                    verify_policy: VerifyPolicy::VerifyReadBack,
                    ..JobConfig::default()
                },
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        let right: Arc<dyn StorageEndpoint> = Arc::new(MisbehavingTargetEndpoint {
            inner: Arc::clone(&right_inner),
            mode,
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        let outcome = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            right,
            SyncOptions {
                emitter: EventEmitter::from_channel(tx),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.run.status, RunStatus::Failed, "case={label}");
        assert_eq!(outcome.actions_failed, 1, "case={label}");
        assert!(
            right_inner.stat(&path).await.unwrap().is_none(),
            "unverified target must be removed in case={label}"
        );
        assert!(
            store
                .lock()
                .unwrap()
                .load_baseline(&job.job_id)
                .unwrap()
                .is_empty(),
            "baseline MUST NOT commit in case={label}"
        );

        let mut saw_verify_failed = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, ExecutionEvent::VerificationFailed { .. }) {
                saw_verify_failed = true;
            }
        }
        assert!(
            saw_verify_failed,
            "expected ExecutionEvent::VerificationFailed in case={label}"
        );
    }
}
