//! Regression tests for Issue #131:
//! 1. Probe both endpoints before Startup Reconciliation (atomic SFTP/WebDAV & non-atomic SMB).
//! 2. Non-atomic Case C recovery preserves unrecognized live target `v3` instead of deleting.
//! 3. Post-mutation `RunnerError::State(_)` transitions to `ReconcileRequired` (`Copy` + `ReplaceSubtree`).
//! 4. Failed `best_effort_restore_victim` forces `ReconcileRequired` so Case B restores victim.
//! 5. `ReplaceSubtree` validates descendants and rejects edits or newly created children.
//! 7. `versions restore --overwrite` on atomic endpoints never vacates the live target.
//! 8. `prune_local_version_root` via `sync_job` preserves expired `resumable`/`reconcile_required` buckets.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::Connection;
use sumsync_model::{
    Action, AuditOutcome, CompareMethod, ConflictPolicy, ContentHash, EndpointCapabilities,
    EntryKind, ExecutionEvent, ExpectedEntryState, FileEntry, FilterRules, HashAlgorithm,
    JobConfig, JournalStatus, RelPath, RootInfo, SafetyPolicy, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{
    ConflictChoice, ConflictSelection, EndpointConfig, EventEmitter, ResolveConflictsOptions,
    RestoreVersionOptions, SyncOptions, resolve_job_conflicts, restore_endpoint_version,
    restore_job_version, sync_endpoints, sync_job,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, compute_bytes_hash,
};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn rp(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn test_config() -> JobConfig {
    JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning: VersioningPolicy::default(),
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(10_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    }
}

fn create_mem_job(store: &Arc<Mutex<StateStore>>, config: JobConfig) -> JobRecord {
    store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("issue-131-{}", Uuid::new_v4()),
            config,
            left_endpoint_json: EndpointConfig::local("/virtual/left").to_json().unwrap(),
            right_endpoint_json: EndpointConfig::local("/virtual/right").to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
}

async fn read_bytes(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut s = ep.read_stream(path, 0).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    buf
}

fn make_ver_path(run_started_ms: i64, run_id: &str, op_id: &str, path: &str) -> RelPath {
    // Fixed epoch timestamp 2023-11-14_22-13-20 for 1_700_000_000_000.
    let ts = if run_started_ms == 1_700_000_000_000 {
        "2023-11-14_22-13-20"
    } else {
        panic!("unexpected timestamp {run_started_ms}");
    };
    RelPath::new(format!(".sumsync-versions/{ts}_{run_id}/{op_id}/{path}")).unwrap()
}

fn seed_crashed_overwrite_copy(
    store: &Arc<Mutex<StateStore>>,
    job: &JobRecord,
    run_started_ms: i64,
    path: &RelPath,
    src_bytes: &[u8],
    tgt_pre: &FileEntry,
    src_entry: &FileEntry,
) -> (String, String) {
    let run_id = Uuid::new_v4().to_string();
    let op_id = Uuid::new_v4().to_string();
    let src_exp = ExpectedEntryState::from_entry(src_entry);
    let tgt_exp = ExpectedEntryState::from_entry(tgt_pre);
    let exp_hash = compute_bytes_hash(src_bytes, HashAlgorithm::Blake3);

    let mut guard = store.lock().unwrap();
    let lease = guard
        .acquire_lease(&job.job_id, "crashed-proc", 30_000, run_started_ms)
        .unwrap();
    guard
        .start_sync_run(&lease, &run_id, RunStatus::Running, run_started_ms)
        .unwrap();
    guard
        .insert_journal_entries(
            &lease,
            &[NewJournalEntry {
                run_id: run_id.clone(),
                op_index: 0,
                op_id: op_id.clone(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: path.clone(),
                action: Action::Copy {
                    from: Side::Left,
                    to: Side::Right,
                    path: path.clone(),
                    expected_target: tgt_exp.clone(),
                    action_group_id: None,
                },
                status: JournalStatus::InProgress,
                source_pre_state: Some(src_exp),
                target_pre_state: Some(tgt_exp),
                expected_size: Some(src_bytes.len() as u64),
                expected_hash: Some(exp_hash),
                upload_session_url_enc: None,
                session_expires_ms: None,
                bytes_transferred: 0,
                total_bytes: src_bytes.len() as u64,
                last_error: None,
                updated_at_ms: run_started_ms,
            }],
        )
        .unwrap();
    guard.release_lease(&lease).unwrap();
    (run_id, op_id)
}

// =============================================================================
// Wrapper Endpoint for Dynamic `probe_root()` Capability Flip (Item 1)
// =============================================================================

struct DynamicProbeEndpoint {
    inner: Arc<MemoryEndpoint>,
    probed: AtomicBool,
    initial_atomic: bool,
    probed_atomic: bool,
}

impl DynamicProbeEndpoint {
    fn new(inner: Arc<MemoryEndpoint>, initial_atomic: bool, probed_atomic: bool) -> Self {
        Self {
            inner,
            probed: AtomicBool::new(false),
            initial_atomic,
            probed_atomic,
        }
    }
}

#[async_trait]
impl StorageEndpoint for DynamicProbeEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        let mut caps = self.inner.capabilities();
        caps.supports_atomic_rename = if self.probed.load(Ordering::SeqCst) {
            self.probed_atomic
        } else {
            self.initial_atomic
        };
        caps
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let info = self.inner.probe_root().await?;
        self.probed.store(true, Ordering::SeqCst);
        Ok(info)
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

/// Item 1(a): Fresh unprobed endpoint defaulting to `supports_atomic_rename = false` (SFTP/WebDAV)
/// that probes to `true`. On restart after a crash with a concurrent external write, reconciliation
/// MUST enter Case B(2) and preserve the external bytes instead of entering Case C.
#[tokio::test]
async fn item_1a_probes_before_reconcile_atomic_sftp_webdav_preserves_external_write() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, test_config());
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_mem = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    let path = rp("doc.txt");
    let run_ms = 1_700_000_000_000;
    left.seed_file(&path, b"v2-from-left".as_slice(), run_ms)
        .unwrap();
    right_mem
        .seed_file(&path, b"v1-original".as_slice(), run_ms - 5_000)
        .unwrap();
    let src_entry = left.stat(&path).await.unwrap().unwrap();
    let tgt_pre = right_mem.stat(&path).await.unwrap().unwrap();

    let (run_id, op_id) = seed_crashed_overwrite_copy(
        &store,
        &job,
        run_ms,
        &path,
        b"v2-from-left",
        &tgt_pre,
        &src_entry,
    );
    let vpath = make_ver_path(run_ms, &run_id, &op_id, "doc.txt");
    right_mem
        .seed_file(&vpath, b"v1-original".as_slice(), run_ms - 5_000)
        .unwrap();
    right_mem
        .seed_file(&path, b"v3-external-concurrent".as_slice(), run_ms + 1_000)
        .unwrap();

    // Fresh unprobed endpoint starts `false`, flips to `true` on `probe_root()`.
    let right: Arc<dyn StorageEndpoint> =
        Arc::new(DynamicProbeEndpoint::new(right_mem.clone(), false, true));

    let out = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync succeeds with conflict preserved");
    let aborted_rows = store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
        .unwrap();
    assert!(aborted_rows.iter().any(|r| r.op_id == op_id));
    // Case B(2) MUST leave v3 untouched at `doc.txt` (NOT replaced by v1!).
    assert_eq!(
        read_bytes(right_mem.as_ref(), &path).await,
        b"v3-external-concurrent"
    );
    // Backup v1 remains intact in `.sumsync-versions`!
    assert_eq!(read_bytes(right_mem.as_ref(), &vpath).await, b"v1-original");
    // No Case C recovery audit event should have been emitted.
    let audits = store
        .lock()
        .unwrap()
        .list_audit_events(&out.run.run_id, None)
        .unwrap();
    assert!(
        !audits.iter().any(|a| a.action_summary.as_deref()
            == Some("startup_reconciliation:case_c_preserved_target")),
        "atomic endpoint must enter Case B(2), not Case C: {audits:?}"
    );
}

/// Item 1(b): Fresh unprobed endpoint defaulting to `supports_atomic_rename = true` (SMB) that
/// probes to `false`. On restart after a mid-overwrite crash leaving partial corrupt bytes,
/// reconciliation MUST enter Case C and restore `v1` from `.sumsync-versions`.
#[tokio::test]
async fn item_1b_probes_before_reconcile_non_atomic_smb_runs_case_c_restore() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, test_config());
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_mem = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    let path = rp("report.bin");
    let run_ms = 1_700_000_000_000;
    left.seed_file(&path, b"v2-complete-payload".as_slice(), run_ms)
        .unwrap();
    right_mem
        .seed_file(&path, b"v1-clean".as_slice(), run_ms - 5_000)
        .unwrap();
    let src_entry = left.stat(&path).await.unwrap().unwrap();
    let tgt_pre = right_mem.stat(&path).await.unwrap().unwrap();

    let (run_id, op_id) = seed_crashed_overwrite_copy(
        &store,
        &job,
        run_ms,
        &path,
        b"v2-complete-payload",
        &tgt_pre,
        &src_entry,
    );
    let vpath = make_ver_path(run_ms, &run_id, &op_id, "report.bin");
    right_mem
        .seed_file(&vpath, b"v1-clean".as_slice(), run_ms - 5_000)
        .unwrap();
    right_mem
        .seed_file(&path, b"v2-partial".as_slice(), run_ms + 500)
        .unwrap();

    // Fresh unprobed endpoint starts `true`, flips to `false` on `probe_root()`.
    let right: Arc<dyn StorageEndpoint> =
        Arc::new(DynamicProbeEndpoint::new(right_mem.clone(), true, false));

    let out = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync succeeds");
    assert_eq!(out.run.status, RunStatus::Completed);

    // Case C MUST have run: partial bytes preserved in `.sumsync-versions/..._case-c-...` and
    // conflict audit event recorded!
    let audits = store
        .lock()
        .unwrap()
        .list_audit_events(&out.run.run_id, None)
        .unwrap();
    assert!(
        audits.iter().any(|a| {
            a.action_summary.as_deref() == Some("startup_reconciliation:case_c_preserved_target")
                && a.outcome == AuditOutcome::Conflict
        }),
        "expected Case C preservation audit event, got {audits:?}"
    );
}

// =============================================================================
// Item 2: Non-atomic Case C preserves external remote write `v3`
// =============================================================================

#[tokio::test]
async fn item_2_non_atomic_case_c_preserves_external_v3_and_restores_v1() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, test_config());
    let mut non_atomic = EndpointCapabilities::linux_ext4();
    non_atomic.supports_atomic_rename = false;
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right = Arc::new(MemoryEndpoint::new("right", non_atomic).with_job_id(&job.job_id));

    let path = rp("shared.txt");
    let run_ms = 1_700_000_000_000;
    left.seed_file(&path, b"v2-timed-out".as_slice(), run_ms)
        .unwrap();
    right
        .seed_file(&path, b"v1-baseline".as_slice(), run_ms - 5_000)
        .unwrap();
    let src_entry = left.stat(&path).await.unwrap().unwrap();
    let tgt_pre = right.stat(&path).await.unwrap().unwrap();

    let (run_id, op_id) = seed_crashed_overwrite_copy(
        &store,
        &job,
        run_ms,
        &path,
        b"v2-timed-out",
        &tgt_pre,
        &src_entry,
    );
    let vpath = make_ver_path(run_ms, &run_id, &op_id, "shared.txt");
    right
        .seed_file(&vpath, b"v1-baseline".as_slice(), run_ms - 5_000)
        .unwrap();
    // External remote client wrote `v3` after timed-out `v2`.
    right
        .seed_file(&path, b"v3-external-writer".as_slice(), run_ms + 2_000)
        .unwrap();

    // Cancel immediately after reconciliation so we inspect the exact post-Case-C state.
    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let emitter = EventEmitter::from_channel(tx);
    let cancel_c = cancel.clone();
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, ExecutionEvent::ReconciliationCompleted { .. }) {
                cancel_c.cancel();
                break;
            }
        }
    });

    let _ = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            cancel,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await;

    // `v1` MUST be restored at `shared.txt`.
    assert_eq!(read_bytes(right.as_ref(), &path).await, b"v1-baseline");

    // `v3` MUST survive intact inside `.sumsync-versions/<ts>_case-c-.../shared.txt`.
    let ScanResult::Full { snapshot, .. } = right.scan(None).await.unwrap() else {
        panic!("expected full scan");
    };
    let mut found_v3 = false;
    for p in snapshot.entries.keys() {
        if p.as_str().contains("_case-c-") && p.as_str().ends_with("/shared.txt") {
            let bytes = read_bytes(right.as_ref(), p).await;
            if bytes == b"v3-external-writer" {
                found_v3 = true;
            }
        }
    }
    assert!(
        found_v3,
        "external write v3 MUST be preserved in .sumsync-versions"
    );
}

// =============================================================================
// Item 3: One-shot SQLite failure on `baseline_entries` insert -> ReconcileRequired
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn item_3_sqlite_failure_on_baseline_insert_copy_and_replace_subtree_converges() {
    let tmp = std::env::temp_dir().join(format!("sumsync-131-sqlite-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("state.db");
    let store = Arc::new(Mutex::new(StateStore::open(&db_path).unwrap()));
    let job = create_mem_job(&store, test_config());
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    // Seed initial directory `rep/` on both sides and sync cleanly.
    left.seed_file(
        &rp("rep/old.txt"),
        b"old-child".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    let init = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(init.run.status, RunStatus::Completed);

    // Stage BOTH a standalone Copy (`standalone.txt`) AND a ReplaceSubtree + Copy (`rep` dir -> file).
    left.seed_file(
        &rp("standalone.txt"),
        b"new-standalone".as_slice(),
        1_700_000_005_000,
    )
    .unwrap();
    left.delete_entry_if_unchanged(
        &rp("rep/old.txt"),
        &ExpectedEntryState::from_entry(&left.stat(&rp("rep/old.txt")).await.unwrap().unwrap()),
    )
    .await
    .unwrap();
    left.delete_entry_if_unchanged(
        &rp("rep"),
        &ExpectedEntryState::from_entry(&left.stat(&rp("rep")).await.unwrap().unwrap()),
    )
    .await
    .unwrap();
    left.seed_file(
        &rp("rep"),
        b"rep-is-now-a-file".as_slice(),
        1_700_000_005_000,
    )
    .unwrap();

    // Install trigger that aborts every `INSERT INTO baseline_entries` (simulating transient DB error
    // after endpoint mutation succeeded).
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "CREATE TRIGGER fail_baseline_insert
             BEFORE INSERT ON baseline_entries
             BEGIN
                 SELECT RAISE(ABORT, 'simulated SQLITE_FULL on baseline_entries');
             END;",
        )
        .unwrap();
    }

    let r_fail = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            max_concurrency: 1,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(r_fail.actions_failed >= 1);

    let reconcile_rows = store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::ReconcileRequired)
        .unwrap();
    let failed_rows = store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Failed)
        .unwrap();
    assert!(
        !reconcile_rows.is_empty(),
        "post-mutation StateError MUST transition journal rows to ReconcileRequired"
    );
    assert!(
        failed_rows.is_empty(),
        "post-mutation StateError must NOT transition journal rows to terminal Failed: {failed_rows:?}"
    );

    // Drop the trigger and re-run sync — Startup Reconciliation MUST converge cleanly!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch("DROP TRIGGER fail_baseline_insert;")
            .unwrap();
    }
    let r_recover = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r_recover.run.status, RunStatus::Completed);
    assert_eq!(r_recover.run.counters.conflicts_count, 0);
    let recovered_rows = store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Reconciled)
        .unwrap();
    assert_ne!(
        recovered_rows,
        [] as [sumsync_state::TransferJournalEntry; 0]
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rp("standalone.txt"))
            .unwrap()
            .expect("standalone baseline committed")
            .size,
        b"new-standalone".len() as u64
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rp("rep"))
            .unwrap()
            .expect("rep baseline committed")
            .kind,
        EntryKind::File
    );

    let _ = fs::remove_dir_all(&tmp);
}

// =============================================================================
// Item 4: Permanent `write_stream` failure + failed victim restore -> ReconcileRequired
// =============================================================================

struct FailWriteAndRestoreEndpoint {
    inner: Arc<MemoryEndpoint>,
    fail_enabled: AtomicBool,
}

#[async_trait]
impl StorageEndpoint for FailWriteAndRestoreEndpoint {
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
        if self.fail_enabled.load(Ordering::SeqCst) {
            return Err(StorageError::Permanent("injected ENOSPC".to_owned()));
        }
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
        // Fail ONLY the rollback move back from `.sumsync-versions` -> live target.
        if self.fail_enabled.load(Ordering::SeqCst)
            && from.as_str().starts_with(".sumsync-versions/")
        {
            return Err(StorageError::Permanent(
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
        self.inner.delete_entry_if_unchanged(path, expected).await
    }
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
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

#[tokio::test]
async fn item_4_failed_victim_restore_forces_reconcile_required_and_recovers() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, test_config());
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_mem = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    let path = rp("important.txt");
    left.seed_file(&path, b"v1-original".as_slice(), 1_700_000_000_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_mem.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Modify on left so sync overwrites right (triggering pre-overwrite versioning).
    left.seed_file(&path, b"v2-new".as_slice(), 1_700_000_010_000)
        .unwrap();
    let right_fault = Arc::new(FailWriteAndRestoreEndpoint {
        inner: right_mem.clone(),
        fail_enabled: AtomicBool::new(true),
    });

    let r_fail = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_fault.clone(),
        SyncOptions {
            non_interactive: true,
            max_concurrency: 1,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r_fail.actions_failed, 1);

    // Target was vacated and rollback failed, so journal row MUST be ReconcileRequired.
    assert!(right_mem.stat(&path).await.unwrap().is_none());
    let rec_rows = store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::ReconcileRequired)
        .unwrap();
    assert_eq!(rec_rows.len(), 1);

    // Clear fault; next run MUST restore v1 via Case B and converge cleanly to v2!
    right_fault.fail_enabled.store(false, Ordering::SeqCst);
    let r_ok = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_fault,
        SyncOptions {
            non_interactive: true,
            max_concurrency: 1,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r_ok.run.status, RunStatus::Completed);
    assert_eq!(read_bytes(right_mem.as_ref(), &path).await, b"v2-new");
}

// =============================================================================
// Item 5: `ReplaceSubtree` validates descendants before whole-dir move
// =============================================================================

struct MutateSubtreeAfterScanEndpoint {
    inner: Arc<MemoryEndpoint>,
    fired: AtomicBool,
    create_new_child: bool,
}

#[async_trait]
impl StorageEndpoint for MutateSubtreeAfterScanEndpoint {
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
        // Inject the concurrent descendant mutation right as `ReplaceSubtree` validates `dir`!
        if path == &rp("dir") && !self.fired.swap(true, Ordering::SeqCst) {
            if self.create_new_child {
                self.inner
                    .seed_file(
                        &rp("dir/new_child.txt"),
                        b"brand-new-after-scan".as_slice(),
                        1_700_000_020_000,
                    )
                    .unwrap();
            } else {
                self.inner
                    .seed_file(
                        &rp("dir/child.txt"),
                        b"edited-after-scan".as_slice(),
                        1_700_000_020_000,
                    )
                    .unwrap();
            }
        }
        self.inner.list_dir(path).await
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

async fn run_replace_subtree_concurrent_case(create_new_child: bool) {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_mem_job(&store, test_config());
    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_mem = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    left.seed_file(
        &rp("dir/child.txt"),
        b"initial-child".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_mem.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Replace `dir/` with file `dir` on left.
    left.delete_entry_if_unchanged(
        &rp("dir/child.txt"),
        &ExpectedEntryState::from_entry(&left.stat(&rp("dir/child.txt")).await.unwrap().unwrap()),
    )
    .await
    .unwrap();
    left.delete_entry_if_unchanged(
        &rp("dir"),
        &ExpectedEntryState::from_entry(&left.stat(&rp("dir")).await.unwrap().unwrap()),
    )
    .await
    .unwrap();
    left.seed_file(&rp("dir"), b"now-a-file".as_slice(), 1_700_000_010_000)
        .unwrap();

    let right_wrap = Arc::new(MutateSubtreeAfterScanEndpoint {
        inner: right_mem.clone(),
        fired: AtomicBool::new(false),
        create_new_child,
    });

    let out = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right_wrap,
        SyncOptions {
            non_interactive: true,
            max_concurrency: 1,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out.actions_skipped_concurrent, 1);
    assert_eq!(
        right_mem.stat(&rp("dir")).await.unwrap().unwrap().kind,
        EntryKind::Directory
    );
    if create_new_child {
        assert_eq!(
            read_bytes(right_mem.as_ref(), &rp("dir/new_child.txt")).await,
            b"brand-new-after-scan"
        );
    } else {
        assert_eq!(
            read_bytes(right_mem.as_ref(), &rp("dir/child.txt")).await,
            b"edited-after-scan"
        );
    }
}

#[tokio::test]
async fn item_5a_replace_subtree_skips_when_descendant_edited_after_scan() {
    run_replace_subtree_concurrent_case(false).await;
}

#[tokio::test]
async fn item_5b_replace_subtree_skips_when_new_child_created_after_scan() {
    run_replace_subtree_concurrent_case(true).await;
}

// =============================================================================
// Item 7: `versions restore --overwrite` never vacates atomic target
// =============================================================================

struct CrashOnRestoreOverwriteEndpoint {
    inner: Arc<MemoryEndpoint>,
    dest_path: RelPath,
    dest_seen_vacant: AtomicBool,
}

#[async_trait]
impl StorageEndpoint for CrashOnRestoreOverwriteEndpoint {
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
        if self.inner.stat(&self.dest_path).await.unwrap().is_none() {
            self.dest_seen_vacant.store(true, Ordering::SeqCst);
        }
        // Simulate a hard crash (`SIGKILL`) right as the overwrite write starts on `dest_path`.
        if path == &self.dest_path {
            return Err(StorageError::Transient(
                "simulated crash during restore overwrite".to_owned(),
            ));
        }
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
        if to.as_str().starts_with(".sumsync-versions/") && from == &self.dest_path {
            self.dest_seen_vacant.store(true, Ordering::SeqCst);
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
        self.inner.delete_entry_if_unchanged(path, expected).await
    }
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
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

#[tokio::test]
async fn item_7_versions_restore_overwrite_crash_never_vacates_or_propagates_delete() {
    let tmp = std::env::temp_dir().join(format!("sumsync-131-restore-{}", Uuid::new_v4()));
    let locks_dir = tmp.join("locks");
    fs::create_dir_all(&locks_dir).unwrap();
    let store = Arc::new(Mutex::new(StateStore::open(tmp.join("state.db")).unwrap()));
    let job = create_mem_job(&store, test_config());
    let left_mem = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_mem = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    let path = rp("keep.txt");
    left_mem
        .seed_file(&path, b"live-v2".as_slice(), 1_700_000_010_000)
        .unwrap();
    right_mem
        .seed_file(&path, b"live-v2".as_slice(), 1_700_000_010_000)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        left_mem.clone(),
        right_mem.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Seed historical version snapshot v1 on left.
    let vpath = rp(".sumsync-versions/2023-11-14_22-13-20_old-run/op-1/keep.txt");
    left_mem
        .seed_file(&vpath, b"snapshot-v1".as_slice(), 1_700_000_000_000)
        .unwrap();

    let left_crash = Arc::new(CrashOnRestoreOverwriteEndpoint {
        inner: left_mem.clone(),
        dest_path: path.clone(),
        dest_seen_vacant: AtomicBool::new(false),
    });

    let mut restore_opts = RestoreVersionOptions::new(path.clone());
    restore_opts.side = Some(Side::Left);
    restore_opts.overwrite = true;
    restore_opts.locks_dir_override = Some(locks_dir);

    let res = restore_endpoint_version(
        Arc::clone(&store),
        &job,
        Some(left_crash.clone()),
        Some(right_mem.clone()),
        restore_opts,
    )
    .await;
    assert!(res.is_err());
    assert!(
        !left_crash.dest_seen_vacant.load(Ordering::SeqCst),
        "atomic restore --overwrite must NEVER vacate dest_path"
    );
    assert_eq!(read_bytes(left_mem.as_ref(), &path).await, b"live-v2");

    // Subsequent sync MUST propagate ZERO deletions to the opposite side!
    let next = sync_endpoints(
        Arc::clone(&store),
        &job,
        left_mem.clone(),
        right_mem.clone(),
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(next.run.status, RunStatus::Completed);
    assert_eq!(next.run.counters.files_deleted, 0);
    assert_eq!(read_bytes(right_mem.as_ref(), &path).await, b"live-v2");

    let _ = fs::remove_dir_all(&tmp);
}

// =============================================================================
// Item 8: End-to-end `sync_job` retention preserves protected run buckets
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn item_8_sync_job_retention_preserves_resumable_and_reconcile_required_buckets() {
    let tmp = std::env::temp_dir().join(format!("sumsync-131-prune-e2e-{}", Uuid::new_v4()));
    let left_dir: PathBuf = tmp.join("left");
    let right_dir: PathBuf = tmp.join("right");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();

    let mut store = StateStore::open(tmp.join("state.db")).unwrap();
    let cfg = test_config();
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "prune-protected".to_owned(),
            config: cfg,
            left_endpoint_json: EndpointConfig::local(&left_dir).to_json().unwrap(),
            right_endpoint_json: EndpointConfig::local(&right_dir).to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Create an expired-timestamp run with a `resumable` journal row,
    // plus one unprotected expired bucket on disk.
    let expired_ts_ms = 1_577_836_800_000_i64; // 2020-01-01_00-00-00
    let expired_prefix = "2020-01-01_00-00-00";
    let res_run = "run-resumable";
    let done_run = "run-old-done";
    {
        let lease = store
            .acquire_lease(&job.job_id, "old-owner", 30_000, expired_ts_ms)
            .unwrap();
        store
            .start_sync_run(&lease, res_run, RunStatus::Running, expired_ts_ms)
            .unwrap();
        let op_id = Uuid::new_v4().to_string();
        store
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: res_run.to_owned(),
                    op_index: 0,
                    op_id: op_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rp("resumable.bin"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rp("resumable.bin"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: expired_ts_ms,
                }],
            )
            .unwrap();
        store
            .mark_journal_resumable(
                &lease,
                &op_id,
                Some(b"sealed-url"),
                1_900_000_000_000, // far in future so startup keeps it `resumable`
                4,
                None,
                expired_ts_ms,
            )
            .unwrap();
        store.release_lease(&lease).unwrap();
    }

    // Also seed a `reconcile_required` run to verify `list_protected_version_run_ids` returns
    // ALL non-terminal statuses (`pending`, `in_progress`, `reconcile_required`, `resumable`).
    let reconcile_run_id = "run-reconcile";
    {
        let lease = store
            .acquire_lease(&job.job_id, "old-owner-2", 30_000, expired_ts_ms + 1_000)
            .unwrap();
        store
            .start_sync_run(
                &lease,
                reconcile_run_id,
                RunStatus::Running,
                expired_ts_ms + 1_000,
            )
            .unwrap();
        let rec_op = Uuid::new_v4().to_string();
        store
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: reconcile_run_id.to_owned(),
                    op_index: 0,
                    op_id: rec_op,
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rp("reconcile.bin"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rp("reconcile.bin"),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::ReconcileRequired,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: expired_ts_ms + 1_000,
                }],
            )
            .unwrap();
        store.release_lease(&lease).unwrap();
    }

    let protected = store.list_protected_version_run_ids(&job.job_id).unwrap();
    assert!(protected.contains(res_run));
    assert!(protected.contains(reconcile_run_id));
    assert!(!protected.contains(done_run));

    // Seed a conflict on `other.txt` + `resumable` on `resumable.bin` so `resolve_job_conflicts`
    // executes `prune_local_version_root` while `res_run` remains `Resumable` (out of scope).
    let vroot = left_dir.join(".sumsync-versions");
    let res_bucket = vroot.join(format!("{expired_prefix}_{res_run}"));
    let done_bucket = vroot.join(format!("{expired_prefix}_{done_run}"));
    fs::create_dir_all(&res_bucket).unwrap();
    fs::create_dir_all(&done_bucket).unwrap();
    fs::write(res_bucket.join("a.txt"), b"keep-resumable").unwrap();
    fs::write(done_bucket.join("b.txt"), b"prune-me").unwrap();

    fs::write(left_dir.join("conflict.txt"), b"left-side").unwrap();
    fs::write(right_dir.join("conflict.txt"), b"right-side").unwrap();

    let store_arc = Arc::new(Mutex::new(store));
    let mut resolve_opts = ResolveConflictsOptions::new(
        ConflictSelection::Path(rp("conflict.txt")),
        ConflictChoice::Left,
    );
    resolve_opts.non_interactive = true;
    resolve_opts.now_ms_override = Some(1_765_000_000_000);
    let out = resolve_job_conflicts(store_arc, &job.name, resolve_opts)
        .await
        .unwrap();
    assert_eq!(out.run.status, RunStatus::Completed);
    assert!(
        res_bucket.exists(),
        "expired bucket for still-resumable run MUST be preserved"
    );
    assert!(
        !done_bucket.exists(),
        "expired bucket for unprotected run MUST be pruned"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn issue_143_restore_overwrite_directory_journals_and_reconciles_crash() {
    let tmp =
        std::env::temp_dir().join(format!("sumsync-143-restore-dir-{}", uuid::Uuid::new_v4()));
    let left_dir = tmp.join("left");
    let right_dir = tmp.join("right");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();
    let db_path = tmp.join("state.db");

    let mut store = StateStore::open(&db_path).unwrap();
    let job = store
        .create_job(&NewJob {
            job_id: "job-143-restore-dir".to_owned(),
            name: "job-143-restore-dir".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: EndpointConfig::local(&left_dir).to_json().unwrap(),
            right_endpoint_json: EndpointConfig::local(&right_dir).to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    fs::create_dir_all(left_dir.join("item")).unwrap();
    fs::write(left_dir.join("item/nested.txt"), b"live-dir-content").unwrap();
    fs::create_dir_all(right_dir.join("item")).unwrap();
    fs::write(right_dir.join("item/nested.txt"), b"live-dir-content").unwrap();

    let store_arc = Arc::new(Mutex::new(store));
    let r1 = sync_job(Arc::clone(&store_arc), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);

    // Seed the historical snapshot after `r1` so post-run retention on `r1` never prunes it
    // regardless of the host wall clock.
    let snap_dir = left_dir.join(".sumsync-versions/2025-12-06_13-00-00_run-old/op-old");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("item"), b"historical-file-v1").unwrap();

    // 1. Happy-path `versions restore --overwrite` over an existing Directory journals the
    //    vacating overwrite as `restore-*` and completes cleanly (`Done` / `Completed`).
    let mut opts = RestoreVersionOptions::new(rp("item"));
    opts.side = Some(Side::Left);
    opts.overwrite = true;
    opts.now_ms_override = Some(1_765_026_500_000);
    let outcome = restore_job_version(Arc::clone(&store_arc), &job.name, opts)
        .await
        .expect("restore over existing directory succeeds");
    assert!(outcome.overwritten);
    assert_eq!(
        fs::read(left_dir.join("item")).unwrap(),
        b"historical-file-v1"
    );
    let backup_path = outcome.preserved_existing_path.expect("backup recorded");
    assert!(
        left_dir
            .join(backup_path.as_str())
            .join("nested.txt")
            .exists(),
        "prior directory subtree must be preserved in backup slot"
    );

    // Restore journal row must exist in terminal `Done` status under a `restore-` run.
    let has_done_restore_row = {
        let guard = store_arc.lock().unwrap();
        let done_ops = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::Done)
            .unwrap();
        done_ops.iter().any(|op| {
            op.run_id.starts_with("restore-")
                && op.rel_path == rp("item")
                && matches!(op.action, Action::ReplaceSubtree { .. })
        })
    };
    assert!(
        has_done_restore_row,
        "expected journaled ReplaceSubtree record for directory restore overwrite"
    );

    // 2. Simulate a hard crash right after `move_to_version_folder` vacated `item` on Left (before
    //    `write_stream` committed): next `sync_job` MUST reconcile the `in_progress` `restore-*`
    //    record by restoring `item/` no-clobber on Left instead of propagating a delete to Right!
    let crash_run_id = "restore-crash-test".to_owned();
    let crash_op_id = "op-crash-restore".to_owned();
    let crash_ts = 1_765_026_600_000_i64;
    let crash_vdir = left_dir.join(format!(
        ".sumsync-versions/2025-12-06_13-10-00_{crash_run_id}/{crash_op_id}/item"
    ));
    fs::remove_file(left_dir.join("item")).unwrap();
    fs::create_dir_all(crash_vdir.parent().unwrap()).unwrap();
    fs::create_dir_all(&crash_vdir).unwrap();
    fs::write(crash_vdir.join("nested.txt"), b"live-dir-content").unwrap();
    {
        let mut guard = store_arc.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "restore:crash", 30_000, crash_ts)
            .unwrap();
        guard
            .start_sync_run(&lease, &crash_run_id, RunStatus::Running, crash_ts)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: crash_run_id.clone(),
                    op_index: 0,
                    op_id: crash_op_id.clone(),
                    action_group_id: Some(format!("restore-{crash_op_id}")),
                    resumed_from_op_id: None,
                    rel_path: rp("item"),
                    action: Action::ReplaceSubtree {
                        target_side: Side::Left,
                        path: rp("item"),
                        descendants_deepest_first: Vec::new(),
                        replacement_kind: EntryKind::File,
                        action_group_id: format!("restore-{crash_op_id}"),
                    },
                    status: JournalStatus::Pending,
                    source_pre_state: None,
                    target_pre_state: None,
                    expected_size: None,
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: crash_ts,
                }],
            )
            .unwrap();
        guard
            .transition_journal_status(
                &lease,
                &crash_op_id,
                JournalStatus::InProgress,
                None,
                crash_ts,
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let r2 = sync_job(Arc::clone(&store_arc), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        fs::read(left_dir.join("item/nested.txt")).unwrap(),
        b"live-dir-content",
        "startup reconciliation must restore vacated directory victim on Left"
    );
    assert_eq!(
        fs::read(right_dir.join("item/nested.txt")).unwrap(),
        b"live-dir-content",
        "opposite side must NOT receive a false deletion propagation"
    );

    let _ = fs::remove_dir_all(&tmp);
}

struct CommitThenTransientMoveEndpoint {
    inner: Arc<MemoryEndpoint>,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl StorageEndpoint for CommitThenTransientMoveEndpoint {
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
        self.inner.read_stream(path, offset).await
    }
    #[allow(clippy::too_many_arguments)]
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
        let moved = self
            .inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await?;
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(StorageError::Transient(
                "injected lost ack after vacating move committed".to_owned(),
            ));
        }
        Ok(moved)
    }
    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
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
    async fn cleanup_temp_files(&self, op_id: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id).await
    }
}

struct StealLeaseBeforeStartEndpoint {
    inner: Arc<MemoryEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    target_path: RelPath,
    injected: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl StorageEndpoint for StealLeaseBeforeStartEndpoint {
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
        if path == &self.target_path
            && !self
                .injected
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let mut guard = self.store.lock().unwrap();
            let _ = guard
                .acquire_lease(
                    &self.job_id,
                    "foreign-live-owner",
                    60_000,
                    1_765_026_500_000,
                )
                .unwrap();
        }
        res
    }
    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        self.inner.list_dir(path).await
    }
    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        self.inner.list_root_dir().await
    }
    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }
    #[allow(clippy::too_many_arguments)]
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
    async fn cleanup_temp_files(&self, op_id: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id).await
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn issue_143_review_uncertain_move_and_lease_steal_and_conflict_listing() {
    // 1. Uncertain `move_to_version_folder` error after vacating commit leaves
    //    `ReconcileRequired` + `Failed` and recovers cleanly on the next sync.
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = {
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id: "job-143-uncertain-move".to_owned(),
                name: "job-143-uncertain-move".to_owned(),
                config: JobConfig::default(),
                left_endpoint_json: "{}".to_owned(),
                right_endpoint_json: "{}".to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap()
    };
    let left = Arc::new(MemoryEndpoint::linux_ext4("left"));
    let right = Arc::new(MemoryEndpoint::linux_ext4("right"));
    left.seed_file(
        &rp("item/nested.txt"),
        b"dir-bytes".as_slice(),
        1_700_000_001_000,
    )
    .unwrap();
    right
        .seed_file(
            &rp("item/nested.txt"),
            b"dir-bytes".as_slice(),
            1_700_000_001_000,
        )
        .unwrap();
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);

    left.seed_file(
        &rp(".sumsync-versions/2026-12-20_10-00-00_run-old/op-old/item"),
        b"historical-file".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    let flaky = Arc::new(CommitThenTransientMoveEndpoint {
        inner: Arc::clone(&left),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    let mut opts = RestoreVersionOptions::new(rp("item"));
    opts.side = Some(Side::Left);
    opts.overwrite = true;
    opts.now_ms_override = Some(1_765_026_500_000);
    let err = restore_endpoint_version(Arc::clone(&store), &job, Some(flaky), None, opts)
        .await
        .expect_err("transient error after vacating move commit must surface");
    assert!(
        matches!(
            err,
            sumsync_runner::RunnerError::Storage(StorageError::Transient(_))
        ),
        "expected Transient, got {err:?}"
    );
    {
        let guard = store.lock().unwrap();
        let rec_ops = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::ReconcileRequired)
            .unwrap();
        assert_eq!(
            rec_ops.len(),
            1,
            "uncertain move must stay ReconcileRequired for next sync"
        );
        let run = guard.get_sync_run(&rec_ops[0].run_id).unwrap().unwrap();
        assert_eq!(run.status, RunStatus::Failed);
    }
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert!(
        left.stat(&rp("item/nested.txt")).await.unwrap().is_some(),
        "next sync must reconcile and restore vacated directory on Left"
    );
    assert!(
        right.stat(&rp("item/nested.txt")).await.unwrap().is_some(),
        "opposite side must NOT receive a false deletion propagation"
    );

    // 2. `start_restore_journal` must NOT steal an active foreign SQLite lease.
    let mut steal_opts = RestoreVersionOptions::new(rp("item"));
    steal_opts.side = Some(Side::Left);
    steal_opts.overwrite = true;
    steal_opts.now_ms_override = Some(1_765_026_600_000);
    let steal_ep = Arc::new(StealLeaseBeforeStartEndpoint {
        inner: Arc::clone(&left),
        store: Arc::clone(&store),
        job_id: job.job_id.clone(),
        target_path: rp("item"),
        injected: std::sync::atomic::AtomicBool::new(false),
    });
    let steal_err =
        restore_endpoint_version(Arc::clone(&store), &job, Some(steal_ep), None, steal_opts)
            .await
            .expect_err("restore must fail closed when a foreign lease appears before acquire");
    assert!(
        matches!(
            steal_err,
            sumsync_runner::RunnerError::State(sumsync_state::StateError::JobLocked { .. })
        ),
        "expected State(JobLocked), got {steal_err:?}"
    );
    {
        let guard = store.lock().unwrap();
        let lock = guard.get_job_lock(&job.job_id).unwrap().unwrap();
        assert_eq!(
            lock.owner_id.as_deref(),
            Some("foreign-live-owner"),
            "foreign lease must NOT be stolen or cleared"
        );
        // Clean up the simulated foreign lease for check #3.
        let mut guard = guard;
        guard
            .clear_stale_lease(&job.job_id, 1_765_026_600_000, true)
            .unwrap();
    }

    // 3. `list_job_conflicts(..., None)` and `list_latest_run_conflicts` MUST skip `restore-*`
    //    rows and keep returning unresolved conflicts from the latest real sync run.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "sync-conflict", 30_000, 1_765_027_000_000)
            .unwrap();
        guard
            .start_sync_run(
                &lease,
                "real-sync-conflict-run",
                RunStatus::Running,
                1_765_027_000_000,
            )
            .unwrap();
        guard
            .record_audit_events(
                &lease,
                "real-sync-conflict-run",
                &[sumsync_state::NewAuditEvent {
                    seq: 1,
                    rel_path: rp("conflict.txt"),
                    decision_reason: sumsync_model::DecisionReason::ConflictDetected(
                        sumsync_model::ConflictKind::BothModified,
                    ),
                    action_summary: None,
                    outcome: AuditOutcome::Conflict,
                    detail_json: None,
                    timestamp_ms: 1_765_027_000_000,
                }],
                false,
            )
            .unwrap();
        guard
            .update_sync_run(
                &lease,
                "real-sync-conflict-run",
                RunStatus::Completed,
                sumsync_state::SyncRunCounters::default(),
                Some(1_765_027_001_000),
                None,
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();

        // Add a newer `restore-*` row with a higher fencing token.
        let r_lease = guard
            .acquire_lease(&job.job_id, "restore:after", 30_000, 1_765_027_002_000)
            .unwrap();
        guard
            .start_sync_run(
                &r_lease,
                "restore-newer-after-conflict",
                RunStatus::Running,
                1_765_027_002_000,
            )
            .unwrap();
        guard
            .update_sync_run(
                &r_lease,
                "restore-newer-after-conflict",
                RunStatus::Completed,
                sumsync_state::SyncRunCounters::default(),
                Some(1_765_027_002_100),
                None,
            )
            .unwrap();
        guard.release_lease(&r_lease).unwrap();

        let state_conflicts = guard.list_latest_run_conflicts(&job.job_id).unwrap();
        assert_eq!(state_conflicts.len(), 1);
        assert_eq!(state_conflicts[0].rel_path, rp("conflict.txt"));

        let listed = sumsync_runner::list_job_conflicts(&guard, &job.name, None).unwrap();
        assert_eq!(listed.run_id.as_deref(), Some("real-sync-conflict-run"));
        assert_eq!(listed.conflicts.len(), 1);
        assert_eq!(listed.conflicts[0].path, rp("conflict.txt"));
    }
}
