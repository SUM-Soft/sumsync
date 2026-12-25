//! Regression tests for GitHub issue #150:
//! - Cancelling a 10,000-op plan completes promptly under `PRAGMA synchronous = FULL` via a
//!   single fenced bulk abort transaction, leaving `transfer_journal`, `sync_runs`, and
//!   `job_locks` clean and reconcilable.
//! - Cooperative cancellation emits `ExecutionEvent::CancellationDraining { in_flight }` while
//!   draining active in-flight workers.
//! - Checkpointed in-flight upload sessions are preserved as `resumable` (**I4d**) without
//!   advancing `baseline_entries` (**I4a**), and un-checkpointed partial temp files are cleaned
//!   up (**I3**).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use secrecy::SecretString;
use sumsync_model::{
    Action, ContentHash, DeltaItem, EndpointCapabilities, ExecutionEvent, ExpectedEntryState,
    FileEntry, HashAlgorithm, JobConfig, JournalStatus, RelPath, RootInfo, Side, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_runner::{
    EventEmitter, RunnerError, SyncOptions, UploadSessionProtector, sync_endpoints,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, NewJob, NewJournalEntry, RunStatus, StateStore, SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn rp(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "sumsync-issue-150-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic test-only protector implementing [`UploadSessionProtector`] without secrets.
#[derive(Debug)]
struct TestSessionProtector;

impl UploadSessionProtector for TestSessionProtector {
    fn seal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
    ) -> Result<Vec<u8>, RunnerError> {
        use secrecy::ExposeSecret;
        let payload = format!(
            "sealed:{job_id}:{run_id}:{op_id}:{}",
            upload_session_url.expose_secret()
        );
        Ok(payload.into_bytes())
    }

    fn unseal(
        &self,
        _job_id: &str,
        _run_id: &str,
        _op_id: &str,
        envelope: &[u8],
    ) -> Result<SecretString, RunnerError> {
        let text = String::from_utf8(envelope.to_vec()).expect("utf8 envelope");
        Ok(SecretString::from(text))
    }
}

/// Wraps [`MemoryEndpoint`] and delays/cancels in-flight writes while counting started writes.
#[derive(Debug)]
struct CancelTriggerEndpoint {
    inner: Arc<MemoryEndpoint>,
    cancel: CancellationToken,
    started_writes: AtomicUsize,
    trigger_after_writes: usize,
    in_flight_delay: Duration,
    checkpoint_before_cancel: Option<String>,
    future_expires_ms: i64,
}

#[async_trait]
impl StorageEndpoint for CancelTriggerEndpoint {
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

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.inner.stat(path).await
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
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        mut on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let count = self.started_writes.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(ref url) = self.checkpoint_before_cancel {
            // Read one chunk to simulate accepted chunk 0, persist a checkpoint, then cancel.
            let mut buf = vec![0u8; 64];
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| StorageError::Transient(e.to_string()))?;
            let mut temp = vec![0u8; n];
            temp.copy_from_slice(&buf[..n]);
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: SecretString::from(url.clone()),
                    bytes_transferred: n as u64,
                    session_expires_ms: self.future_expires_ms,
                })
                .await?;
            self.cancel.cancel();
            return Err(StorageError::Transient(
                "simulated cancellation after checkpoint".to_owned(),
            ));
        }

        if count == self.trigger_after_writes {
            self.cancel.cancel();
        }
        if !self.in_flight_delay.is_zero() {
            tokio::time::sleep(self.in_flight_delay).await;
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

    async fn create_dir_all_with_entry(&self, path: &RelPath) -> Result<FileEntry, StorageError> {
        self.inner.create_dir_all_with_entry(path).await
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn cancel_10k_plan_completes_promptly_emits_draining_and_preserves_resumable() {
    const TOTAL_FILES: usize = 10_000;
    const NOW_MS: i64 = 1_700_000_000_000;

    let tmp = TempDir::new("cancel-10k");
    let db_path = tmp.path.join("state.db");
    let mut store = StateStore::open(&db_path).expect("open file-backed StateStore");
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-10k".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .expect("create job");

    // Seed a prior-lease unexpired `resumable` row for one of the planned paths (deferred op)
    // so we verify the bulk abort path preserves valid prior-lease resumable sessions (I4d).
    let deferred_path = rp("f_09999.bin");
    {
        let prior_lease = store
            .acquire_lease(&job.job_id, "prior-owner", DEFAULT_LEASE_TTL_MS, NOW_MS)
            .expect("acquire prior lease");
        store
            .start_sync_run(&prior_lease, "prior-run", RunStatus::Running, NOW_MS)
            .expect("start prior run");
        store
            .insert_journal_entries(
                &prior_lease,
                &[NewJournalEntry {
                    run_id: "prior-run".to_owned(),
                    op_index: 0,
                    op_id: "prior-resumable-op".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: deferred_path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: deferred_path.clone(),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::Resumable,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(4),
                    expected_hash: None,
                    upload_session_url_enc: Some(b"sealed-prior-session".to_vec()),
                    session_expires_ms: Some(NOW_MS + 3_600_000),
                    bytes_transferred: 2,
                    total_bytes: 4,
                    last_error: Some("interrupted prior run".to_owned()),
                    updated_at_ms: NOW_MS,
                }],
            )
            .expect("insert prior resumable row");
        store
            .update_sync_run(
                &prior_lease,
                "prior-run",
                RunStatus::Aborted,
                SyncRunCounters::default(),
                Some(NOW_MS + 100),
                Some("prior cancel"),
            )
            .expect("abort prior run");
        store
            .release_lease(&prior_lease)
            .expect("release prior lease");
    }

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    for i in 0..TOTAL_FILES {
        left.seed_file(&rp(&format!("f_{i:05}.bin")), b"data".to_vec(), NOW_MS)
            .expect("seed file");
    }

    let cancel = CancellationToken::new();
    let right = Arc::new(CancelTriggerEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        started_writes: AtomicUsize::new(0),
        trigger_after_writes: 4,
        in_flight_delay: Duration::from_millis(25),
        checkpoint_before_cancel: None,
        future_expires_ms: NOW_MS + 3_600_000,
    });

    let events: Arc<Mutex<Vec<ExecutionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let emitter = EventEmitter::from_callback(move |ev| {
        events_cb.lock().unwrap().push(ev);
    });

    let shared_store = Arc::new(Mutex::new(store));
    let started = Instant::now();
    let err = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 4,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("10k-op cancelled run must return Err(Cancelled)");
    let elapsed = started.elapsed();
    eprintln!("[issue-150] cancelling 10,000-op plan completed in {elapsed:?}");

    assert!(
        matches!(err, RunnerError::Cancelled),
        "expected RunnerError::Cancelled, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "cancelling 10,000-op plan took too long: {elapsed:?}"
    );

    // Must emit CancellationDraining while draining active workers.
    let saw_draining = events.lock().unwrap().iter().any(
        |ev| matches!(ev, ExecutionEvent::CancellationDraining { in_flight } if *in_flight >= 1),
    );
    assert!(
        saw_draining,
        "expected ExecutionEvent::CancellationDraining while draining in-flight workers"
    );

    // Verify transfer_journal, sync_runs, job_locks, and prior resumable session are all clean.
    let guard = shared_store.lock().unwrap();
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Pending)
            .unwrap(),
        0,
        "zero Pending journal rows must remain after cancelled run"
    );
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::InProgress)
            .unwrap(),
        0,
        "zero InProgress journal rows must remain after cancelled run"
    );
    let aborted_count = guard
        .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
        .unwrap();
    assert!(
        aborted_count >= TOTAL_FILES - 8,
        "expected almost all 10,000 ops aborted, got {aborted_count}"
    );

    // Deferred resumable op row for the cancelled run must be recorded as Aborted.
    let runs = guard.list_sync_runs(&job.job_id, None).unwrap();
    assert_eq!(runs[0].status, RunStatus::Aborted);
    let run_entries = guard.list_journal_entries_for_run(&runs[0].run_id).unwrap();
    assert_eq!(run_entries.len(), TOTAL_FILES);

    // Prior-lease resumable upload session MUST be preserved intact (I4d).
    let prior = guard
        .get_journal_entry("prior-resumable-op")
        .unwrap()
        .unwrap();
    assert_eq!(prior.status, JournalStatus::Resumable);
    assert_eq!(
        prior.upload_session_url_enc,
        Some(b"sealed-prior-session".to_vec())
    );

    // SQLite lease MUST be released cleanly.
    let lock = guard.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(lock.owner_id.is_none(), "job_locks.owner_id must be NULL");
}

#[tokio::test]
async fn cancel_mid_transfer_preserves_resumable_and_never_advances_baseline() {
    const NOW_MS: i64 = 1_700_000_000_000;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-resumable".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let target_path = rp("chunked.bin");
    left.seed_file(&target_path, vec![0x42u8; 4096], NOW_MS)
        .unwrap();

    let cancel = CancellationToken::new();
    let right = Arc::new(CancelTriggerEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        started_writes: AtomicUsize::new(0),
        trigger_after_writes: 1,
        in_flight_delay: Duration::ZERO,
        checkpoint_before_cancel: Some("https://upload.example.com/session/abc".to_owned()),
        future_expires_ms: NOW_MS + 3_600_000,
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 1,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            session_protector: Some(Arc::new(TestSessionProtector)),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("cancelled upload must return Err(Cancelled)");
    assert!(matches!(err, RunnerError::Cancelled));

    let guard = store.lock().unwrap();
    // Baseline MUST NOT advance for incomplete transfer (I4a).
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &target_path)
            .unwrap()
            .is_none(),
        "I4a violated: incomplete transfer must never update baseline_entries"
    );

    // Checkpointed session MUST be preserved as Resumable with encrypted envelope (I4d).
    let resumable = guard
        .find_latest_resumable_upload(&job.job_id, &target_path)
        .unwrap()
        .expect("expected preserved Resumable journal row");
    assert_eq!(resumable.status, JournalStatus::Resumable);
    assert!(resumable.upload_session_url_enc.is_some());
    assert!(resumable.bytes_transferred > 0);
    assert_eq!(resumable.session_expires_ms, Some(NOW_MS + 3_600_000));

    // SQLite lease released cleanly.
    let lock = guard.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(lock.owner_id.is_none());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cancel_during_unversioned_verify_readback_forces_reconcile_required() {
    #[derive(Debug)]
    struct CancelOnReadbackEndpoint {
        inner: Arc<MemoryEndpoint>,
        cancel: CancellationToken,
    }

    #[async_trait]
    impl StorageEndpoint for CancelOnReadbackEndpoint {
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
            _verify: VerifyPolicy,
            resume_ctx: Option<ResumeContext>,
            on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            // Commit the overwrite without returning `verified_hash` so `executor` runs
            // post-commit `compute_hash` readback verification.
            let mut receipt = self
                .inner
                .write_stream(
                    op_id,
                    path,
                    total_size,
                    mtime_ms,
                    stream,
                    expected_target,
                    VerifyPolicy::SizeOnly,
                    resume_ctx,
                    on_checkpoint,
                    before_commit,
                )
                .await?;
            receipt.verified_hash = None;
            receipt.entry.hash = None;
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
            _path: &RelPath,
            _alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            self.cancel.cancel();
            Err(StorageError::Transient(
                "simulated cancellation during VerifyReadBack".to_owned(),
            ))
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

    const NOW_MS: i64 = 1_700_000_000_000;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-unversioned-readback".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                verify_policy: VerifyPolicy::VerifyReadBack,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let path = rp("overwrite.bin");
    right_inner
        .seed_file(&path, b"old-v1".to_vec(), NOW_MS)
        .unwrap();
    left.seed_file(&path, b"new-v2".to_vec(), NOW_MS).unwrap();

    // Seed baseline matching old-v1 so this is an unversioned overwrite (Left modified -> Right).
    {
        let l_pre = right_inner.stat(&path).await.unwrap().unwrap();
        let r_pre = right_inner.stat(&path).await.unwrap().unwrap();
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "seed", DEFAULT_LEASE_TTL_MS, NOW_MS)
            .unwrap();
        guard
            .upsert_baseline_entry(
                &lease,
                &sumsync_model::BaselineEntry {
                    path: path.clone(),
                    kind: sumsync_model::EntryKind::File,
                    size: l_pre.size,
                    left_file_id: l_pre.file_id.clone(),
                    right_file_id: r_pre.file_id.clone(),
                    left_mtime_ms: l_pre.mtime_ms,
                    right_mtime_ms: r_pre.mtime_ms,
                    left_etag: l_pre.etag.clone(),
                    right_etag: r_pre.etag.clone(),
                    left_ctag: l_pre.ctag.clone(),
                    right_ctag: r_pre.ctag.clone(),
                    hash: r_pre.hash.clone(),
                    symlink_target: None,
                    synced_at_ms: NOW_MS,
                },
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }
    // Bump Left mtime so planner sees a modification on Left.
    left.seed_file(&path, b"new-v2".to_vec(), NOW_MS + 5_000)
        .unwrap();

    let cancel = CancellationToken::new();
    let right = Arc::new(CancelOnReadbackEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 1,
            now_ms_override: Some(NOW_MS + 10_000),
            cancel,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("expected Cancelled error");
    assert!(matches!(err, RunnerError::Cancelled));

    let guard = store.lock().unwrap();
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::ReconcileRequired)
            .unwrap(),
        1,
        "I3/I4 violated: unversioned overwrite cancelled during VerifyReadBack must stay ReconcileRequired"
    );
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
            .unwrap(),
        0
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cancel_after_before_commit_forces_reconcile_required() {
    #[derive(Debug)]
    struct PostHookCancelEndpoint {
        inner: Arc<MemoryEndpoint>,
        cancel: CancellationToken,
    }

    #[async_trait]
    impl StorageEndpoint for PostHookCancelEndpoint {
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
            _path: &RelPath,
            _total_size: u64,
            _mtime_ms: i64,
            mut stream: BoxAsyncRead,
            _expected_target: Option<&ExpectedEntryState>,
            _verify: VerifyPolicy,
            _resume_ctx: Option<ResumeContext>,
            _on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            let mut drain = Vec::new();
            let _ = stream.read_to_end(&mut drain).await;
            // `before_commit` succeeds and approves the target commit.
            let _ = before_commit.run().await?;
            // Now cancel fires while the commit request is in flight and errors ambiguously.
            self.cancel.cancel();
            Err(StorageError::Transient(
                "simulated drop after before_commit approved commit".to_owned(),
            ))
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

    const NOW_MS: i64 = 1_700_000_000_000;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-post-commit".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let target_path = rp("post-commit.bin");
    left.seed_file(&target_path, b"payload-1234".to_vec(), NOW_MS)
        .unwrap();

    let cancel = CancellationToken::new();
    let right = Arc::new(PostHookCancelEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 1,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("expected Cancelled error");
    assert!(matches!(err, RunnerError::Cancelled));

    let guard = store.lock().unwrap();
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::ReconcileRequired)
            .unwrap(),
        1,
        "I3/I4 violated: failure after before_commit approved commit must remain ReconcileRequired"
    );
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
            .unwrap(),
        0
    );
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &target_path)
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_draining_emits_immediately_for_max_concurrency_one() {
    const NOW_MS: i64 = 1_700_000_000_000;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-seq-draining".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    left.seed_file(&rp("slow.bin"), b"slow".to_vec(), NOW_MS)
        .unwrap();

    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    let right = Arc::new(CancelTriggerEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        started_writes: AtomicUsize::new(0),
        trigger_after_writes: 99,
        in_flight_delay: Duration::from_millis(250),
        checkpoint_before_cancel: None,
        future_expires_ms: NOW_MS + 3_600_000,
    });

    let draining_time: Arc<Mutex<Option<(Instant, usize)>>> = Arc::new(Mutex::new(None));
    let draining_cb = Arc::clone(&draining_time);
    let emitter = EventEmitter::from_callback(move |ev| {
        if let ExecutionEvent::CancellationDraining { in_flight } = ev {
            *draining_cb.lock().unwrap() = Some((Instant::now(), in_flight));
        }
    });

    let cancelled_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let cancelled_at_task = Arc::clone(&cancelled_at);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        *cancelled_at_task.lock().unwrap() = Some(Instant::now());
        cancel_trigger.cancel();
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 1,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("expected Cancelled");
    assert!(matches!(err, RunnerError::Cancelled));

    let (emitted_at, in_flight) = draining_time
        .lock()
        .unwrap()
        .expect("CancellationDraining must be emitted for max_concurrency == 1");
    assert_eq!(in_flight, 1);
    let fired_at = cancelled_at.lock().unwrap().unwrap();
    assert!(
        emitted_at.saturating_duration_since(fired_at) < Duration::from_millis(150),
        "CancellationDraining must fire immediately while worker is still in flight"
    );
}

#[tokio::test]
async fn cancel_uncheckpointed_copy_cleans_temp_files_and_marks_aborted() {
    const NOW_MS: i64 = 1_700_000_000_000;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "cancel-temp-cleanup".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let target_path = rp("partial.bin");
    left.seed_file(&target_path, vec![0x7Au8; 4096], NOW_MS)
        .unwrap();

    // Cancel on the first write so `HashingProgressStream` stops mid-stream without checkpointing.
    let cancel = CancellationToken::new();
    let right = Arc::new(CancelTriggerEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        started_writes: AtomicUsize::new(0),
        trigger_after_writes: 1,
        in_flight_delay: Duration::ZERO,
        checkpoint_before_cancel: None,
        future_expires_ms: NOW_MS + 3_600_000,
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 1,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("cancelled un-checkpointed copy must return Err(Cancelled)");
    assert!(matches!(err, RunnerError::Cancelled));

    // Target must not contain partial file or lingering `.sumsync.tmp.*` entries (I3).
    assert!(
        right_inner.stat(&target_path).await.unwrap().is_none(),
        "I3 violated: incomplete copy must not commit target file"
    );
    assert_eq!(
        right_inner.cleanup_temp_files(None).await.unwrap(),
        0,
        "I3 violated: runner must clean up partial temp files on cancellation"
    );

    let guard = store.lock().unwrap();
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &target_path)
            .unwrap()
            .is_none(),
        "I4a violated: incomplete transfer must never update baseline_entries"
    );
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
            .unwrap(),
        1
    );
    assert_eq!(
        guard
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Pending)
            .unwrap(),
        0
    );
    let lock = guard.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(lock.owner_id.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn issue_163_cancel_16_inflight_copies_uses_o1_targeted_cleanup_and_tracks_active() {
    use std::collections::HashSet;
    use sumsync_model::ExecutionEvent;

    const NOW_MS: i64 = 1_700_000_000_000;
    const IN_FLIGHT: usize = 16;

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "issue-163-o1-cancel".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
            now_ms: NOW_MS,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    for i in 0..IN_FLIGHT {
        left.seed_file(
            &rp(&format!("dir_{i:02}/file_{i:02}.bin")),
            vec![0x5Au8; 4096],
            NOW_MS,
        )
        .unwrap();
    }

    let cancel = CancellationToken::new();
    let right = Arc::new(CancelTriggerEndpoint {
        inner: Arc::clone(&right_inner),
        cancel: cancel.clone(),
        started_writes: AtomicUsize::new(0),
        trigger_after_writes: IN_FLIGHT,
        in_flight_delay: Duration::from_millis(80),
        checkpoint_before_cancel: None,
        future_expires_ms: NOW_MS + 3_600_000,
    });

    // Record events in order to verify `active` stays aligned with `CancellationDraining`.
    // Reset cleanup call counters once `PlanReady` fires so we measure strictly the execution
    // + cancellation phase (excluding Startup Reconciliation's single full-root sweep).
    let events: Arc<Mutex<Vec<ExecutionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_sink = Arc::clone(&events);
    let right_for_reset = Arc::clone(&right_inner);
    let emitter = sumsync_runner::EventEmitter::from_callback(move |ev| {
        if matches!(ev, ExecutionEvent::PlanReady { .. }) {
            right_for_reset.reset_cleanup_call_counters();
        }
        events_sink.lock().unwrap().push(ev);
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left as Arc<dyn StorageEndpoint>,
        right as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: IN_FLIGHT,
            now_ms_override: Some(NOW_MS + 1_000),
            cancel,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("cancelling 16 in-flight copies must return Err(Cancelled)");
    assert!(matches!(err, RunnerError::Cancelled));

    // Must perform ZERO full-tree `cleanup_temp_files` walks during cancellation, and
    // O(1) targeted `cleanup_temp_file` for each cancelled op (no extra walks).
    assert_eq!(
        right_inner.cleanup_temp_files_calls(),
        0,
        "cancellation must NOT call full-tree cleanup_temp_files"
    );
    assert_eq!(
        right_inner.cleanup_temp_file_calls(),
        IN_FLIGHT,
        "expected exactly one targeted cleanup_temp_file call per cancelled op"
    );
    assert_eq!(right_inner.cleanup_temp_files(None).await.unwrap(), 0);

    // Replay events and assert `active` count matches every `CancellationDraining { in_flight }`.
    let recorded = events.lock().unwrap().clone();
    let mut active: HashSet<String> = HashSet::new();
    let mut cancelled_count = 0usize;
    let mut saw_draining = false;
    for ev in &recorded {
        match ev {
            ExecutionEvent::ActionStarted { op_id, .. } => {
                active.insert(op_id.clone());
            }
            ExecutionEvent::ActionCompleted { op_id, .. }
            | ExecutionEvent::ActionFailed { op_id, .. }
            | ExecutionEvent::SkippedConcurrentModification { op_id, .. } => {
                active.remove(op_id);
            }
            ExecutionEvent::ActionCancelled { op_id, .. } => {
                assert!(active.remove(op_id), "cancelled op {op_id} must be active");
                cancelled_count += 1;
            }
            ExecutionEvent::CancellationDraining { in_flight } => {
                saw_draining = true;
                assert_eq!(
                    active.len(),
                    *in_flight,
                    "active ops ({}) must match CancellationDraining.in_flight ({in_flight})",
                    active.len()
                );
            }
            _ => {}
        }
    }
    assert!(saw_draining, "expected CancellationDraining events");
    assert_eq!(cancelled_count, IN_FLIGHT);
    assert!(active.is_empty(), "no active ops may remain after drain");
}
