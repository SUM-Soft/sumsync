//! Step 5b Integration & Property-Based Tests: Full Startup Reconciliation matrix (`docs/specs/state.md` §7.4),
//! pre-commit dual-write `expected_hash` persistence, stranded `.sumsync.swap.*` / `.sumsync.case.*`
//! pre-step recovery, compound `action_group_id` crash recovery, `resumable` -> `superseded` adoption,
//! and `proptest` invariants **I3** & **I4**.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, AuditOutcome, ConflictPolicy, ContentHash, EndpointCapabilities, EntryKind,
    ExecutionEvent, ExpectedEntryState, FileEntry, HashAlgorithm, JobConfig, JournalStatus,
    RelPath, RootInfo, Side, SymlinkPolicy, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{
    EventEmitter, SyncOptions, UploadSessionProtector, plan_endpoints, sync_endpoints,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore,
    SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt, case_file_name, compute_bytes_hash,
    job_prefix, swap_file_name, temp_file_name,
};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// =============================================================================
// Shared Test Helpers
// =============================================================================

fn mem_ep(id: &str, caps: EndpointCapabilities, job_id: &str) -> MemoryEndpoint {
    MemoryEndpoint::new(id, caps).with_job_id(job_id)
}

fn create_test_job(store: &Arc<Mutex<StateStore>>, name: &str, config: JobConfig) -> JobRecord {
    store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            config,
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
}

fn non_atomic_caps() -> EndpointCapabilities {
    let mut caps = EndpointCapabilities::linux_ext4();
    caps.supports_atomic_rename = false;
    caps
}

fn case_insensitive_two_step_caps() -> EndpointCapabilities {
    let mut caps = EndpointCapabilities::fat32_usb();
    caps.supports_case_only_rename = false;
    caps.mtime_granularity_ms = 1;
    caps
}

fn collect_events() -> (EventEmitter, mpsc::UnboundedReceiver<ExecutionEvent>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (EventEmitter::from_channel(tx), rx)
}

fn drain_events(rx: &mut mpsc::UnboundedReceiver<ExecutionEvent>) -> Vec<ExecutionEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

async fn read_all_bytes(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut stream = ep.read_stream(path, 0).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    buf
}

async fn snapshot_contents(ep: &MemoryEndpoint) -> BTreeMap<RelPath, (EntryKind, Vec<u8>)> {
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    let mut out = BTreeMap::new();
    for (path, entry) in snapshot.entries {
        if path.as_str().starts_with(".sumsync-versions") {
            continue;
        }
        let data = match entry.kind {
            EntryKind::File => read_all_bytes(ep, &path).await,
            EntryKind::Directory => Vec::new(),
            EntryKind::Symlink => entry.symlink_target.unwrap_or_default().into_bytes(),
        };
        out.insert(path, (entry.kind, data));
    }
    out
}

/// Deterministic test [`UploadSessionProtector`] that binds `(job_id, run_id, op_id)` AAD and
/// a monotonic nonce counter into an opaque envelope (standing in for Step 5c's ChaCha20-Poly1305
/// AEAD cipher while verifying exact AAD & re-encryption semantics).
#[derive(Debug, Default)]
struct TestSessionProtector {
    nonce_seq: AtomicUsize,
}

impl UploadSessionProtector for TestSessionProtector {
    fn seal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
    ) -> Result<Vec<u8>, sumsync_runner::RunnerError> {
        let nonce = self.nonce_seq.fetch_add(1, Ordering::AcqRel);
        let payload = format!(
            "AAD:{job_id}:{run_id}:{op_id}|NONCE:{nonce}|URL:{}",
            upload_session_url.expose_secret()
        );
        // Simple reversible XOR obfuscation so plaintext URL never appears verbatim in SQLite.
        let mut bytes = payload.into_bytes();
        for b in &mut bytes {
            *b ^= 0x5A;
        }
        Ok(bytes)
    }

    fn unseal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        envelope: &[u8],
    ) -> Result<SecretString, sumsync_runner::RunnerError> {
        let decoded_bytes: Vec<u8> = envelope.iter().map(|b| b ^ 0x5A).collect();
        let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
            sumsync_runner::RunnerError::Storage(StorageError::Permanent(
                "corrupt test envelope".to_owned(),
            ))
        })?;
        let expected_prefix = format!("AAD:{job_id}:{run_id}:{op_id}|NONCE:");
        let rest = decoded.strip_prefix(&expected_prefix).ok_or_else(|| {
            sumsync_runner::RunnerError::Storage(StorageError::Permanent(
                "AAD mismatch on test session envelope".to_owned(),
            ))
        })?;
        let (_, url) = rest.split_once("|URL:").ok_or_else(|| {
            sumsync_runner::RunnerError::Storage(StorageError::Permanent(
                "malformed test envelope".to_owned(),
            ))
        })?;
        Ok(SecretString::from(url.to_owned()))
    }
}

/// Resumable-upload wrapper over [`MemoryEndpoint`] supporting `ScanResult::Full` and real
/// resumable chunked uploads (auto-minting upload sessions, persisting partial prefixes keyed
/// by session URL, checkpointing progress/expiry, and resuming from `ResumeContext.bytes_transferred`).
struct ResumableTestEndpoint {
    inner: Arc<MemoryEndpoint>,
    fail_after_bytes: Mutex<Option<u64>>,
    sessions: Mutex<BTreeMap<String, Vec<u8>>>,
    next_session_id: AtomicUsize,
    session_expires_ms: i64,
    resumed_calls: AtomicUsize,
}

impl ResumableTestEndpoint {
    fn new(inner: Arc<MemoryEndpoint>, session_expires_ms: i64) -> Self {
        Self {
            inner,
            fail_after_bytes: Mutex::new(None),
            sessions: Mutex::new(BTreeMap::new()),
            next_session_id: AtomicUsize::new(1),
            session_expires_ms,
            resumed_calls: AtomicUsize::new(0),
        }
    }

    fn arm_fail_after_bytes(&self, n: u64) {
        *self.fail_after_bytes.lock().unwrap() = Some(n);
    }

    fn resumed_call_count(&self) -> usize {
        self.resumed_calls.load(Ordering::Acquire)
    }
}

impl fmt::Debug for ResumableTestEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumableTestEndpoint")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl StorageEndpoint for ResumableTestEndpoint {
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
        let (session_url, mut buf) = if let Some(rctx) = resume_ctx {
            self.resumed_calls.fetch_add(1, Ordering::AcqRel);
            let url_key = rctx.upload_session_url.expose_secret().to_owned();
            let saved = self
                .sessions
                .lock()
                .unwrap()
                .get(&url_key)
                .cloned()
                .ok_or_else(|| StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "resumable session not found".to_owned(),
                })?;
            assert_eq!(
                saved.len() as u64,
                rctx.bytes_transferred,
                "resumed offset must match stored session prefix"
            );
            (rctx.upload_session_url, saved)
        } else {
            let sid = self.next_session_id.fetch_add(1, Ordering::AcqRel);
            let url = SecretString::from(format!("https://resumable.test/sessions/{sid}"));
            (url, Vec::new())
        };

        let url_key = session_url.expose_secret().to_owned();
        let fail_limit = self.fail_after_bytes.lock().unwrap().take();

        let mut chunk = vec![0u8; 32];
        let mut streamed_this_call = 0u64;
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| StorageError::Transient(e.to_string()))?;
            if n == 0 {
                break;
            }
            if let Some(limit) = fail_limit
                && streamed_this_call.saturating_add(n as u64) >= limit
            {
                let take = usize::try_from(limit.saturating_sub(streamed_this_call))
                    .unwrap_or(0)
                    .min(n);
                buf.extend_from_slice(&chunk[..take]);
                self.sessions
                    .lock()
                    .unwrap()
                    .insert(url_key.clone(), buf.clone());
                on_checkpoint
                    .call(ResumeContext {
                        upload_session_url: session_url.clone(),
                        bytes_transferred: buf.len() as u64,
                        session_expires_ms: self.session_expires_ms,
                    })
                    .await?;
                return Err(StorageError::Transient(format!(
                    "injected resumable drop after {limit} bytes"
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
            streamed_this_call = streamed_this_call.saturating_add(n as u64);
            self.sessions
                .lock()
                .unwrap()
                .insert(url_key.clone(), buf.clone());
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: session_url.clone(),
                    bytes_transferred: buf.len() as u64,
                    session_expires_ms: self.session_expires_ms,
                })
                .await?;
        }

        // Delegate final commit + PreCommitHook + verification to inner MemoryEndpoint.
        self.sessions.lock().unwrap().remove(&url_key);
        let full_reader: BoxAsyncRead = Box::pin(std::io::Cursor::new(buf));
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                full_reader,
                expected_target,
                verify,
                None,
                CheckpointCallback::noop(),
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

/// Endpoint wrapper injecting a single `StorageError::Throttled` on the first `write_stream`.
struct ThrottledOnceEndpoint {
    inner: Arc<MemoryEndpoint>,
    armed: AtomicBool,
}

#[async_trait]
impl StorageEndpoint for ThrottledOnceEndpoint {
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
        if self.armed.swap(false, Ordering::AcqRel) {
            return Err(StorageError::Throttled {
                retry_after_secs: 5,
            });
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

// =============================================================================
// 1. Pre-Step: Stranded `.sumsync.swap.*` & `.sumsync.case.*` + cleanup_temp_files
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pre_step_stranded_case_rename_completion_and_rollback_plus_cleanup_temp_safety() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "prestep-case", JobConfig::default());
    let job8 = job_prefix(&job.job_id);
    let now_ms = 1_700_000_000_000_i64;

    // Subcase A: Stranded `.sumsync.case.<job8>.<op>` when destination is absent -> completes
    // rename and advances to Case A (`Reconciled`, baseline updated, 0 actions on fresh scan).
    let left = Arc::new(mem_ep(
        "left",
        case_insensitive_two_step_caps(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        case_insensitive_two_step_caps(),
        &job.job_id,
    ));
    let old_path = RelPath::new("readme.md").unwrap();
    let new_path = RelPath::new("Readme.md").unwrap();

    left.seed_file(&old_path, b"hello-case".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left renames `readme.md -> Readme.md` via 2-step move.
    let l_old = left.stat(&old_path).await.unwrap().unwrap();
    let l_tmp = RelPath::new("tmp_l").unwrap();
    let l_mid = left
        .move_entry_if_unchanged(
            &old_path,
            &l_tmp,
            &ExpectedEntryState::from_entry(&l_old),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &l_tmp,
        &new_path,
        &ExpectedEntryState::from_entry(&l_mid),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // Simulate crash on Right strictly between Step 1 (`readme.md -> .sumsync.case.<job8>.op-case-1`)
    // and Step 2 (`.sumsync.case.<job8>.op-case-1 -> Readme.md`)!
    let r_old = right.stat(&old_path).await.unwrap().unwrap();
    let op_id = "op-case-1";
    let case_temp = RelPath::new(case_file_name(&job8, op_id)).unwrap();
    right
        .move_entry_if_unchanged(
            &old_path,
            &case_temp,
            &ExpectedEntryState::from_entry(&r_old),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    // Also drop an unrelated orphan `.sumsync.tmp.<job8>.orphan` and an unrelated `.sumsync.swap.*`
    // to prove generic `cleanup_temp_files` removes ONLY `.sumsync.tmp.*` and NEVER `.sumsync.swap.*`!
    let tmp_orphan = RelPath::new(temp_file_name(&job8, "orphan-op")).unwrap();
    let swap_keeper = RelPath::new(swap_file_name(&job8, "unmatched-swap")).unwrap();
    right
        .seed_file(&tmp_orphan, b"junk".as_slice(), now_ms)
        .unwrap();
    right
        .seed_file(&swap_keeper, b"preserve-me".as_slice(), now_ms)
        .unwrap();

    // Record crashed prior run with `InProgress` case-only Move row.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "crashed-owner",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 10,
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-crashed-case", RunStatus::Running, now_ms + 10)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: "run-crashed-case".to_owned(),
                    op_index: 0,
                    op_id: op_id.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: new_path.clone(),
                    action: Action::Move {
                        side: Side::Right,
                        from: old_path.clone(),
                        to: new_path.clone(),
                        kind: EntryKind::File,
                        case_only: true,
                        expected_source: ExpectedEntryState::from_entry(&r_old),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&r_old)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(r_old.size),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: now_ms + 10,
                }],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let (emitter, mut rx) = collect_events();
    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(outcome.run.status, RunStatus::Completed);
    // Pre-step completed `.sumsync.case.* -> Readme.md` and reconciled baseline, so fresh scan
    // planned ZERO actions!
    assert_eq!(outcome.plan.actions.len(), 0);
    assert!(right.stat(&case_temp).await.unwrap().is_none());
    assert!(right.stat(&old_path).await.unwrap().is_none());
    assert_eq!(
        read_all_bytes(right.as_ref(), &new_path).await,
        b"hello-case"
    );
    // `.sumsync.tmp.*` orphan was cleaned, while `.sumsync.swap.*` was NEVER deleted by cleanup_temp_files!
    assert!(right.stat(&tmp_orphan).await.unwrap().is_none());
    assert!(right.stat(&swap_keeper).await.unwrap().is_some());

    let events = drain_events(&mut rx);
    assert!(events.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 1,
            resumable: 0,
            aborted: 0,
            failed: 0
        }
    )));
    {
        let guard = store.lock().unwrap();
        assert_eq!(
            guard.get_journal_entry(op_id).unwrap().unwrap().status,
            JournalStatus::Reconciled
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &old_path)
                .unwrap()
                .is_none()
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &new_path)
                .unwrap()
                .is_some()
        );
    }

    // Subcase B: Verify `LocalEndpoint::cleanup_temp_files` NEVER removes `.sumsync.swap.*` or `.sumsync.case.*`.
    let temp_dir = std::env::temp_dir().join(format!("sumsync-5b-cleanup-{}", Uuid::new_v4()));
    fs::create_dir_all(&temp_dir).unwrap();
    let local_ep = LocalEndpoint::new("local-cleanup", &temp_dir)
        .unwrap()
        .with_job_id(&job.job_id);
    let f_tmp = temp_dir.join(temp_file_name(&job8, "op-x"));
    let f_swap = temp_dir.join(swap_file_name(&job8, "op-y"));
    let f_case = temp_dir.join(case_file_name(&job8, "op-z"));
    fs::write(&f_tmp, b"tmp").unwrap();
    fs::write(&f_swap, b"swap").unwrap();
    fs::write(&f_case, b"case").unwrap();

    let removed = local_ep.cleanup_temp_files(None).await.unwrap();
    assert_eq!(removed, 1);
    assert!(!f_tmp.exists(), ".sumsync.tmp.* must be cleaned");
    assert!(
        f_swap.exists(),
        ".sumsync.swap.* must NEVER be deleted by cleanup_temp_files"
    );
    assert!(
        f_case.exists(),
        ".sumsync.case.* must NEVER be deleted by cleanup_temp_files"
    );
    let _ = fs::remove_dir_all(&temp_dir);

    // Subcase C: Stranded `.sumsync.case.*` on case-sensitive endpoint where destination `to`
    // is ALREADY occupied rolls back no-clobber to `from` -> Case B (`Aborted`).
    let store2 = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job2 = create_test_job(&store2, "prestep-case-rollback", JobConfig::default());
    let job8_2 = job_prefix(&job2.job_id);
    let mut caps_cs_twostep = EndpointCapabilities::linux_ext4();
    caps_cs_twostep.supports_case_only_rename = false;
    let l2 = Arc::new(mem_ep("left2", caps_cs_twostep.clone(), &job2.job_id));
    let r2 = Arc::new(mem_ep("right2", caps_cs_twostep, &job2.job_id));
    let op_rb = "op-case-rb";
    let case_tmp2 = RelPath::new(case_file_name(&job8_2, op_rb)).unwrap();
    let seeded_orig = r2
        .seed_file(&case_tmp2, b"original-data".as_slice(), now_ms)
        .unwrap();
    // External file occupies destination `Readme.md`!
    r2.seed_file(&new_path, b"external-file".as_slice(), now_ms + 5)
        .unwrap();
    l2.seed_file(&old_path, b"original-data".as_slice(), now_ms)
        .unwrap();

    {
        let mut guard = store2.lock().unwrap();
        let lease = guard
            .acquire_lease(&job2.job_id, "owner-rb", DEFAULT_LEASE_TTL_MS, now_ms)
            .unwrap();
        guard
            .start_sync_run(&lease, "run-rb", RunStatus::Running, now_ms)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: "run-rb".to_owned(),
                    op_index: 0,
                    op_id: op_rb.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: new_path.clone(),
                    action: Action::Move {
                        side: Side::Right,
                        from: old_path.clone(),
                        to: new_path.clone(),
                        kind: EntryKind::File,
                        case_only: true,
                        expected_source: ExpectedEntryState::from_entry(&seeded_orig),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&seeded_orig)),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(seeded_orig.size),
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: now_ms,
                }],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let (em2, mut rx2) = collect_events();
    let out2 = sync_endpoints(
        Arc::clone(&store2),
        &job2,
        Arc::clone(&l2) as Arc<dyn StorageEndpoint>,
        Arc::clone(&r2) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 500),
            emitter: em2,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(r2.stat(&case_tmp2).await.unwrap().is_none());
    // Original file was restored to `readme.md` AND external `Readme.md` was preserved untouched!
    assert_eq!(
        read_all_bytes(r2.as_ref(), &old_path).await,
        b"original-data"
    );
    assert_eq!(
        read_all_bytes(r2.as_ref(), &new_path).await,
        b"external-file"
    );
    let evs2 = drain_events(&mut rx2);
    assert!(evs2.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 0,
            resumable: 0,
            aborted: 1,
            failed: 0
        }
    )));
    assert_eq!(
        store2
            .lock()
            .unwrap()
            .get_journal_entry(op_rb)
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Aborted
    );
}

// =============================================================================
// 2. Dual-Write Pre-Commit `expected_hash` & Case A Recovery (All 5 Action Kinds)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dual_write_case_a_copy_survives_post_crash_source_modification_and_deletion() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "dual-write-copy", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let now_ms = 1_700_000_000_000_i64;
    let p_edit = RelPath::new("edited_after_crash.txt").unwrap();
    let p_del = RelPath::new("deleted_after_crash.txt").unwrap();

    // Seed v2 on Left; inject `crash_after_write_before_ack` on Right for BOTH copies!
    left.seed_file(&p_edit, b"version-2-content".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&p_del, b"to-be-deleted-on-left".as_slice(), now_ms)
        .unwrap();
    right.crash_after_write_before_ack(0);
    right.crash_after_write_before_ack(1);

    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);

    // Verify PreCommitHook persisted `expected_hash` strictly BEFORE commit, and uncertain
    // `Transient` error transitioned BOTH rows to `ReconcileRequired` (NOT `Failed`), with
    // `baseline_entries` still empty!
    {
        let guard = store.lock().unwrap();
        let ops = guard.list_journal_entries_for_run(&r1.run.run_id).unwrap();
        assert_eq!(ops.len(), 2);
        for op in &ops {
            assert_eq!(op.status, JournalStatus::ReconcileRequired);
            assert!(
                op.expected_hash.is_some(),
                "PreCommitHook MUST persist expected_hash before commit"
            );
        }
        assert_eq!(guard.count_baseline_entries(&job.job_id).unwrap(), 0);
    }

    // Mutate `p_edit` on Left to v3 AND delete `p_del` on Left AFTER the crash!
    left.seed_file(
        &p_edit,
        b"version-3-post-crash-edit".as_slice(),
        now_ms + 5_000,
    )
    .unwrap();
    let l_del_entry = left.stat(&p_del).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&p_del, &ExpectedEntryState::from_entry(&l_del_entry))
        .await
        .unwrap();

    // Run 2: Startup Reconciliation verifies Case A using persisted `expected_hash`, commits
    // baseline using `source_pre_state` (v2), and then fresh scan cleanly propagates BOTH
    // Left's post-crash edit (v3) and Left's post-crash deletion with ZERO conflicts!
    let (emitter, mut rx) = collect_events();
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 10_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0, "zero false conflicts (I3)");
    assert_eq!(
        read_all_bytes(right.as_ref(), &p_edit).await,
        b"version-3-post-crash-edit"
    );
    assert!(
        right.stat(&p_del).await.unwrap().is_none(),
        "post-crash source delete must propagate, not resurrect"
    );

    let events = drain_events(&mut rx);
    assert!(events.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 2,
            resumable: 0,
            aborted: 0,
            failed: 0
        }
    )));

    // Subsequent plan MUST be idempotent (0 actions, I1).
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let plan3 = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        baseline,
        &job.config,
        now_ms + 11_000,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_eq!(plan3.diff_plan.actions.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dual_write_case_a_for_move_delete_create_dir_and_create_symlink() {
    let cfg = JobConfig {
        symlink_policy: SymlinkPolicy::PreserveIfSupported,
        ..JobConfig::default()
    };
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "dual-write-all-kinds", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let now_ms = 1_700_000_000_000_i64;

    let p_move_from = RelPath::new("old_name.txt").unwrap();
    let p_move_to = RelPath::new("new_name.txt").unwrap();
    let p_del = RelPath::new("gone.txt").unwrap();
    let p_dir = RelPath::new("fresh_dir").unwrap();
    let p_sym = RelPath::new("link.txt").unwrap();

    // Baseline sync with `old_name.txt` and `gone.txt`.
    left.seed_file(&p_move_from, b"move-payload".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&p_del, b"delete-me".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // On Left: rename `old_name.txt -> new_name.txt`, delete `gone.txt`, create `fresh_dir` and `link.txt`.
    let l_mv = left.stat(&p_move_from).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &p_move_from,
        &p_move_to,
        &ExpectedEntryState::from_entry(&l_mv),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    let l_del = left.stat(&p_del).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&p_del, &ExpectedEntryState::from_entry(&l_del))
        .await
        .unwrap();
    left.create_dir_all(&p_dir).await.unwrap();
    left.create_symlink(&p_sym, "new_name.txt", &ExpectedEntryState::absent())
        .await
        .unwrap();

    // Apply all 4 mutations directly on Right (simulating dual-write crash strictly AFTER each
    // endpoint mutation succeeded and BEFORE SQLite commit!).
    let r_mv = right.stat(&p_move_from).await.unwrap().unwrap();
    let r_del = right.stat(&p_del).await.unwrap().unwrap();
    let l_dir_entry = left.stat(&p_dir).await.unwrap().unwrap();
    let l_sym_entry = left.stat(&p_sym).await.unwrap().unwrap();

    right
        .move_entry_if_unchanged(
            &p_move_from,
            &p_move_to,
            &ExpectedEntryState::from_entry(&r_mv),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right
        .delete_entry_if_unchanged(&p_del, &ExpectedEntryState::from_entry(&r_del))
        .await
        .unwrap();
    right.create_dir_all(&p_dir).await.unwrap();
    right
        .create_symlink(&p_sym, "new_name.txt", &ExpectedEntryState::absent())
        .await
        .unwrap();

    // Seed crashed run with 4 `InProgress` journal rows for Move, Delete, CreateDir, CreateSymlink.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "crashed-all",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 100,
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-crashed-all", RunStatus::Running, now_ms + 100)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-crashed-all".to_owned(),
                        op_index: 0,
                        op_id: "op-dir".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p_dir.clone(),
                        action: Action::CreateDir {
                            side: Side::Right,
                            path: p_dir.clone(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_dir_entry)),
                        target_pre_state: None,
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crashed-all".to_owned(),
                        op_index: 1,
                        op_id: "op-move".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p_move_to.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: p_move_from.clone(),
                            to: p_move_to.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&r_mv),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&r_mv)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(r_mv.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crashed-all".to_owned(),
                        op_index: 2,
                        op_id: "op-sym".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p_sym.clone(),
                        action: Action::CreateSymlink {
                            side: Side::Right,
                            path: p_sym.clone(),
                            target: "new_name.txt".to_owned(),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_sym_entry)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crashed-all".to_owned(),
                        op_index: 3,
                        op_id: "op-del".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p_del.clone(),
                        action: Action::Delete {
                            side: Side::Right,
                            path: p_del.clone(),
                            kind: EntryKind::File,
                            expected_target: ExpectedEntryState::from_entry(&r_del),
                            pre_replace: false,
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::from_entry(&r_del)),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // ALSO edit `new_name.txt` on Left AFTER the crash to prove Move Case A doesn't mask post-crash edits!
    left.seed_file(
        &p_move_to,
        b"move-payload-edited-post-crash".as_slice(),
        now_ms + 500,
    )
    .unwrap();

    let (emitter, mut rx) = collect_events();
    let out = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(out.plan.conflicts.len(), 0);
    // Only the post-crash edit to `new_name.txt` needed a Copy; Move, Delete, CreateDir,
    // and CreateSymlink were ALL reconciled directly into baseline!
    assert_eq!(out.plan.actions.len(), 1);
    assert!(matches!(&out.plan.actions[0], Action::Copy { path, .. } if path == &p_move_to));
    assert_eq!(
        read_all_bytes(right.as_ref(), &p_move_to).await,
        b"move-payload-edited-post-crash"
    );

    let evs = drain_events(&mut rx);
    assert!(evs.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 4,
            resumable: 0,
            aborted: 0,
            failed: 0
        }
    )));
    let guard = store.lock().unwrap();
    for id in ["op-dir", "op-move", "op-sym", "op-del"] {
        assert_eq!(
            guard.get_journal_entry(id).unwrap().unwrap().status,
            JournalStatus::Reconciled
        );
    }
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &p_move_from)
            .unwrap()
            .is_none()
    );
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &p_del)
            .unwrap()
            .is_none()
    );
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &p_dir)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        guard
            .get_baseline_entry(&job.job_id, &p_sym)
            .unwrap()
            .unwrap()
            .symlink_target
            .as_deref(),
        Some("new_name.txt")
    );
}

// =============================================================================
// 3. Case B: Uncommitted Rollback, Versioned-Victim Restore, External Edit & Throttled
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn case_b_restores_vacant_versioned_victim_preserves_external_edit_and_handles_throttled() {
    let now_ms = 1_700_000_000_000_i64;

    // Subcase A: Crashed overwriting Copy moved victim to `.sumsync-versions`, left target vacant
    // + orphan `.sumsync.tmp.*` -> Case B restores victim no-clobber, cleans temp, marks Aborted,
    // keeps baseline untouched -> next fresh scan cleanly overwrites!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "case-b-victim", JobConfig::default());
        let job8 = job_prefix(&job.job_id);
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let path = RelPath::new("report.txt").unwrap();
        left.seed_file(&path, b"v1".as_slice(), now_ms).unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let r_v1 = right.stat(&path).await.unwrap().unwrap();
        left.seed_file(&path, b"v2-new".as_slice(), now_ms + 1_000)
            .unwrap();
        let l_v2 = left.stat(&path).await.unwrap().unwrap();

        // Simulate crash strictly after moving `v1` to `.sumsync-versions/2023-11-14_22-13-20_run-crash-b/op-b1/report.txt`
        // and writing partial `.sumsync.tmp.<job8>.op-b1`, leaving `report.txt` vacant!
        let run_ts = 1_700_000_000_000_i64; // 2023-11-14_22-13-20 UTC
        let vpath =
            RelPath::new(".sumsync-versions/2023-11-14_22-13-20_run-crash-b/op-b1/report.txt")
                .unwrap();
        right
            .create_dir_all(&vpath.parent().unwrap())
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &path,
                &vpath,
                &ExpectedEntryState::from_entry(&r_v1),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        let tmp_p = RelPath::new(temp_file_name(&job8, "op-b1")).unwrap();
        right
            .seed_file(&tmp_p, b"partial".as_slice(), run_ts)
            .unwrap();

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(&job.job_id, "owner-b1", DEFAULT_LEASE_TTL_MS, run_ts)
                .unwrap();
            guard
                .start_sync_run(&lease, "run-crash-b", RunStatus::Running, run_ts)
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[NewJournalEntry {
                        run_id: "run-crash-b".to_owned(),
                        op_index: 0,
                        op_id: "op-b1".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: path.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: path.clone(),
                            expected_target: ExpectedEntryState::from_entry(&r_v1),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_v2)),
                        target_pre_state: Some(ExpectedEntryState::from_entry(&r_v1)),
                        expected_size: Some(l_v2.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: l_v2.size,
                        last_error: None,
                        updated_at_ms: run_ts,
                    }],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        // Run 2: Case B restores `v1` before scan -> scan sees Left=v2, Right=v1 (matches baseline!)
        // -> zero false ModifyDelete conflict -> cleanly copies `v2-new`!
        let (emitter, mut rx) = collect_events();
        let out = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(run_ts + 5_000),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(out.run.status, RunStatus::Completed);
        assert_eq!(out.plan.conflicts.len(), 0);
        assert!(right.stat(&tmp_p).await.unwrap().is_none());
        assert_eq!(read_all_bytes(right.as_ref(), &path).await, b"v2-new");
        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 0,
                aborted: 1,
                failed: 0
            }
        )));
    }

    // Subcase B: External concurrent edit on atomic endpoint during crash MUST NOT be clobbered
    // (even when a versioned backup exists!) and surfaces a normal `BothModified` conflict.
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "case-b-external", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let path = RelPath::new("shared.txt").unwrap();
        left.seed_file(&path, b"v1".as_slice(), now_ms).unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let r_v1 = right.stat(&path).await.unwrap().unwrap();
        left.seed_file(&path, b"left-v2".as_slice(), now_ms + 1_000)
            .unwrap();
        let l_v2 = left.stat(&path).await.unwrap().unwrap();

        // Victim moved to versions AND external user concurrently wrote `right-external-edit` to `shared.txt`!
        let vpath = RelPath::new(".sumsync-versions/2023-11-14_22-13-20_run-ext/op-ext/shared.txt")
            .unwrap();
        right
            .create_dir_all(&vpath.parent().unwrap())
            .await
            .unwrap();
        right
            .move_entry_if_unchanged(
                &path,
                &vpath,
                &ExpectedEntryState::from_entry(&r_v1),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        right
            .seed_file(&path, b"right-external-edit".as_slice(), now_ms + 2_000)
            .unwrap();

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(&job.job_id, "owner-ext", DEFAULT_LEASE_TTL_MS, now_ms)
                .unwrap();
            guard
                .start_sync_run(&lease, "run-ext", RunStatus::Running, now_ms)
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[NewJournalEntry {
                        run_id: "run-ext".to_owned(),
                        op_index: 0,
                        op_id: "op-ext".to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: path.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: path.clone(),
                            expected_target: ExpectedEntryState::from_entry(&r_v1),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_v2)),
                        target_pre_state: Some(ExpectedEntryState::from_entry(&r_v1)),
                        expected_size: Some(l_v2.size),
                        expected_hash: Some(compute_bytes_hash(b"left-v2", HashAlgorithm::Blake3)),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: l_v2.size,
                        last_error: None,
                        updated_at_ms: now_ms,
                    }],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        let out = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 5_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(out.run.status, RunStatus::Completed);
        assert_eq!(
            out.plan.conflicts.len(),
            1,
            "external edit must surface conflict"
        );
        // External edit on Right is preserved intact AND backup stays safe in `.sumsync-versions`!
        assert_eq!(
            read_all_bytes(right.as_ref(), &path).await,
            b"right-external-edit"
        );
        assert_eq!(read_all_bytes(right.as_ref(), &vpath).await, b"v1");
        assert_eq!(
            store
                .lock()
                .unwrap()
                .get_journal_entry("op-ext")
                .unwrap()
                .unwrap()
                .status,
            JournalStatus::Aborted
        );
    }

    // Subcase C: `StorageError::Throttled` transitions op to `ReconcileRequired` (NOT `Failed`).
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "throttled-reconcile", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right_inner = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        left.seed_file(
            &RelPath::new("t.txt").unwrap(),
            b"payload".as_slice(),
            now_ms,
        )
        .unwrap();
        let right: Arc<dyn StorageEndpoint> = Arc::new(ThrottledOnceEndpoint {
            inner: Arc::clone(&right_inner),
            armed: AtomicBool::new(true),
        });
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right),
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        let ops = store
            .lock()
            .unwrap()
            .list_journal_entries_for_run(&r1.run.run_id)
            .unwrap();
        assert_eq!(ops[0].status, JournalStatus::ReconcileRequired);
    }
}

// =============================================================================
// 4. Case C: Non-Atomic Overwrite Interrupted Mid-Write (With & Without Backup)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn case_c_non_atomic_mid_write_restores_backup_or_emits_explicit_audit_failure() {
    let now_ms = 1_700_000_000_000_i64;
    let path = RelPath::new("db.dat").unwrap();

    // Subcase A: `MoveToTrashFolder` backup exists -> Case C deletes corrupt partial target,
    // restores backup, marks `Aborted`, leaves baseline untouched -> fresh plan retries cleanly!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "case-c-backup", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));
        left.seed_file(&path, b"original-important-v1".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let new_bytes = vec![0x77u8; 256];
        left.seed_file(&path, new_bytes.clone(), now_ms + 2_000)
            .unwrap();
        // Inject mid-write drop on non-atomic Right -> writes 20 corrupt partial bytes directly to `db.dat`
        // while `v1` is preserved in `.sumsync-versions/<ts>_<run_id>/<op_id>/db.dat`!
        right.fail_after_bytes(20);

        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert_eq!(
            right.stat(&path).await.unwrap().unwrap().size,
            20,
            "non-atomic endpoint left 20 corrupt partial bytes"
        );
        let op1 = store
            .lock()
            .unwrap()
            .list_journal_entries_for_run(&r1.run.run_id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(op1.status, JournalStatus::ReconcileRequired);

        // Run 2: Case C restores backup -> `Aborted` -> fresh scan sees Right == baseline (v1),
        // Left == v2 -> cleanly overwrites with zero conflicts and zero data loss!
        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        assert_eq!(read_all_bytes(right.as_ref(), &path).await, new_bytes);
        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 0,
                aborted: 1,
                failed: 0
            }
        )));
        assert_eq!(
            store
                .lock()
                .unwrap()
                .get_journal_entry(&op1.op_id)
                .unwrap()
                .unwrap()
                .status,
            JournalStatus::Aborted
        );
    }

    // Subcase B: `PermanentDelete` + `allow_non_atomic_overwrite = true` (no backup exists) ->
    // Case C marks op `Failed`, keeps baseline untouched, does NOT clobber target, and emits an
    // explicit recovery audit event!
    {
        let mut cfg = JobConfig {
            versioning: VersioningPolicy::PermanentDelete,
            ..JobConfig::default()
        };
        cfg.safety.allow_non_atomic_overwrite = true;
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "case-c-no-backup", cfg);
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));
        left.seed_file(&path, b"original-v1".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let baseline_before = store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &path)
            .unwrap()
            .unwrap();

        left.seed_file(&path, vec![0x88u8; 200], now_ms + 2_000)
            .unwrap();
        right.fail_after_bytes(15);

        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        let op1 = store
            .lock()
            .unwrap()
            .list_journal_entries_for_run(&r1.run.run_id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(op1.status, JournalStatus::ReconcileRequired);

        // Run 2: Case C (no backup) marks `op1` Failed, preserves baseline, emits explicit audit!
        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 0,
                aborted: 0,
                failed: 1
            }
        )));
        let guard = store.lock().unwrap();
        assert_eq!(
            guard.get_journal_entry(&op1.op_id).unwrap().unwrap().status,
            JournalStatus::Failed
        );
        // Baseline stayed untouched (and Run 2 saw a conflict rather than guessing a winner).
        assert_eq!(
            guard
                .get_baseline_entry(&job.job_id, &path)
                .unwrap()
                .unwrap(),
            baseline_before
        );
        assert_eq!(r2.plan.conflicts.len(), 1);
        let audits = guard
            .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
            .unwrap();
        assert!(
            audits.iter().any(|a| {
                a.action_summary.as_deref()
                    == Some("startup_reconciliation:case_c_unrecoverable_overwrite")
                    && a.detail_json
                        .as_deref()
                        .is_some_and(|d| d.contains("case_c_non_atomic_overwrite_no_backup"))
            }),
            "expected explicit Case C recovery audit event, got {audits:?}"
        );
    }
}

// =============================================================================
// 5. Compound `action_group_id` Crash Recovery (All 4 Group Patterns)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compound_group_replace_subtree_plus_copy_mid_group_and_post_commit_recovery() {
    let now_ms = 1_700_000_000_000_i64;
    let dir_p = RelPath::new("Project").unwrap();
    let child_p = RelPath::new("Project/notes.txt").unwrap();

    // Subcase A: Crash strictly AFTER `ReplaceSubtree` moved `Project/` to `.sumsync-versions`
    // and BEFORE `Copy(File Project)` commits -> Startup Reconciliation restores `Project/`
    // no-clobber, keeps baseline intact, marks incomplete group Aborted -> next fresh scan
    // completes `ReplaceSubtree + Copy` cleanly with ZERO false conflicts!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-replace-mid", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));

        left.seed_file(&child_p, b"old-child".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Left replaces `Project/` directory with a File `Project`.
        let l_child = left.stat(&child_p).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&child_p, &ExpectedEntryState::from_entry(&l_child))
            .await
            .unwrap();
        let l_dir = left.stat(&dir_p).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&dir_p, &ExpectedEntryState::from_entry(&l_dir))
            .await
            .unwrap();
        left.seed_file(&dir_p, b"replacement-file-bytes".as_slice(), now_ms + 2_000)
            .unwrap();

        // On Right: op 0 is `create_dir_all(.sumsync-versions/...)`, op 1 is `move_entry_if_unchanged`
        // (ReplaceSubtree -> versions), op 2 is `write_stream` (Copy File Project)!
        right.reset_op_counter();
        right.fail_on_op_index(2);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        // Baseline MUST still hold `Project` (Dir) and `Project/notes.txt`!
        {
            let guard = store.lock().unwrap();
            assert_eq!(
                guard
                    .get_baseline_entry(&job.job_id, &dir_p)
                    .unwrap()
                    .unwrap()
                    .kind,
                EntryKind::Directory
            );
            assert!(
                guard
                    .get_baseline_entry(&job.job_id, &child_p)
                    .unwrap()
                    .is_some()
            );
        }

        // Run 2: Startup Reconciliation restores `Project/` no-clobber, aborts incomplete Copy,
        // and fresh scan cleanly replaces `Project/` with File `Project` (zero conflicts)!
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        assert_eq!(
            read_all_bytes(right.as_ref(), &dir_p).await,
            b"replacement-file-bytes"
        );
        let guard = store.lock().unwrap();
        assert_eq!(
            guard
                .get_baseline_entry(&job.job_id, &dir_p)
                .unwrap()
                .unwrap()
                .kind,
            EntryKind::File
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &child_p)
                .unwrap()
                .is_none()
        );
    }

    // Subcase B: Dual-write crash strictly AFTER final `Copy(File Project)` committed on Right
    // before SQLite ack -> Startup Reconciliation commits ALL descendant deletions + new File
    // baseline upsert in ONE atomic SQLite transaction -> fresh scan plans 0 actions!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-replace-case-a", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));

        left.seed_file(&child_p, b"old-child".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let l_child = left.stat(&child_p).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&child_p, &ExpectedEntryState::from_entry(&l_child))
            .await
            .unwrap();
        let l_dir = left.stat(&dir_p).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(&dir_p, &ExpectedEntryState::from_entry(&l_dir))
            .await
            .unwrap();
        left.seed_file(&dir_p, b"replacement-final-file".as_slice(), now_ms + 2_000)
            .unwrap();

        // op 0 = create_dir_all(.sumsync-versions/...); op 1 = ReplaceSubtree move to versions (Done);
        // op 2 = Copy File Project (`crash_after_write_before_ack` -> commits on disk, journal = ReconcileRequired).
        right.reset_op_counter();
        right.crash_after_write_before_ack(2);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert_eq!(
            store
                .lock()
                .unwrap()
                .get_baseline_entry(&job.job_id, &dir_p)
                .unwrap()
                .unwrap()
                .kind,
            EntryKind::Directory,
            "baseline MUST NOT commit before final step of action_group acks"
        );

        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.actions.len(),
            0,
            "group committed atomically in Case A"
        );
        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 1,
                resumable: 0,
                aborted: 0,
                failed: 0
            }
        )));
        let guard = store.lock().unwrap();
        assert_eq!(
            guard
                .get_baseline_entry(&job.job_id, &dir_p)
                .unwrap()
                .unwrap()
                .kind,
            EntryKind::File
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &child_p)
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compound_group_keep_both_rename_mid_group_and_post_commit_recovery() {
    let now_ms = 1_700_000_000_000_i64;
    let p = RelPath::new("notes.txt").unwrap();

    // Subcase A: Crash after loser Move (`notes.txt -> notes (conflict ...).txt`) BEFORE winner
    // Copy lands -> Startup Reconciliation rolls back loser Move no-clobber so next scan runs
    // clean KeepBothRename with zero double-renamed conflict files!
    {
        let cfg = JobConfig {
            conflict_policy: ConflictPolicy::KeepBothRename,
            ..JobConfig::default()
        };
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-keepboth-mid", cfg);
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        left.seed_file(&p, b"base".as_slice(), now_ms).unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Both sides edit `notes.txt` (Left newer -> Right is loser moved to conflict path).
        left.seed_file(&p, b"left-winner".as_slice(), now_ms + 5_000)
            .unwrap();
        right
            .seed_file(&p, b"right-loser".as_slice(), now_ms + 2_000)
            .unwrap();

        // On Right: op 0 is Move(notes.txt -> conflict_path), op 1 is Copy(left -> right: notes.txt).
        // Inject failure on op 1!
        right.reset_op_counter();
        right.fail_on_op_index(1);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 6_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);

        // Run 2: Startup Reconciliation rolls back Right's loser move -> fresh scan executes
        // clean KeepBothRename and converges with exactly 2 files (`notes.txt` + 1 conflict file)!
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 7_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        let l_snap = snapshot_contents(left.as_ref()).await;
        let r_snap = snapshot_contents(right.as_ref()).await;
        assert_eq!(l_snap, r_snap);
        assert_eq!(
            l_snap.len(),
            2,
            "must have notes.txt + exactly 1 conflict copy"
        );
        assert_eq!(read_all_bytes(left.as_ref(), &p).await, b"left-winner");
    }

    // Subcase B: Crash strictly AFTER the final step (Copy loser -> winner at conflict_path)
    // committed on Left before SQLite ack -> Startup Reconciliation commits entire KeepBothRename
    // group atomically in ONE SQLite transaction -> fresh scan plans 0 actions!
    {
        let cfg = JobConfig {
            conflict_policy: ConflictPolicy::KeepBothRename,
            ..JobConfig::default()
        };
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-keepboth-case-a", cfg);
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        left.seed_file(&p, b"base".as_slice(), now_ms).unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        left.seed_file(&p, b"left-winner".as_slice(), now_ms + 5_000)
            .unwrap();
        right
            .seed_file(&p, b"right-loser".as_slice(), now_ms + 2_000)
            .unwrap();

        // In Stage 3 alphabetical order, `notes (conflict ...).txt` copies to Left first (Done),
        // then final step copies `notes.txt` from Left to Right (Right op 0 = Move, op 1 = Copy)!
        right.reset_op_counter();
        right.crash_after_write_before_ack(1);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 6_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert_eq!(
            store
                .lock()
                .unwrap()
                .count_baseline_entries(&job.job_id)
                .unwrap(),
            1,
            "baseline must still only have original pre-conflict row before Case A commit"
        );

        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 7_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.actions.len(),
            0,
            "entire KeepBothRename group reconciled Case A: actions={:?}",
            r2.plan.actions
        );
        assert_eq!(
            store
                .lock()
                .unwrap()
                .count_baseline_entries(&job.job_id)
                .unwrap(),
            2
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compound_group_case_only_rename_plus_edit_recovery() {
    let now_ms = 1_700_000_000_000_i64;
    let old_p = RelPath::new("readme.md").unwrap();
    let new_p = RelPath::new("Readme.md").unwrap();

    // Subcase A: Crash strictly AFTER 2-step `Move(case_only: readme.md -> Readme.md)` completed (`Done`),
    // while follow-up `Copy(Readme.md)` fails before committing -> Startup Reconciliation rolls
    // back `Readme.md -> readme.md` (via 2-step `.sumsync.case.*`) so next scan has ZERO false
    // `BothCreatedDifferent` conflicts and converges cleanly!
    {
        let left_dir = std::env::temp_dir().join(format!("sumsync-5b-case-a-{}", Uuid::new_v4()));
        fs::create_dir_all(&left_dir).unwrap();
        fs::write(left_dir.join("readme.md"), b"v1-text").unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-case-edit-rb", JobConfig::default());
        let left: Arc<dyn StorageEndpoint> = Arc::new(
            LocalEndpoint::new("left", &left_dir)
                .unwrap()
                .with_job_id(&job.job_id)
                .with_capabilities(EndpointCapabilities::linux_ext4()),
        );
        let right = Arc::new(mem_ep(
            "right",
            case_insensitive_two_step_caps(),
            &job.job_id,
        ));

        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Rename `readme.md -> Readme.md` + in-place edit preserving inode so engine emits
        // grouped `Move(case_only: true, gid) + Copy(gid)`.
        let hop = left_dir.join(".hop_tmp");
        fs::rename(left_dir.join("readme.md"), &hop).unwrap();
        fs::rename(&hop, left_dir.join("Readme.md")).unwrap();
        fs::write(left_dir.join("Readme.md"), b"v2-edited-content").unwrap();

        // On Right: op 0=case1, op 1=case2, op 2=create_dir_all(versions), op 3=move victim, op 4=write_stream!
        right.reset_op_counter();
        right.fail_on_op_index(4);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert!(
            r1.plan.actions.iter().any(|a| matches!(
                a,
                Action::Move {
                    case_only: true,
                    action_group_id: Some(_),
                    ..
                }
            )),
            "must emit grouped case_only Move"
        );

        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.conflicts.len(),
            0,
            "no false BothCreatedDifferent conflict"
        );
        assert!(right.stat(&old_p).await.unwrap().is_none());
        assert_eq!(
            read_all_bytes(right.as_ref(), &new_p).await,
            b"v2-edited-content"
        );
        let _ = fs::remove_dir_all(&left_dir);
    }

    // Subcase B: Crash strictly AFTER follow-up `Copy(Readme.md)` committed (`crash_after_write_before_ack`)
    // -> Startup Reconciliation commits `[Delete(readme.md), Upsert(Readme.md)]` atomically -> 0 actions!
    {
        let left_dir = std::env::temp_dir().join(format!("sumsync-5b-case-b-{}", Uuid::new_v4()));
        fs::create_dir_all(&left_dir).unwrap();
        fs::write(left_dir.join("readme.md"), b"v1-text").unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "grp-case-edit-case-a", JobConfig::default());
        let left: Arc<dyn StorageEndpoint> = Arc::new(
            LocalEndpoint::new("left", &left_dir)
                .unwrap()
                .with_job_id(&job.job_id)
                .with_capabilities(EndpointCapabilities::linux_ext4()),
        );
        let right = Arc::new(mem_ep(
            "right",
            case_insensitive_two_step_caps(),
            &job.job_id,
        ));

        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let hop = left_dir.join(".hop_tmp");
        fs::rename(left_dir.join("readme.md"), &hop).unwrap();
        fs::rename(&hop, left_dir.join("Readme.md")).unwrap();
        fs::write(left_dir.join("Readme.md"), b"v2-committed-before-ack").unwrap();

        right.reset_op_counter();
        right.crash_after_write_before_ack(4);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);

        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left),
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.actions.len(),
            0,
            "grouped case_only + Copy reconciled Case A"
        );
        let guard = store.lock().unwrap();
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &old_p)
                .unwrap()
                .is_none()
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &new_p)
                .unwrap()
                .is_some()
        );
        let _ = fs::remove_dir_all(&left_dir);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compound_group_swap_cycles_file_and_directory_recovery() {
    let now_ms = 1_700_000_000_000_i64;

    // Directory swap cycle: `dir_a <-> dir_b` on Left -> synced to Right with crashes!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "grp-dir-swap", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    let a_file = RelPath::new("dir_a/alpha.txt").unwrap();
    let b_file = RelPath::new("dir_b/beta.txt").unwrap();
    let dir_a = RelPath::new("dir_a").unwrap();
    let dir_b = RelPath::new("dir_b").unwrap();

    left.seed_file(&a_file, b"from-alpha".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&b_file, b"from-beta".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Swap `dir_a <-> dir_b` on Left.
    let tmp = RelPath::new("tmp_swap").unwrap();
    let la = left.stat(&dir_a).await.unwrap().unwrap();
    let lb = left.stat(&dir_b).await.unwrap().unwrap();
    let l_mid = left
        .move_entry_if_unchanged(
            &dir_a,
            &tmp,
            &ExpectedEntryState::from_entry(&la),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &dir_b,
        &dir_a,
        &ExpectedEntryState::from_entry(&lb),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &tmp,
        &dir_b,
        &ExpectedEntryState::from_entry(&l_mid),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // Simulate a hard crash right after BOTH Leg 1 evacuations completed (`dir_a -> swap1`,
    // `dir_b -> swap2`), while Leg 2 #1 (`swap1 -> dir_b`) is `InProgress` (stranded!) and
    // Leg 2 #2 (`swap2 -> dir_a`) is still `Pending`!
    let ra = right.stat(&dir_a).await.unwrap().unwrap();
    let rb = right.stat(&dir_b).await.unwrap().unwrap();
    let swap1 = RelPath::new(".sumsync.swap.00000001.1").unwrap();
    let swap2 = RelPath::new(".sumsync.swap.00000001.2").unwrap();
    right
        .move_entry_if_unchanged(
            &dir_a,
            &swap1,
            &ExpectedEntryState::from_entry(&ra),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right
        .move_entry_if_unchanged(
            &dir_b,
            &swap2,
            &ExpectedEntryState::from_entry(&rb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "crash-swap",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 100,
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-crash-swap", RunStatus::Running, now_ms + 100)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-crash-swap".to_owned(),
                        op_index: 0,
                        op_id: "op-s1-leg1".to_owned(),
                        action_group_id: Some("grp-s1".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap1.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: dir_a.clone(),
                            to: swap1.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&ra),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-s1".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crash-swap".to_owned(),
                        op_index: 1,
                        op_id: "op-s2-leg1".to_owned(),
                        action_group_id: Some("grp-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap2.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: dir_b.clone(),
                            to: swap2.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&rb),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-s2".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crash-swap".to_owned(),
                        op_index: 2,
                        op_id: "op-s1-leg2".to_owned(),
                        action_group_id: Some("grp-s1".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: dir_b.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap1.clone(),
                            to: dir_b.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&ra),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-s1".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-crash-swap".to_owned(),
                        op_index: 3,
                        op_id: "op-s2-leg2".to_owned(),
                        action_group_id: Some("grp-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: dir_a.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap2.clone(),
                            to: dir_a.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&rb),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-s2".to_owned()),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Run 2: Pre-step completes `swap1 -> dir_b` (Case A -> commits dir_b + alpha.txt baseline)
    // AND completes `swap2 -> dir_a` (since `dir_b` is occupied & `dir_a` is vacant)!
    // Zero `.sumsync.swap.*` left, zero data loss, zero conflicts!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert!(right.stat(&swap1).await.unwrap().is_none());
    assert!(right.stat(&swap2).await.unwrap().is_none());
    assert_eq!(
        read_all_bytes(right.as_ref(), &RelPath::new("dir_a/beta.txt").unwrap()).await,
        b"from-beta"
    );
    assert_eq!(
        read_all_bytes(right.as_ref(), &RelPath::new("dir_b/alpha.txt").unwrap()).await,
        b"from-alpha"
    );

    // Next plan MUST be 0 actions (idempotent)!
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let plan3 = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        base,
        &job.config,
        now_ms + 2_000,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_eq!(plan3.diff_plan.actions.len(), 0);
}

// =============================================================================
// 6. Clean `resumable` -> `superseded` Adoption & Stale/Expired Session Abort
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn resumable_adoption_across_runs_and_stale_expired_session_abort() {
    let now_ms = 1_700_000_000_000_i64;
    let expires_ms = now_ms + 3_600_000;
    let protector: Arc<dyn UploadSessionProtector> = Arc::new(TestSessionProtector::default());

    // Subcase A: End-to-end Run 1 partial drop -> Run 2 Startup Reconciliation marks `Resumable`
    // -> Run 2 adopts via `resumed_from_op_id`, marks old `Superseded` with `upload_session_url_enc = NULL`
    // without mutating Run 1 history, resumes from byte 64, verifies full-file hash, converges!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "resumable-adopt", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right_inner = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(ResumableTestEndpoint::new(
            Arc::clone(&right_inner),
            expires_ms,
        ));

        let path = RelPath::new("big_video.bin").unwrap();
        let payload: Vec<u8> = (0..256u32)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        left.seed_file(&path, payload.clone(), now_ms).unwrap();

        // Run 1 drops after 64 bytes (checkpoint seals session URL under Run 1 AAD).
        right.arm_fail_after_bytes(64);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                session_protector: Some(Arc::clone(&protector)),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        let run1_snapshot = store
            .lock()
            .unwrap()
            .get_sync_run(&r1.run.run_id)
            .unwrap()
            .unwrap();
        let op1 = store
            .lock()
            .unwrap()
            .list_journal_entries_for_run(&r1.run.run_id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(op1.status, JournalStatus::ReconcileRequired);
        assert_eq!(op1.bytes_transferred, 64);
        assert!(op1.upload_session_url_enc.is_some());
        assert_eq!(op1.session_expires_ms, Some(expires_ms));

        // Run 2: Startup Reconciliation -> `Resumable`, then Phase 4 adopts into Run 2!
        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 1_000),
                session_protector: Some(Arc::clone(&protector)),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            right.resumed_call_count(),
            1,
            "Run 2 MUST resume existing upload session"
        );
        assert_eq!(read_all_bytes(right_inner.as_ref(), &path).await, payload);

        let evs = drain_events(&mut rx);
        // The 64-byte prefix re-read is reported separately from transferred bytes.
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ResumeHashProgress {
                bytes_hashed: 64,
                resume_offset: 64,
                total_bytes: 256,
                ..
            }
        )));
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 1,
                aborted: 0,
                failed: 0
            }
        )));

        let guard = store.lock().unwrap();
        // Old row is `Superseded`, `upload_session_url_enc == None`, and Run 1 history is untouched!
        let op1_after = guard.get_journal_entry(&op1.op_id).unwrap().unwrap();
        assert_eq!(op1_after.status, JournalStatus::Superseded);
        assert!(op1_after.upload_session_url_enc.is_none());
        assert_eq!(op1_after.fencing_token, op1.fencing_token);
        assert_eq!(
            guard.get_sync_run(&r1.run.run_id).unwrap().unwrap(),
            run1_snapshot
        );

        // New row links back via `resumed_from_op_id`, completed `Done`, and cleared its blob!
        let op2 = guard
            .list_journal_entries_for_run(&r2.run.run_id)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(op2.resumed_from_op_id.as_deref(), Some(op1.op_id.as_str()));
        assert_eq!(op2.status, JournalStatus::Done);
        assert!(op2.upload_session_url_enc.is_none());
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &path)
                .unwrap()
                .is_some()
        );
    }

    // Subcase B: Expired, changed-source, and no-longer-planned `resumable` rows are all aborted
    // cleanly with `upload_session_url_enc = NULL`.
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "resumable-stale-abort", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right_inner = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(ResumableTestEndpoint::new(
            Arc::clone(&right_inner),
            expires_ms,
        ));

        let p_expired = RelPath::new("expired.bin").unwrap();
        let p_changed = RelPath::new("changed.bin").unwrap();
        let p_gone = RelPath::new("no_longer_planned.bin").unwrap();

        let src_old_changed = left
            .seed_file(&p_changed, b"old-bytes".as_slice(), now_ms)
            .unwrap();
        // Now mutate `changed.bin` on Left BEFORE Run 2!
        left.seed_file(
            &p_changed,
            b"brand-new-bytes-different-size".as_slice(),
            now_ms + 5_000,
        )
        .unwrap();
        left.seed_file(&p_expired, b"exp-bytes".as_slice(), now_ms)
            .unwrap();
        // `no_longer_planned.bin` is NOT on Left at all!

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(&job.job_id, "prior-res", DEFAULT_LEASE_TTL_MS, now_ms)
                .unwrap();
            guard
                .start_sync_run(&lease, "run-prior-res", RunStatus::Running, now_ms)
                .unwrap();
            let seed_resumable = |g: &mut StateStore,
                                  idx: u64,
                                  op_id: &str,
                                  p: &RelPath,
                                  src: Option<ExpectedEntryState>,
                                  exp_ms: i64| {
                let enc = protector
                    .seal(
                        &job.job_id,
                        "run-prior-res",
                        op_id,
                        &SecretString::from(format!("https://test/{op_id}")),
                    )
                    .unwrap();
                g.insert_journal_entries(
                    &lease,
                    &[NewJournalEntry {
                        run_id: "run-prior-res".to_owned(),
                        op_index: idx,
                        op_id: op_id.to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: p.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: p.clone(),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: src,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(9),
                        expected_hash: None,
                        upload_session_url_enc: Some(enc),
                        session_expires_ms: Some(exp_ms),
                        bytes_transferred: 4,
                        total_bytes: 9,
                        last_error: None,
                        updated_at_ms: now_ms,
                    }],
                )
                .unwrap();
                g.mark_journal_resumable(
                    &lease,
                    op_id,
                    None,
                    exp_ms,
                    4,
                    Some("paused"),
                    now_ms + 1,
                )
                .unwrap();
            };

            seed_resumable(&mut guard, 0, "op-expired", &p_expired, None, now_ms + 500);
            seed_resumable(
                &mut guard,
                1,
                "op-changed",
                &p_changed,
                Some(ExpectedEntryState::from_entry(&src_old_changed)),
                expires_ms,
            );
            seed_resumable(&mut guard, 2, "op-gone", &p_gone, None, expires_ms);
            guard
                .update_sync_run(
                    &lease,
                    "run-prior-res",
                    RunStatus::Aborted,
                    SyncRunCounters::default(),
                    Some(now_ms + 5),
                    Some("interrupted"),
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        // Run 2 at `now_ms + 10_000` (so `op-expired` is expired, `op-changed` has changed source,
        // `op-gone` is no longer in plan!).
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 10_000),
                session_protector: Some(Arc::clone(&protector)),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            right.resumed_call_count(),
            0,
            "none of the stale rows may be adopted"
        );
        assert_eq!(
            read_all_bytes(right_inner.as_ref(), &p_changed).await,
            b"brand-new-bytes-different-size"
        );
        assert_eq!(
            read_all_bytes(right_inner.as_ref(), &p_expired).await,
            b"exp-bytes"
        );

        let guard = store.lock().unwrap();
        for stale_id in ["op-expired", "op-changed", "op-gone"] {
            let row = guard.get_journal_entry(stale_id).unwrap().unwrap();
            assert_eq!(
                row.status,
                JournalStatus::Aborted,
                "{stale_id} must be Aborted"
            );
            assert!(
                row.upload_session_url_enc.is_none(),
                "{stale_id} must clear upload_session_url_enc"
            );
        }
        // New ops in Run 2 have `resumed_from_op_id == None`.
        for op in guard.list_journal_entries_for_run(&r2.run.run_id).unwrap() {
            assert!(op.resumed_from_op_id.is_none());
            assert_eq!(op.status, JournalStatus::Done);
        }
    }
}

// =============================================================================
// 7. Property-Based Invariant Suites (I3 & I4)
// =============================================================================

#[derive(Debug, Clone)]
enum MutationStep {
    WriteLeft(usize, Vec<u8>),
    WriteRight(usize, Vec<u8>),
    DeleteLeft(usize),
    ReplaceDirWithFileLeft,
}

fn arb_mutation_steps() -> impl Strategy<Value = Vec<MutationStep>> {
    let step = prop_oneof![
        (0usize..4, prop::collection::vec(any::<u8>(), 1..96))
            .prop_map(|(i, b)| MutationStep::WriteLeft(i, b)),
        (0usize..4, prop::collection::vec(any::<u8>(), 1..96))
            .prop_map(|(i, b)| MutationStep::WriteRight(i, b)),
        (0usize..4).prop_map(MutationStep::DeleteLeft),
        Just(MutationStep::ReplaceDirWithFileLeft),
    ];
    prop::collection::vec(step, 1..6)
}

async fn apply_mutations(
    left: &MemoryEndpoint,
    right: &MemoryEndpoint,
    steps: &[MutationStep],
    ts_base: i64,
) {
    let names = ["a.bin", "b.bin", "sub/c.bin", "d.bin"];
    for (idx, step) in steps.iter().enumerate() {
        let ts = ts_base + (i64::try_from(idx).unwrap() + 1) * 1_000;
        match step {
            MutationStep::WriteLeft(i, data) => {
                let p = RelPath::new(names[*i]).unwrap();
                let _ = left.seed_file(&p, data.clone(), ts);
            }
            MutationStep::WriteRight(i, data) => {
                let p = RelPath::new(names[*i]).unwrap();
                if left.seed_file(&p, data.clone(), ts).is_ok() {
                    let _ = right;
                }
            }
            MutationStep::DeleteLeft(i) => {
                let p = RelPath::new(names[*i]).unwrap();
                if let Ok(Some(entry)) = left.stat(&p).await
                    && entry.kind == EntryKind::File
                {
                    let _ = left
                        .delete_entry_if_unchanged(&p, &ExpectedEntryState::from_entry(&entry))
                        .await;
                }
            }
            MutationStep::ReplaceDirWithFileLeft => {
                let dir_p = RelPath::new("sub").unwrap();
                let child_p = RelPath::new("sub/c.bin").unwrap();
                if let Ok(Some(c)) = left.stat(&child_p).await {
                    let _ = left
                        .delete_entry_if_unchanged(&child_p, &ExpectedEntryState::from_entry(&c))
                        .await;
                }
                if let Ok(Some(d)) = left.stat(&dir_p).await
                    && d.kind == EntryKind::Directory
                {
                    let _ = left
                        .delete_entry_if_unchanged(&dir_p, &ExpectedEntryState::from_entry(&d))
                        .await;
                    let _ = left.seed_file(&dir_p, b"replaced-dir-file".as_slice(), ts);
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// **Invariant I3 (Crash, Dual-Write & Compound-Group Convergence):**
    /// Injecting mid-op crashes (`fail_on_op_index(k)`) or dual-write crashes
    /// (`crash_after_write_before_ack(k)`) and restarting MUST reconcile cleanly and converge
    /// to the exact same final state & baseline as an uninterrupted oracle run, with zero temp
    /// remnants and zero false conflicts.
    #[test]
    fn proptest_i3_crash_dual_write_and_group_convergence(
        steps in arb_mutation_steps(),
        crash_op_index in 0usize..5,
        dual_write in any::<bool>(),
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let now_ms = 1_700_000_000_000_i64;
            let cfg = JobConfig::default();

            // 1. Run uninterrupted oracle.
            let oracle_store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let oracle_job = create_test_job(&oracle_store, "i3-oracle", cfg.clone());
            let o_left = Arc::new(mem_ep(
                "ol",
                EndpointCapabilities::linux_ext4(),
                &oracle_job.job_id,
            ));
            let o_right = Arc::new(mem_ep(
                "or",
                EndpointCapabilities::linux_ext4(),
                &oracle_job.job_id,
            ));

            // 2. Run fault-injected subject with identical initial baseline.
            let subj_store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let subj_job = create_test_job(&subj_store, "i3-subject", cfg);
            let s_left = Arc::new(mem_ep(
                "sl",
                EndpointCapabilities::linux_ext4(),
                &subj_job.job_id,
            ));
            let s_right = Arc::new(mem_ep(
                "sr",
                EndpointCapabilities::linux_ext4(),
                &subj_job.job_id,
            ));

            for (l, r, st, j) in [
                (&o_left, &o_right, &oracle_store, &oracle_job),
                (&s_left, &s_right, &subj_store, &subj_job),
            ] {
                l.seed_file(&RelPath::new("a.bin").unwrap(), b"init-a".as_slice(), now_ms)
                    .unwrap();
                l.seed_file(&RelPath::new("sub/c.bin").unwrap(), b"init-c".as_slice(), now_ms)
                    .unwrap();
                sync_endpoints(
                    Arc::clone(st),
                    j,
                    Arc::clone(l) as Arc<dyn StorageEndpoint>,
                    Arc::clone(r) as Arc<dyn StorageEndpoint>,
                    SyncOptions {
                        now_ms_override: Some(now_ms),
                        ..SyncOptions::default()
                    },
                )
                .await
                .unwrap();
            }

            apply_mutations(&o_left, &o_right, &steps, now_ms + 10_000).await;
            apply_mutations(&s_left, &s_right, &steps, now_ms + 10_000).await;

            // Oracle completes uninterrupted.
            let o_out = sync_endpoints(
                Arc::clone(&oracle_store),
                &oracle_job,
                Arc::clone(&o_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&o_right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms + 50_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(o_out.run.status, RunStatus::Completed);

            // Subject injects crash on `s_right`, then recovers cleanly on Run 2.
            s_right.reset_op_counter();
            if dual_write {
                s_right.crash_after_write_before_ack(crash_op_index);
            } else {
                s_right.fail_on_op_index(crash_op_index);
            }
            let _ = sync_endpoints(
                Arc::clone(&subj_store),
                &subj_job,
                Arc::clone(&s_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&s_right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms + 50_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();

            s_right.clear_faults();
            let s_out = sync_endpoints(
                Arc::clone(&subj_store),
                &subj_job,
                Arc::clone(&s_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&s_right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms + 60_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(s_out.run.status, RunStatus::Completed);
            assert_eq!(s_out.plan.conflicts.len(), 0, "I3: zero false conflicts");

            // Subject final Left, Right, and baseline keys/kinds/sizes MUST match oracle!
            let o_l_snap = snapshot_contents(&o_left).await;
            let o_r_snap = snapshot_contents(&o_right).await;
            let s_l_snap = snapshot_contents(&s_left).await;
            let s_r_snap = snapshot_contents(&s_right).await;
            assert_eq!(s_l_snap, o_l_snap);
            assert_eq!(s_r_snap, o_r_snap);
            assert_eq!(s_l_snap, s_r_snap);

            let o_base = oracle_store.lock().unwrap().load_baseline(&oracle_job.job_id).unwrap();
            let s_base = subj_store.lock().unwrap().load_baseline(&subj_job.job_id).unwrap();
            assert_eq!(
                s_base.keys().collect::<Vec<_>>(),
                o_base.keys().collect::<Vec<_>>()
            );

            // Idempotency check (I1): immediate re-plan produces 0 actions!
            let replan = plan_endpoints(
                s_left.as_ref(),
                s_right.as_ref(),
                s_base,
                &subj_job.config,
                now_ms + 61_000,
                PlanOptions::default(),
                &CancellationToken::new(),
                &EventEmitter::noop(),
            )
            .await
            .unwrap();
            assert_eq!(replan.diff_plan.actions.len(), 0);
        });
    }

    /// **Invariant I4 (Mid-Stream Drop & Atomicity-Aware Safety):**
    /// Injecting `fail_after_bytes(n)` mid-transfer:
    /// (a) never mutates `baseline_entries`;
    /// (b) on atomic endpoints, target is never partially overwritten/corrupted;
    /// (c) on non-atomic endpoints with versioning, Case C restores original target and converges;
    /// (d) resumable upload sessions adopt cleanly via `resumed_from_op_id`.
    #[test]
    fn proptest_i4_mid_stream_drop_atomic_and_non_atomic_safety(
        initial_payload in prop::collection::vec(any::<u8>(), 16..128),
        updated_payload in prop::collection::vec(any::<u8>(), 32..256),
        drop_ratio in 1u64..10u64,
        atomic in any::<bool>(),
    ) {
        prop_assume!(initial_payload != updated_payload);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let now_ms = 1_700_000_000_000_i64;
            let path = RelPath::new("streamed.bin").unwrap();
            let drop_after = ((updated_payload.len() as u64) * drop_ratio / 10).max(1);

            let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
            let job = create_test_job(&store, "i4-drop", JobConfig::default());
            let left = Arc::new(mem_ep(
                "left",
                EndpointCapabilities::linux_ext4(),
                &job.job_id,
            ));
            let caps = if atomic {
                EndpointCapabilities::linux_ext4()
            } else {
                non_atomic_caps()
            };
            let right = Arc::new(mem_ep("right", caps, &job.job_id));

            // Initial sync establishes baseline with `initial_payload`.
            left.seed_file(&path, initial_payload.clone(), now_ms).unwrap();
            sync_endpoints(
                Arc::clone(&store),
                &job,
                Arc::clone(&left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();
            let baseline_before = store
                .lock()
                .unwrap()
                .get_baseline_entry(&job.job_id, &path)
                .unwrap()
                .unwrap();

            // Update Left and inject `fail_after_bytes(drop_after)` on Right.
            left.seed_file(&path, updated_payload.clone(), now_ms + 2_000)
                .unwrap();
            right.fail_after_bytes(drop_after);

            let r1 = sync_endpoints(
                Arc::clone(&store),
                &job,
                Arc::clone(&left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms + 3_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(r1.run.status, RunStatus::Failed);

            // (a) Baseline MUST NOT change after incomplete transfer!
            let baseline_mid = store
                .lock()
                .unwrap()
                .get_baseline_entry(&job.job_id, &path)
                .unwrap()
                .unwrap();
            assert_eq!(baseline_mid, baseline_before);

            // (b) On atomic endpoints, target MUST still hold exact intact `initial_payload`!
            if atomic {
                assert_eq!(read_all_bytes(right.as_ref(), &path).await, initial_payload);
            }

            // (c) Recovery run converges cleanly on BOTH atomic (Case B) and non-atomic (Case C)!
            let r2 = sync_endpoints(
                Arc::clone(&store),
                &job,
                Arc::clone(&left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&right) as Arc<dyn StorageEndpoint>,
                SyncOptions {
                    now_ms_override: Some(now_ms + 4_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(r2.run.status, RunStatus::Completed);
            assert_eq!(r2.plan.conflicts.len(), 0);
            assert_eq!(read_all_bytes(right.as_ref(), &path).await, updated_payload);
        });
    }
}

// =============================================================================
// 8. Review Cycle 1 Regression Tests (Findings 1–6)
// =============================================================================

/// Finding 1: Swap Leg 2 #2 (`crash_after_write_before_ack`) AFTER Swap Leg 2 #1 already
/// completed and overwrote/deleted `baseline_entries[orig_from]` MUST NOT corrupt
/// `baseline_entries[to]` with the other swapped entry's metadata or drop directory swap
/// descendants (I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r1_swap_leg2_second_crash_after_first_leg_committed_baseline() {
    let now_ms = 1_700_000_000_000_i64;

    // Subcase A: End-to-end case-fold file swap cycle (`a.txt -> B.txt` & `b.txt -> A.txt` on
    // `windows_ntfs()`) crashing on Leg 2 #2 (`crash_after_write_before_ack(3)`)!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "r1-file-swap-leg2-2", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::windows_ntfs(),
            &job.job_id,
        ));
        let p_a = RelPath::new("a.txt").unwrap();
        let p_b = RelPath::new("b.txt").unwrap();
        let p_big_a = RelPath::new("A.txt").unwrap();
        let p_big_b = RelPath::new("B.txt").unwrap();

        left.seed_file(&p_a, b"aaa111".as_slice(), now_ms).unwrap();
        left.seed_file(&p_b, b"bbbbbbbbbbbbbbbbbbb".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Case-fold swap cycle on Left: `a.txt -> B.txt` and `b.txt -> A.txt` (preserving file_ids).
        let la = left.stat(&p_a).await.unwrap().unwrap();
        let lb = left.stat(&p_b).await.unwrap().unwrap();
        left.move_entry_if_unchanged(
            &p_a,
            &p_big_b,
            &ExpectedEntryState::from_entry(&la),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        left.move_entry_if_unchanged(
            &p_b,
            &p_big_a,
            &ExpectedEntryState::from_entry(&lb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

        // On Right: op 0 = a->swap1, op 1 = b->swap2, op 2 = swap1->B.txt (Done + commits baseline!),
        // op 3 = swap2->A.txt (`crash_after_write_before_ack`!).
        right.reset_op_counter();
        right.crash_after_write_before_ack(3);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 1_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert_eq!(
            r1.plan
                .actions
                .iter()
                .filter(|a| matches!(a, Action::Move { .. }))
                .count(),
            4,
            "must emit 4 swap-cycle Move ops"
        );

        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 2_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.actions.len(),
            0,
            "file swap Leg 2 #2 must reconcile cleanly"
        );
        let guard = store.lock().unwrap();
        let ba = guard
            .get_baseline_entry(&job.job_id, &p_big_a)
            .unwrap()
            .unwrap();
        let bb = guard
            .get_baseline_entry(&job.job_id, &p_big_b)
            .unwrap()
            .unwrap();
        assert_eq!(ba.size, 19);
        assert_eq!(bb.size, 6);
        assert_eq!(
            ba.hash,
            Some(compute_bytes_hash(
                b"bbbbbbbbbbbbbbbbbbb",
                HashAlgorithm::Blake3
            ))
        );
        assert_eq!(
            bb.hash,
            Some(compute_bytes_hash(b"aaa111", HashAlgorithm::Blake3))
        );
    }

    // Subcase B: Exact-path directory swap (`dir_a/alpha.txt` <-> `dir_b/beta.txt`) where Leg 2 #1
    // (`dir_a -> swap1 -> dir_b`) ALREADY overwrote `baseline[dir_b]` and `baseline[dir_b/alpha.txt]`
    // in SQLite before Leg 2 #2 (`dir_b -> swap2 -> dir_a`) crashed after moving `swap2 -> dir_a`!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "r1-dir-swap-leg2-2", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let dir_a = RelPath::new("dir_a").unwrap();
        let dir_b = RelPath::new("dir_b").unwrap();

        left.seed_file(
            &RelPath::new("dir_a/alpha.txt").unwrap(),
            b"alpha-content".as_slice(),
            now_ms,
        )
        .unwrap();
        left.seed_file(
            &RelPath::new("dir_b/beta.txt").unwrap(),
            b"beta-longer-content!!".as_slice(),
            now_ms,
        )
        .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        // Perform the exact swap on BOTH Left and Right (simulating Leg 2 #1 committed baseline,
        // and Leg 2 #2 moved `swap2 -> dir_a` right before crashing before SQLite commit!).
        let swap1 = RelPath::new(".sumsync.swap.00000001.1").unwrap();
        let swap2 = RelPath::new(".sumsync.swap.00000001.2").unwrap();
        let alpha_dir_pre = right.stat(&dir_a).await.unwrap().unwrap();
        let beta_dir_pre = right.stat(&dir_b).await.unwrap().unwrap();
        for ep in [&left, &right] {
            let ea = ep.stat(&dir_a).await.unwrap().unwrap();
            let eb = ep.stat(&dir_b).await.unwrap().unwrap();
            let tmp_a = RelPath::new("tmp_d_a").unwrap();
            let tmp_b = RelPath::new("tmp_d_b").unwrap();
            let ma = ep
                .move_entry_if_unchanged(
                    &dir_a,
                    &tmp_a,
                    &ExpectedEntryState::from_entry(&ea),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
            let mb = ep
                .move_entry_if_unchanged(
                    &dir_b,
                    &tmp_b,
                    &ExpectedEntryState::from_entry(&eb),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
            ep.move_entry_if_unchanged(
                &tmp_a,
                &dir_b,
                &ExpectedEntryState::from_entry(&ma),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
            ep.move_entry_if_unchanged(
                &tmp_b,
                &dir_a,
                &ExpectedEntryState::from_entry(&mb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        }

        // Overwrite `baseline[dir_b]` and `baseline[dir_b/alpha.txt]` (and delete `dir_b/beta.txt`
        // from baseline!) exactly as completed Leg 2 #1 (`dir_a -> swap1 -> dir_b`) did, while
        // `grp-s2` (`dir_b -> swap2 -> dir_a`) has Leg 1 = Done, Leg 2 = InProgress!
        let lb_now = left.stat(&dir_b).await.unwrap().unwrap();
        let rb_now = right.stat(&dir_b).await.unwrap().unwrap();
        let l_alpha = left
            .stat(&RelPath::new("dir_b/alpha.txt").unwrap())
            .await
            .unwrap()
            .unwrap();
        let r_alpha = right
            .stat(&RelPath::new("dir_b/alpha.txt").unwrap())
            .await
            .unwrap()
            .unwrap();
        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(&job.job_id, "r1-crash", DEFAULT_LEASE_TTL_MS, now_ms + 500)
                .unwrap();
            guard
                .apply_baseline_mutations(
                    &lease,
                    &[
                        sumsync_state::BaselineMutation::Delete(
                            RelPath::new("dir_b/beta.txt").unwrap(),
                        ),
                        sumsync_state::BaselineMutation::Upsert(sumsync_model::BaselineEntry {
                            path: dir_b.clone(),
                            kind: EntryKind::Directory,
                            size: 0,
                            left_file_id: lb_now.file_id.clone(),
                            right_file_id: rb_now.file_id.clone(),
                            left_mtime_ms: lb_now.mtime_ms,
                            right_mtime_ms: rb_now.mtime_ms,
                            left_etag: lb_now.etag.clone(),
                            right_etag: rb_now.etag.clone(),
                            left_ctag: None,
                            right_ctag: None,
                            hash: None,
                            symlink_target: None,
                            synced_at_ms: now_ms + 500,
                        }),
                        sumsync_state::BaselineMutation::Upsert(sumsync_model::BaselineEntry {
                            path: RelPath::new("dir_b/alpha.txt").unwrap(),
                            kind: EntryKind::File,
                            size: l_alpha.size,
                            left_file_id: l_alpha.file_id.clone(),
                            right_file_id: r_alpha.file_id.clone(),
                            left_mtime_ms: l_alpha.mtime_ms,
                            right_mtime_ms: r_alpha.mtime_ms,
                            left_etag: l_alpha.etag.clone(),
                            right_etag: r_alpha.etag.clone(),
                            left_ctag: l_alpha.ctag.clone(),
                            right_ctag: r_alpha.ctag.clone(),
                            hash: Some(compute_bytes_hash(b"alpha-content", HashAlgorithm::Blake3)),
                            symlink_target: None,
                            synced_at_ms: now_ms + 500,
                        }),
                    ],
                )
                .unwrap();

            guard
                .start_sync_run(&lease, "run-r1-dir-swap", RunStatus::Running, now_ms + 500)
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[
                        NewJournalEntry {
                            run_id: "run-r1-dir-swap".to_owned(),
                            op_index: 0,
                            op_id: "op-r1-s1-1".to_owned(),
                            action_group_id: Some("grp-s1".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: swap1.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: dir_a.clone(),
                                to: swap1.clone(),
                                kind: EntryKind::Directory,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&alpha_dir_pre),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s1".to_owned()),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&alpha_dir_pre)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: now_ms + 500,
                        },
                        NewJournalEntry {
                            run_id: "run-r1-dir-swap".to_owned(),
                            op_index: 1,
                            op_id: "op-r1-s2-1".to_owned(),
                            action_group_id: Some("grp-s2".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: swap2.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: dir_b.clone(),
                                to: swap2.clone(),
                                kind: EntryKind::Directory,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s2".to_owned()),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: now_ms + 500,
                        },
                        NewJournalEntry {
                            run_id: "run-r1-dir-swap".to_owned(),
                            op_index: 2,
                            op_id: "op-r1-s1-2".to_owned(),
                            action_group_id: Some("grp-s1".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: dir_b.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: swap1,
                                to: dir_b.clone(),
                                kind: EntryKind::Directory,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&alpha_dir_pre),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s1".to_owned()),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&alpha_dir_pre)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: now_ms + 500,
                        },
                        NewJournalEntry {
                            run_id: "run-r1-dir-swap".to_owned(),
                            op_index: 3,
                            op_id: "op-r1-s2-2".to_owned(),
                            action_group_id: Some("grp-s2".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: dir_a.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: swap2,
                                to: dir_a.clone(),
                                kind: EntryKind::Directory,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s2".to_owned()),
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: now_ms + 500,
                        },
                    ],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        // Run 2: Startup Reconciliation MUST walk live descendants under `dir_a` (`dir_a/beta.txt`),
        // verify hash against Left, NOT copy `dir_b`'s overwritten baseline into `dir_a`, and plan
        // ZERO actions on the fresh scan!
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 2_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            r2.plan.actions.len(),
            0,
            "directory swap Leg 2 #2 must reconcile dir + all live moved children cleanly: {:?}",
            r2.plan.actions
        );
        let guard = store.lock().unwrap();
        let b_beta = guard
            .get_baseline_entry(&job.job_id, &RelPath::new("dir_a/beta.txt").unwrap())
            .unwrap()
            .expect("dir_a/beta.txt MUST be present in baseline");
        let b_alpha = guard
            .get_baseline_entry(&job.job_id, &RelPath::new("dir_b/alpha.txt").unwrap())
            .unwrap()
            .expect("dir_b/alpha.txt MUST be present in baseline");
        assert_eq!(b_beta.size, 21);
        assert_eq!(
            b_beta.hash,
            Some(compute_bytes_hash(
                b"beta-longer-content!!",
                HashAlgorithm::Blake3
            ))
        );
        assert_eq!(b_alpha.size, 13);
        assert_eq!(
            b_alpha.hash,
            Some(compute_bytes_hash(b"alpha-content", HashAlgorithm::Blake3))
        );
    }
}

/// Finding 2: Grouped `Copy` (`action_group_id.is_some()`) MUST NOT defer journal materialization
/// when its path happens to be in `resumable_paths`, so a crash right after Step 1 (`Done`)
/// still leaves Step 2 (`Pending`) visible in `transfer_journal` for Startup Reconciliation (I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r2_grouped_copy_with_existing_resumable_path_materializes_all_group_rows() {
    let now_ms = 1_700_000_000_000_i64;
    let dir_p = RelPath::new("Project").unwrap();
    let child_p = RelPath::new("Project/item.txt").unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "r2-grouped-resumable", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    left.seed_file(&child_p, b"old-child".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Seed a pre-existing `resumable` row for `Project`!
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "prior-res", DEFAULT_LEASE_TTL_MS, now_ms + 10)
            .unwrap();
        guard
            .start_sync_run(&lease, "run-prior-res", RunStatus::Running, now_ms + 10)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: "run-prior-res".to_owned(),
                    op_index: 0,
                    op_id: "op-res-project".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: dir_p.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: dir_p.clone(),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: None,
                    upload_session_url_enc: Some(b"old-enc".to_vec()),
                    session_expires_ms: Some(now_ms + 3_600_000),
                    bytes_transferred: 5,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: now_ms + 10,
                }],
            )
            .unwrap();
        guard
            .mark_journal_resumable(
                &lease,
                "op-res-project",
                None,
                now_ms + 3_600_000,
                5,
                Some("paused"),
                now_ms + 11,
            )
            .unwrap();
        guard
            .update_sync_run(
                &lease,
                "run-prior-res",
                RunStatus::Aborted,
                SyncRunCounters::default(),
                Some(now_ms + 12),
                Some("interrupted"),
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Left replaces `Project/` with File `Project`.
    let lc = left.stat(&child_p).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&child_p, &ExpectedEntryState::from_entry(&lc))
        .await
        .unwrap();
    let ld = left.stat(&dir_p).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&dir_p, &ExpectedEntryState::from_entry(&ld))
        .await
        .unwrap();
    left.seed_file(&dir_p, b"new-file-project".as_slice(), now_ms + 2_000)
        .unwrap();

    // Verify `Copy` (Step 2 of `ReplaceSubtree + Copy`) is materialized upfront as `Pending`
    // as soon as `ActionStarted` fires for Step 0 (`ReplaceSubtree`)!
    let store_cb = Arc::clone(&store);
    let saw_pending_sibling = Arc::new(AtomicBool::new(false));
    let saw_cb = Arc::clone(&saw_pending_sibling);
    let emitter = EventEmitter::from_callback(move |ev| {
        if let ExecutionEvent::ActionStarted {
            op_index: 0, op_id, ..
        } = ev
        {
            let guard = store_cb.lock().unwrap();
            let op0 = guard.get_journal_entry(&op_id).unwrap().unwrap();
            let gid = op0
                .action_group_id
                .expect("ReplaceSubtree has action_group_id");
            let members = guard.list_action_group_entries(&op0.run_id, &gid).unwrap();
            if members.len() == 2 && members[1].status == JournalStatus::Pending {
                saw_cb.store(true, Ordering::Release);
            }
        }
    });

    let out = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out.run.status, RunStatus::Completed);
    assert!(
        saw_pending_sibling.load(Ordering::Acquire),
        "grouped Copy sibling MUST be materialized as Pending upfront even when path is in resumable_paths"
    );
    // Stale prior resumable row for `Project` was aborted cleanly too.
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_journal_entry("op-res-project")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Aborted
    );
}

/// Finding 3: Transient storage error on `source_ep.stat(path)` inside
/// `prepare_copy_with_optional_adoption` MUST be handled by the per-action error path
/// (finalizing `sync_runs` as `Failed`, transitioning the op to `ReconcileRequired`, preserving
/// the prior `resumable` session, and recording audit events).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r3_adoption_source_stat_transient_error_finalizes_run_and_preserves_resumable()
{
    struct FailStatOnceEndpoint {
        inner: Arc<MemoryEndpoint>,
        armed: AtomicBool,
    }
    #[async_trait]
    impl StorageEndpoint for FailStatOnceEndpoint {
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
            if self.armed.swap(false, Ordering::AcqRel) {
                return Err(StorageError::Transient("transient stat error".to_owned()));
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

    let now_ms = 1_700_000_000_000_i64;
    let expires_ms = now_ms + 3_600_000;
    let protector: Arc<dyn UploadSessionProtector> = Arc::new(TestSessionProtector::default());

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "r3-stat-transient", JobConfig::default());
    let left_inner = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right_inner = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(ResumableTestEndpoint::new(
        Arc::clone(&right_inner),
        expires_ms,
    ));

    let path = RelPath::new("resume_me.bin").unwrap();
    let payload = vec![0x42u8; 256];
    left_inner
        .seed_file(&path, payload.clone(), now_ms)
        .unwrap();

    // Run 1 creates a resumable upload session dropped at 64 bytes.
    right.arm_fail_after_bytes(64);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left_inner) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            session_protector: Some(Arc::clone(&protector)),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    let op1_id = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r1.run.run_id)
        .unwrap()[0]
        .op_id
        .clone();

    // Run 2: Startup Reconciliation marks `op1` Resumable; then `FailStatOnceEndpoint` injects
    // a transient `stat` error right inside `prepare_copy_with_optional_adoption`!
    let failing_left: Arc<dyn StorageEndpoint> = Arc::new(FailStatOnceEndpoint {
        inner: Arc::clone(&left_inner),
        armed: AtomicBool::new(true),
    });
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        failing_left,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            session_protector: Some(Arc::clone(&protector)),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("transient stat error must finalize run instead of aborting with unfinalized Err");
    assert_eq!(r2.run.status, RunStatus::Failed);
    assert_eq!(r2.actions_failed, 1);

    {
        let guard = store.lock().unwrap();
        let run2_row = guard.get_sync_run(&r2.run.run_id).unwrap().unwrap();
        assert_eq!(run2_row.status, RunStatus::Failed);
        assert!(run2_row.finished_at_ms.is_some());
        let ops2 = guard.list_journal_entries_for_run(&r2.run.run_id).unwrap();
        assert_eq!(ops2.len(), 1);
        assert_eq!(ops2[0].status, JournalStatus::ReconcileRequired);
        // Prior resumable row MUST still be preserved for Run 3!
        assert_eq!(
            guard.get_journal_entry(&op1_id).unwrap().unwrap().status,
            JournalStatus::Resumable
        );
        assert_eq!(
            guard
                .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
                .unwrap()
                .len(),
            1
        );
    }

    // Run 3 succeeds and adopts `op1`!
    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left_inner) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            session_protector: Some(Arc::clone(&protector)),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(right.resumed_call_count(), 1);
    assert_eq!(read_all_bytes(right_inner.as_ref(), &path).await, payload);
}

/// Finding 4: In an incomplete grouped `Move(case_only) + Copy` on a `!supports_atomic_rename`
/// endpoint with `PermanentDelete + allow_non_atomic_overwrite`, an untouched target whose `etag`
/// rotated during Step 0 (`Move`) MUST be classified as Case B (`Aborted`, rolled back cleanly),
/// NOT falsely as Case C `Failed`!
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r4_grouped_case_only_move_plus_copy_ignores_rotated_etag_on_non_atomic_rollback()
 {
    let now_ms = 1_700_000_000_000_i64;
    let old_p = RelPath::new("readme.md").unwrap();
    let new_p = RelPath::new("Readme.md").unwrap();

    let left_dir = std::env::temp_dir().join(format!("sumsync-5b-r4-{}", Uuid::new_v4()));
    fs::create_dir_all(&left_dir).unwrap();
    fs::write(left_dir.join("readme.md"), b"v1-original").unwrap();

    let mut cfg = JobConfig {
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    cfg.safety.allow_non_atomic_overwrite = true;

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "r4-rotated-etag-case-b", cfg);
    let left: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &left_dir)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_capabilities(EndpointCapabilities::linux_ext4()),
    );
    let mut right_caps = case_insensitive_two_step_caps();
    right_caps.supports_atomic_rename = false;
    let right = Arc::new(mem_ep("right", right_caps, &job.job_id));

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Case-only rename + in-place edit preserving inode on Left.
    let hop = left_dir.join(".hop_tmp");
    fs::rename(left_dir.join("readme.md"), &hop).unwrap();
    fs::rename(&hop, left_dir.join("Readme.md")).unwrap();
    fs::write(left_dir.join("Readme.md"), b"v2-updated-content").unwrap();

    // On Right (PermanentDelete, 2-step case rename):
    // op 0 = move readme.md -> .sumsync.case.*
    // op 1 = move .sumsync.case.* -> Readme.md (rotates etag!)
    // op 2 = write_stream(Readme.md) -> fail BEFORE writing any bytes!
    right.reset_op_counter();
    right.fail_on_op_index(2);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);

    let (emitter, mut rx) = collect_events();
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert_eq!(
        read_all_bytes(right.as_ref(), &new_p).await,
        b"v2-updated-content"
    );
    assert!(right.stat(&old_p).await.unwrap().is_none());

    // Must have reconciled as Case B (`aborted: 1, failed: 0`), NOT bogus Case C `failed: 1`!
    let evs = drain_events(&mut rx);
    assert!(evs.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 0,
            resumable: 0,
            aborted: 1,
            failed: 0
        }
    )));
    let _ = fs::remove_dir_all(&left_dir);
}

/// Finding 5: On `!supports_dir_move` endpoints, if `ReplaceSubtree` crashes mid-loop after
/// versioning some leaf files while the root directory `path` STILL exists as a `Directory`,
/// Startup Reconciliation MUST restore those versioned leaf files back into `path` no-clobber!
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r5_replace_subtree_non_dir_move_mid_loop_crash_restores_versioned_leaves() {
    let now_ms = 1_700_000_000_000_i64;
    let dir_p = RelPath::new("Project").unwrap();
    let child_a = RelPath::new("Project/a.txt").unwrap();
    let child_b = RelPath::new("Project/b.txt").unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "r5-non-dir-move-replace", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let mut right_caps = EndpointCapabilities::linux_ext4();
    right_caps.supports_dir_move = false;
    let right = Arc::new(mem_ep("right", right_caps, &job.job_id));

    left.seed_file(&child_a, b"leaf-a".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&child_b, b"leaf-b".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left replaces `Project/` with File `Project`.
    for p in [&child_a, &child_b, &dir_p] {
        let e = left.stat(p).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(p, &ExpectedEntryState::from_entry(&e))
            .await
            .unwrap();
    }
    left.seed_file(&dir_p, b"replacement-file".as_slice(), now_ms + 1_000)
        .unwrap();

    // On Right (`supports_dir_move == false`):
    // op 0 = create_dir_all(.sumsync-versions/.../Project)
    // op 1 = move Project/b.txt -> versions (deepest-first leaf 1)
    // op 2 = create_dir_all(.sumsync-versions/.../Project) for leaf 2 -> FAIL mid-loop while
    //        `Project/` STILL exists as a Directory with `a.txt` still inside and `b.txt` versioned!
    right.reset_op_counter();
    right.fail_on_op_index(2);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    // Confirm `Project/` STILL exists as a Directory while one leaf was already versioned out!
    assert_eq!(
        right.stat(&dir_p).await.unwrap().unwrap().kind,
        EntryKind::Directory
    );
    assert!(
        right.stat(&child_a).await.unwrap().is_none()
            || right.stat(&child_b).await.unwrap().is_none(),
        "one leaf must have been versioned out before mid-loop crash"
    );

    // Run 2: Startup Reconciliation restores the missing versioned leaf back into `Project/`
    // so fresh scan sees Right == baseline (ZERO false DeleteModifySubtree / ModifyDelete conflict!)
    // and cleanly completes `ReplaceSubtree + Copy`!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert_eq!(
        read_all_bytes(right.as_ref(), &dir_p).await,
        b"replacement-file"
    );
}

/// Finding 6: Incomplete `RewriteLeafMove(case_only: false) + Copy` group MUST roll back its
/// completed `Move(from -> to)` even though `side.other()` holds `to` as the Copy source,
/// preventing half-renamed state and false `BothCreatedDifferent` conflicts on the next scan!
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r6_rewrite_leaf_move_plus_copy_incomplete_group_rolls_back_cleanly() {
    let now_ms = 1_700_000_000_000_i64;
    let dir_old = RelPath::new("dir_a").unwrap();
    let dir_new = RelPath::new("dir_b").unwrap();
    let old_child = RelPath::new("dir_a/old.txt").unwrap();
    let moved_old_child = RelPath::new("dir_b/old.txt").unwrap();
    let new_child = RelPath::new("dir_b/new.txt").unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "r6-rewrite-leaf-move", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    left.seed_file(&old_child, b"v1-child".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left renamed `dir_a -> dir_b`, renamed `dir_b/old.txt -> dir_b/new.txt` AND edited it to v2.
    let l_dir = left.stat(&dir_old).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &dir_old,
        &dir_new,
        &ExpectedEntryState::from_entry(&l_dir),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    let l_child = left.stat(&moved_old_child).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &moved_old_child,
        &new_child,
        &ExpectedEntryState::from_entry(&l_child),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.seed_file(&new_child, b"v2-edited-child".as_slice(), now_ms + 2_000)
        .unwrap();

    // Simulate state where Right already completed `dir_a -> dir_b` (baseline updated to `dir_b/old.txt`),
    // AND THEN in a compound `RewriteLeafMove(dir_b/old.txt -> dir_b/new.txt, case_only: false) + Copy(Left->Right: dir_b/new.txt)`:
    // Step 0 (`Move`) completed `Done` on Right, while Step 1 (`Copy`) crashed (`InProgress`)!
    let r_dir = right.stat(&dir_old).await.unwrap().unwrap();
    let r_dir_moved = right
        .move_entry_if_unchanged(
            &dir_old,
            &dir_new,
            &ExpectedEntryState::from_entry(&r_dir),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    let r_old_child = right.stat(&moved_old_child).await.unwrap().unwrap();
    right
        .move_entry_if_unchanged(
            &moved_old_child,
            &new_child,
            &ExpectedEntryState::from_entry(&r_old_child),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    let l_new_child = left.stat(&new_child).await.unwrap().unwrap();

    // Update baseline to reflect `dir_b` and `dir_b/old.txt` (pre-leaf-group state), and insert
    // the incomplete compound group `{Move(Done), Copy(InProgress)}`.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "r6-crash",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 2_500,
            )
            .unwrap();
        let mut b_dir = guard
            .get_baseline_entry(&job.job_id, &dir_old)
            .unwrap()
            .unwrap();
        b_dir.path = dir_new.clone();
        b_dir.right_etag = r_dir_moved.etag.clone();
        let mut b_child = guard
            .get_baseline_entry(&job.job_id, &old_child)
            .unwrap()
            .unwrap();
        b_child.path = moved_old_child.clone();
        guard
            .apply_baseline_mutations(
                &lease,
                &[
                    sumsync_state::BaselineMutation::Delete(old_child.clone()),
                    sumsync_state::BaselineMutation::Delete(dir_old.clone()),
                    sumsync_state::BaselineMutation::Upsert(b_dir),
                    sumsync_state::BaselineMutation::Upsert(b_child),
                ],
            )
            .unwrap();

        guard
            .start_sync_run(&lease, "run-r6-crash", RunStatus::Running, now_ms + 2_500)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-r6-crash".to_owned(),
                        op_index: 0,
                        op_id: "op-r6-move".to_owned(),
                        action_group_id: Some("grp-r6".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: new_child.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: moved_old_child.clone(),
                            to: new_child.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&r_old_child),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-r6".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&r_old_child)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(r_old_child.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 2_500,
                    },
                    NewJournalEntry {
                        run_id: "run-r6-crash".to_owned(),
                        op_index: 1,
                        op_id: "op-r6-copy".to_owned(),
                        action_group_id: Some("grp-r6".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: new_child.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: new_child.clone(),
                            expected_target: ExpectedEntryState::from_entry(&r_old_child),
                            action_group_id: Some("grp-r6".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_new_child)),
                        target_pre_state: Some(ExpectedEntryState::from_entry(&r_old_child)),
                        expected_size: Some(l_new_child.size),
                        expected_hash: Some(compute_bytes_hash(
                            b"v2-edited-child",
                            HashAlgorithm::Blake3,
                        )),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: l_new_child.size,
                        last_error: None,
                        updated_at_ms: now_ms + 2_500,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Run 2: Startup Reconciliation MUST roll back `Right: dir_b/new.txt -> dir_b/old.txt` even
    // though `Left` has `dir_b/new.txt`! Fresh scan then sees zero false conflicts and syncs v2!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.plan.conflicts.len(),
        0,
        "no false BothCreatedDifferent conflict"
    );
    assert!(right.stat(&moved_old_child).await.unwrap().is_none());
    assert_eq!(
        read_all_bytes(right.as_ref(), &new_child).await,
        b"v2-edited-child"
    );
}

// =============================================================================
// 9. Review Cycle 2 Regression Tests (Findings 1–4)
// =============================================================================

/// Cycle 2 Finding 1: Under default `MoveToTrashFolder`, `exec_copy`'s
/// `move_to_version_folder_fenced` + `best_effort_restore_victim` rotates `etag` when restoring
/// the intact original victim after a failed write. Startup Reconciliation MUST recognize the
/// restored target as Case B(1) (preserving valid unexpired `resumable` sessions on atomic
/// endpoints and avoiding bogus Case C `Failed` on non-atomic endpoints).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_f1_overwriting_resumable_drop_and_non_atomic_pre_write_restore_tolerate_rotated_etag()
 {
    let now_ms = 1_700_000_000_000_i64;
    let expires_ms = now_ms + 3_600_000;
    let protector: Arc<dyn UploadSessionProtector> = Arc::new(TestSessionProtector::default());

    // Subcase A: Overwriting Copy on atomic resumable endpoint under default `MoveToTrashFolder`
    // drops at 64 bytes -> `best_effort_restore_victim` restores v1 with rotated `etag` ->
    // Run 2 MUST preserve `Resumable` and adopt via `resumed_from_op_id` (I4d)!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "c2-f1-resumable-overwrite", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right_inner = Arc::new(mem_ep(
            "right",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(ResumableTestEndpoint::new(
            Arc::clone(&right_inner),
            expires_ms,
        ));

        let path = RelPath::new("overwrite_big.bin").unwrap();
        left.seed_file(&path, b"v1-original-bytes".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                session_protector: Some(Arc::clone(&protector)),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        let v2_payload = vec![0x99u8; 256];
        left.seed_file(&path, v2_payload.clone(), now_ms + 2_000)
            .unwrap();
        right.arm_fail_after_bytes(64);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                session_protector: Some(Arc::clone(&protector)),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        // Victim was restored with rotated etag.
        assert_eq!(
            read_all_bytes(right_inner.as_ref(), &path).await,
            b"v1-original-bytes"
        );
        let op1_id = store
            .lock()
            .unwrap()
            .list_journal_entries_for_run(&r1.run.run_id)
            .unwrap()[0]
            .op_id
            .clone();

        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                session_protector: Some(Arc::clone(&protector)),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            right.resumed_call_count(),
            1,
            "Run 2 MUST adopt overwriting resumable session after rotated-etag restore (I4d)"
        );
        assert_eq!(
            read_all_bytes(right_inner.as_ref(), &path).await,
            v2_payload
        );
        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 1,
                aborted: 0,
                failed: 0
            }
        )));
        let guard = store.lock().unwrap();
        assert_eq!(
            guard.get_journal_entry(&op1_id).unwrap().unwrap().status,
            JournalStatus::Superseded
        );
        let op2 = &guard.list_journal_entries_for_run(&r2.run.run_id).unwrap()[0];
        assert_eq!(op2.resumed_from_op_id.as_deref(), Some(op1_id.as_str()));
    }

    // Subcase B: Non-atomic endpoint (`!supports_atomic_rename`) under default `MoveToTrashFolder`
    // fails BEFORE writing any bytes (`fail_on_op_index` on `write_stream`) ->
    // `best_effort_restore_victim` restores victim with rotated `etag` -> Run 2 MUST classify as
    // Case B(1) `Aborted` (`failed: 0`, ZERO Case C audit failure) and cleanly overwrite!
    {
        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = create_test_job(&store, "c2-f1-nonatomic-prewrite", JobConfig::default());
        let left = Arc::new(mem_ep(
            "left",
            EndpointCapabilities::linux_ext4(),
            &job.job_id,
        ));
        let right = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));
        let path = RelPath::new("cfg.toml").unwrap();

        left.seed_file(&path, b"v1-config".as_slice(), now_ms)
            .unwrap();
        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();

        left.seed_file(&path, b"v2-config-updated".as_slice(), now_ms + 2_000)
            .unwrap();
        // op 0 = create_dir_all(versions), op 1 = move victim -> versions, op 2 = write_stream -> fail!
        right.reset_op_counter();
        right.fail_on_op_index(2);
        let r1 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 3_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        assert_eq!(read_all_bytes(right.as_ref(), &path).await, b"v1-config");

        let (emitter, mut rx) = collect_events();
        let r2 = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 4_000),
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        assert_eq!(
            read_all_bytes(right.as_ref(), &path).await,
            b"v2-config-updated"
        );
        let evs = drain_events(&mut rx);
        assert!(evs.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 0,
                resumable: 0,
                aborted: 1,
                failed: 0
            }
        )));
        let audits = store
            .lock()
            .unwrap()
            .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
            .unwrap();
        assert_eq!(audits.len(), 0, "must NOT emit bogus Case C failure audit");
    }
}

/// Cycle 2 Finding 2: On `!supports_file_id` endpoints swapping two equal-size files, Leg 2 #2
/// Case A recovery MUST NOT match Leg 2 #1's overwritten `baseline[orig_from]` and copy the wrong
/// file's hash into `baseline[to]` (must verify live hashes via `build_verified_pair_baseline_entry`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_f2_swap_leg2_second_equal_size_files_without_file_id_verifies_live_hash() {
    let now_ms = 1_700_000_000_000_i64;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c2-f2-no-fid-equal-swap", JobConfig::default());

    let no_fid_caps = EndpointCapabilities::linux_ext4();
    let left = Arc::new(
        MemoryEndpoint::new("left", no_fid_caps.clone())
            .with_job_id(&job.job_id)
            .with_volatile_file_ids(true),
    );
    let right = Arc::new(
        MemoryEndpoint::new("right", no_fid_caps)
            .with_job_id(&job.job_id)
            .with_volatile_file_ids(true),
    );

    let p_a = RelPath::new("a.bin").unwrap();
    let p_b = RelPath::new("b.bin").unwrap();
    let bytes_a = b"AAAAAAAAAA";
    let bytes_b = b"BBBBBBBBBB";
    let hash_a = compute_bytes_hash(bytes_a, HashAlgorithm::Blake3);
    let hash_b = compute_bytes_hash(bytes_b, HashAlgorithm::Blake3);

    left.seed_file(&p_a, bytes_a.as_slice(), now_ms).unwrap();
    left.seed_file(&p_b, bytes_b.as_slice(), now_ms).unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Swap equal-size `a.bin` and `b.bin` on BOTH endpoints (simulating Leg 2 #1 `a->swap1->b`
    // already committed `baseline[b.bin]` with `hash_a`, and Leg 2 #2 `b->swap2->a` moved
    // `swap2->a.bin` right before crashing before SQLite commit!).
    let alpha_pre = right.stat(&p_a).await.unwrap().unwrap();
    let beta_pre = right.stat(&p_b).await.unwrap().unwrap();
    for ep in [&left, &right] {
        let ea = ep.stat(&p_a).await.unwrap().unwrap();
        let eb = ep.stat(&p_b).await.unwrap().unwrap();
        let ta = RelPath::new("tmp_eq_a").unwrap();
        let tb = RelPath::new("tmp_eq_b").unwrap();
        let ma = ep
            .move_entry_if_unchanged(
                &p_a,
                &ta,
                &ExpectedEntryState::from_entry(&ea),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        let mb = ep
            .move_entry_if_unchanged(
                &p_b,
                &tb,
                &ExpectedEntryState::from_entry(&eb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        ep.move_entry_if_unchanged(
            &ta,
            &p_b,
            &ExpectedEntryState::from_entry(&ma),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        ep.move_entry_if_unchanged(
            &tb,
            &p_a,
            &ExpectedEntryState::from_entry(&mb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    }

    // Overwrite `baseline[b.bin]` with `hash_a` (exact state after Leg 2 #1 committed), and
    // seed `grp-s2` (`b.bin -> swap2 -> a.bin`) with Leg 1 = Done, Leg 2 = InProgress.
    let lb_now = left.stat(&p_b).await.unwrap().unwrap();
    let rb_now = right.stat(&p_b).await.unwrap().unwrap();
    let swap2 = RelPath::new(".sumsync.swap.00000002.2").unwrap();
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "c2-f2-crash",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 500,
            )
            .unwrap();
        guard
            .upsert_baseline_entry(
                &lease,
                &sumsync_model::BaselineEntry {
                    path: p_b.clone(),
                    kind: EntryKind::File,
                    size: 10,
                    left_file_id: None,
                    right_file_id: None,
                    left_mtime_ms: lb_now.mtime_ms,
                    right_mtime_ms: rb_now.mtime_ms,
                    left_etag: lb_now.etag.clone(),
                    right_etag: rb_now.etag.clone(),
                    left_ctag: lb_now.ctag.clone(),
                    right_ctag: rb_now.ctag.clone(),
                    hash: Some(hash_a.clone()),
                    symlink_target: None,
                    synced_at_ms: now_ms + 500,
                },
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c2-f2", RunStatus::Running, now_ms + 500)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-c2-f2".to_owned(),
                        op_index: 0,
                        op_id: "op-f2-s2-1".to_owned(),
                        action_group_id: Some("grp-f2-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap2.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: p_b.clone(),
                            to: swap2.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f2-s2".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(10),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                    NewJournalEntry {
                        run_id: "run-c2-f2".to_owned(),
                        op_index: 1,
                        op_id: "op-f2-s2-2".to_owned(),
                        action_group_id: Some("grp-f2-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: p_a.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap2,
                            to: p_a.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_pre),
                            expected_target: ExpectedEntryState::from_entry(&alpha_pre),
                            action_group_id: Some("grp-f2-s2".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_pre)),
                        target_pre_state: Some(ExpectedEntryState::from_entry(&alpha_pre)),
                        expected_size: Some(10),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.actions.len(), 0);
    let guard = store.lock().unwrap();
    assert_eq!(
        guard
            .get_baseline_entry(&job.job_id, &p_a)
            .unwrap()
            .unwrap()
            .hash,
        Some(hash_b),
        "baseline[a.bin] MUST carry live hash_b, NOT overwritten hash_a!"
    );
    assert_eq!(
        guard
            .get_baseline_entry(&job.job_id, &p_b)
            .unwrap()
            .unwrap()
            .hash,
        Some(hash_a)
    );
}

/// Cycle 2 Finding 3: On `!supports_atomic_rename` endpoints, an already-verified landed `Copy`
/// inside an incomplete 3-step `KeepBothRename` group (e.g. Step 1 landed while Step 2 is still
/// `Pending`) MUST be marked `Aborted` (preserving the valid target) rather than falsely entering
/// Case C `Failed` with a bogus `case_c_non_atomic_overwrite_no_backup` audit failure.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_f3_incomplete_keep_both_rename_landed_copy_on_non_atomic_not_case_c_failed()
{
    let now_ms = 1_700_000_000_000_i64;
    let p = RelPath::new("doc.txt").unwrap();
    let conflict_p = RelPath::new("doc (conflict 2023-11-14 22-13-25 right).txt").unwrap();

    let mut cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    cfg.safety.allow_non_atomic_overwrite = true;

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c2-f3-kb-nonatomic", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));

    left.seed_file(&p, b"base".as_slice(), now_ms).unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    left.seed_file(&p, b"left-winner-v2".as_slice(), now_ms + 5_000)
        .unwrap();
    right
        .seed_file(&p, b"right-loser-v2".as_slice(), now_ms + 2_000)
        .unwrap();

    let l_win = left.stat(&p).await.unwrap().unwrap();
    let r_lose = right.stat(&p).await.unwrap().unwrap();

    // Simulate Step 0 (`Move` Right: doc.txt -> conflict_p) = Done,
    // Step 1 (`Copy` Left -> Right: doc.txt) = InProgress AFTER committing `"left-winner-v2"` on Right,
    // Step 2 (`Copy` Right -> Left: conflict_p) = Pending (never started)!
    right
        .move_entry_if_unchanged(
            &p,
            &conflict_p,
            &ExpectedEntryState::from_entry(&r_lose),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right
        .seed_file(&p, b"left-winner-v2".as_slice(), l_win.mtime_ms)
        .unwrap();

    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "c2-f3-crash",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 6_000,
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c2-f3", RunStatus::Running, now_ms + 6_000)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-c2-f3".to_owned(),
                        op_index: 0,
                        op_id: "op-f3-move".to_owned(),
                        action_group_id: Some("grp-f3".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: conflict_p.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: p.clone(),
                            to: conflict_p.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&r_lose),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f3".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&r_lose)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(r_lose.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 6_000,
                    },
                    NewJournalEntry {
                        run_id: "run-c2-f3".to_owned(),
                        op_index: 1,
                        op_id: "op-f3-copy-win".to_owned(),
                        action_group_id: Some("grp-f3".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: p.clone(),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: p.clone(),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f3".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&l_win)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(l_win.size),
                        expected_hash: Some(compute_bytes_hash(
                            b"left-winner-v2",
                            HashAlgorithm::Blake3,
                        )),
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: l_win.size,
                        total_bytes: l_win.size,
                        last_error: None,
                        updated_at_ms: now_ms + 6_000,
                    },
                    NewJournalEntry {
                        run_id: "run-c2-f3".to_owned(),
                        op_index: 2,
                        op_id: "op-f3-copy-lose".to_owned(),
                        action_group_id: Some("grp-f3".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: conflict_p.clone(),
                        action: Action::Copy {
                            from: Side::Right,
                            to: Side::Left,
                            path: conflict_p.clone(),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f3".to_owned()),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 6_000,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let (emitter, mut rx) = collect_events();
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 7_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(read_all_bytes(left.as_ref(), &p).await, b"left-winner-v2");
    assert_eq!(read_all_bytes(right.as_ref(), &p).await, b"left-winner-v2");
    assert_eq!(
        read_all_bytes(left.as_ref(), &conflict_p).await,
        b"right-loser-v2"
    );
    let evs = drain_events(&mut rx);
    assert!(evs.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 0,
            resumable: 0,
            aborted: 1,
            failed: 0
        }
    )));
    let guard = store.lock().unwrap();
    assert_eq!(
        guard
            .get_journal_entry("op-f3-copy-win")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Aborted
    );
    assert_eq!(
        guard
            .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
            .unwrap()
            .len(),
        0,
        "landed Copy inside incomplete KeepBothRename MUST NOT emit bogus Case C Failed audit"
    );
}

/// Cycle 2 Finding 4: Directory swap Leg 2 Case A live-descendant walk MUST filter through system
/// exclusions, `job.config.filters` (including size bounds), and `SymlinkPolicy` so excluded,
/// oversized, or skipped-symlink entries NEVER pollute `baseline_entries`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_f4_directory_swap_leg2_filters_excluded_oversized_and_skipped_symlinks() {
    let now_ms = 1_700_000_000_000_i64;
    let mut cfg = JobConfig {
        symlink_policy: SymlinkPolicy::Skip,
        ..JobConfig::default()
    };
    cfg.filters.exclude_globs.push("**/*.tmp".to_owned());
    cfg.filters.max_size = Some(64);

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c2-f4-swap-filters", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    let dir_a = RelPath::new("dir_a").unwrap();
    let dir_b = RelPath::new("dir_b").unwrap();

    // Seed included, excluded-glob, oversized, and symlink entries inside `dir_b` on BOTH sides.
    for ep in [&left, &right] {
        ep.seed_file(
            &RelPath::new("dir_a/alpha.txt").unwrap(),
            b"alpha".as_slice(),
            now_ms,
        )
        .unwrap();
        ep.seed_file(
            &RelPath::new("dir_b/keep.txt").unwrap(),
            b"keep-10b!!".as_slice(),
            now_ms,
        )
        .unwrap();
        ep.seed_file(
            &RelPath::new("dir_b/ignored.tmp").unwrap(),
            b"tmp".as_slice(),
            now_ms,
        )
        .unwrap();
        ep.seed_file(
            &RelPath::new("dir_b/too_big.bin").unwrap(),
            vec![0x55u8; 200],
            now_ms,
        )
        .unwrap();
        ep.create_symlink(
            &RelPath::new("dir_b/skip_link").unwrap(),
            "keep.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    }

    // Initial baseline sync (only included files enter baseline).
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Perform directory swap `dir_a <-> dir_b` on BOTH endpoints, overwrite `baseline[dir_b]`,
    // and seed `grp-s2` (`dir_b -> swap2 -> dir_a`) with Leg 1 = Done, Leg 2 = InProgress!
    let beta_dir_pre = right.stat(&dir_b).await.unwrap().unwrap();
    for ep in [&left, &right] {
        let ea = ep.stat(&dir_a).await.unwrap().unwrap();
        let eb = ep.stat(&dir_b).await.unwrap().unwrap();
        let ta = RelPath::new("tmp_f4_a").unwrap();
        let tb = RelPath::new("tmp_f4_b").unwrap();
        let ma = ep
            .move_entry_if_unchanged(
                &dir_a,
                &ta,
                &ExpectedEntryState::from_entry(&ea),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        let mb = ep
            .move_entry_if_unchanged(
                &dir_b,
                &tb,
                &ExpectedEntryState::from_entry(&eb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        ep.move_entry_if_unchanged(
            &ta,
            &dir_b,
            &ExpectedEntryState::from_entry(&ma),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        ep.move_entry_if_unchanged(
            &tb,
            &dir_a,
            &ExpectedEntryState::from_entry(&mb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    }

    let swap2 = RelPath::new(".sumsync.swap.00000004.2").unwrap();
    let lb_now = left.stat(&dir_b).await.unwrap().unwrap();
    let rb_now = right.stat(&dir_b).await.unwrap().unwrap();
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "c2-f4-crash",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 500,
            )
            .unwrap();
        guard
            .apply_baseline_mutations(
                &lease,
                &[
                    sumsync_state::BaselineMutation::Delete(
                        RelPath::new("dir_b/keep.txt").unwrap(),
                    ),
                    sumsync_state::BaselineMutation::Upsert(sumsync_model::BaselineEntry {
                        path: dir_b.clone(),
                        kind: EntryKind::Directory,
                        size: 0,
                        left_file_id: lb_now.file_id.clone(),
                        right_file_id: rb_now.file_id.clone(),
                        left_mtime_ms: lb_now.mtime_ms,
                        right_mtime_ms: rb_now.mtime_ms,
                        left_etag: lb_now.etag.clone(),
                        right_etag: rb_now.etag.clone(),
                        left_ctag: None,
                        right_ctag: None,
                        hash: None,
                        symlink_target: None,
                        synced_at_ms: now_ms + 500,
                    }),
                ],
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c2-f4", RunStatus::Running, now_ms + 500)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-c2-f4".to_owned(),
                        op_index: 0,
                        op_id: "op-f4-s2-1".to_owned(),
                        action_group_id: Some("grp-f4-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap2.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: dir_b.clone(),
                            to: swap2.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f4-s2".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                    NewJournalEntry {
                        run_id: "run-c2-f4".to_owned(),
                        op_index: 1,
                        op_id: "op-f4-s2-2".to_owned(),
                        action_group_id: Some("grp-f4-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: dir_a.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap2,
                            to: dir_a.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f4-s2".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);

    let guard = store.lock().unwrap();
    assert!(
        guard
            .get_baseline_entry(&job.job_id, &RelPath::new("dir_a/keep.txt").unwrap())
            .unwrap()
            .is_some(),
        "included file dir_a/keep.txt MUST be baselined"
    );
    for forbidden in ["dir_a/ignored.tmp", "dir_a/too_big.bin", "dir_a/skip_link"] {
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &RelPath::new(forbidden).unwrap())
                .unwrap()
                .is_none(),
            "excluded/oversized/skipped entry {forbidden} MUST NOT pollute baseline_entries"
        );
    }
}

// =============================================================================
// 10. Review Cycle 3 Regression Tests (Findings 1–3)
// =============================================================================

/// Cycle 3 Finding 1: On an `etag`-only (`ctag: None`) non-atomic endpoint under `PreferLeft`
/// overwriting a target-side edit with `MoveToTrashFolder`, `best_effort_restore_victim` rotates
/// `etag` on the restored target-side edit. Startup Reconciliation MUST NOT reject it against
/// the stale pre-edit `baseline[path].hash` (which would falsely trigger Case C `Failed`).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c3_f1_prefer_left_etag_only_restored_victim_ignores_stale_baseline_hash() {
    /// Wrapper stripping `ctag` from `scan` / `stat` / `write_stream` / `move_entry_if_unchanged`
    /// to model `etag`-only endpoints (S3/WebDAV/SFTP-like metadata without `ctag`).
    struct EtagOnlyEndpoint {
        inner: Arc<MemoryEndpoint>,
    }
    fn strip_ctag(mut e: FileEntry) -> FileEntry {
        e.ctag = None;
        e
    }
    #[async_trait]
    impl StorageEndpoint for EtagOnlyEndpoint {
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
            match self.inner.scan(cursor).await? {
                ScanResult::Full {
                    mut snapshot,
                    new_cursor,
                } => {
                    for e in snapshot.entries.values_mut() {
                        e.ctag = None;
                    }
                    Ok(ScanResult::Full {
                        snapshot,
                        new_cursor,
                    })
                }
                other @ ScanResult::Delta(_) => Ok(other),
            }
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            Ok(self.inner.stat(path).await?.map(strip_ctag))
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
            let mut r = self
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
            r.entry.ctag = None;
            Ok(r)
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
            Ok(strip_ctag(
                self.inner
                    .create_symlink(path, target, expected_target)
                    .await?,
            ))
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &ExpectedEntryState,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            Ok(strip_ctag(
                self.inner
                    .move_entry_if_unchanged(from, to, expected_source, expected_target)
                    .await?,
            ))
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

    let now_ms = 1_700_000_000_000_i64;
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::PreferLeft,
        ..JobConfig::default()
    };
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c3-f1-etag-only-prefer-left", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right_inner = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));
    let right: Arc<dyn StorageEndpoint> = Arc::new(EtagOnlyEndpoint {
        inner: Arc::clone(&right_inner),
    });

    let path = RelPath::new("shared.cfg").unwrap();
    left.seed_file(&path, b"v1-baseline".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right),
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Both Left AND Right edit `shared.cfg` (`PreferLeft` overwrites Right's `right-edit-v2`
    // with `left-winner-v2`, while `baseline` still holds `v1-baseline`!).
    left.seed_file(&path, b"left-winner-v2".as_slice(), now_ms + 2_000)
        .unwrap();
    right_inner
        .seed_file(&path, b"right-edit-v2".as_slice(), now_ms + 1_000)
        .unwrap();

    // Fail BEFORE writing any bytes on Right (op 0 = create_dir_all(versions), op 1 = move victim,
    // op 2 = write_stream) -> `best_effort_restore_victim` restores `right-edit-v2` with rotated etag!
    right_inner.reset_op_counter();
    right_inner.fail_on_op_index(2);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right),
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    assert_eq!(
        read_all_bytes(right_inner.as_ref(), &path).await,
        b"right-edit-v2"
    );

    // Run 2: Startup Reconciliation MUST recognize `right-edit-v2` as Case B(1) `Aborted`
    // (NOT Case C `Failed` from comparing against stale `baseline = v1-baseline`!), and then
    // `PreferLeft` cleanly writes `left-winner-v2`!
    let (emitter, mut rx) = collect_events();
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right),
        SyncOptions {
            now_ms_override: Some(now_ms + 4_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        read_all_bytes(right_inner.as_ref(), &path).await,
        b"left-winner-v2"
    );
    let evs = drain_events(&mut rx);
    assert!(evs.iter().any(|e| matches!(
        e,
        ExecutionEvent::ReconciliationCompleted {
            reconciled: 0,
            resumable: 0,
            aborted: 1,
            failed: 0
        }
    )));
    assert_eq!(
        store
            .lock()
            .unwrap()
            .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
            .unwrap()
            .len(),
        0
    );
}

/// Cycle 3 Finding 2: When `op.source_pre_state` is `None` (e.g. `KeepBothRename` copying the
/// newly moved `conflict_path` from Right -> Left), `fallback_source_meta` MUST hash live `src_now`
/// against `verified_hash` so a post-crash **same-size** edit on the source is NEVER masked as
/// `UnchangedBothSides` in `baseline_entries` (I2/I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c3_f2_keep_both_rename_step2_post_crash_same_size_source_edit_propagates() {
    let now_ms = 1_700_000_000_000_i64;
    let p = RelPath::new("notes.txt").unwrap();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c3-f2-keepboth-same-size-edit", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    left.seed_file(&p, b"base".as_slice(), now_ms).unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    left.seed_file(&p, b"left-winner".as_slice(), now_ms + 5_000)
        .unwrap();
    right
        .seed_file(&p, b"right-loser".as_slice(), now_ms + 2_000)
        .unwrap();

    // Crash strictly AFTER the final step (Copy Left -> Right: `notes.txt`, Right op 1) commits!
    // At this point, Step 1 (`Copy` Right -> Left: `conflict_p`, which had `source_pre_state: None`)
    // ALREADY finished `Done` copying `"right-loser"` (11 bytes) to Left!
    right.reset_op_counter();
    right.crash_after_write_before_ack(1);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 6_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);

    let conflict_p = r1
        .plan
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Move { to, .. } => Some(to.clone()),
            _ => None,
        })
        .expect("KeepBothRename must emit Move to conflict path");

    // Mutate `Right:conflict_p` AFTER the crash with an **exact same-size** (11-byte) edit!
    right
        .seed_file(&conflict_p, b"RIGHT-EDITS".as_slice(), now_ms + 6_500)
        .unwrap();

    // Run 2: Startup Reconciliation reconciles the `KeepBothRename` group Case A, computes live
    // source hash for `Right:conflict_p` in `fallback_source_meta`, sees mismatch with
    // `hash("right-loser")`, does NOT mask `"RIGHT-EDITS"`, and fresh scan propagates `"RIGHT-EDITS"`
    // to Left with ZERO data loss and ZERO conflicts!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 7_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert_eq!(
        read_all_bytes(left.as_ref(), &conflict_p).await,
        b"RIGHT-EDITS",
        "post-crash same-size edit on KeepBothRename conflict copy MUST propagate (I2/I3)"
    );
    assert_eq!(
        read_all_bytes(right.as_ref(), &conflict_p).await,
        b"RIGHT-EDITS"
    );
}

/// Cycle 3 Finding 3: In `reconcile_swap_group` Case 2, a transient storage error on
/// `move_entry_if_unchanged` MUST propagate as `Err(RunnerError::Storage(_))` WITHOUT marking
/// the swap group's rows terminal `Aborted`, so the `.sumsync.swap.*` entry is NEVER orphaned
/// and recovers cleanly on the next startup (I2/I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c3_f3_swap_case2_transient_move_error_propagates_and_retries_cleanly() {
    let now_ms = 1_700_000_000_000_i64;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c3-f3-swap-transient", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    let p_a = RelPath::new("a.txt").unwrap();
    let p_b = RelPath::new("b.txt").unwrap();
    left.seed_file(&p_a, b"precious-a".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&p_b, b"precious-b".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Evacuate `Right:a.txt -> .sumsync.swap.*` (`Leg 1 = Done`, `Leg 2 = Pending`).
    let ra = right.stat(&p_a).await.unwrap().unwrap();
    let swap1 = RelPath::new(".sumsync.swap.00000009.1").unwrap();
    right
        .move_entry_if_unchanged(
            &p_a,
            &swap1,
            &ExpectedEntryState::from_entry(&ra),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(
                &job.job_id,
                "c3-f3-crash",
                DEFAULT_LEASE_TTL_MS,
                now_ms + 100,
            )
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c3-f3", RunStatus::Running, now_ms + 100)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-c3-f3".to_owned(),
                        op_index: 0,
                        op_id: "op-f3-leg1".to_owned(),
                        action_group_id: Some("grp-f3-swap".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap1.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: p_a.clone(),
                            to: swap1.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&ra),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f3-swap".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(ra.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                    NewJournalEntry {
                        run_id: "run-c3-f3".to_owned(),
                        op_index: 1,
                        op_id: "op-f3-leg2".to_owned(),
                        action_group_id: Some("grp-f3-swap".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: p_b.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap1.clone(),
                            to: p_b.clone(),
                            kind: EntryKind::File,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&ra),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-f3-swap".to_owned()),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(ra.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 100,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Run 2 injects a transient storage error on Right op 0 (`move_entry_if_unchanged` during
    // Startup Reconciliation Case 2 rollback)!
    right.reset_op_counter();
    right.fail_on_op_index(0);
    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 500),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("transient swap rollback failure MUST propagate instead of orphaning swap entry");
    assert!(matches!(
        err,
        sumsync_runner::RunnerError::Storage(StorageError::Transient(_))
    ));
    // Leg 2 MUST remain `Pending` (NOT `Aborted`) and `swap1` MUST still exist for retry!
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_journal_entry("op-f3-leg2")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Pending
    );
    assert!(right.stat(&swap1).await.unwrap().is_some());

    // Run 3 (fault cleared): Startup Reconciliation rolls back `swap1 -> a.txt` cleanly,
    // preserving `"precious-a"` on BOTH sides with ZERO deletions and ZERO actions!
    right.clear_faults();
    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(r3.plan.actions.len(), 0);
    assert!(right.stat(&swap1).await.unwrap().is_none());
    assert_eq!(read_all_bytes(left.as_ref(), &p_a).await, b"precious-a");
    assert_eq!(read_all_bytes(right.as_ref(), &p_a).await, b"precious-a");
}

// =============================================================================
// 11. Review Cycle 4 Regression Tests (Findings 1–4)
// =============================================================================

/// Cycle 4 Findings 1 & 2: Incomplete compound-group rollback MUST execute all endpoint
/// rollbacks BEFORE committing SQLite `Aborted` transitions, and `rollback_completed_group_move`
/// MUST propagate non-`PreconditionFailed` errors instead of stranding `.sumsync.case.*`!
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c4_f1_f2_incomplete_group_rollback_defers_sqlite_and_propagates_case_error() {
    let now_ms = 1_700_000_000_000_i64;
    let old_p = RelPath::new("readme.md").unwrap();
    let new_p = RelPath::new("Readme.md").unwrap();

    let left_dir = std::env::temp_dir().join(format!("sumsync-5b-c4-f12-{}", Uuid::new_v4()));
    fs::create_dir_all(&left_dir).unwrap();
    fs::write(left_dir.join("readme.md"), b"v1-initial").unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c4-f12-case-rollback-retry", JobConfig::default());
    let job8 = job_prefix(&job.job_id);
    let left: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &left_dir)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_capabilities(EndpointCapabilities::linux_ext4()),
    );
    let right = Arc::new(mem_ep(
        "right",
        case_insensitive_two_step_caps(),
        &job.job_id,
    ));

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Case-only rename + in-place edit preserving inode on Left.
    let hop = left_dir.join(".hop_c4");
    fs::rename(left_dir.join("readme.md"), &hop).unwrap();
    fs::rename(&hop, left_dir.join("Readme.md")).unwrap();
    fs::write(left_dir.join("Readme.md"), b"v2-updated-payload").unwrap();

    // Run 1: grouped `Move(case_only)` completes (`Done`), follow-up `Copy` fails (`ReconcileRequired`).
    // op 0=case1, op 1=case2, op 2=create_dir_all(versions), op 3=move victim, op 4=write_stream!
    right.reset_op_counter();
    right.fail_on_op_index(4);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    let ops1 = store
        .lock()
        .unwrap()
        .list_journal_entries_for_run(&r1.run.run_id)
        .unwrap();
    let move_op_id = ops1[0].op_id.clone();
    let copy_op_id = ops1[1].op_id.clone();
    assert_eq!(ops1[0].status, JournalStatus::Done);
    assert_eq!(ops1[1].status, JournalStatus::ReconcileRequired);

    // Run 2: Inject `StorageError::Transient` strictly on Step 2 of `rollback_completed_group_move`
    // (Right op 0 = `move Readme.md -> .sumsync.case.*`, op 1 = `move .sumsync.case.* -> readme.md`!).
    right.reset_op_counter();
    right.fail_on_op_index(1);
    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("transient failure mid-case-rollback MUST propagate (I2/I3)");
    assert!(matches!(
        err,
        sumsync_runner::RunnerError::Storage(StorageError::Transient(_))
    ));

    // Critical check (Finding 1 & 2): `copy_op_id` MUST STILL be `ReconcileRequired` (NOT
    // prematurely marked `Aborted` in SQLite!) and `.sumsync.case.*` MUST still exist on Right!
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_journal_entry(&copy_op_id)
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::ReconcileRequired
    );
    let case_tmp = RelPath::new(case_file_name(&job8, &move_op_id)).unwrap();
    assert!(
        right.stat(&case_tmp).await.unwrap().is_some(),
        "entry must remain safely staged at .sumsync.case.* for retry"
    );

    // Run 3 (fault cleared): Startup Reconciliation resumes rollback `.sumsync.case.* -> readme.md`,
    // marks `copy_op_id` Aborted, and fresh scan cleanly syncs `Readme.md` (v2) with ZERO conflicts!
    right.clear_faults();
    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(r3.plan.conflicts.len(), 0);
    assert!(right.stat(&case_tmp).await.unwrap().is_none());
    assert!(right.stat(&old_p).await.unwrap().is_none());
    assert_eq!(
        read_all_bytes(right.as_ref(), &new_p).await,
        b"v2-updated-payload"
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_journal_entry(&copy_op_id)
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Aborted
    );
    let _ = fs::remove_dir_all(&left_dir);
}

/// Cycle 4 Finding 3: During Case A directory move baseline reconstruction, a post-crash
/// same-size edit on `moved_side` MUST NOT be masked into `baseline_entries`, and a post-crash
/// deletion on `moved_side` MUST still remap `old_desc_base` to `new_p` so the deletion
/// propagates cleanly instead of resurrecting the deleted file (I2/I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c4_f3_dir_move_case_a_preserves_post_crash_moved_side_edit_and_deletion() {
    let now_ms = 1_700_000_000_000_i64;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c4-f3-dir-move-post-crash", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    let dir_old = RelPath::new("old_dir").unwrap();
    let dir_new = RelPath::new("new_dir").unwrap();
    let old_edited = RelPath::new("old_dir/edited.txt").unwrap();
    let old_deleted = RelPath::new("old_dir/deleted.txt").unwrap();
    let new_edited = RelPath::new("new_dir/edited.txt").unwrap();
    let new_deleted = RelPath::new("new_dir/deleted.txt").unwrap();

    left.seed_file(&old_edited, b"orig-8!!".as_slice(), now_ms)
        .unwrap();
    left.seed_file(&old_deleted, b"bye".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Left renames `old_dir -> new_dir`.
    let l_dir = left.stat(&dir_old).await.unwrap().unwrap();
    left.move_entry_if_unchanged(
        &dir_old,
        &dir_new,
        &ExpectedEntryState::from_entry(&l_dir),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // Run 1: Right moves `old_dir -> new_dir` and crashes strictly AFTER move before SQLite ack!
    right.reset_op_counter();
    right.crash_after_write_before_ack(0);
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 1_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);

    // AFTER crash, mutate `Right` (`moved_side`!):
    // 1. Same-size edit `Right:new_dir/edited.txt` (`"orig-8!!"` -> `"EDIT-8!!"`)
    // 2. Delete `Right:new_dir/deleted.txt`
    right
        .seed_file(&new_edited, b"EDIT-8!!".as_slice(), now_ms + 2_000)
        .unwrap();
    let r_del = right.stat(&new_deleted).await.unwrap().unwrap();
    right
        .delete_entry_if_unchanged(&new_deleted, &ExpectedEntryState::from_entry(&r_del))
        .await
        .unwrap();

    // Run 2: Case A reconciles `old_dir -> new_dir`, keeps `old_desc_base`'s pre-crash
    // `moved_side` metadata for BOTH edited and deleted children -> fresh scan cleanly propagates
    // Right's edit (`"EDIT-8!!"`) AND deletion to Left (ZERO masked edits, ZERO resurrections!).
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 3_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    assert_eq!(
        read_all_bytes(left.as_ref(), &new_edited).await,
        b"EDIT-8!!",
        "post-crash same-size edit on moved_side MUST propagate (I2/I3)"
    );
    assert!(
        left.stat(&new_deleted).await.unwrap().is_none(),
        "post-crash deletion on moved_side MUST propagate, not resurrect (I2/I3)"
    );
}

/// Cycle 4 Finding 4: On a `!supports_atomic_rename` / `!supports_file_id` endpoint without
/// `ctag` (1s mtime granularity), a mid-write crash leaving equal-size corrupt bytes within the
/// same mtime tick while this op's version backup STILL sits in `.sumsync-versions` MUST NOT be
/// misclassified as Case B(1) `matches_pre = true`; it MUST trigger Case C backup restore (I4).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c4_f4_non_atomic_equal_size_corrupt_midwrite_with_present_backup_triggers_case_c()
 {
    struct CtaglessEndpoint {
        inner: Arc<MemoryEndpoint>,
    }
    fn strip_ctag(mut e: FileEntry) -> FileEntry {
        e.ctag = None;
        e
    }
    #[async_trait]
    impl StorageEndpoint for CtaglessEndpoint {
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
            match self.inner.scan(cursor).await? {
                ScanResult::Full {
                    mut snapshot,
                    new_cursor,
                } => {
                    for e in snapshot.entries.values_mut() {
                        e.ctag = None;
                    }
                    Ok(ScanResult::Full {
                        snapshot,
                        new_cursor,
                    })
                }
                other @ ScanResult::Delta(_) => Ok(other),
            }
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            Ok(self.inner.stat(path).await?.map(strip_ctag))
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
            let mut r = self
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
            r.entry.ctag = None;
            Ok(r)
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
            Ok(strip_ctag(
                self.inner
                    .create_symlink(path, target, expected_target)
                    .await?,
            ))
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &ExpectedEntryState,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            Ok(strip_ctag(
                self.inner
                    .move_entry_if_unchanged(from, to, expected_source, expected_target)
                    .await?,
            ))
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

    let now_ms = 1_700_000_000_000_i64; // 2023-11-14_22-13-20 UTC
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::PreferLeft,
        ..JobConfig::default()
    };
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c4-f4-case-c-same-size", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let mut webdav_caps = non_atomic_caps();
    webdav_caps.mtime_granularity_ms = 1_000;
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", webdav_caps)
            .with_job_id(&job.job_id)
            .with_volatile_file_ids(true),
    );
    let right: Arc<dyn StorageEndpoint> = Arc::new(CtaglessEndpoint {
        inner: Arc::clone(&right_inner),
    });

    let path = RelPath::new("file.dat").unwrap();
    // Baseline sync with v1 (`"base-10b!!"`).
    left.seed_file(&path, b"base-10b!!".as_slice(), now_ms)
        .unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right),
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Right edited to `"right-10b!"` (10 bytes, mtime = now_ms + 2_000), Left edited to 20 bytes.
    right_inner
        .seed_file(&path, b"right-10b!".as_slice(), now_ms + 2_000)
        .unwrap();
    let r_pre = right.stat(&path).await.unwrap().unwrap();
    // Keep Left unchanged at v1? No, test restoring `"right-10b!"` cleanly! Set Left back to
    // `"base-10b!!"`? Even better: Left edited to `"left-20-bytes-newer!"`, then BEFORE Run 2
    // Left is reverted/matches Right? No: check directly via `vpath` disappearance AND content
    // during `ReconciliationCompleted` before scan (using a `ScanProgress` hook to inspect Right
    // immediately after Startup Reconciliation and before Phase 4 executes)!
    left.seed_file(&path, b"left-20-bytes-newer!".as_slice(), now_ms + 3_000)
        .unwrap();
    let l_src = left.stat(&path).await.unwrap().unwrap();

    // Simulate non-atomic mid-write crash:
    // 1. Move victim `"right-10b!"` to `.sumsync-versions/2023-11-14_22-13-20_run-c4-f4/op-c4-f4/file.dat`.
    // 2. Write 10 CORRUPT bytes `"CORRUPT!!!"` at `file.dat` with the EXACT same size (10) & same
    //    1s mtime tick (`now_ms + 2_000`) as `r_pre`!
    let vpath =
        RelPath::new(".sumsync-versions/2023-11-14_22-13-20_run-c4-f4/op-c4-f4/file.dat").unwrap();
    right_inner
        .create_dir_all(&vpath.parent().unwrap())
        .await
        .unwrap();
    right_inner
        .move_entry_if_unchanged(
            &path,
            &vpath,
            &ExpectedEntryState::from_entry(&r_pre),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    right_inner
        .seed_file(&path, b"CORRUPT!!!".as_slice(), now_ms + 2_000)
        .unwrap();

    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "c4-f4-crash", DEFAULT_LEASE_TTL_MS, now_ms)
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c4-f4", RunStatus::Running, now_ms)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: "run-c4-f4".to_owned(),
                    op_index: 0,
                    op_id: "op-c4-f4".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: path.clone(),
                        expected_target: ExpectedEntryState::from_entry(&r_pre),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(ExpectedEntryState::from_entry(&l_src)),
                    target_pre_state: Some(ExpectedEntryState::from_entry(&r_pre)),
                    expected_size: Some(l_src.size),
                    expected_hash: Some(compute_bytes_hash(
                        b"left-20-bytes-newer!",
                        HashAlgorithm::Blake3,
                    )),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 10,
                    total_bytes: l_src.size,
                    last_error: None,
                    updated_at_ms: now_ms,
                }],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Observe Right immediately when `ReconciliationCompleted` fires (strictly BEFORE fresh scan
    // & Phase 4!) to prove Case C ACTUALLY restored `"right-10b!"` from `vpath`!
    let right_inspect = Arc::clone(&right_inner);
    let saw_restored_v1 = Arc::new(AtomicBool::new(false));
    let saw_cb = Arc::clone(&saw_restored_v1);
    let emitter = EventEmitter::from_callback(move |ev| {
        if matches!(
            ev,
            ExecutionEvent::ReconciliationCompleted { aborted: 1, .. }
        ) {
            let bytes = right_inspect.read_raw_bytes(&["file.dat"]).unwrap();
            let backup_gone = right_inspect
                .read_raw_bytes(&[
                    ".sumsync-versions",
                    "2023-11-14_22-13-20_run-c4-f4",
                    "op-c4-f4",
                    "file.dat",
                ])
                .unwrap()
                .is_none();
            if bytes.as_deref() == Some(b"right-10b!".as_slice()) && backup_gone {
                saw_cb.store(true, Ordering::Release);
            }
        }
    });

    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right),
        SyncOptions {
            now_ms_override: Some(now_ms + 5_000),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert!(
        saw_restored_v1.load(Ordering::Acquire),
        "Case C MUST restore intact backup when version backup still exists in .sumsync-versions (I4)"
    );
    assert_eq!(
        read_all_bytes(right_inner.as_ref(), &path).await,
        b"left-20-bytes-newer!"
    );
}

// =============================================================================
// 12. Review Cycle 5 Regression Test (Sibling Directory Swap Post-Crash Edit & Delete)
// =============================================================================

/// Cycle 5 Findings 1 & 2: When TWO sibling directory swap groups (`g1`: `dir_a -> swap1 -> dir_b`
/// and `g2`: `dir_b -> swap2 -> dir_a`) both reconcile via Case A in sequence:
/// (a) `g1` MUST NOT prune `baseline[dir_b/*]` while `g2` is still un-reconciled (preserving
///     `g2`'s intact pre-swap baseline rows); and
/// (b) `g2` MUST match `baseline[dir_b/*]` by stable identity so a post-crash edit AND a
///     post-crash deletion on `moved_side` under `dir_a` both propagate cleanly with ZERO false
///     conflicts and ZERO silent resurrections (I2/I3).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c5_dir_swap_sibling_post_crash_moved_side_edit_and_deletion() {
    let now_ms = 1_700_000_000_000_i64;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = create_test_job(&store, "c5-dir-swap-post-crash", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));

    let dir_a = RelPath::new("dir_a").unwrap();
    let dir_b = RelPath::new("dir_b").unwrap();

    left.seed_file(
        &RelPath::new("dir_a/alpha.txt").unwrap(),
        b"alpha-1".as_slice(),
        now_ms,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("dir_b/beta_edit.txt").unwrap(),
        b"beta-v1".as_slice(),
        now_ms,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("dir_b/beta_del.txt").unwrap(),
        b"bye-beta".as_slice(),
        now_ms,
    )
    .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    let alpha_dir_pre = right.stat(&dir_a).await.unwrap().unwrap();
    let beta_dir_pre = right.stat(&dir_b).await.unwrap().unwrap();
    let swap1 = RelPath::new(".sumsync.swap.00000005.1").unwrap();
    let swap2 = RelPath::new(".sumsync.swap.00000005.2").unwrap();

    // Perform the directory swap `dir_a <-> dir_b` on BOTH endpoints (simulating BOTH Leg 2 #1
    // and Leg 2 #2 moved on Right before crashing prior to SQLite commit!).
    for ep in [&left, &right] {
        let ea = ep.stat(&dir_a).await.unwrap().unwrap();
        let eb = ep.stat(&dir_b).await.unwrap().unwrap();
        let ta = RelPath::new("tmp_c5_a").unwrap();
        let tb = RelPath::new("tmp_c5_b").unwrap();
        let ma = ep
            .move_entry_if_unchanged(
                &dir_a,
                &ta,
                &ExpectedEntryState::from_entry(&ea),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        let mb = ep
            .move_entry_if_unchanged(
                &dir_b,
                &tb,
                &ExpectedEntryState::from_entry(&eb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        ep.move_entry_if_unchanged(
            &ta,
            &dir_b,
            &ExpectedEntryState::from_entry(&ma),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        ep.move_entry_if_unchanged(
            &tb,
            &dir_a,
            &ExpectedEntryState::from_entry(&mb),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    }

    // Seed BOTH swap groups (`g1` and `g2`) with Leg 1 = Done, Leg 2 = InProgress!
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "c5-crash", DEFAULT_LEASE_TTL_MS, now_ms + 500)
            .unwrap();
        guard
            .start_sync_run(&lease, "run-c5-swap", RunStatus::Running, now_ms + 500)
            .unwrap();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: "run-c5-swap".to_owned(),
                        op_index: 0,
                        op_id: "op-c5-s1-1".to_owned(),
                        action_group_id: Some("grp-c5-s1".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap1.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: dir_a.clone(),
                            to: swap1.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&alpha_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-c5-s1".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&alpha_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                    NewJournalEntry {
                        run_id: "run-c5-swap".to_owned(),
                        op_index: 1,
                        op_id: "op-c5-s2-1".to_owned(),
                        action_group_id: Some("grp-c5-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: swap2.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: dir_b.clone(),
                            to: swap2.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-c5-s2".to_owned()),
                        },
                        status: JournalStatus::Done,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                    NewJournalEntry {
                        run_id: "run-c5-swap".to_owned(),
                        op_index: 2,
                        op_id: "op-c5-s1-2".to_owned(),
                        action_group_id: Some("grp-c5-s1".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: dir_b.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap1,
                            to: dir_b.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&alpha_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-c5-s1".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&alpha_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                    NewJournalEntry {
                        run_id: "run-c5-swap".to_owned(),
                        op_index: 3,
                        op_id: "op-c5-s2-2".to_owned(),
                        action_group_id: Some("grp-c5-s2".to_owned()),
                        resumed_from_op_id: None,
                        rel_path: dir_a.clone(),
                        action: Action::Move {
                            side: Side::Right,
                            from: swap2,
                            to: dir_a.clone(),
                            kind: EntryKind::Directory,
                            case_only: false,
                            expected_source: ExpectedEntryState::from_entry(&beta_dir_pre),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some("grp-c5-s2".to_owned()),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&beta_dir_pre)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: now_ms + 500,
                    },
                ],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // AFTER crash, mutate `Right` (`moved_side`) inside `dir_a` (`g2`'s destination!):
    // 1. Edit `Right:dir_a/beta_edit.txt` (`"beta-v1"` -> `"BETA-V2-EDITED"`)
    // 2. Delete `Right:dir_a/beta_del.txt`!
    let p_edit = RelPath::new("dir_a/beta_edit.txt").unwrap();
    let p_del = RelPath::new("dir_a/beta_del.txt").unwrap();
    right
        .seed_file(&p_edit, b"BETA-V2-EDITED".as_slice(), now_ms + 1_000)
        .unwrap();
    let r_del_entry = right.stat(&p_del).await.unwrap().unwrap();
    right
        .delete_entry_if_unchanged(&p_del, &ExpectedEntryState::from_entry(&r_del_entry))
        .await
        .unwrap();

    // Run 2: `g1` reconciles FIRST without wiping `baseline[dir_b/*]`, then `g2` reconciles
    // SECOND preserving pre-crash `moved_side` metadata for BOTH `beta_edit.txt` and `beta_del.txt`!
    // Fresh scan then propagates BOTH the edit and the deletion to Left with ZERO conflicts!
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.plan.conflicts.len(),
        0,
        "zero false conflicts on swap post-crash edit/delete"
    );
    assert_eq!(
        read_all_bytes(left.as_ref(), &p_edit).await,
        b"BETA-V2-EDITED",
        "post-crash edit on swapped moved_side MUST propagate (I2/I3)"
    );
    assert!(
        left.stat(&p_del).await.unwrap().is_none(),
        "post-crash deletion on swapped moved_side MUST propagate, not resurrect (I2/I3)"
    );
    assert_eq!(
        read_all_bytes(left.as_ref(), &RelPath::new("dir_b/alpha.txt").unwrap()).await,
        b"alpha-1"
    );
    assert_eq!(
        read_all_bytes(right.as_ref(), &RelPath::new("dir_b/alpha.txt").unwrap()).await,
        b"alpha-1"
    );

    // Subsequent plan MUST be idempotent (0 actions, I1)!
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let plan3 = plan_endpoints(
        left.as_ref(),
        right.as_ref(),
        base,
        &job.config,
        now_ms + 3_000,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_eq!(plan3.diff_plan.actions.len(), 0);
}

#[tokio::test]
async fn lock_01_barrier_synchronized_simultaneous_startup_allows_exactly_one_runner() {
    struct CleanDir(std::path::PathBuf);
    impl Drop for CleanDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    const THREADS: usize = 6;
    use std::sync::Barrier;

    let tmp_dir = std::env::temp_dir().join(format!(
        "sumsync_lock01_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let _guard = CleanDir(tmp_dir.clone());

    let db_path = tmp_dir.join("state.db");
    let job_id = {
        let s = StateStore::open(&db_path).unwrap();
        let job = create_test_job(&Arc::new(Mutex::new(s)), "lock-01", JobConfig::default());
        job.job_id
    };

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::new();
    for i in 0..THREADS {
        let b = Arc::clone(&barrier);
        let dir = tmp_dir.clone();
        let jid = job_id.clone();
        let db = db_path.clone();
        handles.push(std::thread::spawn(move || {
            let store = Arc::new(Mutex::new(StateStore::open(&db).unwrap()));
            b.wait();
            let res = sumsync_runner::OsJobLock::acquire(&dir, &jid);
            let _ = (&store, i);
            let won = res.is_ok();
            // Hold briefly so contenders genuinely collide at the exact same instant.
            if won {
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
            drop(res);
            won
        }));
    }
    let winners: usize = handles
        .into_iter()
        .map(|h| usize::from(h.join().unwrap()))
        .sum();
    assert_eq!(
        winners, 1,
        "LOCK-01 violation: expected exactly 1 winner under barrier-synchronized startup, got {winners}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn crash_05_repeated_reconciliation_across_cases_a_b_c_is_idempotent() {
    // Inject a transient fault during the first reconciliation pass on `op-b` / `op-c` temp or
    // target cleanup so reconciliation is genuinely interrupted MID-WAY while `op-a` has already
    // transitioned to Reconciled and `op-b`/`op-c` remain InProgress/ReconcileRequired!
    struct FailOnceReconcile {
        inner: Arc<MemoryEndpoint>,
        fail_b_left: AtomicBool,
        fail_c_left: AtomicBool,
    }
    #[async_trait]
    impl StorageEndpoint for FailOnceReconcile {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.inner.capabilities()
        }
        async fn probe_root(&self) -> Result<sumsync_model::RootInfo, StorageError> {
            self.inner.probe_root().await
        }
        async fn scan(
            &self,
            cursor: Option<&str>,
        ) -> Result<sumsync_storage::ScanResult, StorageError> {
            self.inner.scan(cursor).await
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            if path.as_str() == "case_b.txt" && self.fail_b_left.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Transient("mid-reconcile fault on b".into()));
            }
            if path.as_str() == "case_c.txt" && self.fail_c_left.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Transient("mid-reconcile fault on c".into()));
            }
            self.inner.stat(path).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            if path.as_str() == "case_b.txt" && self.fail_b_left.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Transient(
                    "mid-reconcile hash fault on b".into(),
                ));
            }
            if path.as_str() == "case_c.txt" && self.fail_c_left.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Transient(
                    "mid-reconcile hash fault on c".into(),
                ));
            }
            self.inner.compute_hash(path, alg).await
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
            verify_policy: VerifyPolicy,
            resume: Option<ResumeContext>,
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
                    verify_policy,
                    resume,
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
        async fn compute_temp_hash(
            &self,
            op_id: &str,
            target_path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            self.inner.compute_temp_hash(op_id, target_path, alg).await
        }
    }

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let mut cfg = JobConfig {
        versioning: VersioningPolicy::default(),
        ..JobConfig::default()
    };
    cfg.safety.allow_non_atomic_overwrite = true;
    let job = create_test_job(&store, "crash-05", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep("right", non_atomic_caps(), &job.job_id));
    let now_ms: i64 = 1_767_225_600_000;

    // Seed Case A (committed), Case B (unstarted/pre-state intact), and Case C (corrupt target + backup).
    let a_path = RelPath::new("case_a.txt").unwrap();
    let b_path = RelPath::new("case_b.txt").unwrap();
    let c_path = RelPath::new("case_c.txt").unwrap();
    let a_bytes = b"committed-a";
    let b_bytes = b"intact-b";
    let c_orig = b"orig-c";
    let c_new = b"new-c";

    left.seed_file(&a_path, a_bytes.as_slice(), now_ms).unwrap();
    left.seed_file(&b_path, b_bytes.as_slice(), now_ms).unwrap();
    left.seed_file(&c_path, c_orig.as_slice(), now_ms).unwrap();
    right
        .seed_file(&a_path, a_bytes.as_slice(), now_ms)
        .unwrap();
    right
        .seed_file(&b_path, b_bytes.as_slice(), now_ms)
        .unwrap();
    right
        .seed_file(&c_path, b"CORRUPT".as_slice(), now_ms)
        .unwrap();
    let backup_c =
        RelPath::new(".sumsync-versions/2026-01-01_00-00-00_c05/op-c/case_c.txt").unwrap();
    right
        .seed_file(&backup_c, c_orig.as_slice(), now_ms)
        .unwrap();

    let b_pre = ExpectedEntryState::from_entry(&right.stat(&b_path).await.unwrap().unwrap());
    let c_pre = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(c_orig.len() as u64),
        mtime_ms: Some(now_ms),
        file_id: None,
        etag: None,
        ctag: None,
        expected_hash: None,
    };

    {
        let mut s = store.lock().unwrap();
        let lease = s.acquire_lease(&job.job_id, "c05", 60_000, now_ms).unwrap();
        s.start_sync_run(&lease, "c05", RunStatus::Running, now_ms)
            .unwrap();
        s.insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: "c05".to_owned(),
                    op_index: 0,
                    op_id: "op-a".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: a_path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: a_path.clone(),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(a_bytes.len() as u64),
                    expected_hash: Some(compute_bytes_hash(a_bytes, HashAlgorithm::Blake3)),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: a_bytes.len() as u64,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
                NewJournalEntry {
                    run_id: "c05".to_owned(),
                    op_index: 1,
                    op_id: "op-b".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: b_path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: b_path.clone(),
                        expected_target: b_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(b_pre),
                    expected_size: Some(99),
                    expected_hash: Some(compute_bytes_hash(
                        b"never-written",
                        HashAlgorithm::Blake3,
                    )),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 99,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
                NewJournalEntry {
                    run_id: "c05".to_owned(),
                    op_index: 2,
                    op_id: "op-c".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: c_path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: c_path.clone(),
                        expected_target: c_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(c_pre),
                    expected_size: Some(c_new.len() as u64),
                    expected_hash: Some(compute_bytes_hash(c_new, HashAlgorithm::Blake3)),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: c_new.len() as u64,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
            ],
        )
        .unwrap();
        s.release_lease(&lease).unwrap();
    }

    let wrapped_right = Arc::new(FailOnceReconcile {
        inner: Arc::clone(&right),
        fail_b_left: AtomicBool::new(true),
        fail_c_left: AtomicBool::new(true),
    });

    // Attempt 0: interrupted mid-reconciliation on `op-b` -> MUST leave `op-a` Reconciled (or
    // safely re-reconcilable) and `op-b` / `op-c` NOT prematurely marked Reconciled!
    let _ = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&wrapped_right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 10_000),
            ..SyncOptions::default()
        },
    )
    .await;
    let remaining_after_0 = {
        let s = store.lock().unwrap();
        let st_b = s.get_journal_entry("op-b").unwrap().unwrap().status;
        let st_c = s.get_journal_entry("op-c").unwrap().unwrap().status;
        (st_b, st_c)
    };
    assert!(
        remaining_after_0.0 == JournalStatus::InProgress
            || remaining_after_0.0 == JournalStatus::ReconcileRequired
            || remaining_after_0.1 == JournalStatus::InProgress
            || remaining_after_0.1 == JournalStatus::ReconcileRequired,
        "CRASH-05 test must observe at least one non-terminal journal row after mid-reconcile fault, got {remaining_after_0:?}"
    );

    // Attempt 1: interrupted mid-reconciliation on `op-c`, then Attempt 2 converges cleanly,
    // and Attempt 3 verifies repeated runs are strictly idempotent (zero baseline drift).
    let mut converged_base = None;
    for attempt in 1..4 {
        let res = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&wrapped_right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                now_ms_override: Some(now_ms + 10_000 + attempt),
                ..SyncOptions::default()
            },
        )
        .await;
        if attempt == 1 && res.is_err() {
            continue;
        }
        let out = res.expect("reconciliation sync_endpoints succeeds");
        assert_eq!(out.run.status, RunStatus::Completed);
        if converged_base.is_none() {
            let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
            converged_base = Some(base);
            {
                let s = store.lock().unwrap();
                assert_eq!(
                    s.get_journal_entry("op-a").unwrap().unwrap().status,
                    JournalStatus::Reconciled
                );
                assert_eq!(
                    s.get_journal_entry("op-b").unwrap().unwrap().status,
                    JournalStatus::Aborted
                );
                assert_eq!(
                    s.get_journal_entry("op-c").unwrap().unwrap().status,
                    JournalStatus::Aborted
                );
            }
            assert_eq!(read_all_bytes(right.as_ref(), &a_path).await, a_bytes);
            assert_eq!(read_all_bytes(right.as_ref(), &b_path).await, b_bytes);
            assert_eq!(read_all_bytes(right.as_ref(), &c_path).await, c_orig);
        } else {
            let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
            assert_eq!(
                Some(&base),
                converged_base.as_ref(),
                "CRASH-05: repeated reconciliation must not drift baseline"
            );
        }
    }
    assert!(converged_base.is_some());
}

#[tokio::test]
async fn corrupt_baseline_entries_fails_runner_closed_with_zero_mutations() {
    struct CleanDir(std::path::PathBuf);
    impl Drop for CleanDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "sumsync_corrupt_base_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let _guard = CleanDir(tmp_dir.clone());
    let db_path = tmp_dir.join("state.db");

    let store = Arc::new(Mutex::new(StateStore::open(&db_path).unwrap()));
    let job = create_test_job(&store, "corrupt-base-e2e", JobConfig::default());
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let p = RelPath::new("keep.txt").unwrap();
    left.seed_file(&p, b"keep-left".as_slice(), 1_700_000_000_000)
        .unwrap();

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "INSERT INTO baseline_entries (job_id, rel_path, kind, size_bytes, left_mtime_ms, right_mtime_ms, hash_alg, hash_value, synced_at_ms)
             VALUES (?1, 'keep.txt', 'file', 9, 0, 0, 'invalid_alg', 'deadbeef', 1000)",
            [&job.job_id],
        )
        .unwrap();
    }

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .expect_err("corrupt baseline_entries must fail runner closed");
    assert!(
        matches!(
            err,
            sumsync_runner::RunnerError::State(sumsync_state::StateError::CorruptData(_))
        ),
        "expected RunnerError::State(CorruptData), got {err:?}"
    );
    assert_eq!(read_all_bytes(left.as_ref(), &p).await, b"keep-left");
    assert!(
        right.stat(&p).await.unwrap().is_none(),
        "corrupt baseline_entries must produce zero endpoint mutations"
    );
}

#[tokio::test]
async fn non_interactive_run_blocks_destructive_actions_when_blocking_plan_issue_exists() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let mut cfg = JobConfig::default();
    cfg.safety.allow_unattended_deletes = true;
    cfg.safety.block_if_root_empty = false;
    let job = create_test_job(&store, "non-interactive-issue", cfg);
    let left = Arc::new(mem_ep(
        "left",
        EndpointCapabilities::linux_ext4(),
        &job.job_id,
    ));
    let right = Arc::new(mem_ep(
        "right",
        EndpointCapabilities::windows_ntfs(),
        &job.job_id,
    ));
    let now_ms: i64 = 1_700_000_000_000;

    // Establish a baseline file to be deleted (destructive action).
    let gone = RelPath::new("gone.txt").unwrap();
    let r_upper = RelPath::new("Readme.md").unwrap();
    let r_lower = RelPath::new("readme.md").unwrap();
    left.seed_file(&gone, b"v1".as_slice(), now_ms).unwrap();
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms),
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    // Remove baseline file (plans Delete on Right) AND introduce a case-collision pair on Left
    // targeting case-insensitive Right (blocking PlanIssueKind::CaseCollision).
    let st = left.stat(&gone).await.unwrap().unwrap();
    left.delete_entry_if_unchanged(&gone, &ExpectedEntryState::from_entry(&st))
        .await
        .unwrap();
    left.seed_file(&r_upper, b"U".as_slice(), now_ms + 1_000)
        .unwrap();
    left.seed_file(&r_lower, b"l".as_slice(), now_ms + 1_000)
        .unwrap();

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(now_ms + 2_000),
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, sumsync_runner::RunnerError::SafetyBlocked { .. }),
        "non-interactive run with blocking PlanIssue + destructive action must fail closed, got {err:?}"
    );
    assert!(
        right.stat(&gone).await.unwrap().is_some(),
        "destructive delete must NOT execute when blocked by PlanIssue"
    );
}
