//! Integration tests verifying bounded concurrent execution in `sumsync-runner` and folder-ID
//! caching / zero redundant directory `stat` calls against `OneDriveEndpoint` (Issue #84).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, EntryKind, ExecutionEvent, ExpectedEntryState,
    FileEntry, HashAlgorithm, JobConfig, JournalStatus, RelPath, RootInfo, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_onedrive::stateful_mock::StatefulMockGraphServer;
use sumsync_onedrive::{
    GraphClientConfig, OneDriveEndpoint, OneDriveEndpointConfig, StaticTokenProvider,
};
use sumsync_runner::{
    ConflictChoice, ConflictSelection, EventEmitter, OsJobLock, ResolveConflictsOptions,
    RunnerError, SyncOptions, plan_endpoints, sync_endpoints, sync_job,
};
use sumsync_state::{DEFAULT_LEASE_TTL_MS, NewJob, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, LocalEndpoint, MemoryEndpoint, PreCommitHook, ResumeContext,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn rp(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

/// Instrumented endpoint wrapper that introduces a small async delay on `create_dir_all_with_entry`,
/// `write_stream`, and `delete_entry_if_unchanged` to observe true concurrent execution, enforce
/// bounded concurrency limits, and assert strict Stage 2 / Stage 3 / Stage 4 / Stage 5 DAG ordering.
#[derive(Debug)]
struct ConcurrencyObservingEndpoint {
    inner: Arc<MemoryEndpoint>,
    delay: Duration,
    active_create_dir: AtomicUsize,
    peak_create_dir: AtomicUsize,
    active_copy: AtomicUsize,
    peak_copy: AtomicUsize,
    active_delete_file: AtomicUsize,
    peak_delete_file: AtomicUsize,
    active_delete_dir: AtomicUsize,
    peak_delete_dir: AtomicUsize,
    active_total: AtomicUsize,
    peak_total: AtomicUsize,
    completed_create_dirs: Mutex<HashSet<RelPath>>,
    completed_file_deletes: Mutex<HashSet<RelPath>>,
    completed_dir_deletes: Mutex<HashSet<RelPath>>,
    stage_violations: Mutex<Vec<String>>,
    saw_copy_start: AtomicBool,
    saw_dir_delete_start: AtomicBool,
}

impl ConcurrencyObservingEndpoint {
    fn new(inner: Arc<MemoryEndpoint>, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            active_create_dir: AtomicUsize::new(0),
            peak_create_dir: AtomicUsize::new(0),
            active_copy: AtomicUsize::new(0),
            peak_copy: AtomicUsize::new(0),
            active_delete_file: AtomicUsize::new(0),
            peak_delete_file: AtomicUsize::new(0),
            active_delete_dir: AtomicUsize::new(0),
            peak_delete_dir: AtomicUsize::new(0),
            active_total: AtomicUsize::new(0),
            peak_total: AtomicUsize::new(0),
            completed_create_dirs: Mutex::new(HashSet::new()),
            completed_file_deletes: Mutex::new(HashSet::new()),
            completed_dir_deletes: Mutex::new(HashSet::new()),
            stage_violations: Mutex::new(Vec::new()),
            saw_copy_start: AtomicBool::new(false),
            saw_dir_delete_start: AtomicBool::new(false),
        }
    }

    fn record_enter(active: &AtomicUsize, peak: &AtomicUsize) {
        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(cur, Ordering::AcqRel);
    }

    fn record_exit(active: &AtomicUsize) {
        active.fetch_sub(1, Ordering::AcqRel);
    }

    fn push_violation(&self, msg: String) {
        self.stage_violations.lock().unwrap().push(msg);
    }
}

#[async_trait]
impl StorageEndpoint for ConcurrencyObservingEndpoint {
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
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        self.saw_copy_start.store(true, Ordering::Release);
        if self.active_create_dir.load(Ordering::Acquire) > 0 {
            self.push_violation(format!(
                "Stage 3 Copy '{path}' started while Stage 2 CreateDir was still in flight"
            ));
        }
        Self::record_enter(&self.active_copy, &self.peak_copy);
        Self::record_enter(&self.active_total, &self.peak_total);
        tokio::time::sleep(self.delay).await;
        let res = self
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
            .await;
        Self::record_exit(&self.active_total);
        Self::record_exit(&self.active_copy);
        res
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }

    async fn create_dir_all_with_entry(&self, path: &RelPath) -> Result<FileEntry, StorageError> {
        if self.saw_copy_start.load(Ordering::Acquire) {
            self.push_violation(format!(
                "Stage 2 CreateDir '{path}' ran after Stage 3 Copy started"
            ));
        }
        if let Some(parent) = path.parent() {
            if !self.completed_create_dirs.lock().unwrap().contains(&parent) {
                self.push_violation(format!(
                    "Stage 2 CreateDir '{path}' started before parent '{parent}' completed"
                ));
            }
        }
        Self::record_enter(&self.active_create_dir, &self.peak_create_dir);
        Self::record_enter(&self.active_total, &self.peak_total);
        tokio::time::sleep(self.delay).await;
        let res = self.inner.create_dir_all_with_entry(path).await;
        if res.is_ok() {
            self.completed_create_dirs
                .lock()
                .unwrap()
                .insert(path.clone());
        }
        Self::record_exit(&self.active_total);
        Self::record_exit(&self.active_create_dir);
        res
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
        let is_dir = expected.kind == Some(EntryKind::Directory);
        if is_dir {
            self.saw_dir_delete_start.store(true, Ordering::Release);
            if self.active_delete_file.load(Ordering::Acquire) > 0 {
                self.push_violation(format!(
                    "Stage 5 Delete(Dir) '{path}' started while Stage 4 Delete(File) was active"
                ));
            }
            Self::record_enter(&self.active_delete_dir, &self.peak_delete_dir);
        } else {
            if self.saw_dir_delete_start.load(Ordering::Acquire) {
                self.push_violation(format!(
                    "Stage 4 Delete(File) '{path}' ran after Stage 5 Delete(Dir) started"
                ));
            }
            Self::record_enter(&self.active_delete_file, &self.peak_delete_file);
        }
        Self::record_enter(&self.active_total, &self.peak_total);
        tokio::time::sleep(self.delay).await;
        let res = self.inner.delete_entry_if_unchanged(path, expected).await;
        if res.is_ok() {
            if is_dir {
                self.completed_dir_deletes
                    .lock()
                    .unwrap()
                    .insert(path.clone());
            } else {
                self.completed_file_deletes
                    .lock()
                    .unwrap()
                    .insert(path.clone());
            }
        }
        Self::record_exit(&self.active_total);
        if is_dir {
            Self::record_exit(&self.active_delete_dir);
        } else {
            Self::record_exit(&self.active_delete_file);
        }
        res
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
#[allow(clippy::too_many_lines)]
async fn concurrent_create_dir_copy_and_delete_respect_bounds_and_stage_dag_ordering() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "concurrent-stage-dag".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );

    // Build 4 disjoint subtrees, each 2 levels deep with 2 leaf files (12 dirs + 16 files).
    let now_ms = 1_700_000_000_000_i64;
    let mut created_files = Vec::new();
    let mut created_dirs = Vec::new();
    for branch in 0..4 {
        let top = rp(&format!("branch_{branch}"));
        left.create_dir_all(&top).await.unwrap();
        created_dirs.push(top.clone());
        for sub in 0..2 {
            let child = rp(&format!("branch_{branch}/sub_{sub}"));
            left.create_dir_all(&child).await.unwrap();
            created_dirs.push(child.clone());
            for f in 0..2 {
                let file_p = rp(&format!("branch_{branch}/sub_{sub}/file_{f}.txt"));
                left.seed_file(
                    &file_p,
                    format!("payload-{branch}-{sub}-{f}").into_bytes(),
                    now_ms,
                )
                .unwrap();
                created_files.push(file_p);
            }
        }
    }

    let observer = Arc::new(ConcurrencyObservingEndpoint::new(
        Arc::clone(&right_inner),
        Duration::from_millis(20),
    ));

    // Sync 1: CreateDir (Stage 2) + Copy (Stage 3) with max_concurrency = 4.
    let res1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&observer) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 4,
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res1.run.status, RunStatus::Completed);
    assert_eq!(res1.run.counters.files_copied, 16);
    assert!(
        observer.stage_violations.lock().unwrap().is_empty(),
        "stage/DAG ordering violations: {:?}",
        observer.stage_violations.lock().unwrap()
    );
    let peak_dirs = observer.peak_create_dir.load(Ordering::Acquire);
    let peak_copies = observer.peak_copy.load(Ordering::Acquire);
    let peak_total = observer.peak_total.load(Ordering::Acquire);
    assert!(
        (2..=4).contains(&peak_dirs),
        "expected concurrent CreateDir in 2..=4, got {peak_dirs}"
    );
    assert!(
        (2..=4).contains(&peak_copies),
        "expected concurrent Copy in 2..=4, got {peak_copies}"
    );
    assert!(
        peak_total <= 4,
        "peak concurrent ops ({peak_total}) exceeded max_concurrency (4)"
    );

    // Idempotency (I1): re-planning immediately produces 0 actions.
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let replan = plan_endpoints(
        left.as_ref(),
        right_inner.as_ref(),
        baseline,
        &job.config,
        now_ms + 1_000,
        sumsync_engine::PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_eq!(replan.diff_plan.actions.len(), 0);

    // Delete all files and dirs on Left so Sync 2 tests Stage 4 + Stage 5 concurrent deletes.
    for f in &created_files {
        let entry = left.stat(f).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(f, &ExpectedEntryState::from_entry(&entry))
            .await
            .unwrap();
    }
    created_dirs.sort_by_key(|d| std::cmp::Reverse(d.depth()));
    for d in &created_dirs {
        let entry = left.stat(d).await.unwrap().unwrap();
        left.delete_entry_if_unchanged(d, &ExpectedEntryState::from_entry(&entry))
            .await
            .unwrap();
    }

    let del_observer = Arc::new(ConcurrencyObservingEndpoint::new(
        Arc::clone(&right_inner),
        Duration::from_millis(20),
    ));
    let res2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&del_observer) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 4,
            confirm_empty_root: true,
            force_delete_override: true,
            now_ms_override: Some(now_ms + 2_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res2.run.status, RunStatus::Completed);
    assert_eq!(res2.run.counters.files_deleted, 28);
    assert!(
        del_observer.stage_violations.lock().unwrap().is_empty(),
        "delete stage violations: {:?}",
        del_observer.stage_violations.lock().unwrap()
    );
    let peak_del_files = del_observer.peak_delete_file.load(Ordering::Acquire);
    let peak_del_dirs = del_observer.peak_delete_dir.load(Ordering::Acquire);
    let peak_del_total = del_observer.peak_total.load(Ordering::Acquire);
    assert!(
        (2..=4).contains(&peak_del_files),
        "expected concurrent file Delete in 2..=4, got {peak_del_files}"
    );
    assert!(
        (2..=4).contains(&peak_del_dirs),
        "expected concurrent dir Delete in 2..=4, got {peak_del_dirs}"
    );
    assert!(
        peak_del_total <= 4,
        "peak concurrent delete ops ({peak_del_total}) exceeded max_concurrency (4)"
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .count_baseline_entries(&job.job_id)
            .unwrap(),
        0
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_onedrive_sync_uses_folder_cache_and_skips_redundant_stat_calls() {
    let dir = std::env::temp_dir().join(format!("sumsync-od-concurrent-{}", Uuid::new_v4()));
    let left_dir = dir.join("left");
    fs::create_dir_all(&left_dir).unwrap();

    // Seed 4 top-level dirs × 2 nested levels (12 dirs total) + 16 files (mix of 0-byte and data).
    for b in 0..4 {
        let sub1 = left_dir.join(format!("b{b}"));
        let sub2 = sub1.join("lvl2");
        let sub3 = sub2.join("lvl3");
        fs::create_dir_all(&sub3).unwrap();
        fs::write(sub1.join("empty.txt"), b"").unwrap();
        fs::write(sub2.join("small.txt"), format!("small-{b}")).unwrap();
        fs::write(
            sub3.join("leaf.bin"),
            vec![u8::try_from(b + 1).unwrap(); 4096],
        )
        .unwrap();
    }

    let mock = StatefulMockGraphServer::start().await;
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "od-concurrent-cache".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: format!(
                r#"{{"kind":"local","path":"{}"}}"#,
                left_dir.to_string_lossy().replace('\\', "\\\\")
            ),
            right_endpoint_json: r#"{"kind":"onedrive","account":"test","root_path":null}"#
                .to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let left: Arc<dyn StorageEndpoint> = Arc::new(
        LocalEndpoint::new("left", &left_dir)
            .unwrap()
            .with_job_id(&job.job_id),
    );
    let mut graph_cfg = GraphClientConfig::with_base_url(mock.base_url());
    graph_cfg.max_concurrent_requests = 4;
    let right: Arc<dyn StorageEndpoint> = Arc::new(
        OneDriveEndpoint::new(
            OneDriveEndpointConfig::personal_root("right").with_graph_config(graph_cfg),
            Arc::new(StaticTokenProvider::new("mock-access-token")),
        )
        .unwrap(),
    );

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions {
            max_concurrency: 4,
            now_ms_override: Some(1_700_000_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.run.counters.files_copied, 12);
    assert_eq!(outcome.actions_failed, 0);

    // Inspect Graph HTTP requests:
    // 1. Exactly 12 POST .../children calls (1 per created directory — zero redundant ancestor POSTs!)
    // 2. Zero GET /root:/b.../ stat calls for created directories (create_dir_all_with_entry returns FileEntry directly!)
    let reqs = mock.recorded_requests();
    let folder_posts: Vec<_> = reqs
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/children"))
        .collect();
    assert_eq!(
        folder_posts.len(),
        12,
        "expected exactly 1 POST per created directory via FolderIdCache, got {}",
        folder_posts.len()
    );
    let dir_stat_gets: Vec<_> = reqs
        .iter()
        .filter(|r| {
            r.method == "GET"
                && r.path.contains("/root:/b")
                && !r.path.contains("empty.txt")
                && !r.path.contains("small.txt")
                && !r.path.contains("leaf.bin")
        })
        .collect();
    assert!(
        dir_stat_gets.is_empty(),
        "expected 0 redundant GET stat calls for created directories, got {dir_stat_gets:?}"
    );

    // Immediate second sync must be 100% idempotent (0 actions, Invariant I1).
    let outcome2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions {
            max_concurrency: 4,
            now_ms_override: Some(1_700_000_005_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome2.run.status, RunStatus::Completed);
    assert!(
        outcome2.plan.actions.is_empty(),
        "re-sync after concurrent OneDrive sync must produce 0 actions, got {:?}",
        outcome2.plan.actions
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_cancellation_drains_in_flight_and_aborts_queued_ops() {
    let dir = std::env::temp_dir().join(format!("sumsync-concurrent-cancel-{}", Uuid::new_v4()));
    let left_dir = dir.join("left");
    let right_dir = dir.join("right");
    let db_path = dir.join("state.db");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();

    let store = Arc::new(Mutex::new(StateStore::open(&db_path).unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "concurrent-cancel".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: format!(
                r#"{{"kind":"local","path":"{}"}}"#,
                left_dir.to_string_lossy().replace('\\', "\\\\")
            ),
            right_endpoint_json: format!(
                r#"{{"kind":"local","path":"{}"}}"#,
                right_dir.to_string_lossy().replace('\\', "\\\\")
            ),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Seed 12 large files (512 KiB each) so with max_concurrency = 4, at most 4 start while the
    // remaining >= 8 stay queued and MUST NOT be dispatched once TransferProgress triggers cancel.
    let payload = vec![0x42u8; 512 * 1024];
    for i in 0..12 {
        fs::write(left_dir.join(format!("file_{i:02}.bin")), &payload).unwrap();
    }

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
            max_concurrency: 4,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("mid-run concurrent cancel must return Cancelled");
    assert!(matches!(err, RunnerError::Cancelled));

    let mut started_count = 0usize;
    let mut saw_aborted = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ExecutionEvent::ActionStarted { .. } => started_count += 1,
            ExecutionEvent::RunFinished { status, .. } if status == "aborted" => {
                saw_aborted = true;
            }
            _ => {}
        }
    }
    assert!(saw_aborted);
    assert!(
        started_count <= 4,
        "at most max_concurrency (4) ops may start before queued ops stop dispatching, got {started_count}"
    );

    // No `.sumsync.tmp.*` remnants left behind on target.
    for entry in fs::read_dir(&right_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".sumsync.tmp."),
            "stray temp file left after concurrent cancellation: {name}"
        );
    }

    // All 12 journal rows are terminal (Aborted or Done) and both locks are cleanly released.
    {
        let guard = store.lock().unwrap();
        let runs = guard.list_sync_runs(&job.job_id, Some(5)).unwrap();
        assert_eq!(runs[0].status, RunStatus::Aborted);
        let ops = guard.list_journal_entries_for_run(&runs[0].run_id).unwrap();
        assert_eq!(ops.len(), 12);
        let mut by_status: HashMap<JournalStatus, usize> = HashMap::new();
        for op in &ops {
            *by_status.entry(op.status).or_insert(0) += 1;
        }
        assert!(
            by_status.get(&JournalStatus::Aborted).copied().unwrap_or(0) >= 8,
            "queued ops must be marked Aborted, got {by_status:?}"
        );
        assert!(
            !by_status.contains_key(&JournalStatus::Pending)
                && !by_status.contains_key(&JournalStatus::InProgress),
            "no ops may remain Pending/InProgress after cancellation: {by_status:?}"
        );
        let os_lock = OsJobLock::acquire_for_store(&guard, &job.job_id)
            .unwrap()
            .expect("OS lock released cleanly");
        drop(os_lock);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_lease_loss_aborts_in_flight_without_emitting_action_completed_after_loss() {
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "concurrent-lease-loss".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let left = Arc::new(
        MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    let right_inner = Arc::new(
        MemoryEndpoint::new("right", EndpointCapabilities::linux_ext4()).with_job_id(&job.job_id),
    );
    for i in 0..8 {
        left.seed_file(
            &rp(&format!("doc_{i}.txt")),
            format!("body-{i}").into_bytes(),
            1_700_000_000_000,
        )
        .unwrap();
    }

    let right = Arc::new(ConcurrencyObservingEndpoint::new(
        Arc::clone(&right_inner),
        Duration::from_millis(25),
    ));

    let store_cb = Arc::clone(&store);
    let job_id_cb = job.job_id.clone();
    let stolen = Arc::new(AtomicBool::new(false));
    let stolen_cb = Arc::clone(&stolen);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
        if matches!(ev, ExecutionEvent::ActionStarted { .. })
            && !stolen_cb.swap(true, Ordering::AcqRel)
        {
            let mut guard = store_cb.lock().unwrap();
            let _ = guard.acquire_lease(
                &job_id_cb,
                "usurper-process-b",
                DEFAULT_LEASE_TTL_MS,
                1_700_000_030_000,
            );
        }
        let _ = tx.send(ev);
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            max_concurrency: 4,
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("lease takeover during concurrent batch must fail with LeaseLost");
    assert!(matches!(err, RunnerError::LeaseLost { .. }));

    let mut saw_lease_lost = 0usize;
    let mut completed_after_loss = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ExecutionEvent::LeaseLost { .. } => saw_lease_lost += 1,
            ExecutionEvent::ActionCompleted { .. } if saw_lease_lost > 0 => {
                completed_after_loss = true;
            }
            _ => {}
        }
    }
    assert_eq!(saw_lease_lost, 1, "LeaseLost must be emitted exactly once");
    assert!(
        !completed_after_loss,
        "ActionCompleted must NEVER be emitted after LeaseLost"
    );
}

#[test]
fn zero_max_concurrency_rejected_by_options_validation() {
    let sync_opts = SyncOptions {
        max_concurrency: 0,
        ..SyncOptions::default()
    };
    assert!(matches!(
        sync_opts.validate(),
        Err(RunnerError::InvalidFlags(_))
    ));

    let mut resolve_opts =
        ResolveConflictsOptions::new(ConflictSelection::All, ConflictChoice::Left);
    resolve_opts.max_concurrency = 0;
    assert!(matches!(
        resolve_opts.validate(),
        Err(RunnerError::InvalidFlags(_))
    ));
}
