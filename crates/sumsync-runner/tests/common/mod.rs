//! Reusable deterministic `proptest` chaos harness on [`MemoryEndpoint`] + in-memory
//! [`StateStore`] (`docs/SPEC.md` §10, Issues #44 & #45).
//!
//! Provides:
//! - CI-tuned [`chaos_proptest_config`] that respects `PROPTEST_CASES` overrides
//! - Deterministic [`LogicalClock`] and lightweight per-case async runtime ([`run_async`])
//! - [`ChaosHarness`] wrapping `StateStore::open_in_memory()`, twin oracle/subject construction,
//!   visible tree / `.sumsync-versions` / temp-remnant inspection, baseline consistency checks,
//!   and I1–I4 verification helpers
//! - [`ResumableMemoryEndpoint`] wrapping [`MemoryEndpoint`] with chunked resumable upload
//!   sessions, mid-stream drop injection, and `ResumeContext` adoption verification
//! - Structured `proptest` strategies for random file/dir/symlink trees and chaos mutations

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use sumsync_engine::{BaselineMap, PlanOptions};
use sumsync_model::policy::{DEFAULT_VERSIONS_FOLDER, SYSTEM_TEMP_PREFIXES};
use sumsync_model::{
    ContentHash, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm,
    JobConfig, JournalStatus, RelPath, RootInfo, Side, SymlinkPolicy, VerifyPolicy,
};
use sumsync_runner::{
    EventEmitter, PlanOutcome, RunnerError, SyncOptions, SyncOutcome, UploadSessionProtector,
    plan_endpoints, sync_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunAuditEvent, StateStore, SyncRun, TransferJournalEntry};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, compute_bytes_hash,
};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Deterministic starting epoch timestamp (2023-11-14T22:13:20Z) used across chaos tests.
pub const DEFAULT_BASE_NOW_MS: i64 = 1_700_000_000_000;

/// Structured pool of relative paths designed to elicit dense tree interactions:
/// root files, directories, nested files, deeper subdirs, swaps, and type replacements.
pub const CHAOS_SLOTS: &[&str] = &[
    "a.txt",
    "b.bin",
    "c.dat",
    "d",
    "d/f1.txt",
    "d/f2.bin",
    "d/sub",
    "d/sub/g.txt",
    "e",
    "e/x.txt",
    "e/y.bin",
];

/// Relative symlink target pool (safe intra-root relative targets).
pub const SYMLINK_TARGETS: &[&str] = &["a.txt", "b.bin", "d/f1.txt", "../c.dat", "link-target"];

/// Builds a deterministic [`ProptestConfig`] using `default_cases` unless the caller explicitly
/// sets `PROPTEST_CASES` in the environment for deeper stress runs.
pub fn chaos_proptest_config(default_cases: u32) -> ProptestConfig {
    let mut cfg = ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}

/// Executes an async test case inside a fresh isolated single-threaded Tokio runtime so every
/// `proptest` case is fast, deterministic, and tears down spawned heartbeat tasks cleanly.
pub fn run_async<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime")
        .block_on(future)
}

/// Convenience constructor for valid test [`RelPath`] values.
pub fn rp(path: &str) -> RelPath {
    RelPath::new(path).unwrap_or_else(|e| panic!("invalid test RelPath '{path}': {e}"))
}

/// Deterministic monotonic logical clock (Unix epoch milliseconds).
#[derive(Debug, Clone)]
pub struct LogicalClock {
    now_ms: i64,
}

impl LogicalClock {
    pub const fn new(start_ms: i64) -> Self {
        Self { now_ms: start_ms }
    }

    pub const fn now(&self) -> i64 {
        self.now_ms
    }

    pub const fn tick(&mut self, delta_ms: i64) -> i64 {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
        self.now_ms
    }

    #[allow(dead_code)]
    pub fn advance_to(&mut self, target_ms: i64) -> i64 {
        if target_ms > self.now_ms {
            self.now_ms = target_ms;
        }
        self.now_ms
    }
}

impl Default for LogicalClock {
    fn default() -> Self {
        Self::new(DEFAULT_BASE_NOW_MS)
    }
}

/// Normalized visible entry content used for exact endpoint parity assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisibleEntry {
    File(Vec<u8>),
    Directory,
    Symlink(String),
}

/// Canonical snapshot of all visible (non-version, non-temp) entries on an endpoint.
pub type VisibleTree = BTreeMap<RelPath, VisibleEntry>;

/// Returns `true` if any segment of `path` matches a SumSync temporary staging prefix
/// (`.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*`).
pub fn is_temp_path(path: &RelPath) -> bool {
    path.segments()
        .any(|seg| SYSTEM_TEMP_PREFIXES.iter().any(|p| seg.starts_with(p)))
}

/// Returns `true` if `path` is the version folder root or a descendant inside it.
pub fn is_version_path(path: &RelPath, version_folder: &str) -> bool {
    path.segments().next() == Some(version_folder)
}

/// Reads all bytes from `path` on `ep` starting at offset `0`.
pub async fn read_all_bytes(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut stream = ep
        .read_stream(path, 0)
        .await
        .unwrap_or_else(|e| panic!("read_stream('{path}') failed: {e}"));
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .unwrap_or_else(|e| panic!("read_to_end('{path}') failed: {e}"));
    buf
}

/// Captures the exact visible tree (files with exact bytes, directories, symlinks with targets)
/// on a [`MemoryEndpoint`], excluding `version_folder` and system temp files.
pub async fn visible_tree(ep: &MemoryEndpoint, version_folder: &str) -> VisibleTree {
    let snap = ep.snapshot().expect("MemoryEndpoint::snapshot");
    let mut out = BTreeMap::new();
    for (path, entry) in snap.entries {
        if is_version_path(&path, version_folder) || is_temp_path(&path) {
            continue;
        }
        let val = match entry.kind {
            EntryKind::File => VisibleEntry::File(read_all_bytes(ep, &path).await),
            EntryKind::Directory => VisibleEntry::Directory,
            EntryKind::Symlink => VisibleEntry::Symlink(entry.symlink_target.unwrap_or_default()),
        };
        out.insert(path, val);
    }
    out
}

/// Collects every archived regular file (path + exact bytes) stored under `version_folder`.
pub async fn versioned_files(
    ep: &MemoryEndpoint,
    version_folder: &str,
) -> BTreeMap<RelPath, Vec<u8>> {
    let snap = ep.snapshot().expect("MemoryEndpoint::snapshot");
    let mut out = BTreeMap::new();
    for (path, entry) in snap.entries {
        if is_version_path(&path, version_folder) && entry.kind == EntryKind::File {
            let data = read_all_bytes(ep, &path).await;
            out.insert(path, data);
        }
    }
    out
}

/// Returns all stray `.sumsync.tmp.*` / `.sumsync.swap.*` / `.sumsync.case.*` paths currently
/// present anywhere inside a [`MemoryEndpoint`] tree.
pub fn temp_remnants(ep: &MemoryEndpoint) -> Vec<RelPath> {
    let snap = ep.snapshot().expect("MemoryEndpoint::snapshot");
    snap.entries
        .keys()
        .filter(|p| is_temp_path(p))
        .cloned()
        .collect()
}

/// Reusable end-to-end chaos harness wrapping an in-memory [`StateStore`], paired
/// [`MemoryEndpoint`]s, deterministic [`LogicalClock`], and invariant assertion helpers.
#[derive(Debug)]
pub struct ChaosHarness {
    pub store: Arc<Mutex<StateStore>>,
    pub job: JobRecord,
    pub left: Arc<MemoryEndpoint>,
    pub right: Arc<MemoryEndpoint>,
    pub clock: LogicalClock,
    pub protector: Option<Arc<dyn UploadSessionProtector>>,
}

impl ChaosHarness {
    /// Creates a new chaos harness starting at [`DEFAULT_BASE_NOW_MS`].
    pub fn new(
        name: &str,
        config: JobConfig,
        left_caps: EndpointCapabilities,
        right_caps: EndpointCapabilities,
    ) -> Self {
        Self::new_at(name, config, left_caps, right_caps, DEFAULT_BASE_NOW_MS)
    }

    /// Creates a new chaos harness starting at an explicit logical clock timestamp.
    pub fn new_at(
        name: &str,
        config: JobConfig,
        left_caps: EndpointCapabilities,
        right_caps: EndpointCapabilities,
        start_ms: i64,
    ) -> Self {
        let store = Arc::new(Mutex::new(
            StateStore::open_in_memory().expect("StateStore::open_in_memory"),
        ));
        let job_id = Uuid::new_v4().to_string();
        let job = store
            .lock()
            .expect("lock store")
            .create_job(&NewJob {
                job_id,
                name: name.to_owned(),
                config,
                left_endpoint_json: r#"{"kind":"local","path":"/mem/left"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/mem/right"}"#.to_owned(),
                now_ms: start_ms,
            })
            .expect("create_job");

        let left = Arc::new(MemoryEndpoint::new("left", left_caps).with_job_id(&job.job_id));
        let right = Arc::new(MemoryEndpoint::new("right", right_caps).with_job_id(&job.job_id));

        Self {
            store,
            job,
            left,
            right,
            clock: LogicalClock::new(start_ms),
            protector: None,
        }
    }

    /// Creates an identical `(oracle, subject)` pair of chaos harnesses for I3 convergence tests.
    pub fn pair(
        name_prefix: &str,
        config: JobConfig,
        left_caps: EndpointCapabilities,
        right_caps: EndpointCapabilities,
    ) -> (Self, Self) {
        let oracle = Self::new(
            &format!("{name_prefix}-oracle"),
            config.clone(),
            left_caps.clone(),
            right_caps.clone(),
        );
        let subject = Self::new(
            &format!("{name_prefix}-subject"),
            config,
            left_caps,
            right_caps,
        );
        (oracle, subject)
    }

    /// Attaches an [`UploadSessionProtector`] (e.g. `UploadSessionCipher`) for resumable runs.
    #[must_use]
    pub fn with_protector(mut self, protector: Arc<dyn UploadSessionProtector>) -> Self {
        self.protector = Some(protector);
        self
    }

    /// Returns the configured version trash folder name (or `.sumsync-versions` default).
    pub fn version_folder(&self) -> &str {
        self.job
            .config
            .versioning
            .trash_folder_name()
            .unwrap_or(DEFAULT_VERSIONS_FOLDER)
    }

    /// Returns a reference to the endpoint on `side`.
    pub fn endpoint(&self, side: Side) -> &Arc<MemoryEndpoint> {
        match side {
            Side::Left => &self.left,
            Side::Right => &self.right,
        }
    }

    /// Builds default [`SyncOptions`] pinned to `now_ms` and wired with any configured protector.
    pub fn options_at(&self, now_ms: i64) -> SyncOptions {
        SyncOptions {
            now_ms_override: Some(now_ms),
            session_protector: self.protector.clone(),
            ..SyncOptions::default()
        }
    }

    /// Runs `sync_endpoints` at the harness clock's current timestamp.
    #[allow(dead_code)]
    pub async fn sync(&self) -> Result<SyncOutcome, RunnerError> {
        self.sync_at(self.clock.now()).await
    }

    /// Runs `sync_endpoints` at an explicit logical timestamp.
    pub async fn sync_at(&self, now_ms: i64) -> Result<SyncOutcome, RunnerError> {
        self.sync_with_options(self.options_at(now_ms)).await
    }

    /// Runs `sync_endpoints` with custom [`SyncOptions`].
    pub async fn sync_with_options(
        &self,
        options: SyncOptions,
    ) -> Result<SyncOutcome, RunnerError> {
        sync_endpoints(
            Arc::clone(&self.store),
            &self.job,
            Arc::clone(&self.left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&self.right) as Arc<dyn StorageEndpoint>,
            options,
        )
        .await
    }

    /// Runs `sync_endpoints` with caller-supplied endpoint wrappers (e.g. [`ResumableMemoryEndpoint`]).
    pub async fn sync_with_endpoints(
        &self,
        left: Arc<dyn StorageEndpoint>,
        right: Arc<dyn StorageEndpoint>,
        options: SyncOptions,
    ) -> Result<SyncOutcome, RunnerError> {
        sync_endpoints(Arc::clone(&self.store), &self.job, left, right, options).await
    }

    /// Runs a fresh read-only `plan_endpoints` against current persisted baseline at `now_ms`.
    pub async fn plan_at(&self, now_ms: i64) -> Result<PlanOutcome, RunnerError> {
        let baseline = self.baseline();
        plan_endpoints(
            self.left.as_ref(),
            self.right.as_ref(),
            baseline,
            &self.job.config,
            now_ms,
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
    }

    /// Loads the current persisted `baseline_entries` map for this job.
    pub fn baseline(&self) -> BaselineMap {
        self.store
            .lock()
            .expect("lock store")
            .load_baseline(&self.job.job_id)
            .expect("load_baseline")
    }

    /// Loads the persisted [`SyncRun`] row for `run_id`.
    pub fn run_record(&self, run_id: &str) -> SyncRun {
        self.store
            .lock()
            .expect("lock store")
            .get_sync_run(run_id)
            .expect("get_sync_run")
            .unwrap_or_else(|| panic!("missing sync_run '{run_id}'"))
    }

    /// Lists all `transfer_journal` rows recorded for `run_id`.
    pub fn journal_for_run(&self, run_id: &str) -> Vec<TransferJournalEntry> {
        self.store
            .lock()
            .expect("lock store")
            .list_journal_entries_for_run(run_id)
            .expect("list_journal_entries_for_run")
    }

    /// Lists all `run_audit_events` rows recorded for `run_id`.
    pub fn audit_events_for_run(&self, run_id: &str) -> Vec<RunAuditEvent> {
        self.store
            .lock()
            .expect("lock store")
            .list_audit_events(run_id, None)
            .expect("list_audit_events")
    }

    /// Returns `true` if any `in_progress` or `reconcile_required` journal entries remain for this job.
    pub fn has_pending_recovery_rows(&self) -> bool {
        let guard = self.store.lock().expect("lock store");
        let in_prog = guard
            .list_journal_entries_by_status(&self.job.job_id, JournalStatus::InProgress)
            .expect("list InProgress");
        let rec_req = guard
            .list_journal_entries_by_status(&self.job.job_id, JournalStatus::ReconcileRequired)
            .expect("list ReconcileRequired");
        !in_prog.is_empty() || !rec_req.is_empty()
    }

    /// Returns the exact visible tree on the Left endpoint.
    pub async fn left_visible(&self) -> VisibleTree {
        visible_tree(&self.left, self.version_folder()).await
    }

    /// Returns the exact visible tree on the Right endpoint.
    pub async fn right_visible(&self) -> VisibleTree {
        visible_tree(&self.right, self.version_folder()).await
    }

    /// Collects all exact file byte contents preserved anywhere across Left visible tree,
    /// Right visible tree, Left `.sumsync-versions`, and Right `.sumsync-versions` (for **I2**).
    pub async fn all_preserved_file_bytes(&self) -> BTreeSet<Vec<u8>> {
        let vf = self.version_folder();
        let left_vis = visible_tree(&self.left, vf).await;
        let right_vis = visible_tree(&self.right, vf).await;
        let left_ver = versioned_files(&self.left, vf).await;
        let right_ver = versioned_files(&self.right, vf).await;

        let mut set = BTreeSet::new();
        for entry in left_vis.values().chain(right_vis.values()) {
            if let VisibleEntry::File(bytes) = entry {
                set.insert(bytes.clone());
            }
        }
        for bytes in left_ver.into_values().chain(right_ver.into_values()) {
            set.insert(bytes);
        }
        set
    }

    /// Asserts zero `.sumsync.tmp.*`, `.sumsync.swap.*`, or `.sumsync.case.*` remnants exist on
    /// either endpoint.
    pub fn assert_no_temp_remnants(&self) {
        let l_rem = temp_remnants(&self.left);
        let r_rem = temp_remnants(&self.right);
        assert!(
            l_rem.is_empty(),
            "stray temp/swap/case remnants on Left: {l_rem:?}"
        );
        assert!(
            r_rem.is_empty(),
            "stray temp/swap/case remnants on Right: {r_rem:?}"
        );
    }

    /// Asserts that every persisted [`sumsync_model::BaselineEntry`] matches live state on both
    /// endpoints when no conflict or issue prevents convergence at that path.
    pub async fn assert_baseline_matches_live_hashes(&self) {
        let baseline = self.baseline();
        let l_snap = self.left.snapshot().expect("left snapshot");
        let r_snap = self.right.snapshot().expect("right snapshot");
        let l_caps = self.left.capabilities();
        let r_caps = self.right.capabilities();
        let l_tol = i64::try_from(l_caps.mtime_granularity_ms).unwrap_or(1);
        let r_tol = i64::try_from(r_caps.mtime_granularity_ms).unwrap_or(1);

        for (path, b) in &baseline {
            if let Some(le) = l_snap.entries.get(path)
                && le.kind == b.kind
                && le.etag.as_deref() == b.left_etag.as_deref()
            {
                if b.kind == EntryKind::File {
                    assert_eq!(le.size, b.size, "baseline size mismatch on Left at {path}");
                    assert!(
                        (le.mtime_ms - b.left_mtime_ms).abs() <= l_tol,
                        "baseline Left mtime mismatch at {path}: live={} base={}",
                        le.mtime_ms,
                        b.left_mtime_ms
                    );
                    if let Some(ref bh) = b.hash {
                        let actual = compute_bytes_hash(
                            &read_all_bytes(self.left.as_ref(), path).await,
                            bh.alg,
                        );
                        assert_eq!(actual, *bh, "baseline hash mismatch on Left at {path}");
                    }
                } else if b.kind == EntryKind::Symlink {
                    assert_eq!(
                        le.symlink_target, b.symlink_target,
                        "baseline symlink_target mismatch on Left at {path}"
                    );
                }
            }
            if let Some(re) = r_snap.entries.get(path)
                && re.kind == b.kind
                && re.etag.as_deref() == b.right_etag.as_deref()
            {
                if b.kind == EntryKind::File {
                    assert_eq!(re.size, b.size, "baseline size mismatch on Right at {path}");
                    assert!(
                        (re.mtime_ms - b.right_mtime_ms).abs() <= r_tol,
                        "baseline Right mtime mismatch at {path}: live={} base={}",
                        re.mtime_ms,
                        b.right_mtime_ms
                    );
                    if let Some(ref bh) = b.hash {
                        let actual = compute_bytes_hash(
                            &read_all_bytes(self.right.as_ref(), path).await,
                            bh.alg,
                        );
                        assert_eq!(actual, *bh, "baseline hash mismatch on Right at {path}");
                    }
                } else if b.kind == EntryKind::Symlink {
                    assert_eq!(
                        re.symlink_target, b.symlink_target,
                        "baseline symlink_target mismatch on Right at {path}"
                    );
                }
            }
        }
    }

    /// Asserts **Invariant I1**: immediately planning a second sync produces 0 actions,
    /// 0 conflicts, and 0 unresolved hash requests.
    pub async fn assert_idempotent_i1(&self, at_ms: i64) {
        let replan = self.plan_at(at_ms).await.expect("I1 re-plan failed");
        assert!(
            replan.diff_plan.actions.is_empty(),
            "I1 violated: second plan emitted {} actions: {:?}",
            replan.diff_plan.actions.len(),
            replan.diff_plan.actions
        );
        assert!(
            replan.diff_plan.hash_requests.is_empty(),
            "I1 violated: second plan left unresolved hash_requests: {:?}",
            replan.diff_plan.hash_requests
        );
        assert!(
            replan.diff_plan.conflicts.is_empty(),
            "I1 violated: second plan emitted unexpected conflicts: {:?}",
            replan.diff_plan.conflicts
        );
    }

    /// Asserts **Invariant I3** exact convergence against an uninterrupted `oracle` run:
    /// identical Left visible tree, identical Right visible tree, identical `baseline_entries`
    /// semantics (`path`, `kind`, `size`, `hash`, `symlink_target`), zero stray temp remnants,
    /// and zero remaining recovery rows.
    pub async fn assert_oracle_parity(&self, oracle: &Self) {
        self.assert_no_temp_remnants();
        assert!(
            !self.has_pending_recovery_rows(),
            "I3 violated: pending in_progress/reconcile_required rows remain after recovery"
        );

        let subj_left = self.left_visible().await;
        let oracle_left = oracle.left_visible().await;
        assert_eq!(
            subj_left, oracle_left,
            "I3 violated: recovered Left tree diverged from uninterrupted oracle"
        );

        let subj_right = self.right_visible().await;
        let oracle_right = oracle.right_visible().await;
        assert_eq!(
            subj_right, oracle_right,
            "I3 violated: recovered Right tree diverged from uninterrupted oracle"
        );

        let subj_base = self.baseline();
        let oracle_base = oracle.baseline();
        assert_eq!(
            subj_base.keys().collect::<Vec<_>>(),
            oracle_base.keys().collect::<Vec<_>>(),
            "I3 violated: recovered baseline_entries key set diverged from oracle"
        );
        for (path, ob) in &oracle_base {
            let sb = &subj_base[path];
            assert_eq!(
                sb.kind, ob.kind,
                "I3 violated: baseline kind mismatch at {path}"
            );
            assert_eq!(
                sb.size, ob.size,
                "I3 violated: baseline size mismatch at {path}"
            );
            assert_eq!(
                sb.hash, ob.hash,
                "I3 violated: baseline hash mismatch at {path}"
            );
            assert_eq!(
                sb.symlink_target, ob.symlink_target,
                "I3 violated: baseline symlink_target mismatch at {path}"
            );
        }

        self.assert_baseline_matches_live_hashes().await;
    }
}

/// Reusable resumable-upload wrapper over [`MemoryEndpoint`] supporting `ScanResult::Full`,
/// chunked upload checkpoints, mid-stream drop injection, and cross-run `ResumeContext` adoption.
pub struct ResumableMemoryEndpoint {
    inner: Arc<MemoryEndpoint>,
    chunk_size: usize,
    fail_after_bytes: Mutex<Option<u64>>,
    sessions: Mutex<BTreeMap<String, Vec<u8>>>,
    next_session_id: AtomicUsize,
    session_expires_ms: Mutex<i64>,
    resumed_calls: AtomicUsize,
    checkpoint_calls: AtomicUsize,
}

impl ResumableMemoryEndpoint {
    pub fn new(inner: Arc<MemoryEndpoint>, chunk_size: usize, session_expires_ms: i64) -> Self {
        Self {
            inner,
            chunk_size: chunk_size.max(1),
            fail_after_bytes: Mutex::new(None),
            sessions: Mutex::new(BTreeMap::new()),
            next_session_id: AtomicUsize::new(1),
            session_expires_ms: Mutex::new(session_expires_ms),
            resumed_calls: AtomicUsize::new(0),
            checkpoint_calls: AtomicUsize::new(0),
        }
    }

    pub fn arm_fail_after_bytes(&self, limit: u64) {
        *self.fail_after_bytes.lock().expect("lock fail_after_bytes") = Some(limit);
    }

    #[allow(dead_code)]
    pub fn clear_fail_after_bytes(&self) {
        *self.fail_after_bytes.lock().expect("lock fail_after_bytes") = None;
    }

    #[allow(dead_code)]
    pub fn set_session_expires_ms(&self, expires_ms: i64) {
        *self
            .session_expires_ms
            .lock()
            .expect("lock session_expires_ms") = expires_ms;
    }

    pub fn resumed_call_count(&self) -> usize {
        self.resumed_calls.load(Ordering::Acquire)
    }

    pub fn checkpoint_call_count(&self) -> usize {
        self.checkpoint_calls.load(Ordering::Acquire)
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.lock().expect("lock sessions").len()
    }
}

impl fmt::Debug for ResumableMemoryEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumableMemoryEndpoint")
            .field("id", &self.inner.id())
            .field("chunk_size", &self.chunk_size)
            .field("resumed_calls", &self.resumed_call_count())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl StorageEndpoint for ResumableMemoryEndpoint {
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

    #[allow(clippy::too_many_lines)]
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
                .expect("lock sessions")
                .get(&url_key)
                .cloned()
                .ok_or_else(|| StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "resumable upload session not found".to_owned(),
                })?;
            assert_eq!(
                saved.len() as u64,
                rctx.bytes_transferred,
                "resumed offset must match stored session prefix"
            );
            (rctx.upload_session_url, saved)
        } else {
            let sid = self.next_session_id.fetch_add(1, Ordering::AcqRel);
            let url = SecretString::from(format!(
                "https://resumable.sumsync.test/sessions/{sid}?token=secret-upload-{sid}"
            ));
            (url, Vec::new())
        };

        let url_key = session_url.expose_secret().to_owned();
        let fail_limit = self
            .fail_after_bytes
            .lock()
            .expect("lock fail_after_bytes")
            .take();
        let expires_ms = *self
            .session_expires_ms
            .lock()
            .expect("lock session_expires_ms");

        let mut chunk = vec![0u8; self.chunk_size];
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
                    .expect("lock sessions")
                    .insert(url_key.clone(), buf.clone());
                self.checkpoint_calls.fetch_add(1, Ordering::AcqRel);
                on_checkpoint
                    .call(ResumeContext {
                        upload_session_url: session_url.clone(),
                        bytes_transferred: buf.len() as u64,
                        session_expires_ms: expires_ms,
                    })
                    .await?;
                return Err(StorageError::Transient(format!(
                    "injected resumable mid-stream drop after {limit} bytes"
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
            streamed_this_call = streamed_this_call.saturating_add(n as u64);
            self.sessions
                .lock()
                .expect("lock sessions")
                .insert(url_key.clone(), buf.clone());
            self.checkpoint_calls.fetch_add(1, Ordering::AcqRel);
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: session_url.clone(),
                    bytes_transferred: buf.len() as u64,
                    session_expires_ms: expires_ms,
                })
                .await?;
        }

        self.sessions
            .lock()
            .expect("lock sessions")
            .remove(&url_key);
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

// =============================================================================
// Shared Random Tree & Mutation Model (`proptest` Strategies + Executor)
// =============================================================================

/// Initial baseline entry specification seeded before applying random mutations.
#[derive(Debug, Clone)]
pub enum InitialEntrySpec {
    File { slot: usize, payload: Vec<u8> },
    Dir { slot: usize },
    Symlink { slot: usize, target_idx: usize },
}

/// Random filesystem mutation applied deterministically to a [`MemoryEndpoint`] pair.
#[derive(Debug, Clone)]
pub enum ChaosMutation {
    WriteFile {
        side: Side,
        slot: usize,
        payload: Vec<u8>,
        mtime_step: u16,
    },
    DeleteEntry {
        side: Side,
        slot: usize,
        recursive: bool,
    },
    CreateDir {
        side: Side,
        slot: usize,
    },
    WriteSymlink {
        side: Side,
        slot: usize,
        target_idx: usize,
    },
    MoveEntry {
        side: Side,
        from_slot: usize,
        to_slot: usize,
    },
    ReplaceDirWithFile {
        side: Side,
        dir_slot: usize,
        payload: Vec<u8>,
    },
    ReplaceFileWithDir {
        side: Side,
        slot: usize,
        child_payload: Option<Vec<u8>>,
    },
    ReplaceWithSymlink {
        side: Side,
        slot: usize,
        target_idx: usize,
    },
    TouchSameBytes {
        side: Side,
        slot: usize,
        mtime_step: u16,
    },
    SwapEntries {
        side: Side,
        slot_a: usize,
        slot_b: usize,
    },
}

/// Generates a random [`Side`].
pub fn arb_side() -> impl Strategy<Value = Side> {
    prop_oneof![Just(Side::Left), Just(Side::Right)]
}

/// Generates a random non-empty byte payload (with occasional empty 0-byte files).
pub fn arb_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => Just(Vec::new()),
        9 => prop::collection::vec(any::<u8>(), 1..=96),
    ]
}

/// Generates an initial tree seeded on Left and synced to establish a realistic baseline.
pub fn arb_initial_tree() -> impl Strategy<Value = Vec<InitialEntrySpec>> {
    let slot_count = CHAOS_SLOTS.len();
    let target_count = SYMLINK_TARGETS.len();
    let item = prop_oneof![
        5 => (0..slot_count, arb_payload()).prop_map(|(slot, payload)| InitialEntrySpec::File { slot, payload }),
        2 => (0..slot_count).prop_map(|slot| InitialEntrySpec::Dir { slot }),
        2 => (0..slot_count, 0..target_count).prop_map(|(slot, target_idx)| InitialEntrySpec::Symlink { slot, target_idx }),
    ];
    prop::collection::vec(item, 0..=6)
}

/// Generates a random sequence of realistic file/dir/symlink mutations across Left and Right.
pub fn arb_chaos_mutations(max_len: usize) -> impl Strategy<Value = Vec<ChaosMutation>> {
    let slot_count = CHAOS_SLOTS.len();
    let target_count = SYMLINK_TARGETS.len();
    // Slots 3 ("d"), 6 ("d/sub"), 8 ("e") are directory-capable parent slots.
    let dir_slot = prop_oneof![Just(3usize), Just(6usize), Just(8usize)];
    let top_swap_slot = prop_oneof![
        Just(0usize),
        Just(1usize),
        Just(2usize),
        Just(3usize),
        Just(8usize)
    ];

    let step = prop_oneof![
        6 => (arb_side(), 0..slot_count, arb_payload(), 1u16..=8u16).prop_map(
            |(side, slot, payload, mtime_step)| ChaosMutation::WriteFile {
                side,
                slot,
                payload,
                mtime_step,
            },
        ),
        3 => (arb_side(), 0..slot_count, any::<bool>()).prop_map(
            |(side, slot, recursive)| ChaosMutation::DeleteEntry {
                side,
                slot,
                recursive,
            },
        ),
        2 => (arb_side(), 0..slot_count).prop_map(|(side, slot)| ChaosMutation::CreateDir { side, slot }),
        2 => (arb_side(), 0..slot_count, 0..target_count).prop_map(
            |(side, slot, target_idx)| ChaosMutation::WriteSymlink {
                side,
                slot,
                target_idx,
            },
        ),
        3 => (arb_side(), 0..slot_count, 0..slot_count).prop_map(
            |(side, from_slot, to_slot)| ChaosMutation::MoveEntry {
                side,
                from_slot,
                to_slot,
            },
        ),
        3 => (arb_side(), dir_slot, arb_payload()).prop_map(
            |(side, dir_slot, payload)| ChaosMutation::ReplaceDirWithFile {
                side,
                dir_slot,
                payload,
            },
        ),
        2 => (arb_side(), 0..slot_count, proptest::option::of(arb_payload())).prop_map(
            |(side, slot, child_payload)| ChaosMutation::ReplaceFileWithDir {
                side,
                slot,
                child_payload,
            },
        ),
        2 => (arb_side(), 0..slot_count, 0..target_count).prop_map(
            |(side, slot, target_idx)| ChaosMutation::ReplaceWithSymlink {
                side,
                slot,
                target_idx,
            },
        ),
        2 => (arb_side(), 0..slot_count, 1u16..=6u16).prop_map(
            |(side, slot, mtime_step)| ChaosMutation::TouchSameBytes {
                side,
                slot,
                mtime_step,
            },
        ),
        2 => (arb_side(), top_swap_slot.clone(), top_swap_slot).prop_map(
            |(side, slot_a, slot_b)| ChaosMutation::SwapEntries {
                side,
                slot_a,
                slot_b,
            },
        ),
    ];

    prop::collection::vec(step, 1..=max_len)
}

/// Deletes `path` and (when `path` is a directory) all descendants deepest-first.
pub async fn delete_subtree_on(ep: &MemoryEndpoint, path: &RelPath) {
    let Ok(snap) = ep.snapshot() else {
        return;
    };
    let mut to_delete: Vec<RelPath> = snap
        .entries
        .keys()
        .filter(|p| *p == path || p.is_descendant_of(path))
        .cloned()
        .collect();
    // Deepest paths first so directories are empty before deletion.
    to_delete.sort_by(|a, b| {
        b.depth()
            .cmp(&a.depth())
            .then_with(|| b.as_str().cmp(a.as_str()))
    });
    for p in to_delete {
        if let Ok(Some(entry)) = ep.stat(&p).await {
            let _ = ep
                .delete_entry_if_unchanged(&p, &ExpectedEntryState::from_entry(&entry))
                .await;
        }
    }
}

/// Returns `true` if every strict ancestor of `path` is either absent or an existing directory.
async fn ancestors_are_dir_or_absent(ep: &MemoryEndpoint, path: &RelPath) -> bool {
    let mut cur = path.parent();
    while let Some(anc) = cur {
        if let Ok(Some(entry)) = ep.stat(&anc).await
            && entry.kind != EntryKind::Directory
        {
            return false;
        }
        cur = anc.parent();
    }
    true
}

/// Seeds a deterministic initial tree onto `ep` at timestamp `ts_ms`.
pub async fn apply_initial_tree(
    ep: &MemoryEndpoint,
    specs: &[InitialEntrySpec],
    ts_ms: i64,
    allow_symlinks: bool,
) {
    for (idx, spec) in specs.iter().enumerate() {
        let ts = ts_ms + i64::try_from(idx).unwrap_or(0) * 2_000;
        match spec {
            InitialEntrySpec::File { slot, payload } => {
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                if let Ok(Some(existing)) = ep.stat(&p).await
                    && existing.kind == EntryKind::Directory
                {
                    continue;
                }
                let _ = ep.seed_file(&p, payload.clone(), ts);
            }
            InitialEntrySpec::Dir { slot } => {
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                if ep.stat(&p).await.ok().flatten().is_none() {
                    let _ = ep.create_dir_all(&p).await;
                }
            }
            InitialEntrySpec::Symlink { slot, target_idx } => {
                if !allow_symlinks {
                    continue;
                }
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                let target = SYMLINK_TARGETS[*target_idx % SYMLINK_TARGETS.len()];
                if let Ok(Some(existing)) = ep.stat(&p).await {
                    if existing.kind == EntryKind::Directory {
                        continue;
                    }
                    let _ = ep
                        .create_symlink(&p, target, &ExpectedEntryState::from_entry(&existing))
                        .await;
                } else {
                    if let Some(parent) = p.parent() {
                        let _ = ep.create_dir_all(&parent).await;
                    }
                    let _ = ep
                        .create_symlink(&p, target, &ExpectedEntryState::absent())
                        .await;
                }
            }
        }
    }
}

/// Applies a deterministic sequence of [`ChaosMutation`] operations onto `(left, right)`,
/// advancing `ts_base` cleanly per step so mtime changes survive FAT32 2s quantization.
#[allow(clippy::too_many_lines)]
pub async fn apply_chaos_mutations(
    left: &MemoryEndpoint,
    right: &MemoryEndpoint,
    mutations: &[ChaosMutation],
    ts_base: i64,
    allow_symlinks: bool,
) {
    let mut cur_ts = ts_base;
    for m in mutations {
        // Step by at least 2_000 ms so edits stay distinguishable even on FAT32 (2s granularity).
        cur_ts = cur_ts.saturating_add(2_000);
        match m {
            ChaosMutation::WriteFile {
                side,
                slot,
                payload,
                mtime_step,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                if let Ok(Some(existing)) = ep.stat(&p).await
                    && existing.kind == EntryKind::Directory
                {
                    continue;
                }
                let ts = cur_ts.saturating_add(i64::from(*mtime_step) * 2_000);
                let _ = ep.seed_file(&p, payload.clone(), ts);
            }
            ChaosMutation::DeleteEntry {
                side,
                slot,
                recursive,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if let Ok(Some(entry)) = ep.stat(&p).await {
                    if entry.kind == EntryKind::Directory && *recursive {
                        delete_subtree_on(ep, &p).await;
                    } else {
                        let _ = ep
                            .delete_entry_if_unchanged(&p, &ExpectedEntryState::from_entry(&entry))
                            .await;
                    }
                }
            }
            ChaosMutation::CreateDir { side, slot } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                if ep.stat(&p).await.ok().flatten().is_none() {
                    let _ = ep.create_dir_all(&p).await;
                }
            }
            ChaosMutation::WriteSymlink {
                side,
                slot,
                target_idx,
            } => {
                if !allow_symlinks {
                    continue;
                }
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if !ancestors_are_dir_or_absent(ep, &p).await {
                    continue;
                }
                let target = SYMLINK_TARGETS[*target_idx % SYMLINK_TARGETS.len()];
                if let Ok(Some(existing)) = ep.stat(&p).await {
                    if existing.kind == EntryKind::Directory {
                        continue;
                    }
                    let _ = ep
                        .create_symlink(&p, target, &ExpectedEntryState::from_entry(&existing))
                        .await;
                } else {
                    if let Some(parent) = p.parent() {
                        let _ = ep.create_dir_all(&parent).await;
                    }
                    let _ = ep
                        .create_symlink(&p, target, &ExpectedEntryState::absent())
                        .await;
                }
            }
            ChaosMutation::MoveEntry {
                side,
                from_slot,
                to_slot,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let from = rp(CHAOS_SLOTS[*from_slot % CHAOS_SLOTS.len()]);
                let to = rp(CHAOS_SLOTS[*to_slot % CHAOS_SLOTS.len()]);
                if from == to || to.is_descendant_of(&from) || from.is_descendant_of(&to) {
                    continue;
                }
                if !ancestors_are_dir_or_absent(ep, &to).await {
                    continue;
                }
                let Ok(Some(src)) = ep.stat(&from).await else {
                    continue;
                };
                if ep.stat(&to).await.ok().flatten().is_some() {
                    continue;
                }
                if let Some(parent) = to.parent() {
                    let _ = ep.create_dir_all(&parent).await;
                }
                let _ = ep
                    .move_entry_if_unchanged(
                        &from,
                        &to,
                        &ExpectedEntryState::from_entry(&src),
                        &ExpectedEntryState::absent(),
                    )
                    .await;
            }
            ChaosMutation::ReplaceDirWithFile {
                side,
                dir_slot,
                payload,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*dir_slot % CHAOS_SLOTS.len()]);
                if let Ok(Some(existing)) = ep.stat(&p).await
                    && existing.kind == EntryKind::Directory
                {
                    delete_subtree_on(ep, &p).await;
                    let _ = ep.seed_file(&p, payload.clone(), cur_ts);
                }
            }
            ChaosMutation::ReplaceFileWithDir {
                side,
                slot,
                child_payload,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if let Ok(Some(existing)) = ep.stat(&p).await
                    && existing.kind != EntryKind::Directory
                {
                    let _ = ep
                        .delete_entry_if_unchanged(&p, &ExpectedEntryState::from_entry(&existing))
                        .await;
                    let _ = ep.create_dir_all(&p).await;
                    if let Some(bytes) = child_payload
                        && let Ok(child) = p.join("nested.txt")
                    {
                        let _ = ep.seed_file(&child, bytes.clone(), cur_ts);
                    }
                }
            }
            ChaosMutation::ReplaceWithSymlink {
                side,
                slot,
                target_idx,
            } => {
                if !allow_symlinks {
                    continue;
                }
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if let Ok(Some(_)) = ep.stat(&p).await {
                    delete_subtree_on(ep, &p).await;
                    let target = SYMLINK_TARGETS[*target_idx % SYMLINK_TARGETS.len()];
                    let _ = ep
                        .create_symlink(&p, target, &ExpectedEntryState::absent())
                        .await;
                }
            }
            ChaosMutation::TouchSameBytes {
                side,
                slot,
                mtime_step,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let p = rp(CHAOS_SLOTS[*slot % CHAOS_SLOTS.len()]);
                if let Ok(Some(existing)) = ep.stat(&p).await
                    && existing.kind == EntryKind::File
                {
                    let bytes = read_all_bytes(ep, &p).await;
                    let ts = existing
                        .mtime_ms
                        .saturating_add(i64::from(*mtime_step) * 2_000)
                        .max(cur_ts);
                    let _ = ep.seed_file(&p, bytes, ts);
                }
            }
            ChaosMutation::SwapEntries {
                side,
                slot_a,
                slot_b,
            } => {
                let ep = match side {
                    Side::Left => left,
                    Side::Right => right,
                };
                let a = rp(CHAOS_SLOTS[*slot_a % CHAOS_SLOTS.len()]);
                let b = rp(CHAOS_SLOTS[*slot_b % CHAOS_SLOTS.len()]);
                if a == b || a.is_descendant_of(&b) || b.is_descendant_of(&a) {
                    continue;
                }
                let (Ok(Some(ea)), Ok(Some(eb))) = (ep.stat(&a).await, ep.stat(&b).await) else {
                    continue;
                };
                let tmp = rp("swap_tmp_staging_chaos");
                if ep.stat(&tmp).await.ok().flatten().is_some() {
                    continue;
                }
                // Preserve `file_id` across both swapped entries via a clean 3-step swap.
                if let Ok(moved_a) = ep
                    .move_entry_if_unchanged(
                        &a,
                        &tmp,
                        &ExpectedEntryState::from_entry(&ea),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                {
                    if ep
                        .move_entry_if_unchanged(
                            &b,
                            &a,
                            &ExpectedEntryState::from_entry(&eb),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .is_ok()
                    {
                        let _ = ep
                            .move_entry_if_unchanged(
                                &tmp,
                                &b,
                                &ExpectedEntryState::from_entry(&moved_a),
                                &ExpectedEntryState::absent(),
                            )
                            .await;
                    } else {
                        let _ = ep
                            .move_entry_if_unchanged(
                                &tmp,
                                &a,
                                &ExpectedEntryState::from_entry(&moved_a),
                                &ExpectedEntryState::absent(),
                            )
                            .await;
                    }
                }
            }
        }
    }
}

/// Returns `true` if `config` enables live symlink propagation between `left_caps` and `right_caps`.
pub const fn symlinks_active(
    config: &JobConfig,
    left_caps: &EndpointCapabilities,
    right_caps: &EndpointCapabilities,
) -> bool {
    matches!(config.symlink_policy, SymlinkPolicy::PreserveIfSupported)
        && left_caps.supports_symlinks
        && right_caps.supports_symlinks
}
