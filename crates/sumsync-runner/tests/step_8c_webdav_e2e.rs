//! Step 8c: End-to-end `LocalEndpoint <-> WebDavEndpoint` integration tests against the
//! in-process pure-Rust [`TestWebDavServer`] (`docs/SPEC.md` §10, §13; `docs/specs/remote.md`
//! §8.4.2; Issue #109).
//!
//! Covers:
//! - **I1 (Idempotency):** immediate re-plan after sync yields 0 actions even with
//!   `preserves_mtime = false`.
//! - **I2 (No Silent Data Loss):** `TwoWay` sync preserves exact bytes on both sides.
//! - **I4 (Atomicity-Aware Safety & Case C Recovery):** non-atomic WebDAV blocks unsafe
//!   overwrites (`NonAtomicOverwriteBlocked`) without versioning / opt-in, succeeds when
//!   versioning + `allow_non_atomic_overwrite` are active, and recovers cleanly from a Case C
//!   interrupted journal entry.
//! - **I6 (Cross-OS Case Safety):** case-insensitive WebDAV root emits `CaseCollision` for
//!   `Readme.md` + `readme.md`.
//! - **I8 (Unreachable Root Circuit Breaker):** unreachable WebDAV root fails with
//!   `RootUnavailable` and performs 0 deletes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, CompareMethod, ConflictPolicy, ExpectedEntryState, FilterRules, HashAlgorithm,
    JobConfig, JournalStatus, PlanIssueKind, RelPath, SafetyPolicy, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_remote::webdav_mock::{MockEtagMode, MockWebDavConfig, TestWebDavServer};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, plan_job_with_endpoints, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{
    LocalEndpoint, MemorySecretStore, StorageEndpoint, StorageError, compute_bytes_hash,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_8c_webdav_e2e_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn rel(p: &str) -> RelPath {
    RelPath::new(p).expect("valid RelPath")
}

fn permissive_safety(allow_non_atomic_overwrite: bool) -> SafetyPolicy {
    SafetyPolicy {
        max_delete_percent: Some(100.0),
        max_delete_count: Some(10_000),
        block_if_root_empty: false,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite,
    }
}

fn job_config(versioning: VersioningPolicy, allow_non_atomic_overwrite: bool) -> JobConfig {
    JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning,
        safety: permissive_safety(allow_non_atomic_overwrite),
    }
}

fn open_job(
    state_dir: &TempDir,
    left: &Path,
    profile: &str,
    cfg: JobConfig,
) -> (Arc<Mutex<StateStore>>, JobRecord) {
    let mut store = StateStore::open(state_dir.join("state.db")).expect("open StateStore");
    let left_cfg = EndpointConfig::local(left);
    let right_cfg = EndpointConfig::WebDav {
        profile: profile.to_owned(),
        root_path: None,
    };
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("webdav-e2e-{}", Uuid::new_v4()),
            left_endpoint_json: left_cfg.to_json().unwrap(),
            right_endpoint_json: right_cfg.to_json().unwrap(),
            config: cfg,
            now_ms: now_ms(),
        })
        .expect("create job");
    (Arc::new(Mutex::new(store)), job)
}

fn build_local_ep(left_dir: &Path, job: &JobRecord) -> Arc<dyn StorageEndpoint> {
    Arc::new(
        LocalEndpoint::new("left", left_dir)
            .expect("LocalEndpoint")
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    )
}

fn make_dav_endpoint(endpoint_url: String, profile: &str, job_id: &str) -> Arc<WebDavEndpoint> {
    Arc::new(
        WebDavEndpoint::new(
            "right",
            WebDavEndpointConfig {
                profile_name: profile.to_owned(),
                endpoint_url,
                username: None,
                base_path: None,
                root_path: None,
                allow_insecure_http: false,
                secret_store: Arc::new(MemorySecretStore::new()),
            },
        )
        .expect("construct WebDavEndpoint")
        .with_job_id(job_id),
    )
}

#[tokio::test]
async fn i1_i2_atomic_webdav_two_way_sync_converges_with_zero_actions() {
    let local = TempDir::new("i1_i2_local");
    let state = TempDir::new("i1_i2_state");
    fs::create_dir_all(local.join("nested")).unwrap();
    fs::write(local.join("hello.txt"), b"hello webdav").unwrap();
    fs::write(local.join("nested/empty.txt"), b"").unwrap();

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    srv.seed_file("remote.txt", b"from server").await;

    let (store, job) = open_job(
        &state,
        local.path(),
        "dav",
        job_config(VersioningPolicy::default(), false),
    );
    let left = build_local_ep(local.path(), &job);
    let right_dav = make_dav_endpoint(srv.endpoint_url(), "dav", &job.job_id);
    right_dav.probe_root().await.unwrap();
    assert!(right_dav.capabilities().supports_atomic_rename);
    assert!(!right_dav.capabilities().preserves_mtime);
    let right: Arc<dyn StorageEndpoint> = right_dav;

    let out = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions::default(),
    )
    .await
    .expect("initial sync succeeds");
    assert_eq!(out.run.status, RunStatus::Completed);

    // I2: exact bytes present on both sides.
    assert_eq!(fs::read(local.join("remote.txt")).unwrap(), b"from server");
    assert_eq!(
        srv.read_file("hello.txt").await.as_deref(),
        Some(&b"hello webdav"[..])
    );
    assert_eq!(
        srv.read_file("nested/empty.txt").await.as_deref(),
        Some(&b""[..])
    );

    // I1: immediate re-plan produces 0 actions even with preserves_mtime = false.
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let plan_store = StateStore::open(state.join("state.db")).unwrap();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left.as_ref(),
        right.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan succeeds");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "expected 0 actions on immediate re-plan (I1), got {:?}",
        replan.diff_plan.actions
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i4_non_atomic_webdav_blocks_overwrite_without_versioning_and_recovers_case_c() {
    let local = TempDir::new("i4_local");
    let state = TempDir::new("i4_state");
    fs::write(local.join("shared.txt"), b"v1").unwrap();

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;

    // 1. First sync with VersioningPolicy::PermanentDelete establishes baseline.
    let (store, job) = open_job(
        &state,
        local.path(),
        "dav-na",
        job_config(VersioningPolicy::PermanentDelete, false),
    );
    let left = build_local_ep(local.path(), &job);
    let right_dav = make_dav_endpoint(srv.endpoint_url(), "dav-na", &job.job_id);
    right_dav.probe_root().await.unwrap();
    assert!(!right_dav.capabilities().supports_atomic_rename);
    let right: Arc<dyn StorageEndpoint> = right_dav;

    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions::default(),
    )
    .await
    .expect("initial create sync succeeds");

    // 2. Modify left -> plan must emit NonAtomicOverwriteBlocked on non-atomic target.
    fs::write(local.join("shared.txt"), b"v2-updated").unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let plan_store = StateStore::open(state.join("state.db")).unwrap();
    let blocked = plan_job_with_endpoints(
        &plan_store,
        &job,
        left.as_ref(),
        right.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("plan succeeds");
    assert!(
        blocked
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NonAtomicOverwriteBlocked { .. })),
        "expected NonAtomicOverwriteBlocked, got {:?}",
        blocked.diff_plan.issues
    );

    // 3. Seed a REAL Case C interrupted non-atomic overwrite whose run_id, op_id, and started_at_ms
    //    match `backup_rel` exactly (`2026-01-01_00-00-00_casec` = 1_767_225_600_000 ms UTC), so
    //    `reconcile_startup_state` locates the `.sumsync-versions` backup, restores `v1` over the
    //    corrupt `v2-CORR` target, marks the crashed journal row `Aborted`, and then the sync pass
    //    cleanly applies Left's `v2-updated`.
    let case_c_run_id = "casec";
    let case_c_op_id = "op-casec";
    let case_c_started_ms: i64 = 1_767_225_600_000;

    let v1_etag = srv.etag_of("shared.txt").await;
    let backup_rel = ".sumsync-versions/2026-01-01_00-00-00_casec/op-casec/shared.txt";
    srv.seed_dir(".sumsync-versions").await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec")
        .await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec/op-casec")
        .await;
    srv.seed_file(backup_rel, b"v1").await;
    // Overwrite live target with truncated/corrupt bytes simulating a crash mid non-atomic PUT.
    srv.seed_file("shared.txt", b"v2-CORR").await;

    {
        let mut guard = store.lock().unwrap();
        let seed_lease = guard
            .acquire_lease(&job.job_id, "case-c-webdav-seed", 60_000, case_c_started_ms)
            .expect("acquire seed lease");
        guard
            .start_sync_run(
                &seed_lease,
                case_c_run_id,
                RunStatus::Running,
                case_c_started_ms,
            )
            .expect("start interrupted run");
        let v1_pre = ExpectedEntryState {
            exists: true,
            kind: Some(sumsync_model::EntryKind::File),
            size: Some(2),
            mtime_ms: None,
            file_id: None,
            etag: v1_etag,
            ctag: None,
            expected_hash: None,
        };
        let v2_bytes = b"v2-updated";
        guard
            .insert_journal_entries(
                &seed_lease,
                &[NewJournalEntry {
                    run_id: case_c_run_id.to_owned(),
                    op_index: 0,
                    op_id: case_c_op_id.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("shared.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("shared.txt"),
                        expected_target: v1_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(v1_pre),
                    expected_size: Some(v2_bytes.len() as u64),
                    expected_hash: Some(compute_bytes_hash(v2_bytes, HashAlgorithm::Blake3)),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: v2_bytes.len() as u64,
                    last_error: Some("simulated crash mid non-atomic WebDAV write".to_owned()),
                    updated_at_ms: case_c_started_ms,
                }],
            )
            .expect("insert Case C journal entry");
    }

    // Authorize non-atomic overwrite via versioning + explicit opt-in (persisted in SQLite).
    // Clear the simulated dead seed lease first (the interrupted `in_progress` row remains).
    let mut job_v = job.clone();
    job_v.config = job_config(VersioningPolicy::default(), true);
    {
        let mut guard = store.lock().unwrap();
        let _ = guard
            .clear_stale_lease(&job_v.job_id, case_c_started_ms + 1_000, true)
            .unwrap();
        guard
            .update_job(
                &job_v.job_id,
                &job_v.name,
                &job_v.config,
                &job_v.left_endpoint_json,
                &job_v.right_endpoint_json,
                case_c_started_ms + 1_000,
            )
            .unwrap();
    }
    let recovered = sync_job_with_endpoints(
        Arc::clone(&store),
        &job_v,
        left,
        right,
        SyncOptions::default(),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(recovered.run.status, RunStatus::Completed);
    let row = store
        .lock()
        .unwrap()
        .get_journal_entry(case_c_op_id)
        .expect("query journal")
        .expect("Case C journal row exists");
    assert_eq!(
        row.status,
        JournalStatus::Aborted,
        "expected Case C startup recovery to restore backup and mark row Aborted, got {:?}",
        row.status
    );
    let right_now = srv.read_file("shared.txt").await;
    assert_ne!(
        right_now.as_deref(),
        Some(&b"v2-CORR"[..]),
        "corrupt partial bytes must NOT survive Case C recovery"
    );
    assert_eq!(
        right_now.as_deref(),
        Some(&b"v2-updated"[..]),
        "after Case C restored v1, sync must converge target to v2-updated"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i4_case_c_webdav_restores_and_converges_after_60s_mtime_and_etag_shift() {
    let local = TempDir::new("i4_shift_local");
    let state = TempDir::new("i4_shift_state");
    fs::write(local.join("shared.txt"), b"v1").unwrap();

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;

    let (store, job) = open_job(
        &state,
        local.path(),
        "dav-shift",
        job_config(VersioningPolicy::default(), true),
    );
    let left = build_local_ep(local.path(), &job);
    let right: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv.endpoint_url(), "dav-shift", &job.job_id);
    right.probe_root().await.unwrap();

    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions::default(),
    )
    .await
    .expect("baseline sync succeeds");

    // Local edits `shared.txt` to `v2-updated` while a non-atomic crash left `v2-CORR` live.
    let v2_bytes = b"v2-updated";
    fs::write(local.join("shared.txt"), v2_bytes).unwrap();
    let case_c_run_id = "casec-shift";
    let case_c_op_id = "op-casec-shift";
    let case_c_started_ms: i64 = 1_767_225_600_000;
    let backup_rel = ".sumsync-versions/2026-01-01_00-00-00_casec-shift/op-casec-shift/shared.txt";
    srv.seed_dir(".sumsync-versions").await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec-shift")
        .await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec-shift/op-casec-shift")
        .await;
    srv.seed_file(backup_rel, b"v1").await;
    srv.seed_file("shared.txt", b"v2-CORR").await;

    // Deterministically backdate baseline right_mtime_ms by 60s and rotate right_etag so the
    // restored victim's server metadata diverges well beyond WebDAV's 1s mtime tolerance.
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "shift-seed", 60_000, case_c_started_ms)
            .expect("acquire lease");
        let mut base = guard
            .get_baseline_entry(&job.job_id, &rel("shared.txt"))
            .expect("get baseline")
            .expect("baseline exists");
        let v1_pre = ExpectedEntryState {
            exists: true,
            kind: Some(sumsync_model::EntryKind::File),
            size: Some(2),
            mtime_ms: Some(base.right_mtime_ms - 60_000),
            file_id: None,
            etag: Some("\"stale-pre-restore-etag\"".to_owned()),
            ctag: None,
            expected_hash: None,
        };
        base.right_mtime_ms -= 60_000;
        base.right_etag = Some("\"stale-pre-restore-etag\"".to_owned());
        guard
            .upsert_baseline_entry(&lease, &base)
            .expect("backdate baseline");
        guard
            .start_sync_run(&lease, case_c_run_id, RunStatus::Running, case_c_started_ms)
            .expect("start interrupted run");
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: case_c_run_id.to_owned(),
                    op_index: 0,
                    op_id: case_c_op_id.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("shared.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("shared.txt"),
                        expected_target: v1_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(v1_pre),
                    expected_size: Some(v2_bytes.len() as u64),
                    expected_hash: Some(compute_bytes_hash(v2_bytes, HashAlgorithm::Blake3)),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: v2_bytes.len() as u64,
                    last_error: Some("simulated crash 60s before recovery".to_owned()),
                    updated_at_ms: case_c_started_ms,
                }],
            )
            .expect("insert Case C row");
    }

    let recovered = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions::default(),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(recovered.run.status, RunStatus::Completed);
    assert_eq!(
        recovered.run.counters.conflicts_count, 0,
        "I3 violation: refreshed baseline metadata must prevent false conflict after 60s shift"
    );
    assert_eq!(
        srv.read_file("shared.txt").await.as_deref(),
        Some(&v2_bytes[..]),
        "target must converge to v2-updated after Case C restore with 60s mtime/ETag shift"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i2_case_c_webdav_tampered_backup_refuses_baseline_refresh_and_flags_conflict() {
    let local = TempDir::new("i2_tamper_local");
    let state = TempDir::new("i2_tamper_state");
    fs::write(local.join("shared.txt"), b"v1").unwrap();

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;

    let (store, job) = open_job(
        &state,
        local.path(),
        "dav-tamper",
        job_config(VersioningPolicy::default(), true),
    );
    let left = build_local_ep(local.path(), &job);
    let right: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv.endpoint_url(), "dav-tamper", &job.job_id);
    right.probe_root().await.unwrap();

    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        SyncOptions::default(),
    )
    .await
    .expect("baseline sync succeeds");

    let v2_bytes = b"v2-updated";
    fs::write(local.join("shared.txt"), v2_bytes).unwrap();
    let case_c_run_id = "casec-tamper";
    let case_c_op_id = "op-casec-tamper";
    let case_c_started_ms: i64 = 1_767_225_600_000;
    let backup_rel =
        ".sumsync-versions/2026-01-01_00-00-00_casec-tamper/op-casec-tamper/shared.txt";
    srv.seed_dir(".sumsync-versions").await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec-tamper")
        .await;
    srv.seed_dir(".sumsync-versions/2026-01-01_00-00-00_casec-tamper/op-casec-tamper")
        .await;
    // Same byte length (2 bytes) as `b"v1"`, different content => mismatched Blake3 hash!
    srv.seed_file(backup_rel, b"X1").await;
    srv.seed_file("shared.txt", b"v2-CORR").await;

    let backdated_mtime_ms: i64;
    {
        let mut guard = store.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "tamper-seed", 60_000, case_c_started_ms)
            .expect("acquire lease");
        let mut base = guard
            .get_baseline_entry(&job.job_id, &rel("shared.txt"))
            .expect("get baseline")
            .expect("baseline exists");
        backdated_mtime_ms = base.right_mtime_ms - 60_000;
        let v1_pre = ExpectedEntryState {
            exists: true,
            kind: Some(sumsync_model::EntryKind::File),
            size: Some(2),
            mtime_ms: Some(backdated_mtime_ms),
            file_id: None,
            etag: Some("\"stale-pre-restore-etag\"".to_owned()),
            ctag: None,
            expected_hash: None,
        };
        base.right_mtime_ms = backdated_mtime_ms;
        base.right_etag = Some("\"stale-pre-restore-etag\"".to_owned());
        guard
            .upsert_baseline_entry(&lease, &base)
            .expect("backdate baseline");
        guard
            .start_sync_run(&lease, case_c_run_id, RunStatus::Running, case_c_started_ms)
            .expect("start interrupted run");
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: case_c_run_id.to_owned(),
                    op_index: 0,
                    op_id: case_c_op_id.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("shared.txt"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("shared.txt"),
                        expected_target: v1_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(v1_pre),
                    expected_size: Some(v2_bytes.len() as u64),
                    expected_hash: Some(compute_bytes_hash(v2_bytes, HashAlgorithm::Blake3)),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: v2_bytes.len() as u64,
                    last_error: Some("simulated crash with tampered backup".to_owned()),
                    updated_at_ms: case_c_started_ms,
                }],
            )
            .expect("insert Case C row");
    }

    let recovered = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions::default(),
    )
    .await
    .expect("recovery sync completes safely");
    assert_eq!(recovered.run.status, RunStatus::Completed);
    assert_eq!(
        recovered.run.counters.conflicts_count, 1,
        "I2 violation: tampered backup must NOT refresh baseline and must flag a conflict"
    );
    assert_eq!(
        srv.read_file("shared.txt").await.as_deref(),
        Some(&b"X1"[..]),
        "I2 violation: tampered backup bytes must NOT be silently overwritten"
    );
    let base_after = store
        .lock()
        .unwrap()
        .get_baseline_entry(&job.job_id, &rel("shared.txt"))
        .expect("get baseline after")
        .expect("baseline exists");
    assert_eq!(
        base_after.right_mtime_ms, backdated_mtime_ms,
        "baseline right_mtime_ms must remain untouched when restored hash mismatches"
    );
}

#[tokio::test]
async fn i6_case_insensitive_webdav_emits_case_collision() {
    let local = TempDir::new("i6_local");
    let state = TempDir::new("i6_state");
    fs::write(local.join("Readme.md"), b"upper").unwrap();
    fs::write(local.join("readme.md"), b"lower").unwrap();

    // Skip on host OS filesystems that cannot store both Readme.md and readme.md (Windows/macOS).
    if fs::read_dir(local.path()).unwrap().count() < 2 {
        return;
    }

    let srv = TestWebDavServer::start(MockWebDavConfig {
        case_sensitive: false,
        ..Default::default()
    })
    .await;

    let (_store, job) = open_job(
        &state,
        local.path(),
        "dav-ci",
        job_config(VersioningPolicy::default(), false),
    );
    let left = build_local_ep(local.path(), &job);
    let right_dav = make_dav_endpoint(srv.endpoint_url(), "dav-ci", &job.job_id);
    right_dav.probe_root().await.unwrap();
    let right: Arc<dyn StorageEndpoint> = right_dav;

    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let plan_store = StateStore::open(state.join("state.db")).unwrap();
    let planned = plan_job_with_endpoints(
        &plan_store,
        &job,
        left.as_ref(),
        right.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("plan succeeds");
    assert!(
        planned
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. })),
        "expected CaseCollision (I6), got {:?}",
        planned.diff_plan.issues
    );
}

#[tokio::test]
async fn i8_unreachable_webdav_root_fails_with_zero_deletes() {
    let local = TempDir::new("i8_local");
    let state = TempDir::new("i8_state");
    fs::write(local.join("precious.txt"), b"keep me").unwrap();

    // Start then immediately drop a mock server to obtain a closed loopback port.
    let closed_url = {
        let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
        srv.endpoint_url()
    };

    let (store, job) = open_job(
        &state,
        local.path(),
        "dav-down",
        job_config(VersioningPolicy::default(), false),
    );
    let left = build_local_ep(local.path(), &job);
    let right: Arc<dyn StorageEndpoint> = make_dav_endpoint(closed_url, "dav-down", &job.job_id);

    let err = sync_job_with_endpoints(store, &job, left, right, SyncOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            sumsync_runner::RunnerError::Storage(StorageError::RootUnavailable(_))
        ),
        "expected RootUnavailable (I8), got {err:?}"
    );
    assert_eq!(fs::read(local.join("precious.txt")).unwrap(), b"keep me");
}
