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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webdav_e2e_http_423_locked_and_412_precondition_failed_preserve_data() {
    use async_trait::async_trait;
    use sumsync_model::{EndpointCapabilities, FileEntry, RootInfo};
    use sumsync_storage::{
        BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanResult, WriteReceipt,
    };

    struct FailPut412Dav {
        inner: Arc<WebDavEndpoint>,
        srv: Arc<TestWebDavServer>,
        target: RelPath,
        armed: std::sync::atomic::AtomicBool,
        puts_before_target: Arc<std::sync::atomic::AtomicU64>,
    }

    #[async_trait]
    impl StorageEndpoint for FailPut412Dav {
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
            if path == &self.target && self.armed.swap(false, Ordering::SeqCst) {
                // Capture PUT count right before the target write (excluding probe_root's PUTs)
                // and inject a REAL server HTTP 412 response on the non-atomic PUT.
                let before = self.srv.put_count().await;
                self.puts_before_target.store(before, Ordering::SeqCst);
                self.srv.fail_next_put(412).await;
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
            expected: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner.create_symlink(path, target, expected).await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            exp_from: &ExpectedEntryState,
            exp_to: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, exp_from, exp_to)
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
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_hash(path, alg).await
        }
        async fn compute_temp_hash(
            &self,
            op_id: &str,
            target_path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_temp_hash(op_id, target_path, alg).await
        }
    }

    // 1. HTTP 423 Locked during full sync leaves target intact and does not advance baseline.
    let srv_423 = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let local_423 = TempDir::new("dav_423_local");
    let state_423 = TempDir::new("dav_423_state");
    fs::write(local_423.join("doc.txt"), b"v1-initial").unwrap();
    let (store_423, job_423) = open_job(
        &state_423,
        local_423.path(),
        "dav-423",
        job_config(VersioningPolicy::default(), false),
    );
    let left_423 = build_local_ep(local_423.path(), &job_423);
    let right_423: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv_423.endpoint_url(), "dav-423", &job_423.job_id);
    right_423.probe_root().await.unwrap();
    sync_job_with_endpoints(
        Arc::clone(&store_423),
        &job_423,
        Arc::clone(&left_423),
        Arc::clone(&right_423),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    let base_before = store_423
        .lock()
        .unwrap()
        .get_baseline_entry(&job_423.job_id, &rel("doc.txt"))
        .unwrap()
        .unwrap();

    fs::write(local_423.join("doc.txt"), b"v2-local-update").unwrap();
    srv_423.lock_path("doc.txt").await;
    let locked_out = sync_job_with_endpoints(
        Arc::clone(&store_423),
        &job_423,
        Arc::clone(&left_423),
        Arc::clone(&right_423),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(locked_out.actions_failed >= 1 || locked_out.run.status != RunStatus::Completed);
    assert_eq!(
        srv_423.read_file("doc.txt").await.as_deref(),
        Some(&b"v1-initial"[..]),
        "HTTP 423 Locked must leave remote target untouched"
    );
    assert_eq!(
        store_423
            .lock()
            .unwrap()
            .get_baseline_entry(&job_423.job_id, &rel("doc.txt"))
            .unwrap()
            .unwrap()
            .size,
        base_before.size,
        "HTTP 423 Locked must NOT advance baseline"
    );
    srv_423.unlock_path("doc.txt").await;
    let unlocked_out = sync_job_with_endpoints(
        Arc::clone(&store_423),
        &job_423,
        left_423,
        right_423,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(unlocked_out.run.status, RunStatus::Completed);
    assert_eq!(
        srv_423.read_file("doc.txt").await.as_deref(),
        Some(&b"v2-local-update"[..])
    );

    // 2. HTTP 412 Precondition Failed during full sync (non-atomic versioned overwrite) MUST
    //    NOT overwrite the concurrent remote edit, MUST NOT retry into overwrite, and preserves
    //    the victim in `.sumsync-versions`.
    let srv_412 = Arc::new(
        TestWebDavServer::start(MockWebDavConfig {
            atomic_move_overwrite: false,
            case_sensitive: true,
            etag_mode: MockEtagMode::Strong,
            ..Default::default()
        })
        .await,
    );
    let local_412 = TempDir::new("dav_412_local");
    let state_412 = TempDir::new("dav_412_state");
    fs::write(local_412.join("doc.txt"), b"v1-orig").unwrap();
    let (store_412, job_412) = open_job(
        &state_412,
        local_412.path(),
        "dav-412",
        job_config(VersioningPolicy::default(), true),
    );
    let left_412 = build_local_ep(local_412.path(), &job_412);
    let inner_412 = make_dav_endpoint(srv_412.endpoint_url(), "dav-412", &job_412.job_id);
    inner_412.probe_root().await.unwrap();
    sync_job_with_endpoints(
        Arc::clone(&store_412),
        &job_412,
        Arc::clone(&left_412),
        Arc::clone(&inner_412) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    fs::write(local_412.join("doc.txt"), b"v2-from-local").unwrap();
    let puts_before_target = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let wrapped: Arc<dyn StorageEndpoint> = Arc::new(FailPut412Dav {
        inner: inner_412,
        srv: Arc::clone(&srv_412),
        target: rel("doc.txt"),
        armed: std::sync::atomic::AtomicBool::new(true),
        puts_before_target: Arc::clone(&puts_before_target),
    });
    let out_412 = sync_job_with_endpoints(
        Arc::clone(&store_412),
        &job_412,
        left_412,
        wrapped,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    let puts_after = srv_412.put_count().await;
    let puts_before = puts_before_target.load(Ordering::SeqCst);
    assert_eq!(
        puts_after - puts_before,
        1,
        "server-returned HTTP 412 must issue EXACTLY ONE PUT (zero retries into overwrite)"
    );
    assert!(
        out_412.actions_skipped_concurrent >= 1 || out_412.actions_failed >= 1,
        "expected HTTP 412 concurrent skip or failure, got skipped={} failed={}",
        out_412.actions_skipped_concurrent,
        out_412.actions_failed
    );
    let doc_now = srv_412.read_file("doc.txt").await;
    let all_paths = srv_412.list_all_paths().await;
    let mut victim_in_versions = false;
    for p in all_paths {
        if p.contains(".sumsync-versions")
            && srv_412.read_file(&p).await.as_deref() == Some(&b"v1-orig"[..])
        {
            victim_in_versions = true;
            break;
        }
    }
    assert!(
        doc_now.as_deref() == Some(&b"v1-orig"[..]) || victim_in_versions,
        "HTTP 412 must restore victim to doc.txt or preserve it in .sumsync-versions (doc={doc_now:?})"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webdav_i3_fresh_unprobed_endpoint_i5_i7_i8_empty_i10_i11_i12() {
    use sumsync_model::SafetyViolation;

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let local = TempDir::new("dav_matrix_local");
    let state = TempDir::new("dav_matrix_state");
    fs::write(local.join("alpha.txt"), b"alpha-v1").unwrap();
    fs::create_dir_all(local.join("folder")).unwrap();
    fs::write(local.join("folder/a.txt"), b"folder-a").unwrap();

    // Run 1: seed baseline using endpoint #1 (freshly constructed, NOT manually pre-probed!).
    let (store, job) = open_job(
        &state,
        local.path(),
        "dav-matrix",
        job_config(VersioningPolicy::default(), false),
    );
    let left = build_local_ep(local.path(), &job);
    let right_run1: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv.endpoint_url(), "dav-matrix", &job.job_id);
    let out1 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        right_run1,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);

    // I3/I4: Fresh-endpoint restart (brand-new unprobed WebDavEndpoint, NO reused Arc, NO probe_root()).
    let job8 = sumsync_storage::job_prefix(&job.job_id);
    let orphan = format!(".sumsync.tmp.{job8}.crash");
    srv.seed_file(&orphan, b"orphan-partial").await;
    let right_run2: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv.endpoint_url(), "dav-matrix", &job.job_id);
    let out2 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right_run2),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(
        srv.read_file(&orphan).await.is_none(),
        "fresh unprobed WebDavEndpoint must clean up orphan temp file on Run 2"
    );

    // I5: Rename file + clean folder on Left, plus modified-descendant veto safety.
    fs::rename(local.join("alpha.txt"), local.join("alpha-renamed.txt")).unwrap();
    fs::rename(local.join("folder"), local.join("folder-renamed")).unwrap();
    let out_i5 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right_run2),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_i5.run.status, RunStatus::Completed);
    assert!(srv.read_file("alpha.txt").await.is_none());
    assert_eq!(
        srv.read_file("alpha-renamed.txt").await.as_deref(),
        Some(&b"alpha-v1"[..])
    );
    assert_eq!(
        srv.read_file("folder-renamed/a.txt").await.as_deref(),
        Some(&b"folder-a"[..])
    );

    // Modified-descendant veto: rename folder on Left while modifying descendant on Right.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    fs::rename(local.join("folder-renamed"), local.join("folder-final")).unwrap();
    srv.seed_file("folder-renamed/a.txt", b"remote-modified-descendant")
        .await;
    let out_veto = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right_run2),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_veto.run.status, RunStatus::Completed);
    assert_eq!(
        srv.read_file("folder-renamed/a.txt").await.as_deref(),
        Some(&b"remote-modified-descendant"[..]),
        "I5 veto: modified descendant on Right must NOT be silently lost"
    );

    // I7: ContentHashAlways -> HashUnavailable when endpoint has no server hash, plus sub-second
    // (.500s) local mtime quantization stability under HashIfAvailable (0 re-plan actions).
    let mut i7_cfg = job_config(VersioningPolicy::default(), false);
    i7_cfg.compare_method = CompareMethod::ContentHashAlways;
    let i7_state = TempDir::new("dav_i7_state");
    let (i7_store, i7_job) = open_job(&i7_state, local.path(), "dav-matrix", i7_cfg);
    let i7_plan_store = StateStore::open(i7_state.join("state.db")).unwrap();
    let i7_plan = plan_job_with_endpoints(
        &i7_plan_store,
        &i7_job,
        left.as_ref(),
        right_run2.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        i7_plan
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::HashUnavailable { .. })),
        "I7 violation: expected PlanIssueKind::HashUnavailable under ContentHashAlways on WebDAV, got {:?}",
        i7_plan.diff_plan.issues
    );
    drop(i7_store);

    let subsec_local = TempDir::new("dav_i7_subsec_local");
    let subsec_state = TempDir::new("dav_i7_subsec_state");
    let subsec_path = subsec_local.join("subsec.txt");
    fs::write(&subsec_path, b"subsec-payload").unwrap();
    let subsec_t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_123_500);
    fs::File::options()
        .write(true)
        .open(&subsec_path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(subsec_t))
        .unwrap();
    let (sub_store, sub_job) = open_job(
        &subsec_state,
        subsec_local.path(),
        "dav-sub",
        job_config(VersioningPolicy::default(), false),
    );
    let sub_left = build_local_ep(subsec_local.path(), &sub_job);
    let sub_right: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(srv.endpoint_url(), "dav-sub", &sub_job.job_id);
    let _ = sub_right.probe_root().await.unwrap();
    let _ = sync_job_with_endpoints(
        Arc::clone(&sub_store),
        &sub_job,
        Arc::clone(&sub_left),
        Arc::clone(&sub_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    let sub_replan = plan_job_with_endpoints(
        &StateStore::open(subsec_state.join("state.db")).unwrap(),
        &sub_job,
        sub_left.as_ref(),
        sub_right.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        sub_replan.diff_plan.actions.is_empty(),
        "I7 violation: expected 0 re-plan actions with .500s local mtime on WebDAV, got {:?}",
        sub_replan.diff_plan.actions
    );

    // I8: Reachable-but-empty remote root triggers PossibleUnmountedRoot when block_if_root_empty=true.
    let empty_srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let empty_ep: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(empty_srv.endpoint_url(), "dav-empty", &job.job_id);
    let mut i8_cfg = job.config.clone();
    i8_cfg.safety.block_if_root_empty = true;
    let mut i8_job = job.clone();
    i8_job.config = i8_cfg;
    store
        .lock()
        .unwrap()
        .update_job(
            &i8_job.job_id,
            &i8_job.name,
            &i8_job.config,
            &i8_job.left_endpoint_json,
            &i8_job.right_endpoint_json,
            now_ms(),
        )
        .unwrap();
    let i8_err = sync_job_with_endpoints(
        Arc::clone(&store),
        &i8_job,
        Arc::clone(&left),
        empty_ep,
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            i8_err,
            sumsync_runner::RunnerError::SafetyBlocked { ref violations, .. }
                if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        ),
        "I8 violation: expected PossibleUnmountedRoot on reachable empty WebDAV root, got {i8_err:?}"
    );
    assert!(local.join("alpha-renamed.txt").exists());

    // I10a: Parent delete on Left vs child create on Right must preserve child.
    let i10_local = TempDir::new("dav_i10_local");
    let i10_state = TempDir::new("dav_i10_state");
    let i10_srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    fs::create_dir_all(i10_local.join("parent")).unwrap();
    fs::write(i10_local.join("parent/orig.txt"), b"orig").unwrap();
    let (i10_store, i10_job) = open_job(
        &i10_state,
        i10_local.path(),
        "dav-i10",
        job_config(VersioningPolicy::default(), false),
    );
    let i10_left = build_local_ep(i10_local.path(), &i10_job);
    let i10_right: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(i10_srv.endpoint_url(), "dav-i10", &i10_job.job_id);
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    fs::remove_dir_all(i10_local.join("parent")).unwrap();
    i10_srv
        .seed_file("parent/new-child.txt", b"must-survive")
        .await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        i10_srv.read_file("parent/new-child.txt").await.as_deref(),
        Some(&b"must-survive"[..]),
        "I10a violation: child created on Right must survive parent delete on Left"
    );

    // I10b: Unreadable remote dir barrier through full planner + sync protects baseline.
    i10_srv.seed_dir("secret").await;
    i10_srv.seed_file("secret/keep.txt", b"protected").await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    i10_srv.forbid_path("secret").await;
    let i10b_out = sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        i10b_out.plan.issues.iter().any(|i| matches!(
            i.kind,
            PlanIssueKind::SubtreeScanIncomplete { .. }
                | PlanIssueKind::ScanPermissionDenied { .. }
        )),
        "I10b violation: expected barrier issue in WebDAV plan, got {:?}",
        i10b_out.plan.issues
    );
    assert!(i10_local.join("secret/keep.txt").exists());

    // I11: File -> Dir -> File (ReplaceSubtree), case-only rename, and NFC collision on WebDAV.
    let i11_local = TempDir::new("dav_i11_local");
    let i11_state = TempDir::new("dav_i11_state");
    let i11_srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    fs::write(i11_local.join("morph"), b"as-file").unwrap();
    let (i11_store, i11_job) = open_job(
        &i11_state,
        i11_local.path(),
        "dav-i11",
        job_config(VersioningPolicy::default(), false),
    );
    let i11_left = build_local_ep(i11_local.path(), &i11_job);
    let i11_right: Arc<dyn StorageEndpoint> =
        make_dav_endpoint(i11_srv.endpoint_url(), "dav-i11", &i11_job.job_id);
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    // File -> Dir
    fs::remove_file(i11_local.join("morph")).unwrap();
    fs::create_dir_all(i11_local.join("morph")).unwrap();
    fs::write(i11_local.join("morph/inner.txt"), b"as-dir").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        i11_srv.read_file("morph/inner.txt").await.as_deref(),
        Some(&b"as-dir"[..])
    );
    // Dir -> File (ReplaceSubtree)
    fs::remove_dir_all(i11_local.join("morph")).unwrap();
    fs::write(i11_local.join("morph"), b"back-to-file").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        i11_srv.read_file("morph").await.as_deref(),
        Some(&b"back-to-file"[..])
    );
    // NFC collision: seed NFC + NFD siblings directly on case-sensitive WebDAV.
    i11_srv.seed_file("Caf\u{00E9}.txt", b"nfc").await;
    i11_srv.seed_file("Cafe\u{0301}.txt", b"nfd").await;
    let i11_nfc = sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        i11_nfc
            .plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NormalizationCollision { .. })),
        "I11 violation: expected NormalizationCollision on WebDAV, got {:?}",
        i11_nfc.plan.issues
    );

    // I12b: Split-brain lease usurpation DURING sync_job_with_endpoints aborts with
    // RunnerError::LeaseLost and leaves zero remote mutations.
    let i12b_srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let i12b_local = TempDir::new("dav_i12b_local");
    let i12b_state = TempDir::new("dav_i12b_state");
    fs::write(i12b_local.join("must_not_sync.txt"), b"stale-owner").unwrap();
    let (i12b_store, i12b_job) = open_job(
        &i12b_state,
        i12b_local.path(),
        "dav-i12b",
        job_config(VersioningPolicy::default(), false),
    );
    let i12b_left = build_local_ep(i12b_local.path(), &i12b_job);
    let i12b_inner = make_dav_endpoint(i12b_srv.endpoint_url(), "dav-i12b", &i12b_job.job_id);
    i12b_inner.probe_root().await.unwrap();
    let i12b_wrapped: Arc<dyn StorageEndpoint> = Arc::new(UsurpLeaseDav {
        inner: i12b_inner,
        store: Arc::clone(&i12b_store),
        job_id: i12b_job.job_id.clone(),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    let lease_err = sync_job_with_endpoints(
        Arc::clone(&i12b_store),
        &i12b_job,
        i12b_left,
        i12b_wrapped,
        SyncOptions::default(),
    )
    .await
    .expect_err("usurped lease during WebDAV sync MUST fail with LeaseLost");
    assert!(
        matches!(lease_err, sumsync_runner::RunnerError::LeaseLost { .. }),
        "I12b violation: expected RunnerError::LeaseLost on WebDAV, got {lease_err:?}"
    );
    assert!(
        i12b_srv.read_file("must_not_sync.txt").await.is_none(),
        "I12b violation: stale owner mutated WebDAV despite LeaseLost"
    );
}

struct UsurpLeaseDav {
    inner: Arc<WebDavEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StorageEndpoint for UsurpLeaseDav {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.inner.capabilities()
    }
    async fn probe_root(&self) -> Result<sumsync_model::RootInfo, StorageError> {
        self.inner.probe_root().await
    }
    async fn scan(
        &self,
        cursor: Option<&str>,
    ) -> Result<sumsync_storage::ScanResult, StorageError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2));
            let _ = self.store.lock().unwrap().acquire_lease(
                &self.job_id,
                "usurper",
                60_000,
                now + 600_000,
            );
        }
        self.inner.scan(cursor).await
    }
    async fn stat(&self, path: &RelPath) -> Result<Option<sumsync_model::FileEntry>, StorageError> {
        self.inner.stat(path).await
    }
    async fn read_stream(
        &self,
        path: &RelPath,
        offset: u64,
    ) -> Result<sumsync_storage::BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: sumsync_storage::BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<sumsync_storage::ResumeContext>,
        on_checkpoint: sumsync_storage::CheckpointCallback,
        before_commit: sumsync_storage::PreCommitHook,
    ) -> Result<sumsync_storage::WriteReceipt, StorageError> {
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
        expected: &ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, StorageError> {
        self.inner.create_symlink(path, target, expected).await
    }
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        exp_from: &ExpectedEntryState,
        exp_to: &ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, exp_from, exp_to)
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
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        target_path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, target_path, alg).await
    }
}
