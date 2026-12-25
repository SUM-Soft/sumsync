//! Step 8d: End-to-end `LocalEndpoint <-> S3Endpoint` integration tests against the
//! in-process pure-Rust [`TestS3Server`] (`docs/SPEC.md` §10, §13; `docs/specs/remote.md`
//! §8.4.3; Issue #110).
//!
//! Covers:
//! - **I1 (Idempotency):** immediate re-plan after sync yields 0 actions even with
//!   `preserves_mtime = false`.
//! - **I2 (No Silent Data Loss):** `TwoWay` sync preserves exact bytes on both sides.
//! - **I3 / I11 (`!supports_dir_move` `ReplaceSubtree` & Versioning):** Directory <-> File
//!   replacement preserves old subtree per-file inside `.sumsync-versions` and converges cleanly.
//! - **I4 (Multipart Upload & Zero Leaked Uploads):** `> 8 MiB` multipart sync completes cleanly
//!   and aborts cleanly on failure with 0 leaked multipart uploads and intact baseline.
//! - **I8 (Unreachable / Missing Root Circuit Breaker):** missing bucket fails closed with
//!   `RootUnavailable` and performs 0 deletes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, CompareMethod, ConflictPolicy, EntryKind, ExpectedEntryState, FilterRules, JobConfig,
    JournalStatus, RelPath, SafetyPolicy, Side, SymlinkPolicy, SyncMode, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::s3::{S3_MULTIPART_PART_SIZE, S3Endpoint, S3EndpointConfig};
use sumsync_remote::s3_mock::{MockS3Config, TestS3Server};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, plan_job_with_endpoints, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{
    LocalEndpoint, MemorySecretStore, SecretStore, StorageEndpoint, StorageError,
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
            "sumsync_8d_s3_e2e_{tag}_{}_{nanos}_{seq}",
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

fn job_config(versioning: VersioningPolicy) -> JobConfig {
    JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning,
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(10_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    }
}

fn sync_opts(max_concurrency: usize) -> SyncOptions {
    SyncOptions {
        non_interactive: true,
        max_concurrency,
        ..SyncOptions::default()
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
    let right_cfg = EndpointConfig::S3 {
        profile: profile.to_owned(),
        root_path: None,
    };
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("s3-e2e-{}", Uuid::new_v4()),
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

async fn make_s3_endpoint(srv: &TestS3Server, profile: &str, job_id: &str) -> Arc<S3Endpoint> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::S3,
        RemoteSecretField::SecretAccessKey,
        profile,
    )
    .unwrap();
    store
        .set_secret(&key, SecretString::from("test-secret-key"))
        .await
        .unwrap();
    Arc::new(
        S3Endpoint::new(
            "right",
            S3EndpointConfig {
                profile_name: profile.to_owned(),
                endpoint_url: Some(srv.endpoint_url()),
                region: "us-east-1".to_owned(),
                bucket: srv.bucket().to_owned(),
                base_prefix: None,
                root_path: None,
                access_key_id: "AKIATEST".to_owned(),
                path_style: true,
                allow_insecure_http: false,
                secret_store: store,
            },
        )
        .expect("construct S3Endpoint")
        .with_job_id(job_id),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i1_i2_s3_two_way_sync_converges_with_zero_reuploads() {
    let state_dir = TempDir::new("i1-state");
    let local = TempDir::new("i1-local");
    fs::write(local.join("from-local.txt"), b"hello s3").unwrap();
    fs::create_dir_all(local.join("nested")).unwrap();
    fs::write(local.join("nested/doc.md"), b"# Notes").unwrap();

    let srv = TestS3Server::start(MockS3Config::default()).await;
    srv.seed_object("from-s3.txt", b"hello local").await;

    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i1",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-i1", &job.job_id).await;

    let outcome = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(2),
    )
    .await
    .expect("sync succeeds");
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(fs::read(local.join("from-s3.txt")).unwrap(), b"hello local");
    assert_eq!(
        srv.read_object("from-local.txt").await.as_deref(),
        Some(&b"hello s3"[..])
    );
    assert_eq!(
        srv.read_object("nested/doc.md").await.as_deref(),
        Some(&b"# Notes"[..])
    );

    // Immediate re-plan MUST produce 0 actions under preserves_mtime = false (**I1**).
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "expected 0 actions on immediate re-plan (I1), got {:?}",
        replan.diff_plan.actions
    );
    assert_eq!(
        replan.diff_plan.conflicts,
        [] as [sumsync_model::Conflict; 0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i3_i11_s3_replace_subtree_versions_per_file_without_dir_move() {
    let state_dir = TempDir::new("i11-state");
    let local = TempDir::new("i11-local");
    fs::create_dir_all(local.join("item/sub")).unwrap();
    fs::write(local.join("item/a.txt"), b"alpha").unwrap();
    fs::write(local.join("item/sub/b.txt"), b"beta").unwrap();

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i11",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-i11", &job.job_id).await;

    // Initial sync populates directory subtree on S3.
    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("initial sync");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(
        srv.read_object("item/a.txt").await.as_deref(),
        Some(&b"alpha"[..])
    );

    // Replace directory `item/` with regular file `item` on Local.
    fs::remove_dir_all(local.join("item")).unwrap();
    fs::write(local.join("item"), b"now-a-file").unwrap();

    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("replace subtree sync");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        srv.read_object("item").await.as_deref(),
        Some(&b"now-a-file"[..])
    );
    assert!(srv.read_object("item/a.txt").await.is_none());
    assert!(srv.read_object("item/sub/b.txt").await.is_none());

    // Verify per-file versioning preserved both old files under `.sumsync-versions/`.
    let keys = srv.list_keys().await;
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/item/a.txt")),
        "expected versioned item/a.txt, keys={keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/item/sub/b.txt")),
        "expected versioned item/sub/b.txt, keys={keys:?}"
    );

    // Re-plan converges with 0 actions.
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [sumsync_model::Action; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i4_s3_multipart_sync_and_failed_upload_leaves_no_leaks() {
    let state_dir = TempDir::new("i4-state");
    let local = TempDir::new("i4-local");
    // 16.5 MiB -> 3 parts so CreateMultipartUpload + UploadPart run before failure injection.
    let big_size = S3_MULTIPART_PART_SIZE * 2 + 512 * 1024;
    let payload = vec![0x42u8; big_size];
    fs::write(local.join("archive.bin"), &payload).unwrap();

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i4",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    // Disable retries on this single-fault injection endpoint so the injected UploadPart 500
    // simulates an unrecovered failure and verifies AbortMultipartUpload + baseline safety (**I4**).
    let right_ep: Arc<dyn StorageEndpoint> = Arc::new(
        Arc::into_inner(make_s3_endpoint(&srv, "s3-i4", &job.job_id).await)
            .expect("sole Arc owner")
            .with_retry_policy(sumsync_remote::common::RetryPolicy {
                max_retries: 0,
                base_delay: std::time::Duration::ZERO,
                max_delay: std::time::Duration::ZERO,
                ..sumsync_remote::common::RetryPolicy::bounded_defaults()
            }),
    );

    // Inject failure on first UploadPart — must abort multipart upload and NOT advance baseline.
    srv.fail_next_upload_part(500).await;
    let failed = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("sync returns outcome");
    assert_eq!(failed.actions_failed, 1);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert!(srv.abort_count().await >= 1);
    assert!(srv.read_object("archive.bin").await.is_none());
    assert!(
        state
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("archive.bin"))
            .unwrap()
            .is_none()
    );

    // Retry succeeds cleanly and immediate re-plan produces 0 actions (**I1**, **I4**).
    let ok = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("retry succeeds");
    assert_eq!(ok.run.status, RunStatus::Completed);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert_eq!(
        srv.read_object("archive.bin").await.unwrap().len(),
        big_size
    );

    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [sumsync_model::Action; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i8_missing_s3_bucket_fails_with_zero_deletes() {
    let state_dir = TempDir::new("i8-state");
    let local = TempDir::new("i8-local");
    fs::write(local.join("important.txt"), b"keep me safe").unwrap();

    let srv = TestS3Server::start(MockS3Config {
        bucket: "vanished".to_owned(),
        missing_bucket: true,
        ..Default::default()
    })
    .await;

    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i8",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-i8", &job.job_id).await;

    let err = sync_job_with_endpoints(state, &job, left_ep, right_ep, sync_opts(1))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            sumsync_runner::RunnerError::Storage(StorageError::RootUnavailable(_))
        ),
        "expected RootUnavailable, got {err:?}"
    );
    assert_eq!(
        fs::read(local.join("important.txt")).unwrap(),
        b"keep me safe"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn i3_s3_replace_subtree_mid_loop_crash_recovers_via_startup_reconciliation() {
    let state_dir = TempDir::new("i3-state");
    let local = TempDir::new("i3-local");
    fs::create_dir_all(local.join("project")).unwrap();
    fs::write(local.join("project/a.txt"), b"leaf-a").unwrap();
    fs::write(local.join("project/b.txt"), b"leaf-b").unwrap();

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i3-crash",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&srv, "s3-i3-crash", &job.job_id).await;

    // 1. Initial sync populates `project/a.txt` and `project/b.txt` on S3.
    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("initial sync");
    assert_eq!(r1.run.status, RunStatus::Completed);

    // 2. Replace `project/` directory with regular file `project` on Local.
    fs::remove_dir_all(local.join("project")).unwrap();
    fs::write(local.join("project"), b"replacement-file").unwrap();

    // 3. Simulate a mid-loop crash during `!supports_dir_move` `ReplaceSubtree` on S3:
    //    `project/b.txt` was already moved to `.sumsync-versions/.../op-rs/project/b.txt`,
    //    while `project/a.txt` still lives under `project/` and the follow-up `Copy` never ran.
    let crash_run_id = "20260101-crash";
    let crash_op_id = "op-rs";
    let crash_started_ms = 1_767_225_600_000_i64; // 2026-01-01T00:00:00Z
    let backup_b =
        format!(".sumsync-versions/2026-01-01_00-00-00_{crash_run_id}/{crash_op_id}/project/b.txt");
    let b_entry = right_ep
        .stat(&rel("project/b.txt"))
        .await
        .expect("stat b")
        .expect("b exists");
    right_ep
        .move_entry_if_unchanged(
            &rel("project/b.txt"),
            &rel(&backup_b),
            &ExpectedEntryState::from_entry(&b_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("simulate partial leaf versioning");
    assert!(srv.read_object("project/b.txt").await.is_none());
    assert_eq!(
        srv.read_object("project/a.txt").await.as_deref(),
        Some(&b"leaf-a"[..])
    );

    {
        let mut guard = state.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "s3-i3-seed", 60_000, crash_started_ms)
            .expect("acquire seed lease");
        guard
            .start_sync_run(&lease, crash_run_id, RunStatus::Running, crash_started_ms)
            .expect("start interrupted run");
        let grp = "grp-s3-rs".to_owned();
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: crash_run_id.to_owned(),
                        op_index: 0,
                        op_id: crash_op_id.to_owned(),
                        action_group_id: Some(grp.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("project"),
                        action: Action::ReplaceSubtree {
                            target_side: Side::Right,
                            path: rel("project"),
                            descendants_deepest_first: vec![
                                (rel("project/b.txt"), EntryKind::File),
                                (rel("project/a.txt"), EntryKind::File),
                            ],
                            replacement_kind: EntryKind::File,
                            action_group_id: grp.clone(),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState {
                            exists: true,
                            kind: Some(EntryKind::Directory),
                            size: None,
                            mtime_ms: None,
                            file_id: None,
                            etag: None,
                            ctag: None,
                            expected_hash: None,
                        }),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: Some("simulated crash mid S3 ReplaceSubtree".to_owned()),
                        updated_at_ms: crash_started_ms,
                    },
                    NewJournalEntry {
                        run_id: crash_run_id.to_owned(),
                        op_index: 1,
                        op_id: "op-copy".to_owned(),
                        action_group_id: Some(grp.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("project"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rel("project"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some(grp),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: None,
                        target_pre_state: None,
                        expected_size: Some(16),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 16,
                        last_error: None,
                        updated_at_ms: crash_started_ms,
                    },
                ],
            )
            .expect("insert interrupted ReplaceSubtree journal rows");
    }

    // 4. Recovery sync: Startup Reconciliation restores `project/b.txt` no-clobber, marks the
    //    incomplete group Aborted, and the fresh plan completes `ReplaceSubtree + Copy` cleanly
    //    with ZERO false conflicts!
    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(r2.run.status, RunStatus::Completed);
    let journal_row = state
        .lock()
        .unwrap()
        .get_journal_entry(crash_op_id)
        .expect("query journal")
        .expect("interrupted ReplaceSubtree row exists");
    assert_eq!(journal_row.status, JournalStatus::Aborted);
    assert_eq!(
        srv.read_object("project").await.as_deref(),
        Some(&b"replacement-file"[..])
    );
    assert!(srv.read_object("project/a.txt").await.is_none());
    assert!(srv.read_object("project/b.txt").await.is_none());

    // Both old leaves must be preserved in `.sumsync-versions/` (**I2**, **I3**).
    let keys = srv.list_keys().await;
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/project/a.txt")),
        "expected versioned project/a.txt, keys={keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/project/b.txt")),
        "expected versioned project/b.txt, keys={keys:?}"
    );

    // Immediate re-plan converges with 0 actions (**I1**).
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(
        replan.diff_plan.actions,
        [] as [Action; 0],
        "expected 0 actions after I3 recovery"
    );
    assert_eq!(
        replan.diff_plan.conflicts,
        [] as [sumsync_model::Conflict; 0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn i3_s3_replace_subtree_mid_loop_crash_converges_after_60s_mtime_and_etag_shift() {
    let state_dir = TempDir::new("i3-shift-state");
    let local = TempDir::new("i3-shift-local");
    fs::create_dir_all(local.join("project")).unwrap();
    fs::write(local.join("project/a.txt"), b"alpha").unwrap();
    fs::write(local.join("project/b.txt"), b"beta").unwrap();

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-i3-shift",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&srv, "s3-i3-shift", &job.job_id).await;

    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("baseline sync succeeds");
    assert_eq!(r1.run.status, RunStatus::Completed);

    // Replace `project/` dir with file `project` on Left.
    fs::remove_dir_all(local.join("project")).unwrap();
    fs::write(local.join("project"), b"replacement-file").unwrap();

    // Advance mock S3 server clock by 60s so `move_entry_if_unchanged` (CopyObject+DeleteObject)
    // rotates BOTH server Last-Modified (+60s) and ETag during mid-loop crash & restore!
    let crash_run_id = "crash-s3-shift";
    let crash_op_id = "op-replace-shift";
    let grp = "grp-replace-shift".to_owned();
    let crash_started_ms: i64 = 1_767_225_600_000;
    let a_backup =
        format!(".sumsync-versions/2026-01-01_00-00-00_{crash_run_id}/{crash_op_id}/project/a.txt");
    let b_backup =
        format!(".sumsync-versions/2026-01-01_00-00-00_{crash_run_id}/{crash_op_id}/project/b.txt");
    srv.advance_clock_secs(60).await;
    for (orig, bak) in [("project/a.txt", a_backup), ("project/b.txt", b_backup)] {
        let entry = right_ep
            .stat(&rel(orig))
            .await
            .unwrap()
            .expect("leaf exists");
        right_ep
            .move_entry_if_unchanged(
                &rel(orig),
                &rel(&bak),
                &ExpectedEntryState::from_entry(&entry),
                &ExpectedEntryState::absent(),
            )
            .await
            .expect("simulate mid-loop version move");
    }
    // Advance another 60s before recovery restores `project/b.txt` (and `project/a.txt`).
    srv.advance_clock_secs(60).await;

    {
        let mut guard = state.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "s3-shift-seed", 60_000, crash_started_ms)
            .expect("acquire seed lease");
        guard
            .start_sync_run(&lease, crash_run_id, RunStatus::Running, crash_started_ms)
            .expect("start interrupted run");
        guard
            .insert_journal_entries(
                &lease,
                &[
                    NewJournalEntry {
                        run_id: crash_run_id.to_owned(),
                        op_index: 0,
                        op_id: crash_op_id.to_owned(),
                        action_group_id: Some(grp.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("project"),
                        action: Action::ReplaceSubtree {
                            target_side: Side::Right,
                            path: rel("project"),
                            descendants_deepest_first: vec![
                                (rel("project/a.txt"), EntryKind::File),
                                (rel("project/b.txt"), EntryKind::File),
                            ],
                            replacement_kind: EntryKind::File,
                            action_group_id: grp.clone(),
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: None,
                        target_pre_state: Some(ExpectedEntryState {
                            exists: true,
                            kind: Some(EntryKind::Directory),
                            size: None,
                            mtime_ms: None,
                            file_id: None,
                            etag: None,
                            ctag: None,
                            expected_hash: None,
                        }),
                        expected_size: None,
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: Some("simulated crash 120s before recovery".to_owned()),
                        updated_at_ms: crash_started_ms,
                    },
                    NewJournalEntry {
                        run_id: crash_run_id.to_owned(),
                        op_index: 1,
                        op_id: "op-copy-shift".to_owned(),
                        action_group_id: Some(grp.clone()),
                        resumed_from_op_id: None,
                        rel_path: rel("project"),
                        action: Action::Copy {
                            from: Side::Left,
                            to: Side::Right,
                            path: rel("project"),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: Some(grp),
                        },
                        status: JournalStatus::Pending,
                        source_pre_state: None,
                        target_pre_state: None,
                        expected_size: Some(16),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 16,
                        last_error: None,
                        updated_at_ms: crash_started_ms,
                    },
                ],
            )
            .expect("insert interrupted ReplaceSubtree journal rows");
    }

    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.run.counters.conflicts_count, 0,
        "I3 violation: refreshed baseline metadata must prevent false conflict after 120s S3 shift"
    );
    assert_eq!(
        srv.read_object("project").await.as_deref(),
        Some(&b"replacement-file"[..]),
        "project must converge to replacement-file after S3 ReplaceSubtree recovery"
    );
    assert!(srv.read_object("project/a.txt").await.is_none());
    assert!(srv.read_object("project/b.txt").await.is_none());

    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [Action; 0]);
    assert_eq!(
        replan.diff_plan.conflicts,
        [] as [sumsync_model::Conflict; 0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn i3_i11_s3_markerless_virtual_dir_delete_and_replace_subtree() {
    let state_dir = TempDir::new("markerless-state");
    let local = TempDir::new("markerless-local");

    let srv = TestS3Server::start(MockS3Config::default()).await;
    // Seed nested objects directly with ZERO explicit 0-byte `dir/` markers.
    srv.seed_object("del_dir/sub/only.txt", b"bye").await;
    srv.seed_object("rep_dir/sub/keep.txt", b"archived").await;
    assert!(!srv.list_keys().await.iter().any(|k| k.ends_with('/')));

    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-markerless",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&srv, "s3-markerless", &job.job_id).await;

    // 1. Initial sync pulls both markerless virtual directory trees to Local.
    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("initial sync");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(r1.actions_skipped_concurrent, 0);
    assert_eq!(
        fs::read(local.join("del_dir/sub/only.txt")).unwrap(),
        b"bye"
    );
    assert_eq!(
        fs::read(local.join("rep_dir/sub/keep.txt")).unwrap(),
        b"archived"
    );

    // 2. Delete `del_dir/` entirely AND replace markerless `rep_dir/` with a regular file.
    fs::remove_dir_all(local.join("del_dir")).unwrap();
    fs::remove_dir_all(local.join("rep_dir")).unwrap();
    fs::write(local.join("rep_dir"), b"now-file").unwrap();

    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("delete + replace markerless dirs");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.actions_skipped_concurrent, 0,
        "markerless virtual directory deletes must NOT skip as concurrent"
    );

    // Baseline must have zero stale rows for `del_dir`, `del_dir/sub`, or `rep_dir/sub`.
    {
        let guard = state.lock().unwrap();
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &rel("del_dir"))
                .unwrap()
                .is_none()
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &rel("del_dir/sub"))
                .unwrap()
                .is_none()
        );
        assert!(
            guard
                .get_baseline_entry(&job.job_id, &rel("rep_dir/sub"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            guard
                .get_baseline_entry(&job.job_id, &rel("rep_dir"))
                .unwrap()
                .expect("rep_dir baseline exists")
                .kind,
            EntryKind::File
        );
    }
    assert_eq!(
        srv.read_object("rep_dir").await.as_deref(),
        Some(&b"now-file"[..])
    );
    assert!(srv.read_object("del_dir/sub/only.txt").await.is_none());
    assert!(srv.read_object("rep_dir/sub/keep.txt").await.is_none());

    // Versioned files preserved on S3.
    let keys = srv.list_keys().await;
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/del_dir/sub/only.txt")),
        "keys={keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.starts_with(".sumsync-versions/") && k.ends_with("/rep_dir/sub/keep.txt")),
        "keys={keys:?}"
    );

    // Immediate re-plan produces 0 actions (**I1**).
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [Action; 0]);
}

/// Issue #131 item 6(a): S3 `move_entry_if_unchanged` runs `CopyObject` then `DeleteObject`.
/// Injecting HTTP 500 on `DeleteObject` leaves both keys present; Startup Reconciliation must
/// verify content equivalence (`Blake3`), delete the duplicate source, commit Case A baseline,
/// and converge to 0 actions on re-plan.
#[tokio::test]
async fn s3_move_recovery_after_500_between_copy_and_delete() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let left_dir = TempDir::new("move_500_left");
    let state_dir = TempDir::new("move_500_state");
    let profile = "s3-move-500";
    let cfg = job_config(VersioningPolicy::default());
    let (state, job) = open_job(&state_dir, left_dir.path(), profile, cfg);
    let left_ep = build_local_ep(left_dir.path(), &job);
    // Disable retries on this single-fault injection endpoint so the injected DeleteObject 500
    // deterministically leaves a half-completed CopyObject+DeleteObject state for Startup
    // Reconciliation recovery testing.
    let right_ep: Arc<dyn StorageEndpoint> = Arc::new(
        Arc::into_inner(make_s3_endpoint(&srv, profile, &job.job_id).await)
            .expect("sole Arc owner")
            .with_retry_policy(sumsync_remote::common::RetryPolicy {
                max_retries: 0,
                base_delay: std::time::Duration::ZERO,
                max_delay: std::time::Duration::ZERO,
                ..sumsync_remote::common::RetryPolicy::bounded_defaults()
            }),
    );

    fs::write(left_dir.join("old.txt"), b"payload-move-500").unwrap();
    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(2),
    )
    .await
    .expect("initial sync");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(
        srv.read_object("old.txt").await.as_deref(),
        Some(&b"payload-move-500"[..])
    );

    // Rename on local side so next sync plans a server-side `Move` on S3 (`old.txt -> new.txt`).
    fs::rename(left_dir.join("old.txt"), left_dir.join("new.txt")).unwrap();
    // Inject HTTP 500 right after `CopyObject` so `DeleteObject(old.txt)` fails!
    srv.fail_next_delete_key("old.txt", 500).await;

    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("sync with injected delete 500");
    assert_eq!(r2.actions_failed, 1);
    // Both keys exist on S3 with identical bytes!
    assert_eq!(
        srv.read_object("old.txt").await.as_deref(),
        Some(&b"payload-move-500"[..])
    );
    assert_eq!(
        srv.read_object("new.txt").await.as_deref(),
        Some(&b"payload-move-500"[..])
    );

    // Next sync MUST reconcile the half-completed move cleanly (zero false Create-Create conflict).
    let r3 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("recovery sync");
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(r3.run.counters.conflicts_count, 0);
    assert!(srv.read_object("old.txt").await.is_none());
    assert_eq!(
        srv.read_object("new.txt").await.as_deref(),
        Some(&b"payload-move-500"[..])
    );

    // Baseline converged cleanly & immediate re-plan produces 0 actions (I1).
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    assert!(
        plan_store
            .get_baseline_entry(&job.job_id, &rel("old.txt"))
            .unwrap()
            .is_none()
    );
    assert!(
        plan_store
            .get_baseline_entry(&job.job_id, &rel("new.txt"))
            .unwrap()
            .is_some()
    );
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [Action; 0]);
}

/// Issue #131 item 6(b): S3 `CopyObject` resets `LastModified` to the current clock.
/// After `srv.advance_clock_secs(60)` and a post-move crash leaving `ReconcileRequired`,
/// Startup Reconciliation Case A must verify content hash (relaxing exact `mtime_ms` equality)
/// and converge to 0 actions with 0 false conflicts.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn s3_move_case_a_recovery_after_clock_advance() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let left_dir = TempDir::new("move_clk_left");
    let state_dir = TempDir::new("move_clk_state");
    let profile = "s3-move-clk";
    let cfg = job_config(VersioningPolicy::default());
    let (state, job) = open_job(&state_dir, left_dir.path(), profile, cfg);
    let left_ep = build_local_ep(left_dir.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, profile, &job.job_id).await;

    let content = b"payload-clock-advance-60s";
    fs::write(left_dir.join("alpha.txt"), content).unwrap();
    let r1 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(2),
    )
    .await
    .expect("initial sync");
    assert_eq!(r1.run.status, RunStatus::Completed);

    let pre_entry = right_ep
        .stat(&rel("alpha.txt"))
        .await
        .unwrap()
        .expect("alpha.txt on S3");
    let baseline_hash = state
        .lock()
        .unwrap()
        .get_baseline_entry(&job.job_id, &rel("alpha.txt"))
        .unwrap()
        .expect("baseline alpha.txt")
        .hash
        .expect("baseline hash");

    // Advance S3 clock by 60s before performing the server-side move so `CopyObject` resets
    // `LastModified` to +60s relative to `expected_source.mtime_ms`.
    srv.advance_clock_secs(60).await;
    let expected_src = ExpectedEntryState::from_entry(&pre_entry);
    let moved_entry = right_ep
        .move_entry_if_unchanged(
            &rel("alpha.txt"),
            &rel("beta.txt"),
            &expected_src,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("S3 move succeeds");
    assert_ne!(
        moved_entry.mtime_ms, pre_entry.mtime_ms,
        "S3 CopyObject must reset LastModified when clock advances"
    );
    fs::rename(left_dir.join("alpha.txt"), left_dir.join("beta.txt")).unwrap();

    // Simulate a crash after S3 move committed but before SQLite journal completion.
    {
        let mut guard = state.lock().unwrap();
        let lease = guard
            .acquire_lease(&job.job_id, "crashed-owner", 30_000, now_ms())
            .unwrap();
        let run_id = Uuid::new_v4().to_string();
        let op_id = Uuid::new_v4().to_string();
        guard
            .start_sync_run(&lease, &run_id, RunStatus::Running, now_ms())
            .unwrap();
        let action = Action::Move {
            side: Side::Right,
            from: rel("alpha.txt"),
            to: rel("beta.txt"),
            kind: EntryKind::File,
            case_only: false,
            expected_source: expected_src.clone(),
            expected_target: ExpectedEntryState::absent(),
            action_group_id: None,
        };
        guard
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: run_id.clone(),
                    op_index: 0,
                    op_id: op_id.clone(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("beta.txt"),
                    action,
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(expected_src),
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(pre_entry.size),
                    expected_hash: Some(baseline_hash),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: pre_entry.size,
                    last_error: None,
                    updated_at_ms: now_ms(),
                }],
            )
            .unwrap();
        guard.release_lease(&lease).unwrap();
    }

    // Recovery sync MUST reconcile Case A (not abort & false-conflict!).
    let r2 = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(1),
    )
    .await
    .expect("recovery sync");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.run.counters.conflicts_count, 0);

    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let j_done = plan_store
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Reconciled)
        .unwrap();
    assert_eq!(j_done.len(), 1);
    assert!(
        plan_store
            .get_baseline_entry(&job.job_id, &rel("alpha.txt"))
            .unwrap()
            .is_none()
    );
    assert!(
        plan_store
            .get_baseline_entry(&job.job_id, &rel("beta.txt"))
            .unwrap()
            .is_some()
    );
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert_eq!(replan.diff_plan.actions, [] as [Action; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn s3_complete_multipart_lost_response_reconciles_case_a_without_reupload() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let local = TempDir::new("mp-lost-local");
    let state = TempDir::new("mp-lost-state");
    let big_size = S3_MULTIPART_PART_SIZE + 128 * 1024;
    let payload = vec![0x6Bu8; big_size];
    fs::write(local.join("big-lost.bin"), &payload).unwrap();

    let (store, job) = open_job(
        &state,
        local.path(),
        "s3-mp-lost",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local.path(), &job);
    let right1: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-mp-lost", &job.job_id).await;

    // CompleteMultipartUpload commits the object on S3, then drops the TCP connection!
    srv.arm_drop_after_complete().await;
    let r1 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        right1,
        sync_opts(1),
    )
    .await
    .expect("sync returns outcome after lost CompleteMultipartUpload response");
    assert_eq!(r1.actions_failed, 1);
    assert_eq!(srv.complete_count().await, 1);
    assert_eq!(
        srv.read_object("big-lost.bin").await.map(|b| b.len()),
        Some(big_size),
        "object must already be committed on S3 after dropped CompleteMultipartUpload reply"
    );

    // Run 2 uses a BRAND-NEW unprobed S3Endpoint (real restart) -> reconciles Case A without
    // re-uploading the multipart object!
    let right2: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-mp-lost", &job.job_id).await;
    let r2 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(1),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        srv.complete_count().await,
        1,
        "Case A reconciliation must recognize the committed multipart object without re-uploading"
    );
    assert_eq!(r2.run.counters.conflicts_count, 0);
    assert!(
        store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("big-lost.bin"))
            .unwrap()
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn s3_i3_fresh_endpoint_i5_i7_i8_empty_i10_i11_i12() {
    use sumsync_model::{PlanIssueKind, SafetyViolation};

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let local = TempDir::new("s3_mat_local");
    let state = TempDir::new("s3_mat_state");
    fs::write(local.join("alpha.txt"), b"alpha-v1").unwrap();
    fs::create_dir_all(local.join("dir")).unwrap();
    fs::write(local.join("dir/a.txt"), b"dir-a").unwrap();

    let (store, job) = open_job(
        &state,
        local.path(),
        "s3-mat",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local.path(), &job);
    let right1: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-mat", &job.job_id).await;
    let out1 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        right1,
        sync_opts(2),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);

    // Fresh unprobed S3Endpoint cleans orphan temp file (I3/I4 real restart).
    let job8 = sumsync_storage::job_prefix(&job.job_id);
    let orphan = format!(".sumsync.tmp.{job8}.restart");
    srv.seed_object(&orphan, b"orphan").await;
    let right2: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-mat", &job.job_id).await;
    let out2 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(2),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(srv.read_object(&orphan).await.is_none());

    // I5: file rename + clean folder rename + modified-descendant veto.
    fs::rename(local.join("alpha.txt"), local.join("alpha2.txt")).unwrap();
    fs::rename(local.join("dir"), local.join("dir2")).unwrap();
    let out_i5 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(2),
    )
    .await
    .unwrap();
    assert_eq!(out_i5.run.status, RunStatus::Completed);
    assert!(srv.read_object("alpha.txt").await.is_none());
    assert_eq!(
        srv.read_object("alpha2.txt").await.as_deref(),
        Some(&b"alpha-v1"[..])
    );
    assert_eq!(
        srv.read_object("dir2/a.txt").await.as_deref(),
        Some(&b"dir-a"[..])
    );
    // Modified-descendant veto.
    fs::rename(local.join("dir2"), local.join("dir3")).unwrap();
    srv.seed_object("dir2/a.txt", b"s3-modified-desc").await;
    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(2),
    )
    .await
    .unwrap();
    assert_eq!(
        srv.read_object("dir2/a.txt").await.as_deref(),
        Some(&b"s3-modified-desc"[..]),
        "I5 veto: modified descendant on S3 must survive folder rename on Left"
    );

    // I7: ContentHashAlways -> PlanIssueKind::HashUnavailable + .500s mtime quantization stability.
    let mut i7_cfg = job_config(VersioningPolicy::default());
    i7_cfg.compare_method = CompareMethod::ContentHashAlways;
    let i7_state = TempDir::new("s3_i7_state");
    let (_i7_store, i7_job) = open_job(&i7_state, local.path(), "s3-mat", i7_cfg);
    let i7_plan = plan_job_with_endpoints(
        &StateStore::open(i7_state.join("state.db")).unwrap(),
        &i7_job,
        left.as_ref(),
        right2.as_ref(),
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
        "I7 violation: expected PlanIssueKind::HashUnavailable under ContentHashAlways on S3, got {:?}",
        i7_plan.diff_plan.issues
    );

    let sub_local = TempDir::new("s3_i7_sub_local");
    let sub_state = TempDir::new("s3_i7_sub_state");
    let sub_file = sub_local.join("subsec.txt");
    fs::write(&sub_file, b"subsec-s3").unwrap();
    let sub_t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_333_500);
    fs::File::options()
        .write(true)
        .open(&sub_file)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(sub_t))
        .unwrap();
    let (sub_store, sub_job) = open_job(
        &sub_state,
        sub_local.path(),
        "s3-sub",
        job_config(VersioningPolicy::default()),
    );
    let sub_left = build_local_ep(sub_local.path(), &sub_job);
    let sub_right: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&srv, "s3-sub", &sub_job.job_id).await;
    sub_right.probe_root().await.unwrap();
    sync_job_with_endpoints(
        Arc::clone(&sub_store),
        &sub_job,
        Arc::clone(&sub_left),
        Arc::clone(&sub_right),
        sync_opts(2),
    )
    .await
    .unwrap();
    let sub_replan = plan_job_with_endpoints(
        &StateStore::open(sub_state.join("state.db")).unwrap(),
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
        "I7 violation: expected 0 re-plan actions with .500s local mtime on S3, got {:?}",
        sub_replan.diff_plan.actions
    );

    // I8: reachable-but-empty S3 bucket triggers PossibleUnmountedRoot.
    let empty_srv = TestS3Server::start(MockS3Config::default()).await;
    let empty_s3: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&empty_srv, "s3-empty", &job.job_id).await;
    let mut i8_job = job.clone();
    i8_job.config.safety.block_if_root_empty = true;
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
        empty_s3,
        sync_opts(1),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            i8_err,
            sumsync_runner::RunnerError::SafetyBlocked { ref violations, .. }
                if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        ),
        "I8 violation: expected PossibleUnmountedRoot on empty S3 bucket, got {i8_err:?}"
    );
    assert!(local.join("alpha2.txt").exists());

    // I10a (parent delete vs child create) & I10b (forbidden prefix barrier).
    let i10_local = TempDir::new("s3_i10_local");
    let i10_state = TempDir::new("s3_i10_state");
    let i10_srv = TestS3Server::start(MockS3Config::default()).await;
    fs::create_dir_all(i10_local.join("parent")).unwrap();
    fs::write(i10_local.join("parent/orig.txt"), b"orig").unwrap();
    let (i10_store, i10_job) = open_job(
        &i10_state,
        i10_local.path(),
        "s3-i10",
        job_config(VersioningPolicy::default()),
    );
    let i10_left = build_local_ep(i10_local.path(), &i10_job);
    let i10_right: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&i10_srv, "s3-i10", &i10_job.job_id).await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    fs::remove_dir_all(i10_local.join("parent")).unwrap();
    i10_srv
        .seed_object("parent/child.txt", b"s3-child-keep")
        .await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    assert_eq!(
        i10_srv.read_object("parent/child.txt").await.as_deref(),
        Some(&b"s3-child-keep"[..]),
        "I10a violation: child created on S3 must survive parent delete on Left"
    );
    // I10b: forbidden S3 prefix rejects key-level mutations with 403 AccessDenied while leaving
    // existing objects and local baseline files untouched. (S3 uses flat bucket-level ListObjectsV2.)
    i10_srv.seed_object("secret/keep.txt", b"s3-secret").await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    i10_srv.forbid_prefix("secret/").await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    fs::write(i10_local.join("secret/keep.txt"), b"updated-denied").unwrap();
    let i10b_out = sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    assert!(
        i10b_out.actions_failed >= 1,
        "I10b violation: expected AccessDenied failure writing to forbidden S3 prefix"
    );
    assert!(i10_local.join("secret/keep.txt").exists());
    assert_eq!(
        i10_srv.read_object("secret/keep.txt").await.as_deref(),
        Some(&b"s3-secret"[..]),
        "I10b violation: forbidden S3 object must remain untouched"
    );

    // I11: File -> Dir + NFC collision on S3.
    let i11_srv = TestS3Server::start(MockS3Config::default()).await;
    let i11_local = TempDir::new("s3_i11_mat_local");
    let i11_state = TempDir::new("s3_i11_mat_state");
    fs::write(i11_local.join("node"), b"file-v1").unwrap();
    let (i11_store, i11_job) = open_job(
        &i11_state,
        i11_local.path(),
        "s3-i11-mat",
        job_config(VersioningPolicy::default()),
    );
    let i11_left = build_local_ep(i11_local.path(), &i11_job);
    let i11_right: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&i11_srv, "s3-i11-mat", &i11_job.job_id).await;
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    fs::remove_file(i11_local.join("node")).unwrap();
    fs::create_dir_all(i11_local.join("node")).unwrap();
    fs::write(i11_local.join("node/leaf.txt"), b"dir-v2").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    assert_eq!(
        i11_srv.read_object("node/leaf.txt").await.as_deref(),
        Some(&b"dir-v2"[..])
    );
    i11_srv.seed_object("Caf\u{00E9}.txt", b"nfc").await;
    i11_srv.seed_object("Cafe\u{0301}.txt", b"nfd").await;
    let nfc_out = sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(1),
    )
    .await
    .unwrap();
    assert!(
        nfc_out
            .plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NormalizationCollision { .. })),
        "I11 violation: expected NormalizationCollision on S3, got {:?}",
        nfc_out.plan.issues
    );

    // I12b: Split-brain lease usurpation DURING sync_job_with_endpoints aborts with
    // RunnerError::LeaseLost and leaves zero remote mutations on S3.
    let i12b_srv = TestS3Server::start(MockS3Config::default()).await;
    let i12b_local = TempDir::new("s3_i12b_local");
    let i12b_state = TempDir::new("s3_i12b_state");
    fs::write(i12b_local.join("must_not_sync.txt"), b"stale-owner").unwrap();
    let (i12b_store, i12b_job) = open_job(
        &i12b_state,
        i12b_local.path(),
        "s3-i12b",
        job_config(VersioningPolicy::default()),
    );
    let i12b_left = build_local_ep(i12b_local.path(), &i12b_job);
    let i12b_inner: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&i12b_srv, "s3-i12b", &i12b_job.job_id).await;
    i12b_inner.probe_root().await.unwrap();
    let i12b_wrapped: Arc<dyn StorageEndpoint> = Arc::new(UsurpLeaseS3 {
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
        sync_opts(2),
    )
    .await
    .expect_err("usurped lease during S3 sync MUST fail with LeaseLost");
    assert!(
        matches!(lease_err, sumsync_runner::RunnerError::LeaseLost { .. }),
        "I12b violation: expected RunnerError::LeaseLost on S3, got {lease_err:?}"
    );
    assert!(
        i12b_srv.read_object("must_not_sync.txt").await.is_none(),
        "I12b violation: stale owner mutated S3 despite LeaseLost"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn i1_i12_s3_download_with_subsecond_list_last_modified_and_concurrent_skip() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let state_dir = TempDir::new("r2-ms-state");
    let local = TempDir::new("r2-ms-local");

    // 2026-12-25T16:51:12Z with sub-second ListObjectsV2 fractional digits (Cloudflare R2).
    let ts_secs: u64 = 1_798_217_472;
    let files = [
        (
            "DeepSeek V4.1 Flash 1017/index.html",
            b"<html>r2</html>".as_slice(),
            456_u16,
        ),
        ("nested/a.bin", b"alpha-001".as_slice(), 1_u16),
        ("nested/b.bin", b"beta-999".as_slice(), 999_u16),
        ("exact.txt", b"exact-000".as_slice(), 0_u16),
    ];
    for (key, data, ms) in files {
        srv.seed_object_with_mtime(key, data, ts_secs, ms).await;
    }

    let (state, job) = open_job(
        &state_dir,
        local.path(),
        "s3-r2-ms",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let left_ep = build_local_ep(local.path(), &job);
    let right_ep: Arc<dyn StorageEndpoint> = make_s3_endpoint(&srv, "s3-r2-ms", &job.job_id).await;

    // 1. S3 -> Local download completes cleanly with 0 concurrent skips.
    let outcome = sync_job_with_endpoints(
        Arc::clone(&state),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        sync_opts(2),
    )
    .await
    .expect("download sync succeeds");
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        outcome.actions_skipped_concurrent, 0,
        "sub-second ListObjectsV2 LastModified must NOT trigger concurrent skips (issue #171)"
    );
    assert_eq!(outcome.actions_failed, 0);
    assert!(outcome.actions_executed >= files.len());
    for (key, data, _) in files {
        assert_eq!(fs::read(local.join(key)).unwrap(), data);
    }

    // 2. Immediate re-plan produces 0 actions (**I1** idempotency).
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left_ep.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "expected 0 actions on immediate re-plan (I1), got {:?}",
        replan.diff_plan.actions
    );

    // 3. Real concurrent modification between scan and transfer MUST still trigger
    //    `actions_skipped_concurrent` (**I12** is not weakened).
    let i12_srv = TestS3Server::start(MockS3Config::default()).await;
    let i12_state = TempDir::new("r2-i12-state");
    let i12_local = TempDir::new("r2-i12-local");
    i12_srv
        .seed_object_with_mtime("raced.txt", b"v1-scanned", ts_secs, 456)
        .await;
    let (i12_store, i12_job) = open_job(
        &i12_state,
        i12_local.path(),
        "s3-r2-i12",
        job_config(VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }),
    );
    let i12_left = build_local_ep(i12_local.path(), &i12_job);
    let i12_inner: Arc<dyn StorageEndpoint> =
        make_s3_endpoint(&i12_srv, "s3-r2-i12", &i12_job.job_id).await;
    let i12_wrapped: Arc<dyn StorageEndpoint> = Arc::new(MutateAfterScanS3 {
        inner: i12_inner,
        srv: Arc::new(i12_srv),
        key: "raced.txt".to_owned(),
        new_data: b"v2-mutated-after-scan".to_vec(),
        new_mtime_secs: ts_secs + 1,
        armed: std::sync::atomic::AtomicBool::new(true),
    });

    let i12_outcome = sync_job_with_endpoints(
        Arc::clone(&i12_store),
        &i12_job,
        i12_left,
        i12_wrapped,
        sync_opts(1),
    )
    .await
    .expect("concurrent skip completes cleanly");
    assert_eq!(
        i12_outcome.actions_skipped_concurrent, 1,
        "I12 violation: real concurrent source modification must still skip"
    );
    assert!(
        !i12_local.join("raced.txt").exists(),
        "I12 violation: skipped source must not have been written locally"
    );
}

struct MutateAfterScanS3 {
    inner: Arc<dyn StorageEndpoint>,
    srv: Arc<TestS3Server>,
    key: String,
    new_data: Vec<u8>,
    new_mtime_secs: u64,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StorageEndpoint for MutateAfterScanS3 {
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
        let res = self.inner.scan(cursor).await?;
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.srv
                .seed_object_with_mtime(&self.key, &self.new_data, self.new_mtime_secs, 789)
                .await;
        }
        Ok(res)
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
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        target_path: &RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, target_path, alg).await
    }
}

struct UsurpLeaseS3 {
    inner: Arc<dyn StorageEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StorageEndpoint for UsurpLeaseS3 {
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
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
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
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        target_path: &RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, target_path, alg).await
    }
}
