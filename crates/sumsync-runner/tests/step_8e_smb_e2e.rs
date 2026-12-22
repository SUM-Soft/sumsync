//! Step 8e: End-to-end `LocalEndpoint <-> SmbEndpoint` integration tests against the
//! in-process pure-Rust [`MockSmbBackend`] (`docs/SPEC.md` §10, §13; `docs/specs/remote.md`
//! §8.4.4; Issue #111).
//!
//! Covers:
//! - **I1 (Idempotency):** immediate re-plan after sync yields 0 actions.
//! - **I2 (No Silent Data Loss):** `TwoWay` sync preserves exact bytes on both sides.
//! - **I3 / I4 (Mid-Stream Drop & Non-Atomic Fallback):** failed transfer never corrupts target
//!   or advances baseline; non-atomic overwrite preserves prior version.
//! - **I6 (Dynamic Case Probing):** case-insensitive SMB share emits `CaseCollision` on
//!   `Readme.md` / `readme.md`, while case-sensitive Samba share syncs both distinctly.
//! - **I8 (Unreachable Share Circuit Breaker):** offline share fails closed with
//!   `RootUnavailable` and performs 0 deletes.
//! - **I10 (Unreadable Subtree Barrier):** `STATUS_ACCESS_DENIED` directory emits scan issue
//!   without deleting protected descendants.
//! - **I11 (`File <-> Dir` Type Transitions):** surfaces conflict cleanly without data loss.
//! - **I12 (`TargetLocked` Sharing Violation):** persistent lock fails that op cleanly without
//!   corrupting target or baseline.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CaseFoldingMode, CompareMethod, ConflictPolicy, EndpointCapabilities, FilterRules, JobConfig,
    PlanIssueKind, SafetyPolicy, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::smb::{DEFAULT_SMB_PORT, SmbEndpoint, SmbEndpointConfig};
use sumsync_remote::smb_mock::{MockSmbBackend, MockSmbConfig};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, plan_job_with_endpoints, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{
    LocalEndpoint, MemoryEndpoint, MemorySecretStore, SecretStore, StorageEndpoint,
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
            "sumsync_8e_smb_e2e_{tag}_{}_{nanos}_{seq}",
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

fn sync_opts() -> SyncOptions {
    SyncOptions {
        non_interactive: true,
        max_concurrency: 2,
        ..SyncOptions::default()
    }
}

fn build_local_ep(root: &Path, job: &JobRecord) -> Arc<dyn StorageEndpoint> {
    Arc::new(
        LocalEndpoint::new("left", root)
            .expect("build LocalEndpoint")
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    )
}

fn open_job(
    state_dir: &TempDir,
    left: &Path,
    profile: &str,
    cfg: JobConfig,
) -> (Arc<Mutex<StateStore>>, JobRecord) {
    let mut store = StateStore::open(state_dir.join("state.db")).expect("open StateStore");
    let left_cfg = EndpointConfig::local(left);
    let right_cfg = EndpointConfig::Smb {
        profile: profile.to_owned(),
        root_path: None,
    };
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("smb-e2e-{profile}"),
            config: cfg,
            left_endpoint_json: left_cfg.to_json().expect("left json"),
            right_endpoint_json: right_cfg.to_json().expect("right json"),
            now_ms: now_ms(),
        })
        .expect("create job");
    (Arc::new(Mutex::new(store)), job)
}

async fn make_smb_endpoint(
    backend: &MockSmbBackend,
    profile: &str,
    job_id: &str,
) -> Arc<SmbEndpoint> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, profile)
        .expect("secret key");
    store
        .set_secret(&key, SecretString::from("test-smb-pw"))
        .await
        .expect("store secret");
    Arc::new(
        backend
            .build_endpoint(
                "right",
                SmbEndpointConfig {
                    profile_name: profile.to_owned(),
                    host: "nas.test".to_owned(),
                    port: DEFAULT_SMB_PORT,
                    share: "sync".to_owned(),
                    domain: None,
                    username: "backup".to_owned(),
                    base_path: None,
                    root_path: None,
                    require_encryption: false,
                    require_signing: true,
                    secret_store: store,
                },
            )
            .expect("build SmbEndpoint")
            .with_job_id(job_id),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_smb_two_way_sync_i1_i2_and_i8_root_unavailable() {
    let local_dir = TempDir::new("local-i1");
    let state_dir = TempDir::new("state-i1");
    fs::write(local_dir.join("from-local.txt"), b"local bytes").unwrap();
    fs::create_dir_all(local_dir.join("sub")).unwrap();
    fs::write(local_dir.join("sub/nested.txt"), b"nested local").unwrap();

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    backend.seed_file("from-smb.txt", b"smb bytes".to_vec(), 1_700_000_000);

    let (store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-i1",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right_ep = make_smb_endpoint(&backend, "nas-i1", &job.job_id).await;
    let right: Arc<dyn StorageEndpoint> = right_ep;

    let outcome = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("two-way sync succeeds");
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(
        fs::read(local_dir.join("from-smb.txt")).unwrap(),
        b"smb bytes"
    );
    assert_eq!(
        backend.get_file("from-local.txt").as_deref(),
        Some(&b"local bytes"[..])
    );
    assert_eq!(
        backend.get_file("sub/nested.txt").as_deref(),
        Some(&b"nested local"[..])
    );

    // I1: immediate re-plan produces 0 actions.
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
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
    .expect("re-plan succeeds");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "expected 0 actions on re-plan: {:?}",
        replan.diff_plan.actions
    );

    // I8: offline share returns RootUnavailable with 0 local deletes.
    backend.set_share_available(false);
    let err = sync_job_with_endpoints(store, &job, left, right, sync_opts())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("root not found") || err.to_string().contains("unmounted"),
        "expected RootUnavailable error, got: {err}"
    );
    assert_eq!(
        fs::read(local_dir.join("from-smb.txt")).unwrap(),
        b"smb bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_smb_dynamic_case_probing_blocks_collision_on_ci_share_i6() {
    let local_dir = TempDir::new("local-i6");
    let state_dir = TempDir::new("state-i6");
    // Use a case-sensitive MemoryEndpoint as Left so `Readme.md` and `readme.md` coexist on
    // Windows NTFS and default macOS APFS as well as Linux ext4.
    let left = MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4());
    left.seed_file(
        &sumsync_model::RelPath::new("Readme.md").unwrap(),
        b"upper".as_slice(),
        1_700_000_000,
    )
    .unwrap();
    left.seed_file(
        &sumsync_model::RelPath::new("readme.md").unwrap(),
        b"lower".as_slice(),
        1_700_000_000,
    )
    .unwrap();

    // Case-insensitive share -> retains UnicodeFull -> emits CaseCollision.
    let insensitive_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        ..Default::default()
    });
    let (_store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-ci",
        job_config(VersioningPolicy::default()),
    );
    let right_ep = make_smb_endpoint(&insensitive_backend, "nas-ci", &job.job_id).await;
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();

    let plan = plan_job_with_endpoints(
        &plan_store,
        &job,
        &left,
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("plan succeeds");
    assert_eq!(
        right_ep.capabilities().case_folding,
        CaseFoldingMode::UnicodeFull
    );
    assert!(
        plan.diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. })),
        "expected CaseCollision on case-insensitive SMB share, got: {:?}",
        plan.diff_plan.issues
    );

    // Case-sensitive share -> narrows to None -> NO CaseCollision.
    let sensitive_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    let cs_right_ep = make_smb_endpoint(&sensitive_backend, "nas-cs", &job.job_id).await;
    let cs_plan = plan_job_with_endpoints(
        &plan_store,
        &job,
        &left,
        cs_right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("cs plan succeeds");
    assert_eq!(
        cs_right_ep.capabilities().case_folding,
        CaseFoldingMode::None
    );
    assert!(
        !cs_plan
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. })),
        "unexpected CaseCollision on case-sensitive SMB share: {:?}",
        cs_plan.diff_plan.issues
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn local_smb_non_atomic_overwrite_and_mid_stream_drop_i3_i4() {
    let local_dir = TempDir::new("local-i4");
    let state_dir = TempDir::new("state-i4");
    fs::write(local_dir.join("doc.txt"), b"original-safe").unwrap();

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: false,
        ..Default::default()
    });

    let (store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-i4",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right_ep = make_smb_endpoint(&backend, "nas-i4", &job.job_id).await;
    let right: Arc<dyn StorageEndpoint> = right_ep;

    // Step 1: establish a synced baseline so subsequent edits plan Copy/Overwrite (not BothCreated).
    let baseline_run = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("initial baseline sync succeeds");
    assert_eq!(baseline_run.run.status, RunStatus::Completed);
    let baseline_before = store
        .lock()
        .unwrap()
        .get_baseline_entry(
            &job.job_id,
            &sumsync_model::RelPath::new("doc.txt").unwrap(),
        )
        .unwrap()
        .expect("baseline entry exists");

    // Step 2: modify Left and inject mid-stream drop after 4 bytes (**I4**).
    let updated = b"0123456789abcdef";
    fs::write(local_dir.join("doc.txt"), updated).unwrap();
    backend.set_fail_after_bytes(Some(4));
    let drop_res = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await;
    if let Ok(outcome) = drop_res {
        assert_ne!(
            outcome.run.status,
            RunStatus::Completed,
            "mid-stream drop must NOT report Completed"
        );
        assert!(outcome.actions_failed >= 1, "expected recorded failure");
    }
    assert_eq!(
        backend.get_file("doc.txt").as_deref(),
        Some(&b"original-safe"[..]),
        "mid-stream drop must leave target untouched"
    );
    let baseline_after_drop = store
        .lock()
        .unwrap()
        .get_baseline_entry(
            &job.job_id,
            &sumsync_model::RelPath::new("doc.txt").unwrap(),
        )
        .unwrap()
        .expect("baseline entry still exists");
    assert_eq!(
        baseline_after_drop.size, baseline_before.size,
        "mid-stream drop must NOT advance baseline"
    );

    // Step 3: clear fault and verify non-atomic overwrite preserves original version in
    // `.sumsync-versions` and converges (**I3/I4**), with 0 actions on re-plan (**I1**).
    backend.set_fail_after_bytes(None);
    let recover = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("recovery sync succeeds");
    assert_eq!(recover.run.status, RunStatus::Completed);
    assert_eq!(backend.get_file("doc.txt").as_deref(), Some(&updated[..]));
    assert!(
        backend
            .all_paths()
            .iter()
            .any(|p| p.starts_with(".sumsync-versions/") && p.ends_with("/doc.txt")),
        "expected previous version preserved under .sumsync-versions, got: {:?}",
        backend.all_paths()
    );

    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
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
    .expect("re-plan succeeds");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "expected 0 actions after recovery (I1): {:?}",
        replan.diff_plan.actions
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_smb_non_atomic_overwrite_blocked_without_versioning_i4() {
    let local_dir = TempDir::new("local-i4-block");
    let state_dir = TempDir::new("state-i4-block");
    fs::write(local_dir.join("doc.txt"), b"original-safe").unwrap();

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: false,
        ..Default::default()
    });

    let (store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-i4-block",
        job_config(VersioningPolicy::PermanentDelete),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right_ep = make_smb_endpoint(&backend, "nas-i4-block", &job.job_id).await;
    let right: Arc<dyn StorageEndpoint> = right_ep;

    // Seed baseline while identical.
    let init = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("baseline sync succeeds");
    assert_eq!(init.run.status, RunStatus::Completed);

    // Modify Left: with PermanentDelete + allow_non_atomic_overwrite=false on a non-atomic SMB
    // share, planner MUST block overwrite (**I4**).
    fs::write(local_dir.join("doc.txt"), b"new-content-blocked").unwrap();
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let plan = plan_job_with_endpoints(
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
        plan.diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NonAtomicOverwriteBlocked { .. })),
        "expected NonAtomicOverwriteBlocked issue on non-atomic SMB without versioning, got: {:?}",
        plan.diff_plan.issues
    );
    assert_eq!(
        backend.get_file("doc.txt").as_deref(),
        Some(&b"original-safe"[..])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_smb_target_locked_leaves_target_and_baseline_intact_i12() {
    let local_dir = TempDir::new("local-i12");
    let state_dir = TempDir::new("state-i12");
    fs::write(local_dir.join("locked.txt"), b"v1").unwrap();

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        ..Default::default()
    });

    let (store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-i12",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right_ep = make_smb_endpoint(&backend, "nas-i12", &job.job_id).await;
    let right: Arc<dyn StorageEndpoint> = right_ep;

    // Seed baseline.
    let init = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("initial sync succeeds");
    assert_eq!(init.run.status, RunStatus::Completed);
    let baseline_before = store
        .lock()
        .unwrap()
        .get_baseline_entry(
            &job.job_id,
            &sumsync_model::RelPath::new("locked.txt").unwrap(),
        )
        .unwrap()
        .expect("baseline entry exists");

    // Edit Left and lock target on SMB.
    fs::write(local_dir.join("locked.txt"), b"v2-updated").unwrap();
    backend.set_locked("locked.txt", true);
    let locked_res = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await;
    if let Ok(outcome) = locked_res {
        assert_ne!(outcome.run.status, RunStatus::Completed);
        assert!(outcome.actions_failed >= 1);
    }
    assert_eq!(backend.get_file("locked.txt").as_deref(), Some(&b"v1"[..]));
    let baseline_after_lock = store
        .lock()
        .unwrap()
        .get_baseline_entry(
            &job.job_id,
            &sumsync_model::RelPath::new("locked.txt").unwrap(),
        )
        .unwrap()
        .expect("baseline entry still exists");
    assert_eq!(baseline_after_lock.size, baseline_before.size);

    // Unlock and re-sync: converges cleanly.
    backend.set_locked("locked.txt", false);
    let recovered = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("unlocked sync succeeds");
    assert_eq!(recovered.run.status, RunStatus::Completed);
    assert_eq!(
        backend.get_file("locked.txt").as_deref(),
        Some(&b"v2-updated"[..])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_smb_unreadable_dir_barrier_i10_and_type_transition_i11() {
    let local_dir = TempDir::new("local-i10");
    let state_dir = TempDir::new("state-i10");
    fs::create_dir_all(local_dir.join("private")).unwrap();
    fs::write(local_dir.join("private/keep.txt"), b"protected").unwrap();
    fs::write(local_dir.join("entry"), b"now a file").unwrap();

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        ..Default::default()
    });
    backend.seed_dir("private");
    backend.deny_dir("private");
    backend.seed_file("entry/old.txt", b"old dir file".to_vec(), 1_700_000_000);

    let (_store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "nas-i10",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right_ep = make_smb_endpoint(&backend, "nas-i10", &job.job_id).await;
    let plan_store = StateStore::open(state_dir.join("state.db")).unwrap();
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();

    let plan = plan_job_with_endpoints(
        &plan_store,
        &job,
        left.as_ref(),
        right_ep.as_ref(),
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("plan succeeds");
    assert!(
        plan.diff_plan
            .actions
            .iter()
            .all(|a| !a.primary_path().as_str().starts_with("private/")),
        "must not mutate descendants of unreadable SMB directory: {:?}",
        plan.diff_plan.actions
    );
    assert!(
        plan.diff_plan
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "entry"),
        "expected type conflict on 'entry', got: {:?}",
        plan.diff_plan.conflicts
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn smb_i3_fresh_endpoint_i5_i7_i8_empty_i10_i11_i12() {
    use sumsync_model::SafetyViolation;

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    let local_dir = TempDir::new("smb_mat_local");
    let state_dir = TempDir::new("smb_mat_state");
    fs::write(local_dir.join("alpha.txt"), b"alpha-v1").unwrap();
    fs::create_dir_all(local_dir.join("folder")).unwrap();
    fs::write(local_dir.join("folder/a.txt"), b"folder-a").unwrap();

    let (store, job) = open_job(
        &state_dir,
        local_dir.path(),
        "smb-mat",
        job_config(VersioningPolicy::default()),
    );
    let left = build_local_ep(local_dir.path(), &job);
    let right1: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&backend, "smb-mat", &job.job_id).await;
    let out1 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        right1,
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);

    // Fresh unprobed SmbEndpoint cleans orphan temp file (I3/I4 real restart).
    let job8 = sumsync_storage::job_prefix(&job.job_id);
    let orphan = format!(".sumsync.tmp.{job8}.crash");
    backend.seed_file(&orphan, b"orphan".to_vec(), 1_700_000_000);
    let right2: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&backend, "smb-mat", &job.job_id).await;
    let out2 = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(backend.get_file(&orphan).is_none());

    // I5: file rename + clean folder rename + modified-descendant veto.
    fs::rename(local_dir.join("alpha.txt"), local_dir.join("alpha2.txt")).unwrap();
    fs::rename(local_dir.join("folder"), local_dir.join("folder2")).unwrap();
    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(),
    )
    .await
    .unwrap();
    assert!(backend.get_file("alpha.txt").is_none());
    assert_eq!(
        backend.get_file("alpha2.txt").as_deref(),
        Some(&b"alpha-v1"[..])
    );
    assert_eq!(
        backend.get_file("folder2/a.txt").as_deref(),
        Some(&b"folder-a"[..])
    );
    // Modified-descendant veto.
    fs::rename(local_dir.join("folder2"), local_dir.join("folder3")).unwrap();
    backend.seed_file(
        "folder2/a.txt",
        b"smb-modified-desc".to_vec(),
        1_700_001_500,
    );
    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right2),
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(
        backend.get_file("folder2/a.txt").as_deref(),
        Some(&b"smb-modified-desc"[..]),
        "I5 veto: modified descendant on SMB must survive folder rename"
    );

    // I7: ContentHashAlways -> PlanIssueKind::HashUnavailable + .500s mtime quantization stability.
    let mut i7_cfg = job_config(VersioningPolicy::default());
    i7_cfg.compare_method = CompareMethod::ContentHashAlways;
    let i7_state = TempDir::new("smb_i7_state");
    let (_i7_store, i7_job) = open_job(&i7_state, local_dir.path(), "smb-mat", i7_cfg);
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
        "I7 violation: expected PlanIssueKind::HashUnavailable under ContentHashAlways on SMB, got {:?}",
        i7_plan.diff_plan.issues
    );

    let sub_local = TempDir::new("smb_i7_sub_local");
    let sub_state = TempDir::new("smb_i7_sub_state");
    let sub_file = sub_local.join("subsec.txt");
    fs::write(&sub_file, b"subsec-smb").unwrap();
    let sub_t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_444_500);
    fs::File::options()
        .write(true)
        .open(&sub_file)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(sub_t))
        .unwrap();
    let (sub_store, sub_job) = open_job(
        &sub_state,
        sub_local.path(),
        "smb-sub",
        job_config(VersioningPolicy::default()),
    );
    let sub_left = build_local_ep(sub_local.path(), &sub_job);
    let sub_right: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&backend, "smb-sub", &sub_job.job_id).await;
    sub_right.probe_root().await.unwrap();
    sync_job_with_endpoints(
        Arc::clone(&sub_store),
        &sub_job,
        Arc::clone(&sub_left),
        Arc::clone(&sub_right),
        sync_opts(),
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
        "I7 violation: expected 0 re-plan actions with .500s local mtime on SMB, got {:?}",
        sub_replan.diff_plan.actions
    );

    // I8: reachable-but-empty SMB share triggers PossibleUnmountedRoot.
    let empty_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    let empty_smb: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&empty_backend, "smb-empty", &job.job_id).await;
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
        empty_smb,
        sync_opts(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            i8_err,
            sumsync_runner::RunnerError::SafetyBlocked { ref violations, .. }
                if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        ),
        "I8 violation: expected PossibleUnmountedRoot on empty SMB share, got {i8_err:?}"
    );
    assert!(local_dir.join("alpha2.txt").exists());

    // I10a (parent delete vs child create) & I10b (full planner + sync with unreadable dir).
    let i10_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    let i10_local = TempDir::new("smb_i10_local");
    let i10_state = TempDir::new("smb_i10_state");
    fs::create_dir_all(i10_local.join("parent")).unwrap();
    fs::write(i10_local.join("parent/orig.txt"), b"orig").unwrap();
    fs::create_dir_all(i10_local.join("private")).unwrap();
    fs::write(i10_local.join("private/keep.txt"), b"keep").unwrap();
    let (i10_store, i10_job) = open_job(
        &i10_state,
        i10_local.path(),
        "smb-i10",
        job_config(VersioningPolicy::default()),
    );
    let i10_left = build_local_ep(i10_local.path(), &i10_job);
    let i10_right: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&i10_backend, "smb-i10", &i10_job.job_id).await;
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(),
    )
    .await
    .unwrap();
    // Step I10a: parent delete on Left vs child create on SMB preserves child.
    fs::remove_dir_all(i10_local.join("parent")).unwrap();
    i10_backend.seed_file(
        "parent/child.txt",
        b"smb-child-keep".to_vec(),
        1_700_000_900,
    );
    sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(
        i10_backend.get_file("parent/child.txt").as_deref(),
        Some(&b"smb-child-keep"[..]),
        "I10a violation: child created on SMB must survive parent delete on Left"
    );

    // Step I10b: unreadable dir barrier through full planner + sync protects baseline.
    i10_backend.deny_dir("private");
    let i10_out = sync_job_with_endpoints(
        Arc::clone(&i10_store),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        sync_opts(),
    )
    .await
    .unwrap();
    assert!(
        i10_out.plan.issues.iter().any(|i| matches!(
            i.kind,
            PlanIssueKind::SubtreeScanIncomplete { .. }
                | PlanIssueKind::ScanPermissionDenied { .. }
        )),
        "I10b violation: expected barrier issue in SMB sync plan, got {:?}",
        i10_out.plan.issues
    );
    assert!(i10_local.join("private/keep.txt").exists());
    assert!(i10_backend.get_file("private/keep.txt").is_some());

    // I11: File -> Dir -> File (ReplaceSubtree) & NFC collision on SMB.
    let i11_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    let i11_local = TempDir::new("smb_i11_local");
    let i11_state = TempDir::new("smb_i11_state");
    fs::write(i11_local.join("morph"), b"as-file").unwrap();
    let (i11_store, i11_job) = open_job(
        &i11_state,
        i11_local.path(),
        "smb-i11",
        job_config(VersioningPolicy::default()),
    );
    let i11_left = build_local_ep(i11_local.path(), &i11_job);
    let i11_right: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&i11_backend, "smb-i11", &i11_job.job_id).await;
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(),
    )
    .await
    .unwrap();
    fs::remove_file(i11_local.join("morph")).unwrap();
    fs::create_dir_all(i11_local.join("morph")).unwrap();
    fs::write(i11_local.join("morph/leaf.txt"), b"as-dir").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(
        i11_backend.get_file("morph/leaf.txt").as_deref(),
        Some(&b"as-dir"[..])
    );
    fs::remove_dir_all(i11_local.join("morph")).unwrap();
    fs::write(i11_local.join("morph"), b"back-to-file").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(),
    )
    .await
    .unwrap();
    assert_eq!(
        i11_backend.get_file("morph").as_deref(),
        Some(&b"back-to-file"[..])
    );
    i11_backend.seed_file("Caf\u{00E9}.txt", b"nfc".to_vec(), 1_700_000_000);
    i11_backend.seed_file("Cafe\u{0301}.txt", b"nfd".to_vec(), 1_700_000_000);
    let nfc_out = sync_job_with_endpoints(
        Arc::clone(&i11_store),
        &i11_job,
        Arc::clone(&i11_left),
        Arc::clone(&i11_right),
        sync_opts(),
    )
    .await
    .unwrap();
    assert!(
        nfc_out
            .plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NormalizationCollision { .. })),
        "I11 violation: expected NormalizationCollision on SMB, got {:?}",
        nfc_out.plan.issues
    );

    // I12b: Split-brain lease usurpation DURING sync_job_with_endpoints aborts with
    // RunnerError::LeaseLost and leaves zero remote mutations on SMB.
    let i12b_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some("test-smb-pw".to_owned()),
        ..Default::default()
    });
    let i12b_local = TempDir::new("smb_i12b_local");
    let i12b_state = TempDir::new("smb_i12b_state");
    fs::write(i12b_local.join("must_not_sync.txt"), b"stale-owner").unwrap();
    let (i12b_store, i12b_job) = open_job(
        &i12b_state,
        i12b_local.path(),
        "smb-i12b",
        job_config(VersioningPolicy::default()),
    );
    let i12b_left = build_local_ep(i12b_local.path(), &i12b_job);
    let i12b_inner: Arc<dyn StorageEndpoint> =
        make_smb_endpoint(&i12b_backend, "smb-i12b", &i12b_job.job_id).await;
    i12b_inner.probe_root().await.unwrap();
    let i12b_wrapped: Arc<dyn StorageEndpoint> = Arc::new(UsurpLeaseSmb {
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
        sync_opts(),
    )
    .await
    .expect_err("usurped lease during SMB sync MUST fail with LeaseLost");
    assert!(
        matches!(lease_err, sumsync_runner::RunnerError::LeaseLost { .. }),
        "I12b violation: expected RunnerError::LeaseLost on SMB, got {lease_err:?}"
    );
    assert!(
        i12b_backend.get_file("must_not_sync.txt").is_none(),
        "I12b violation: stale owner mutated SMB despite LeaseLost"
    );
}

struct UsurpLeaseSmb {
    inner: Arc<dyn StorageEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StorageEndpoint for UsurpLeaseSmb {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.inner.capabilities()
    }
    async fn probe_root(&self) -> Result<sumsync_model::RootInfo, sumsync_storage::StorageError> {
        self.inner.probe_root().await
    }
    async fn scan(
        &self,
        cursor: Option<&str>,
    ) -> Result<sumsync_storage::ScanResult, sumsync_storage::StorageError> {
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
    async fn stat(
        &self,
        path: &sumsync_model::RelPath,
    ) -> Result<Option<sumsync_model::FileEntry>, sumsync_storage::StorageError> {
        self.inner.stat(path).await
    }
    async fn read_stream(
        &self,
        path: &sumsync_model::RelPath,
        offset: u64,
    ) -> Result<sumsync_storage::BoxAsyncRead, sumsync_storage::StorageError> {
        self.inner.read_stream(path, offset).await
    }
    async fn write_stream(
        &self,
        op_id: &str,
        path: &sumsync_model::RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: sumsync_storage::BoxAsyncRead,
        expected_target: Option<&sumsync_model::ExpectedEntryState>,
        verify: sumsync_model::VerifyPolicy,
        resume_ctx: Option<sumsync_storage::ResumeContext>,
        on_checkpoint: sumsync_storage::CheckpointCallback,
        before_commit: sumsync_storage::PreCommitHook,
    ) -> Result<sumsync_storage::WriteReceipt, sumsync_storage::StorageError> {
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
    async fn create_dir_all(
        &self,
        path: &sumsync_model::RelPath,
    ) -> Result<(), sumsync_storage::StorageError> {
        self.inner.create_dir_all(path).await
    }
    async fn create_symlink(
        &self,
        path: &sumsync_model::RelPath,
        target: &str,
        expected: &sumsync_model::ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
        self.inner.create_symlink(path, target, expected).await
    }
    async fn move_entry_if_unchanged(
        &self,
        from: &sumsync_model::RelPath,
        to: &sumsync_model::RelPath,
        exp_from: &sumsync_model::ExpectedEntryState,
        exp_to: &sumsync_model::ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, exp_from, exp_to)
            .await
    }
    async fn delete_entry_if_unchanged(
        &self,
        path: &sumsync_model::RelPath,
        expected: &sumsync_model::ExpectedEntryState,
    ) -> Result<(), sumsync_storage::StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }
    async fn cleanup_temp_files(
        &self,
        op_id_filter: Option<&str>,
    ) -> Result<usize, sumsync_storage::StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }
    async fn compute_hash(
        &self,
        path: &sumsync_model::RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        target_path: &sumsync_model::RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
        self.inner.compute_temp_hash(op_id, target_path, alg).await
    }
}
