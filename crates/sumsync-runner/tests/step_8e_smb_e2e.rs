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
