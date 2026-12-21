//! Cross-protocol end-to-end and **I1–I12** invariant suites covering:
//!
//! - **Always-on mock Remote <-> Remote tests** (run inside standard `cargo test --workspace`
//!   with zero Docker dependency):
//!   - `SftpEndpoint <-> S3Endpoint` across `TwoWay`, `Mirror`, and `Update` (**I1**, **I2**, **I11**).
//!   - `WebDavEndpoint <-> SmbEndpoint` across `TwoWay`, `Mirror`, and `Update` (**I1**, **I2**, **I6**).
//! - **Opt-in containerized real-server E2E tests** (`#[ignore]`, driven by the same env vars
//!   exported by `scripts/run-remote-docker-e2e.sh` and `.github/workflows/ci.yml`):
//!   - `Local <-> OpenSSH SFTP` (`TwoWay`, `Mirror`, `Update`; **I1–I8, I10–I12**)
//!   - `Local <-> Apache WebDAV` (`TwoWay`, `Mirror`, `Update`; **I1–I8, I10–I12**)
//!   - `Local <-> S3 (VersityGW)` (`TwoWay`, `Mirror`, `Update`; **I1–I8, I10–I12**)
//!   - `Local <-> Samba SMB2/3` (`TwoWay`, `Mirror`, `Update`; **I1–I8, I10–I12**)
//!   - `Remote <-> Remote`: `SMB <-> S3` and `SFTP <-> S3` (`TwoWay`, `Mirror`, `Update`; **I1**, **I2**, **I11**)
//!
//! Note: Because `sumsync-remote` must never depend on `sumsync-state`, `sumsync-engine`, or
//! `sumsync-runner` (enforced by `.github/scripts/check-dag.sh`), cross-protocol runner E2E tests
//! live here in `sumsync-runner/tests/`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, CaseFoldingMode, CompareMethod, ConflictPolicy, ExpectedEntryState, FilterRules,
    HashAlgorithm, JobConfig, JournalStatus, PlanIssueKind, RelPath, SafetyPolicy, ScanIssue, Side,
    SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_remote::KnownHostsPolicy;
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::mock::TestSftpServer;
use sumsync_remote::s3::{S3_MULTIPART_PART_SIZE, S3Endpoint, S3EndpointConfig};
use sumsync_remote::s3_mock::{MockS3Config, TestS3Server};
use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig};
use sumsync_remote::smb::{DEFAULT_SMB_PORT, SmbEndpoint, SmbEndpointConfig};
use sumsync_remote::smb_mock::{MockSmbBackend, MockSmbConfig};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_remote::webdav_mock::{MockEtagMode, MockWebDavConfig, TestWebDavServer};
use sumsync_runner::{
    EndpointConfig, EventEmitter, RunnerError, SyncOptions, plan_job_with_endpoints,
    sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{
    CheckpointCallback, LocalEndpoint, MemorySecretStore, PreCommitHook, ScanResult, SecretStore,
    StorageEndpoint, StorageError, compute_bytes_hash,
};
use tokio::io::AsyncReadExt;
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
            "sumsync_xproto_{tag}_{}_{nanos}_{seq}",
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

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn base_config(mode: SyncMode, conflict_policy: ConflictPolicy) -> JobConfig {
    JobConfig {
        mode,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        },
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

fn open_job(
    state_dir: &TempDir,
    left_cfg: &EndpointConfig,
    right_cfg: &EndpointConfig,
    cfg: JobConfig,
) -> (Arc<Mutex<StateStore>>, JobRecord) {
    let mut store = StateStore::open(state_dir.join("state.db")).expect("open StateStore");
    let job = store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("xproto-{}", Uuid::new_v4()),
            left_endpoint_json: left_cfg.to_json().unwrap(),
            right_endpoint_json: right_cfg.to_json().unwrap(),
            config: cfg,
            now_ms: now_ms(),
        })
        .expect("create job");
    (Arc::new(Mutex::new(store)), job)
}

async fn write_ep(ep: &dyn StorageEndpoint, path: &RelPath, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = ep.create_dir_all(&parent).await;
    }
    let existing = ep.stat(path).await.expect("stat before write");
    let expected = existing
        .as_ref()
        .map_or_else(ExpectedEntryState::absent, ExpectedEntryState::from_entry);
    let hash = compute_bytes_hash(bytes, HashAlgorithm::Blake3);
    let mtime = now_ms().max(1_700_000_000_000);
    ep.write_stream(
        &format!("seed-{}", Uuid::new_v4().simple()),
        path,
        bytes.len() as u64,
        mtime,
        Box::pin(Cursor::new(bytes.to_vec())),
        Some(&expected),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::with_hash(hash),
    )
    .await
    .unwrap_or_else(|err| panic!("write_ep failed for '{path}': {err:?}"));
}

async fn read_ep(ep: &dyn StorageEndpoint, path: &RelPath) -> Option<Vec<u8>> {
    ep.stat(path).await.ok()?.as_ref()?;
    let mut rd = ep.read_stream(path, 0).await.ok()?;
    let mut buf = Vec::new();
    rd.read_to_end(&mut buf).await.ok()?;
    Some(buf)
}

async fn replan_zero_actions(
    state_dir: &TempDir,
    job: &JobRecord,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
) {
    let plan_store = StateStore::open(state_dir.join("state.db")).expect("reopen StateStore");
    let cancel = CancellationToken::new();
    let events = EventEmitter::noop();
    let replan = plan_job_with_endpoints(
        &plan_store,
        job,
        left,
        right,
        PlanOptions::default(),
        &cancel,
        &events,
    )
    .await
    .expect("replan succeeds");
    assert!(
        replan.diff_plan.actions.is_empty(),
        "I1 violation: expected 0 actions on immediate re-plan, got {:?}",
        replan.diff_plan.actions
    );
}

async fn verify_conflict_preserves_both_bytes(
    ep: &dyn StorageEndpoint,
    expected_a: &[u8],
    expected_b: &[u8],
) {
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan for conflict") else {
        panic!("expected Full scan");
    };
    let mut found_a = false;
    let mut found_b = false;
    for entry in snapshot.entries.values() {
        if entry.kind == sumsync_model::EntryKind::File
            && let Some(bytes) = read_ep(ep, &entry.path).await
        {
            if bytes == expected_a {
                found_a = true;
            }
            if bytes == expected_b {
                found_b = true;
            }
        }
    }
    assert!(
        found_a && found_b,
        "I2 violation: expected both conflicting versions preserved (found_a={found_a}, found_b={found_b})"
    );
}

async fn assert_pre_commit_abort_preserves_target(ep: &dyn StorageEndpoint, path: &RelPath) {
    let before = read_ep(ep, path).await.expect("target exists before abort");
    let st = ep.stat(path).await.unwrap().expect("stat target");
    let err = ep
        .write_stream(
            &format!("abort-{}", Uuid::new_v4().simple()),
            path,
            8,
            1_700_000_000_000,
            Box::pin(Cursor::new(b"corrupt!".to_vec())),
            Some(&ExpectedEntryState::from_entry(&st)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("abort"),
                    reason: "I12 simulated mid-read source mutation".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed from PreCommitHook abort, got {err:?}"
    );
    assert_eq!(
        read_ep(ep, path).await.as_deref(),
        Some(before.as_slice()),
        "I12 violation: target was mutated despite PreCommitHook abort"
    );
}

/// **I8** helper: runs `sync_job_with_endpoints` against an established, non-empty baseline job
/// with a missing/unreachable right endpoint and asserts fail-closed `RootUnavailable`, 0 local
/// deletes, and an unchanged SQLite baseline count.
async fn assert_i8_sync_unavailable(
    state_dir: &TempDir,
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    missing_right: Arc<dyn StorageEndpoint>,
    local_keep_path: &Path,
) {
    let before_count = StateStore::open(state_dir.join("state.db"))
        .expect("open db before I8")
        .count_baseline_entries(&job.job_id)
        .expect("count baseline before I8");
    assert!(
        before_count > 0,
        "I8 test requires an established non-empty baseline before simulating missing root"
    );
    let err = sync_job_with_endpoints(store, job, left, missing_right, sync_opts())
        .await
        .expect_err("I8 violation: sync against missing/unreachable root MUST fail closed");
    assert!(
        matches!(err, RunnerError::Storage(StorageError::RootUnavailable(_))),
        "I8 violation: expected RunnerError::Storage(RootUnavailable), got {err:?}"
    );
    assert!(
        local_keep_path.exists(),
        "I8 violation: local file '{}' was deleted during unavailable-root sync",
        local_keep_path.display()
    );
    let after_count = StateStore::open(state_dir.join("state.db"))
        .expect("open db after I8")
        .count_baseline_entries(&job.job_id)
        .expect("count baseline after I8");
    assert_eq!(
        after_count, before_count,
        "I8 violation: baseline entry count changed during unavailable-root sync"
    );
}

/// Verifies non-trivial `SyncMode::Mirror` (copies left addition + deletes right-only file) and
/// `SyncMode::Update` (copies left addition + preserves right-only file), each with **I1**
/// idempotency (`replan_zero_actions`).
async fn run_mirror_and_update_local_to_remote(
    right_mirror: Arc<dyn StorageEndpoint>,
    right_update: Arc<dyn StorageEndpoint>,
    right_cfg: &EndpointConfig,
    tag: &str,
) {
    // 1. Mirror: copies left addition AND deletes right-only file.
    let local_m = TempDir::new(&format!("{tag}-mirror-local"));
    let state_m = TempDir::new(&format!("{tag}-mirror-state"));
    fs::write(local_m.join("mirror-add.txt"), b"mirror-add-bytes").unwrap();
    write_ep(
        right_mirror.as_ref(),
        &rel("mirror-right-only.txt"),
        b"should-be-deleted",
    )
    .await;
    let (store_m, job_m) = open_job(
        &state_m,
        &EndpointConfig::local(local_m.path()),
        right_cfg,
        base_config(SyncMode::Mirror, ConflictPolicy::MarkForReview),
    );
    let left_m = build_local_ep("left", local_m.path(), &job_m);
    let out_m = sync_job_with_endpoints(
        Arc::clone(&store_m),
        &job_m,
        Arc::clone(&left_m),
        Arc::clone(&right_mirror),
        sync_opts(),
    )
    .await
    .unwrap_or_else(|e| panic!("{tag} Mirror failed: {e:?}"));
    assert_eq!(out_m.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right_mirror.as_ref(), &rel("mirror-add.txt"))
            .await
            .as_deref(),
        Some(&b"mirror-add-bytes"[..]),
        "{tag} Mirror must copy left addition"
    );
    assert!(
        read_ep(right_mirror.as_ref(), &rel("mirror-right-only.txt"))
            .await
            .is_none(),
        "{tag} Mirror must delete right-only file"
    );
    replan_zero_actions(&state_m, &job_m, left_m.as_ref(), right_mirror.as_ref()).await;

    // 2. Update: copies left addition AND preserves right-only file.
    let local_u = TempDir::new(&format!("{tag}-update-local"));
    let state_u = TempDir::new(&format!("{tag}-update-state"));
    fs::write(local_u.join("update-add.txt"), b"update-add-bytes").unwrap();
    write_ep(
        right_update.as_ref(),
        &rel("update-right-keep.txt"),
        b"must-be-preserved",
    )
    .await;
    let (store_u, job_u) = open_job(
        &state_u,
        &EndpointConfig::local(local_u.path()),
        right_cfg,
        base_config(SyncMode::Update, ConflictPolicy::MarkForReview),
    );
    let left_u = build_local_ep("left", local_u.path(), &job_u);
    let out_u = sync_job_with_endpoints(
        Arc::clone(&store_u),
        &job_u,
        Arc::clone(&left_u),
        Arc::clone(&right_update),
        sync_opts(),
    )
    .await
    .unwrap_or_else(|e| panic!("{tag} Update failed: {e:?}"));
    assert_eq!(out_u.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right_update.as_ref(), &rel("update-add.txt"))
            .await
            .as_deref(),
        Some(&b"update-add-bytes"[..]),
        "{tag} Update must copy left addition"
    );
    assert_eq!(
        read_ep(right_update.as_ref(), &rel("update-right-keep.txt"))
            .await
            .as_deref(),
        Some(&b"must-be-preserved"[..]),
        "{tag} Update must preserve right-only file"
    );
    replan_zero_actions(&state_u, &job_u, left_u.as_ref(), right_update.as_ref()).await;
}

fn build_local_ep(side: &str, root: &Path, job: &JobRecord) -> Arc<dyn StorageEndpoint> {
    Arc::new(
        LocalEndpoint::new(side, root)
            .expect("LocalEndpoint")
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    )
}

#[allow(clippy::too_many_arguments)]
async fn make_s3_ep(
    side: &str,
    profile: &str,
    endpoint_url: String,
    bucket: String,
    region: String,
    access_key_id: String,
    secret_key: &str,
    base_prefix: Option<String>,
    job_id: &str,
    allow_insecure_http: bool,
) -> Arc<S3Endpoint> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::S3,
        RemoteSecretField::SecretAccessKey,
        profile,
    )
    .unwrap();
    store
        .set_secret(&key, SecretString::from(secret_key.to_owned()))
        .await
        .unwrap();
    Arc::new(
        S3Endpoint::new(
            side,
            S3EndpointConfig {
                profile_name: profile.to_owned(),
                endpoint_url: Some(endpoint_url),
                region,
                bucket,
                base_prefix,
                root_path: None,
                access_key_id,
                path_style: true,
                allow_insecure_http,
                secret_store: store,
            },
        )
        .expect("S3Endpoint")
        .with_job_id(job_id),
    )
}

#[allow(clippy::too_many_arguments)]
async fn make_sftp_ep(
    side: &str,
    profile: &str,
    host: String,
    port: u16,
    user: String,
    password: String,
    base_path: Option<String>,
    known_hosts_path: PathBuf,
    policy: KnownHostsPolicy,
    job_id: &str,
    forced_non_atomic: bool,
) -> Arc<SftpEndpoint> {
    let store = Arc::new(MemorySecretStore::new());
    let key =
        remote_secret_key(RemoteProtocol::Sftp, RemoteSecretField::Password, profile).unwrap();
    store
        .set_secret(&key, SecretString::from(password))
        .await
        .unwrap();
    let mut ep = SftpEndpoint::new(
        side,
        SftpEndpointConfig {
            profile_name: profile.to_owned(),
            host,
            port,
            username: user,
            base_path,
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: policy,
            known_hosts_path,
            secret_store: store,
        },
    )
    .expect("SftpEndpoint")
    .with_job_id(job_id);
    if forced_non_atomic {
        ep = ep.with_forced_non_atomic();
    }
    Arc::new(ep)
}

#[allow(clippy::too_many_arguments)]
async fn make_smb_ep(
    side: &str,
    profile: &str,
    host: String,
    port: u16,
    share: String,
    user: String,
    password: String,
    base_path: Option<String>,
    job_id: &str,
) -> Arc<SmbEndpoint> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, profile).unwrap();
    store
        .set_secret(&key, SecretString::from(password))
        .await
        .unwrap();
    Arc::new(
        SmbEndpoint::new(
            side,
            SmbEndpointConfig {
                profile_name: profile.to_owned(),
                host,
                port,
                share,
                domain: None,
                username: user,
                base_path,
                root_path: None,
                require_encryption: false,
                require_signing: true,
                secret_store: store,
            },
        )
        .expect("SmbEndpoint")
        .with_job_id(job_id),
    )
}

fn make_webdav_ep(
    side: &str,
    profile: &str,
    endpoint_url: String,
    job_id: &str,
    allow_insecure_http: bool,
) -> Arc<WebDavEndpoint> {
    Arc::new(
        WebDavEndpoint::new(
            side,
            WebDavEndpointConfig {
                profile_name: profile.to_owned(),
                endpoint_url,
                username: None,
                base_path: None,
                root_path: None,
                allow_insecure_http,
                secret_store: Arc::new(MemorySecretStore::new()),
            },
        )
        .expect("WebDavEndpoint")
        .with_job_id(job_id),
    )
}

/// Runs a reusable Remote <-> Remote matrix over `TwoWay`, `Mirror`, and `Update` verifying
/// **I1** (idempotency), **I2** (zero silent data loss on conflicts), and **I11** (`File <-> Dir`).
#[allow(clippy::too_many_lines)]
async fn run_remote_to_remote_matrix(
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    left_cfg: EndpointConfig,
    right_cfg: EndpointConfig,
    tag: &str,
) {
    // 1. TwoWay: bidirectional sync + I1 + I2 conflict preservation + I11 File <-> Dir.
    let state_tw = TempDir::new(&format!("{tag}-tw"));
    let (store_tw, job_tw) = open_job(
        &state_tw,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    write_ep(left.as_ref(), &rel("shared/from-left.txt"), b"left-origin").await;
    write_ep(
        right.as_ref(),
        &rel("shared/from-right.txt"),
        b"right-origin",
    )
    .await;

    let out1 = sync_job_with_endpoints(
        Arc::clone(&store_tw),
        &job_tw,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("TwoWay initial sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right.as_ref(), &rel("shared/from-left.txt"))
            .await
            .as_deref(),
        Some(&b"left-origin"[..])
    );
    assert_eq!(
        read_ep(left.as_ref(), &rel("shared/from-right.txt"))
            .await
            .as_deref(),
        Some(&b"right-origin"[..])
    );
    replan_zero_actions(&state_tw, &job_tw, left.as_ref(), right.as_ref()).await;

    // Concurrent modification conflict -> I2 preserves both versions.
    write_ep(left.as_ref(), &rel("shared/from-left.txt"), b"left-edit-v2").await;
    write_ep(
        right.as_ref(),
        &rel("shared/from-left.txt"),
        b"right-edit-v2",
    )
    .await;
    let out_conflict = sync_job_with_endpoints(
        Arc::clone(&store_tw),
        &job_tw,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("TwoWay conflict sync");
    assert_eq!(out_conflict.run.status, RunStatus::Completed);
    verify_conflict_preserves_both_bytes(left.as_ref(), b"left-edit-v2", b"right-edit-v2").await;
    verify_conflict_preserves_both_bytes(right.as_ref(), b"left-edit-v2", b"right-edit-v2").await;
    replan_zero_actions(&state_tw, &job_tw, left.as_ref(), right.as_ref()).await;

    // I11: File -> Dir transition on left propagates safely to right (even when !supports_dir_move).
    write_ep(left.as_ref(), &rel("morph"), b"originally-file").await;
    sync_job_with_endpoints(
        Arc::clone(&store_tw),
        &job_tw,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("seed morph file");
    let morph_st = left
        .stat(&rel("morph"))
        .await
        .unwrap()
        .expect("morph exists");
    left.delete_entry_if_unchanged(&rel("morph"), &ExpectedEntryState::from_entry(&morph_st))
        .await
        .expect("delete morph file");
    write_ep(left.as_ref(), &rel("morph/child.txt"), b"now-dir").await;
    let out_i11 = sync_job_with_endpoints(
        Arc::clone(&store_tw),
        &job_tw,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("I11 File->Dir sync");
    assert_eq!(out_i11.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right.as_ref(), &rel("morph/child.txt"))
            .await
            .as_deref(),
        Some(&b"now-dir"[..])
    );
    replan_zero_actions(&state_tw, &job_tw, left.as_ref(), right.as_ref()).await;

    // 2. Mirror: left -> right copy AND deletes right-only file + I1 idempotency.
    let state_m = TempDir::new(&format!("{tag}-mirror"));
    let (store_m, job_m) = open_job(
        &state_m,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::Mirror, ConflictPolicy::MarkForReview),
    );
    write_ep(left.as_ref(), &rel("mirror-only.txt"), b"mirror-data").await;
    write_ep(
        right.as_ref(),
        &rel("mirror-stale-right.txt"),
        b"delete-me-mirror",
    )
    .await;
    let out_m = sync_job_with_endpoints(
        Arc::clone(&store_m),
        &job_m,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Mirror sync");
    assert_eq!(out_m.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right.as_ref(), &rel("mirror-only.txt"))
            .await
            .as_deref(),
        Some(&b"mirror-data"[..])
    );
    assert!(
        read_ep(right.as_ref(), &rel("mirror-stale-right.txt"))
            .await
            .is_none(),
        "{tag} Mirror must delete right-only file"
    );
    replan_zero_actions(&state_m, &job_m, left.as_ref(), right.as_ref()).await;

    // 3. Update: copies new/updated from left -> right without deleting right-only files.
    let state_u = TempDir::new(&format!("{tag}-update"));
    let (store_u, job_u) = open_job(
        &state_u,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::Update, ConflictPolicy::MarkForReview),
    );
    write_ep(right.as_ref(), &rel("right-keep.txt"), b"keep-in-update").await;
    write_ep(left.as_ref(), &rel("update-add.txt"), b"added-in-update").await;
    let out_u = sync_job_with_endpoints(
        Arc::clone(&store_u),
        &job_u,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Update sync");
    assert_eq!(out_u.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right.as_ref(), &rel("update-add.txt"))
            .await
            .as_deref(),
        Some(&b"added-in-update"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("right-keep.txt"))
            .await
            .as_deref(),
        Some(&b"keep-in-update"[..])
    );
    replan_zero_actions(&state_u, &job_u, left.as_ref(), right.as_ref()).await;
}

// ============================================================================
// Always-on in-process Remote <-> Remote E2E tests (zero Docker needed)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_remote_to_remote_sftp_s3_all_modes_i1_i2_i11() {
    let sftp_root = TempDir::new("mock-sftp-root");
    let sftp_srv = TestSftpServer::start(sftp_root.path().to_path_buf(), true)
        .await
        .expect("start mock SFTP server");
    let s3_srv = TestS3Server::start(MockS3Config::default()).await;
    let kh = TempDir::new("mock-sftp-kh");

    let left = make_sftp_ep(
        "left",
        "mock-sftp",
        "127.0.0.1".to_owned(),
        sftp_srv.port(),
        "testuser".to_owned(),
        "test-pass".to_owned(),
        Some("/".to_owned()),
        kh.join("known_hosts"),
        KnownHostsPolicy::AcceptNew,
        "r2r-sftp-s3",
        false,
    )
    .await;
    left.probe_root().await.expect("mock SFTP probe");

    let right = make_s3_ep(
        "right",
        "mock-s3",
        s3_srv.endpoint_url(),
        s3_srv.bucket().to_owned(),
        "us-east-1".to_owned(),
        "AKIATEST".to_owned(),
        "secret",
        None,
        "r2r-sftp-s3",
        true,
    )
    .await;
    right.probe_root().await.expect("mock S3 probe");

    run_remote_to_remote_matrix(
        left,
        right,
        EndpointConfig::Sftp {
            profile: "mock-sftp".to_owned(),
            root_path: None,
        },
        EndpointConfig::S3 {
            profile: "mock-s3".to_owned(),
            root_path: None,
        },
        "mock-sftp-s3",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn mock_remote_to_remote_webdav_smb_all_modes_i1_i2_i6() {
    let dav_srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let left_ep = make_webdav_ep(
        "left",
        "mock-dav",
        dav_srv.endpoint_url(),
        "r2r-dav-smb",
        true,
    );
    left_ep.probe_root().await.expect("mock WebDAV probe");
    let left: Arc<dyn StorageEndpoint> = left_ep;

    let smb_backend = MockSmbBackend::new(MockSmbConfig {
        supports_atomic_replace: true,
        ..Default::default()
    });
    let smb_store = Arc::new(MemorySecretStore::new());
    let smb_key =
        remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, "mock-smb").unwrap();
    smb_store
        .set_secret(&smb_key, SecretString::from("pw"))
        .await
        .unwrap();
    let right_smb = Arc::new(
        smb_backend
            .build_endpoint(
                "right",
                SmbEndpointConfig {
                    profile_name: "mock-smb".to_owned(),
                    host: "mock.local".to_owned(),
                    port: DEFAULT_SMB_PORT,
                    share: "ci".to_owned(),
                    domain: None,
                    username: "syncuser".to_owned(),
                    base_path: None,
                    root_path: None,
                    require_encryption: false,
                    require_signing: true,
                    secret_store: smb_store,
                },
            )
            .expect("mock SmbEndpoint")
            .with_job_id("r2r-dav-smb"),
    );
    right_smb.probe_root().await.expect("mock SMB probe");
    assert_eq!(
        right_smb.capabilities().case_folding,
        CaseFoldingMode::UnicodeFull
    );
    let right: Arc<dyn StorageEndpoint> = right_smb;

    // Run the full Remote <-> Remote matrix (TwoWay + I1 + I2 + I11, Mirror w/ delete, Update w/ keep)
    // on clean WebDAV <-> SMB endpoints.
    run_remote_to_remote_matrix(
        Arc::clone(&left),
        Arc::clone(&right),
        EndpointConfig::WebDav {
            profile: "mock-dav".to_owned(),
            root_path: None,
        },
        EndpointConfig::Smb {
            profile: "mock-smb".to_owned(),
            root_path: None,
        },
        "mock-dav-smb",
    )
    .await;

    // I6: distinct-case files on a separate case-sensitive WebDAV server -> case-insensitive SMB
    // emit CaseCollision.
    let dav_i6_srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let left_i6 = make_webdav_ep(
        "left",
        "mock-dav-i6",
        dav_i6_srv.endpoint_url(),
        "r2r-dav-smb-i6",
        true,
    );
    left_i6.probe_root().await.expect("mock WebDAV I6 probe");
    let state_i6 = TempDir::new("mock-dav-smb-i6");
    let (_store_i6, job_i6) = open_job(
        &state_i6,
        &EndpointConfig::WebDav {
            profile: "mock-dav-i6".to_owned(),
            root_path: None,
        },
        &EndpointConfig::Smb {
            profile: "mock-smb".to_owned(),
            root_path: None,
        },
        base_config(SyncMode::TwoWay, ConflictPolicy::MarkForReview),
    );
    write_ep(left_i6.as_ref(), &rel("Readme.md"), b"upper").await;
    write_ep(left_i6.as_ref(), &rel("readme.md"), b"lower").await;
    let plan_store_i6 = StateStore::open(state_i6.join("state.db")).expect("reopen i6 db");
    let plan = plan_job_with_endpoints(
        &plan_store_i6,
        &job_i6,
        left_i6.as_ref(),
        right.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("I6 plan");
    assert!(
        plan.diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. })),
        "I6 violation: expected CaseCollision from case-sensitive WebDAV -> case-insensitive SMB"
    );
}

// ============================================================================
// Opt-in real containerized server E2E & I1–I12 invariant suites
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live OpenSSH SFTP container via SUMSYNC_OPENSSH_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_local_sftp_all_modes_and_invariants() {
    let (Ok(host), Ok(user), Ok(password)) = (
        std::env::var("SUMSYNC_OPENSSH_HOST"),
        std::env::var("SUMSYNC_OPENSSH_USER"),
        std::env::var("SUMSYNC_OPENSSH_PASSWORD"),
    ) else {
        eprintln!("skipping real_local_sftp_all_modes_and_invariants: SUMSYNC_OPENSSH_* unset");
        return;
    };
    let port = std::env::var("SUMSYNC_OPENSSH_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    let root = std::env::var("SUMSYNC_OPENSSH_ROOT").unwrap_or_else(|_| "/data/root".to_owned());
    let run_prefix = format!(
        "{}/xproto-sftp-{}",
        root.trim_end_matches('/'),
        Uuid::new_v4().simple()
    );

    let local = TempDir::new("real-sftp-local");
    let state = TempDir::new("real-sftp-state");
    let kh = TempDir::new("real-sftp-kh");
    let kh_path = kh.join("known_hosts");

    let left_cfg = EndpointConfig::local(local.path());
    let right_cfg = EndpointConfig::Sftp {
        profile: "live-sftp".to_owned(),
        root_path: None,
    };
    let (store, job) = open_job(
        &state,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    let left = build_local_ep("left", local.path(), &job);
    let right_sftp = make_sftp_ep(
        "right",
        "live-sftp",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some(run_prefix.clone()),
        kh_path.clone(),
        KnownHostsPolicy::AcceptNew,
        &job.job_id,
        false,
    )
    .await;

    // Seed remote root directory using parent base_path first.
    let root_ep = make_sftp_ep(
        "right",
        "live-sftp-root",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some(root.clone()),
        kh_path.clone(),
        KnownHostsPolicy::AcceptNew,
        &job.job_id,
        false,
    )
    .await;
    root_ep.probe_root().await.expect("SFTP parent probe");
    let sub_name = run_prefix.rsplit('/').next().expect("run prefix leaf");
    root_ep
        .create_dir_all(&rel(sub_name))
        .await
        .expect("create SFTP test root");

    right_sftp.probe_root().await.expect("SFTP probe");
    assert!(right_sftp.capabilities().supports_atomic_rename);
    assert_eq!(
        right_sftp.capabilities().case_folding,
        CaseFoldingMode::None
    );
    let right: Arc<dyn StorageEndpoint> = right_sftp;

    // I1, I2, I6 (case-sensitive distinct files on Linux SFTP root), I7 (1s mtime).
    // Seed distinct-case files on the case-sensitive remote so this test behaves soundly
    // even when executed from a case-insensitive Windows NTFS / macOS APFS host.
    fs::write(local.join("from-local.txt"), b"from-local-sftp").unwrap();
    write_ep(right.as_ref(), &rel("remote.txt"), b"from-openssh").await;
    write_ep(right.as_ref(), &rel("Readme.md"), b"UPPER").await;
    write_ep(right.as_ref(), &rel("readme.md"), b"lower").await;
    let out = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Local<->SFTP TwoWay");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(fs::read(local.join("remote.txt")).unwrap(), b"from-openssh");
    assert_eq!(
        read_ep(right.as_ref(), &rel("from-local.txt"))
            .await
            .as_deref(),
        Some(&b"from-local-sftp"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("Readme.md")).await.as_deref(),
        Some(&b"UPPER"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("readme.md")).await.as_deref(),
        Some(&b"lower"[..])
    );
    replan_zero_actions(&state, &job, left.as_ref(), right.as_ref()).await;

    // I12: PreCommitHook mid-read abort leaves remote target untouched.
    assert_pre_commit_abort_preserves_target(right.as_ref(), &rel("remote.txt")).await;

    // I4: Forced non-atomic SFTP blocks overwrite without versioning/opt-in.
    let na_ep = make_sftp_ep(
        "right",
        "live-sftp-na",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some(run_prefix.clone()),
        kh_path.clone(),
        KnownHostsPolicy::Strict,
        &job.job_id,
        true,
    )
    .await;
    na_ep.probe_root().await.expect("SFTP non-atomic probe");
    assert!(!na_ep.capabilities().supports_atomic_rename);
    let mut no_ver_cfg = base_config(SyncMode::TwoWay, ConflictPolicy::MarkForReview);
    no_ver_cfg.versioning = VersioningPolicy::PermanentDelete;
    let state_na = TempDir::new("real-sftp-na");
    let (store_na, job_na) = open_job(&state_na, &left_cfg, &right_cfg, no_ver_cfg);
    sync_job_with_endpoints(
        Arc::clone(&store_na),
        &job_na,
        build_local_ep("left", local.path(), &job_na),
        Arc::clone(&na_ep) as Arc<dyn StorageEndpoint>,
        sync_opts(),
    )
    .await
    .expect("establish non-atomic baseline");
    fs::write(local.join("remote.txt"), b"updated-for-na").unwrap();
    let plan_store_na = StateStore::open(state_na.join("state.db")).expect("reopen na db");
    let plan_na = plan_job_with_endpoints(
        &plan_store_na,
        &job_na,
        build_local_ep("left", local.path(), &job_na).as_ref(),
        na_ep.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan non-atomic overwrite");
    assert!(
        plan_na
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::NonAtomicOverwriteBlocked { .. })),
        "I4 violation: expected NonAtomicOverwriteBlocked on legacy SFTP without versioning"
    );

    // I3 / I4: Case C non-atomic crash recovery against live OpenSSH SFTP (`with_forced_non_atomic`).
    let cc_local = TempDir::new("real-sftp-casec-local");
    let cc_state = TempDir::new("real-sftp-casec-state");
    let cc_dir = format!("casec-{}", Uuid::new_v4().simple());
    root_ep
        .create_dir_all(&rel(&cc_dir))
        .await
        .expect("create SFTP case-c dir");
    let cc_root = format!("{}/{}", root.trim_end_matches('/'), cc_dir);
    let mut cc_cfg = base_config(SyncMode::TwoWay, ConflictPolicy::MarkForReview);
    cc_cfg.safety.allow_non_atomic_overwrite = true;
    let (store_cc, job_cc) = open_job(
        &cc_state,
        &EndpointConfig::local(cc_local.path()),
        &right_cfg,
        cc_cfg,
    );
    let cc_left = build_local_ep("left", cc_local.path(), &job_cc);
    let cc_right: Arc<dyn StorageEndpoint> = make_sftp_ep(
        "right",
        "live-sftp-casec",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some(cc_root),
        kh_path.clone(),
        KnownHostsPolicy::Strict,
        &job_cc.job_id,
        true,
    )
    .await;
    cc_right.probe_root().await.expect("SFTP case-c probe");
    assert!(!cc_right.capabilities().supports_atomic_rename);
    let orig_bytes = b"case-c-sftp-v1-original";
    let v2_bytes = b"case-c-sftp-v2-updated-payload";
    fs::write(cc_local.join("casec.txt"), orig_bytes).unwrap();
    let seed_out = sync_job_with_endpoints(
        Arc::clone(&store_cc),
        &job_cc,
        Arc::clone(&cc_left),
        Arc::clone(&cc_right),
        sync_opts(),
    )
    .await
    .expect("seed Case C baseline on live OpenSSH");
    assert_eq!(seed_out.run.status, RunStatus::Completed);
    let v1_entry = cc_right
        .stat(&rel("casec.txt"))
        .await
        .unwrap()
        .expect("v1 on SFTP");
    let v1_pre = ExpectedEntryState::from_entry(&v1_entry);
    // Simulate crashed mid-non-atomic overwrite: backup in `.sumsync-versions`, corrupt live target,
    // and InProgress journal row matching run_id/op_id/started_at_ms.
    let cc_run_id = "casec";
    let cc_op_id = "op-casec";
    let cc_started_ms: i64 = 1_767_225_600_000;
    let cc_backup = ".sumsync-versions/2026-01-01_00-00-00_casec/op-casec/casec.txt";
    // Move `casec.txt` into `.sumsync-versions` (matching real `ActiveVersioning` so `v1_entry.mtime_ms`
    // is preserved identically and cannot drift past SFTP's 1s mtime tolerance on slower CI hosts),
    // then leave a partial/corrupt target behind.
    let cc_backup_rel = rel(cc_backup);
    if let Some(parent) = cc_backup_rel.parent() {
        cc_right
            .create_dir_all(&parent)
            .await
            .expect("create Case C backup parent dir");
    }
    cc_right
        .move_entry_if_unchanged(
            &rel("casec.txt"),
            &cc_backup_rel,
            &v1_pre,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("preserve v1 casec.txt into version backup with original mtime");
    write_ep(cc_right.as_ref(), &rel("casec.txt"), b"PARTIAL-CORRUPT").await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    fs::write(cc_local.join("casec.txt"), v2_bytes).unwrap();
    {
        let mut s = store_cc.lock().unwrap();
        let seed_lease = s
            .acquire_lease(&job_cc.job_id, "sftp-case-c-seed", 60_000, cc_started_ms)
            .expect("acquire case-c lease");
        s.start_sync_run(&seed_lease, cc_run_id, RunStatus::Running, cc_started_ms)
            .expect("start case-c run");
        s.insert_journal_entries(
            &seed_lease,
            &[NewJournalEntry {
                run_id: cc_run_id.to_owned(),
                op_index: 0,
                op_id: cc_op_id.to_owned(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: rel("casec.txt"),
                action: Action::Copy {
                    from: Side::Left,
                    to: Side::Right,
                    path: rel("casec.txt"),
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
                last_error: Some("simulated crash mid non-atomic SFTP write".to_owned()),
                updated_at_ms: cc_started_ms,
            }],
        )
        .expect("insert Case C journal entry");
    }
    let rec_out = sync_job_with_endpoints(
        Arc::clone(&store_cc),
        &job_cc,
        Arc::clone(&cc_left),
        Arc::clone(&cc_right),
        sync_opts(),
    )
    .await
    .expect("Case C recovery sync on live OpenSSH");
    assert_eq!(rec_out.run.status, RunStatus::Completed);
    let journal_row = StateStore::open(cc_state.join("state.db"))
        .expect("reopen case-c db")
        .get_journal_entry(cc_op_id)
        .expect("query case-c journal")
        .expect("case-c journal exists");
    assert_eq!(
        journal_row.status,
        JournalStatus::Aborted,
        "I3/I4 violation: crashed Case C journal row must reconcile to Aborted"
    );
    assert_eq!(
        read_ep(cc_right.as_ref(), &rel("casec.txt"))
            .await
            .as_deref(),
        Some(&v2_bytes[..]),
        "I3/I4 violation: Case C recovery on live OpenSSH must converge to v2"
    );
    replan_zero_actions(&cc_state, &job_cc, cc_left.as_ref(), cc_right.as_ref()).await;

    // I8: Missing SFTP root fails closed through sync_job_with_endpoints with 0 local deletes.
    let missing_ep = make_sftp_ep(
        "right",
        "live-sftp-miss",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some("/data/does-not-exist-sumsync".to_owned()),
        kh_path.clone(),
        KnownHostsPolicy::Strict,
        &job.job_id,
        false,
    )
    .await;
    assert_i8_sync_unavailable(
        &state,
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        missing_ep,
        &local.join("remote.txt"),
    )
    .await;

    // I10: Unreadable remote directory barrier (real root-owned 0700 dir in /data/barrier).
    if let Ok(barrier_root) = std::env::var("SUMSYNC_OPENSSH_BARRIER_ROOT") {
        let barrier_ep = make_sftp_ep(
            "right",
            "live-sftp-barrier",
            host.clone(),
            port,
            user.clone(),
            password.clone(),
            Some(barrier_root),
            kh_path.clone(),
            KnownHostsPolicy::Strict,
            "sftp-barrier",
            false,
        )
        .await;
        barrier_ep.probe_root().await.expect("barrier probe");
        let ScanResult::Full { snapshot, .. } = barrier_ep.scan(None).await.expect("barrier scan")
        else {
            panic!("expected Full scan");
        };
        assert!(
            snapshot.issues.iter().any(|i| matches!(
                i,
                ScanIssue::PermissionDenied { path, is_directory: true, .. }
                    if path == &rel("unreadable")
            )),
            "I10 violation: expected PermissionDenied barrier on 'unreadable', got {:?}",
            snapshot.issues
        );
    }

    // Mirror (copies + deletes right-only) & Update (copies + preserves right-only) on clean subdirs.
    let sftp_mirror_dir = format!("mirror-{}", Uuid::new_v4().simple());
    let sftp_update_dir = format!("update-{}", Uuid::new_v4().simple());
    root_ep
        .create_dir_all(&rel(&sftp_mirror_dir))
        .await
        .expect("mkdir sftp mirror");
    root_ep
        .create_dir_all(&rel(&sftp_update_dir))
        .await
        .expect("mkdir sftp update");
    let right_m = make_sftp_ep(
        "right",
        "live-sftp-m",
        host.clone(),
        port,
        user.clone(),
        password.clone(),
        Some(format!(
            "{}/{}",
            root.trim_end_matches('/'),
            sftp_mirror_dir
        )),
        kh_path.clone(),
        KnownHostsPolicy::Strict,
        "sftp-mirror",
        false,
    )
    .await;
    let right_u = make_sftp_ep(
        "right",
        "live-sftp-u",
        host,
        port,
        user,
        password,
        Some(format!(
            "{}/{}",
            root.trim_end_matches('/'),
            sftp_update_dir
        )),
        kh_path,
        KnownHostsPolicy::Strict,
        "sftp-update",
        false,
    )
    .await;
    run_mirror_and_update_local_to_remote(right_m, right_u, &right_cfg, "sftp").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live Apache WebDAV container via SUMSYNC_WEBDAV_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_local_webdav_all_modes_and_invariants() {
    let Ok(base_url) = std::env::var("SUMSYNC_WEBDAV_URL") else {
        eprintln!("skipping real_local_webdav_all_modes_and_invariants: SUMSYNC_WEBDAV_URL unset");
        return;
    };
    let prefix = format!("xproto-dav-{}", Uuid::new_v4().simple());
    let run_url = format!("{}/{prefix}", base_url.trim_end_matches('/'));

    let parent = make_webdav_ep(
        "right",
        "live-dav-parent",
        base_url.clone(),
        "dav-parent",
        true,
    );
    parent.probe_root().await.expect("WebDAV parent probe");
    parent
        .create_dir_all(&rel(&prefix))
        .await
        .expect("create WebDAV prefix");

    let local = TempDir::new("real-dav-local");
    let state = TempDir::new("real-dav-state");
    let left_cfg = EndpointConfig::local(local.path());
    let right_cfg = EndpointConfig::WebDav {
        profile: "live-dav".to_owned(),
        root_path: None,
    };
    let (store, job) = open_job(
        &state,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    let left = build_local_ep("left", local.path(), &job);
    let right_dav = make_webdav_ep("right", "live-dav", run_url, &job.job_id, true);
    right_dav.probe_root().await.expect("WebDAV probe");
    assert!(!right_dav.capabilities().preserves_mtime);
    assert!(right_dav.capabilities().supports_atomic_rename);
    let right: Arc<dyn StorageEndpoint> = right_dav;

    // I1 (preserves_mtime = false) + I2 + I11
    fs::write(local.join("doc.txt"), b"local-dav-v1").unwrap();
    write_ep(right.as_ref(), &rel("server.txt"), b"server-dav-v1").await;
    let out = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Local<->WebDAV TwoWay");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(
        fs::read(local.join("server.txt")).unwrap(),
        b"server-dav-v1"
    );
    replan_zero_actions(&state, &job, left.as_ref(), right.as_ref()).await;

    // I2: concurrent edit conflict preserves both payloads.
    // Use distinct lengths and advance beyond WebDAV's 1s mtime granularity so the
    // fast-path reliably detects both sides' edits on every OS/filesystem.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    fs::write(local.join("doc.txt"), b"local-dav-v2-modified").unwrap();
    write_ep(right.as_ref(), &rel("doc.txt"), b"server-dav-v2-different").await;
    sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("WebDAV conflict sync");
    verify_conflict_preserves_both_bytes(
        right.as_ref(),
        b"local-dav-v2-modified",
        b"server-dav-v2-different",
    )
    .await;
    replan_zero_actions(&state, &job, left.as_ref(), right.as_ref()).await;

    // I12: PreCommitHook abort leaves target untouched.
    assert_pre_commit_abort_preserves_target(right.as_ref(), &rel("server.txt")).await;

    // I3: Orphan `.sumsync.tmp.<job8>.*` temp file from a crashed upload is cleaned up on
    // startup reconciliation without disturbing live files. (Non-atomic Case C recovery is
    // covered by `step_8c_webdav_e2e::i4_non_atomic_webdav_blocks_overwrite_without_versioning_and_recovers_case_c`
    // because Apache mod_dav_fs supports atomic `MOVE Overwrite: T`.)
    let job8 = sumsync_storage::job_prefix(&job.job_id);
    let orphan_tmp = format!(".sumsync.tmp.{job8}.orphan");
    write_ep(right.as_ref(), &rel(&orphan_tmp), b"partial-temp-bytes").await;
    let out_rec = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("orphan temp reconciliation sync");
    assert_eq!(out_rec.run.status, RunStatus::Completed);
    assert!(
        read_ep(right.as_ref(), &rel(&orphan_tmp)).await.is_none(),
        "I3 violation: orphan temp file '{orphan_tmp}' should be cleaned up on startup"
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("server.txt")).await.as_deref(),
        Some(&b"server-dav-v1"[..])
    );

    // Mirror (copies + deletes right-only) & Update (copies + preserves right-only) on clean subdirs.
    let dav_mirror_prefix = format!("xproto-dav-m-{}", Uuid::new_v4().simple());
    let dav_update_prefix = format!("xproto-dav-u-{}", Uuid::new_v4().simple());
    parent
        .create_dir_all(&rel(&dav_mirror_prefix))
        .await
        .expect("mkdir webdav mirror");
    parent
        .create_dir_all(&rel(&dav_update_prefix))
        .await
        .expect("mkdir webdav update");
    let right_m = make_webdav_ep(
        "right",
        "live-dav-m",
        format!("{}/{dav_mirror_prefix}", base_url.trim_end_matches('/')),
        "dav-mirror",
        true,
    );
    right_m.probe_root().await.expect("WebDAV mirror probe");
    let right_u = make_webdav_ep(
        "right",
        "live-dav-u",
        format!("{}/{dav_update_prefix}", base_url.trim_end_matches('/')),
        "dav-update",
        true,
    );
    right_u.probe_root().await.expect("WebDAV update probe");
    run_mirror_and_update_local_to_remote(right_m, right_u, &right_cfg, "webdav").await;

    // I8: Missing WebDAV root fails closed through sync_job_with_endpoints with 0 local deletes.
    let missing = make_webdav_ep(
        "right",
        "live-dav-miss",
        format!("{}/does-not-exist", base_url.trim_end_matches('/')),
        "dav-miss",
        true,
    );
    assert_i8_sync_unavailable(
        &state,
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        missing,
        &local.join("server.txt"),
    )
    .await;

    // I10: HTTP 403 directory barrier.
    if let Ok(barrier_url) = std::env::var("SUMSYNC_WEBDAV_BARRIER_URL") {
        let barrier = make_webdav_ep(
            "right",
            "live-dav-barrier",
            barrier_url,
            "dav-barrier",
            true,
        );
        let ScanResult::Full { snapshot, .. } = barrier.scan(None).await.expect("barrier scan")
        else {
            panic!("expected Full scan");
        };
        assert!(snapshot.issues.iter().any(|i| matches!(
            i,
            ScanIssue::PermissionDenied { path, is_directory: true, .. }
                if path == &rel("forbidden")
        )));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live S3-compatible container via SUMSYNC_TEST_S3_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_local_s3_all_modes_and_invariants() {
    let (Ok(endpoint), Ok(bucket), Ok(ak), Ok(sk)) = (
        std::env::var("SUMSYNC_TEST_S3_ENDPOINT"),
        std::env::var("SUMSYNC_TEST_S3_BUCKET"),
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID"),
        std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY"),
    ) else {
        eprintln!("skipping real_local_s3_all_modes_and_invariants: SUMSYNC_TEST_S3_* unset");
        return;
    };
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());
    let prefix = format!("xproto-s3-{}", Uuid::new_v4().simple());

    let local = TempDir::new("real-s3-local");
    let state = TempDir::new("real-s3-state");
    let left_cfg = EndpointConfig::local(local.path());
    let right_cfg = EndpointConfig::S3 {
        profile: "live-s3".to_owned(),
        root_path: None,
    };
    let (store, job) = open_job(
        &state,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    let left = build_local_ep("left", local.path(), &job);
    let right_s3 = make_s3_ep(
        "right",
        "live-s3",
        endpoint.clone(),
        bucket.clone(),
        region.clone(),
        ak.clone(),
        &sk,
        Some(prefix),
        &job.job_id,
        true,
    )
    .await;
    right_s3.probe_root().await.expect("S3 probe");
    assert!(!right_s3.capabilities().preserves_mtime);
    assert!(!right_s3.capabilities().supports_dir_move);
    assert_eq!(right_s3.capabilities().case_folding, CaseFoldingMode::None);
    let right: Arc<dyn StorageEndpoint> = right_s3;

    // I1 (preserves_mtime = false) + I2 + I6 (case-sensitive S3 keys) + I4 (> 8 MiB multipart).
    // Seed distinct-case files on case-sensitive S3 so this test behaves soundly even when
    // executed from a case-insensitive Windows NTFS / macOS APFS host.
    write_ep(right.as_ref(), &rel("Readme.md"), b"S3-UPPER").await;
    write_ep(right.as_ref(), &rel("readme.md"), b"s3-lower").await;
    let big_bytes = vec![0x5Au8; S3_MULTIPART_PART_SIZE + 128 * 1024];
    fs::write(local.join("multipart.bin"), &big_bytes).unwrap();
    let out = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Local<->S3 TwoWay");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right.as_ref(), &rel("Readme.md")).await.as_deref(),
        Some(&b"S3-UPPER"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("readme.md")).await.as_deref(),
        Some(&b"s3-lower"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("multipart.bin"))
            .await
            .map(|b| b.len()),
        Some(big_bytes.len())
    );
    replan_zero_actions(&state, &job, left.as_ref(), right.as_ref()).await;

    // I12: PreCommitHook abort leaves target untouched.
    assert_pre_commit_abort_preserves_target(right.as_ref(), &rel("Readme.md")).await;

    // I11: File -> Dir ReplaceSubtree under !supports_dir_move versions per file cleanly.
    // Run in an isolated prefix/job so a host-OS case-collision issue (Readme.md/readme.md on
    // case-insensitive Windows NTFS) does not block unrelated destructive actions in non-interactive mode.
    let local_i11 = TempDir::new("real-s3-i11-local");
    let state_i11 = TempDir::new("real-s3-i11-state");
    let prefix_i11 = format!("xproto-s3-i11-{}", Uuid::new_v4().simple());
    let (store_i11, job_i11) = open_job(
        &state_i11,
        &EndpointConfig::local(local_i11.path()),
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    let left_i11 = build_local_ep("left", local_i11.path(), &job_i11);
    let right_i11: Arc<dyn StorageEndpoint> = make_s3_ep(
        "right",
        "live-s3-i11",
        endpoint.clone(),
        bucket.clone(),
        region.clone(),
        ak.clone(),
        &sk,
        Some(prefix_i11),
        &job_i11.job_id,
        true,
    )
    .await;
    right_i11.probe_root().await.expect("S3 I11 probe");
    fs::write(local_i11.join("swapnode"), b"file-before").unwrap();
    sync_job_with_endpoints(
        Arc::clone(&store_i11),
        &job_i11,
        Arc::clone(&left_i11),
        Arc::clone(&right_i11),
        sync_opts(),
    )
    .await
    .expect("seed swapnode");
    fs::remove_file(local_i11.join("swapnode")).unwrap();
    fs::create_dir_all(local_i11.join("swapnode")).unwrap();
    fs::write(local_i11.join("swapnode/inner.txt"), b"dir-after").unwrap();
    let out_i11 = sync_job_with_endpoints(
        Arc::clone(&store_i11),
        &job_i11,
        Arc::clone(&left_i11),
        Arc::clone(&right_i11),
        sync_opts(),
    )
    .await
    .expect("S3 I11 File->Dir sync");
    assert_eq!(out_i11.run.status, RunStatus::Completed);
    assert_eq!(
        read_ep(right_i11.as_ref(), &rel("swapnode/inner.txt"))
            .await
            .as_deref(),
        Some(&b"dir-after"[..])
    );
    replan_zero_actions(&state_i11, &job_i11, left_i11.as_ref(), right_i11.as_ref()).await;

    // Mirror (copies + deletes right-only) & Update (copies + preserves right-only) on clean prefixes.
    let right_m = make_s3_ep(
        "right",
        "live-s3-m",
        endpoint.clone(),
        bucket.clone(),
        region.clone(),
        ak.clone(),
        &sk,
        Some(format!("xproto-s3-m-{}", Uuid::new_v4().simple())),
        "s3-mirror",
        true,
    )
    .await;
    right_m.probe_root().await.expect("S3 mirror probe");
    let right_u = make_s3_ep(
        "right",
        "live-s3-u",
        endpoint.clone(),
        bucket.clone(),
        region.clone(),
        ak.clone(),
        &sk,
        Some(format!("xproto-s3-u-{}", Uuid::new_v4().simple())),
        "s3-update",
        true,
    )
    .await;
    right_u.probe_root().await.expect("S3 update probe");
    run_mirror_and_update_local_to_remote(right_m, right_u, &right_cfg, "s3").await;

    // I8: Missing bucket fails closed through sync_job_with_endpoints with 0 local deletes.
    let missing_s3 = make_s3_ep(
        "right",
        "live-s3-missing",
        endpoint,
        "definitely-missing-sumsync-bucket".to_owned(),
        region,
        ak,
        &sk,
        None,
        "s3-miss",
        true,
    )
    .await;
    assert_i8_sync_unavailable(
        &state_i11,
        Arc::clone(&store_i11),
        &job_i11,
        Arc::clone(&left_i11),
        missing_s3,
        &local_i11.join("swapnode/inner.txt"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live Samba container via SUMSYNC_SAMBA_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_local_smb_all_modes_and_invariants() {
    let (Ok(host), Ok(share), Ok(user), Ok(password)) = (
        std::env::var("SUMSYNC_SAMBA_HOST"),
        std::env::var("SUMSYNC_SAMBA_SHARE"),
        std::env::var("SUMSYNC_SAMBA_USER"),
        std::env::var("SUMSYNC_SAMBA_PASSWORD"),
    ) else {
        eprintln!("skipping real_local_smb_all_modes_and_invariants: SUMSYNC_SAMBA_* unset");
        return;
    };
    let port = std::env::var("SUMSYNC_SAMBA_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(DEFAULT_SMB_PORT);
    let prefix = format!("xproto-smb-{}", Uuid::new_v4().simple());

    let parent = make_smb_ep(
        "right",
        "live-smb-parent",
        host.clone(),
        port,
        share.clone(),
        user.clone(),
        password.clone(),
        None,
        "smb-parent",
    )
    .await;
    parent.probe_root().await.expect("SMB parent probe");
    parent
        .create_dir_all(&rel(&prefix))
        .await
        .expect("create SMB prefix");

    let local = TempDir::new("real-smb-local");
    let state = TempDir::new("real-smb-state");
    let left_cfg = EndpointConfig::local(local.path());
    let right_cfg = EndpointConfig::Smb {
        profile: "live-smb".to_owned(),
        root_path: None,
    };
    let (store, job) = open_job(
        &state,
        &left_cfg,
        &right_cfg,
        base_config(SyncMode::TwoWay, ConflictPolicy::KeepBothRename),
    );
    let left = build_local_ep("left", local.path(), &job);
    let right_smb = make_smb_ep(
        "right",
        "live-smb",
        host.clone(),
        port,
        share.clone(),
        user.clone(),
        password.clone(),
        Some(prefix),
        &job.job_id,
    )
    .await;
    right_smb.probe_root().await.expect("SMB probe");
    assert_eq!(right_smb.capabilities().case_folding, CaseFoldingMode::None);
    assert!(right_smb.capabilities().supports_atomic_rename);
    let right: Arc<dyn StorageEndpoint> = right_smb;

    // I1, I2, I6 (case-sensitive share)
    // Seed distinct-case files on the case-sensitive Samba share so this test stays sound
    // even when executed from a case-insensitive Windows NTFS / macOS APFS host.
    fs::write(local.join("from-local-smb.txt"), b"local-smb").unwrap();
    write_ep(right.as_ref(), &rel("Readme.md"), b"SMB-UPPER").await;
    write_ep(right.as_ref(), &rel("readme.md"), b"smb-lower").await;
    write_ep(right.as_ref(), &rel("nas.txt"), b"from-samba").await;
    let out = sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(),
    )
    .await
    .expect("Local<->SMB TwoWay");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(fs::read(local.join("nas.txt")).unwrap(), b"from-samba");
    assert_eq!(
        read_ep(right.as_ref(), &rel("from-local-smb.txt"))
            .await
            .as_deref(),
        Some(&b"local-smb"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("Readme.md")).await.as_deref(),
        Some(&b"SMB-UPPER"[..])
    );
    assert_eq!(
        read_ep(right.as_ref(), &rel("readme.md")).await.as_deref(),
        Some(&b"smb-lower"[..])
    );
    replan_zero_actions(&state, &job, left.as_ref(), right.as_ref()).await;

    // I12: PreCommitHook abort leaves target untouched.
    assert_pre_commit_abort_preserves_target(right.as_ref(), &rel("nas.txt")).await;

    // I6: Optional case-insensitive share emits CaseCollision and refuses to overwrite when
    // planned from the case-sensitive `[cs]` share (holds both `Readme.md` and `readme.md`
    // regardless of host OS case sensitivity).
    if let Ok(ci_share) = std::env::var("SUMSYNC_SAMBA_CI_SHARE") {
        let ci_ep = make_smb_ep(
            "right",
            "live-smb-ci",
            host.clone(),
            port,
            ci_share,
            user.clone(),
            password.clone(),
            None,
            "smb-ci",
        )
        .await;
        ci_ep.probe_root().await.expect("SMB CI probe");
        assert_eq!(
            ci_ep.capabilities().case_folding,
            CaseFoldingMode::UnicodeFull
        );
        let state_ci = TempDir::new("real-smb-ci");
        let (_store_ci, job_ci) = open_job(
            &state_ci,
            &EndpointConfig::Smb {
                profile: "live-smb".to_owned(),
                root_path: None,
            },
            &EndpointConfig::Smb {
                profile: "live-smb-ci".to_owned(),
                root_path: None,
            },
            base_config(SyncMode::TwoWay, ConflictPolicy::MarkForReview),
        );
        let plan_store_ci = StateStore::open(state_ci.join("state.db")).expect("reopen ci db");
        let plan_ci = plan_job_with_endpoints(
            &plan_store_ci,
            &job_ci,
            right.as_ref(),
            ci_ep.as_ref(),
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
        .expect("SMB CI plan");
        assert!(
            plan_ci
                .diff_plan
                .issues
                .iter()
                .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. })),
            "I6 violation: expected CaseCollision on case-insensitive Samba share"
        );
    }

    // Mirror (copies + deletes right-only) & Update (copies + preserves right-only) on clean subdirs.
    let smb_mirror_prefix = format!("xproto-smb-m-{}", Uuid::new_v4().simple());
    let smb_update_prefix = format!("xproto-smb-u-{}", Uuid::new_v4().simple());
    parent
        .create_dir_all(&rel(&smb_mirror_prefix))
        .await
        .expect("mkdir SMB mirror");
    parent
        .create_dir_all(&rel(&smb_update_prefix))
        .await
        .expect("mkdir SMB update");
    let right_m = make_smb_ep(
        "right",
        "live-smb-m",
        host.clone(),
        port,
        share.clone(),
        user.clone(),
        password.clone(),
        Some(smb_mirror_prefix),
        "smb-mirror",
    )
    .await;
    right_m.probe_root().await.expect("SMB mirror probe");
    let right_u = make_smb_ep(
        "right",
        "live-smb-u",
        host.clone(),
        port,
        share.clone(),
        user.clone(),
        password.clone(),
        Some(smb_update_prefix),
        "smb-update",
    )
    .await;
    right_u.probe_root().await.expect("SMB update probe");
    run_mirror_and_update_local_to_remote(right_m, right_u, &right_cfg, "smb").await;

    // I8: Missing share fails closed through sync_job_with_endpoints with 0 local deletes.
    let missing_smb = make_smb_ep(
        "right",
        "live-smb-miss",
        host.clone(),
        port,
        "does_not_exist".to_owned(),
        user.clone(),
        password.clone(),
        None,
        "smb-miss",
    )
    .await;
    assert_i8_sync_unavailable(
        &state,
        Arc::clone(&store),
        &job,
        Arc::clone(&left),
        missing_smb,
        &local.join("nas.txt"),
    )
    .await;

    // I10: Unreadable subdir barrier on real Samba share.
    if let Ok(barrier_root) = std::env::var("SUMSYNC_SAMBA_BARRIER_ROOT") {
        let barrier_ep = make_smb_ep(
            "right",
            "live-smb-barrier",
            host,
            port,
            share,
            user,
            password,
            Some(barrier_root),
            "smb-barrier",
        )
        .await;
        barrier_ep.probe_root().await.expect("SMB barrier probe");
        let ScanResult::Full { snapshot, .. } =
            barrier_ep.scan(None).await.expect("SMB barrier scan")
        else {
            panic!("expected Full scan");
        };
        assert!(
            snapshot.issues.iter().any(|i| matches!(
                i,
                ScanIssue::PermissionDenied { path, is_directory: true, .. }
                    if path == &rel("unreadable")
            )),
            "I10 violation: expected PermissionDenied on Samba 'unreadable', got {:?}",
            snapshot.issues
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live Samba, OpenSSH SFTP, and S3-compatible containers via SUMSYNC_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_remote_to_remote_smb_s3_and_sftp_s3() {
    let (Ok(s3_ep), Ok(bucket), Ok(ak), Ok(sk)) = (
        std::env::var("SUMSYNC_TEST_S3_ENDPOINT"),
        std::env::var("SUMSYNC_TEST_S3_BUCKET"),
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID"),
        std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY"),
    ) else {
        eprintln!("skipping real_remote_to_remote_smb_s3_and_sftp_s3: SUMSYNC_TEST_S3_* unset");
        return;
    };
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());

    // 1. SMB <-> S3
    if let (Ok(smb_host), Ok(smb_share), Ok(smb_user), Ok(smb_pw)) = (
        std::env::var("SUMSYNC_SAMBA_HOST"),
        std::env::var("SUMSYNC_SAMBA_SHARE"),
        std::env::var("SUMSYNC_SAMBA_USER"),
        std::env::var("SUMSYNC_SAMBA_PASSWORD"),
    ) {
        let smb_port = std::env::var("SUMSYNC_SAMBA_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(DEFAULT_SMB_PORT);
        let tag = format!("r2r-smb-s3-{}", Uuid::new_v4().simple());
        let parent = make_smb_ep(
            "left",
            "r2r-smb-p",
            smb_host.clone(),
            smb_port,
            smb_share.clone(),
            smb_user.clone(),
            smb_pw.clone(),
            None,
            &tag,
        )
        .await;
        parent.probe_root().await.expect("SMB parent probe");
        parent
            .create_dir_all(&rel(&tag))
            .await
            .expect("mkdir SMB tag");

        let left = make_smb_ep(
            "left",
            "r2r-smb",
            smb_host,
            smb_port,
            smb_share,
            smb_user,
            smb_pw,
            Some(tag.clone()),
            &tag,
        )
        .await;
        left.probe_root().await.expect("SMB probe");
        let right = make_s3_ep(
            "right",
            "r2r-s3-a",
            s3_ep.clone(),
            bucket.clone(),
            region.clone(),
            ak.clone(),
            &sk,
            Some(tag.clone()),
            &tag,
            true,
        )
        .await;
        right.probe_root().await.expect("S3 probe");

        run_remote_to_remote_matrix(
            left,
            right,
            EndpointConfig::Smb {
                profile: "r2r-smb".to_owned(),
                root_path: None,
            },
            EndpointConfig::S3 {
                profile: "r2r-s3-a".to_owned(),
                root_path: None,
            },
            "real-smb-s3",
        )
        .await;
    }

    // 2. SFTP <-> S3
    if let (Ok(sftp_host), Ok(sftp_user), Ok(sftp_pw)) = (
        std::env::var("SUMSYNC_OPENSSH_HOST"),
        std::env::var("SUMSYNC_OPENSSH_USER"),
        std::env::var("SUMSYNC_OPENSSH_PASSWORD"),
    ) {
        let sftp_port = std::env::var("SUMSYNC_OPENSSH_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(22);
        let sftp_root =
            std::env::var("SUMSYNC_OPENSSH_ROOT").unwrap_or_else(|_| "/data/root".to_owned());
        let tag = format!("r2r-sftp-s3-{}", Uuid::new_v4().simple());
        let kh = TempDir::new("real-r2r-kh");
        let kh_path = kh.join("known_hosts");

        let parent = make_sftp_ep(
            "left",
            "r2r-sftp-p",
            sftp_host.clone(),
            sftp_port,
            sftp_user.clone(),
            sftp_pw.clone(),
            Some(sftp_root.clone()),
            kh_path.clone(),
            KnownHostsPolicy::AcceptNew,
            &tag,
            false,
        )
        .await;
        parent.probe_root().await.expect("SFTP parent probe");
        parent
            .create_dir_all(&rel(&tag))
            .await
            .expect("mkdir SFTP tag");

        let left = make_sftp_ep(
            "left",
            "r2r-sftp",
            sftp_host,
            sftp_port,
            sftp_user,
            sftp_pw,
            Some(format!("{}/{tag}", sftp_root.trim_end_matches('/'))),
            kh_path,
            KnownHostsPolicy::Strict,
            &tag,
            false,
        )
        .await;
        left.probe_root().await.expect("SFTP probe");
        let right = make_s3_ep(
            "right",
            "r2r-s3-b",
            s3_ep,
            bucket,
            region,
            ak,
            &sk,
            Some(tag.clone()),
            &tag,
            true,
        )
        .await;
        right.probe_root().await.expect("S3 probe");

        run_remote_to_remote_matrix(
            left,
            right,
            EndpointConfig::Sftp {
                profile: "r2r-sftp".to_owned(),
                root_path: None,
            },
            EndpointConfig::S3 {
                profile: "r2r-s3-b".to_owned(),
                root_path: None,
            },
            "real-sftp-s3",
        )
        .await;
    }
}
