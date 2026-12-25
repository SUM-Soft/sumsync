//! Regression tests for Issue #174:
//! Bidirectional remote-to-remote syncs pairing `OneDrive` (`preferred_hash = Some(QuickXor)`,
//! `supported_hashes = [QuickXor]`) with remote backends (`supported_hashes = []` whose
//! `write_stream` returns hardcoded streaming `Blake3` `WriteReceipt.verified_hash`) must NEVER
//! persist an incompatible `Blake3` hash into `baseline_entries.hash` that causes permanent
//! `PlanIssueKind::HashUnavailable` on subsequent `plan` / `sync` runs (**I1** / **I7**).

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use proptest::prelude::*;
use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CompareMethod, ConflictPolicy, EndpointCapabilities, EntryKind, ExpectedEntryState,
    FilterRules, HashAlgorithm, JobConfig, PlanIssueKind, RelPath, RootInfo, SafetyPolicy,
    SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_onedrive::UPLOAD_CHUNK_ALIGNMENT;
use sumsync_onedrive::mock::StatefulMockGraphServer;
use sumsync_remote::KnownHostsPolicy;
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::mock::TestSftpServer;
use sumsync_remote::s3::{S3Endpoint, S3EndpointConfig};
use sumsync_remote::s3_mock::{MockS3Config, TestS3Server};
use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig};
use sumsync_remote::smb::{DEFAULT_SMB_PORT, SmbEndpointConfig};
use sumsync_remote::smb_mock::{MockSmbBackend, MockSmbConfig};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_remote::webdav_mock::{MockEtagMode, MockWebDavConfig, TestWebDavServer};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, UploadSessionCipher, plan_job_with_endpoints,
    sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, MemorySecretStore, PreCommitHook,
    ResumeContext, ScanResult, SecretStore, StorageEndpoint, StorageError, WriteReceipt,
    compute_bytes_hash,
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
            "sumsync_i174_{tag}_{}_{nanos}_{seq}",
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

fn permissive_safety() -> SafetyPolicy {
    SafetyPolicy {
        max_delete_percent: Some(100.0),
        max_delete_count: Some(10_000),
        block_if_root_empty: false,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite: false,
    }
}

fn make_job(
    store: &mut StateStore,
    left_cfg: &EndpointConfig,
    right_cfg: &EndpointConfig,
    mode: SyncMode,
    verify_policy: VerifyPolicy,
    versioning: VersioningPolicy,
) -> JobRecord {
    let config = JobConfig {
        mode,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: if mode == SyncMode::TwoWay {
            ConflictPolicy::MarkForReview
        } else {
            ConflictPolicy::PreferLeft
        },
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy,
        filters: FilterRules::default(),
        versioning,
        safety: permissive_safety(),
    };
    store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("i174-{}", Uuid::new_v4()),
            left_endpoint_json: left_cfg.to_json().unwrap(),
            right_endpoint_json: right_cfg.to_json().unwrap(),
            config,
            now_ms: 1_700_000_000_000,
        })
        .expect("create job")
}

fn sync_opts(cipher: &Arc<UploadSessionCipher>) -> SyncOptions {
    SyncOptions {
        non_interactive: true,
        max_concurrency: 2,
        session_protector: Some(Arc::clone(cipher) as _),
        ..SyncOptions::default()
    }
}

async fn write_ep(ep: &dyn StorageEndpoint, path: &RelPath, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = ep.create_dir_all(&parent).await;
    }
    let existing = ep.stat(path).await.expect("stat before write");
    let expected = existing
        .as_ref()
        .map_or_else(ExpectedEntryState::absent, ExpectedEntryState::from_entry);
    let alg = ep
        .capabilities()
        .preferred_hash
        .unwrap_or(HashAlgorithm::Blake3);
    let hash = compute_bytes_hash(bytes, alg);
    ep.write_stream(
        &format!("seed-{}", Uuid::new_v4().simple()),
        path,
        bytes.len() as u64,
        1_700_000_000_000,
        Box::pin(Cursor::new(bytes.to_vec())),
        Some(&expected),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::with_hash(hash),
    )
    .await
    .unwrap_or_else(|err| panic!("seed write failed for '{path}': {err:?}"));
}

async fn read_ep(ep: &dyn StorageEndpoint, path: &RelPath) -> Vec<u8> {
    let mut rd = ep.read_stream(path, 0).await.expect("read_stream");
    let mut buf = Vec::new();
    rd.read_to_end(&mut buf).await.expect("read_to_end");
    buf
}

async fn assert_replan_clean_i1(
    store_path: &Path,
    job: &JobRecord,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    expected_paths: &[(&str, &[u8])],
    expected_hash_alg: Option<HashAlgorithm>,
) {
    let plan_store = StateStore::open(store_path).expect("reopen StateStore");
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
        !replan
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::HashUnavailable { .. })),
        "Issue #174 regression: unexpected HashUnavailable issue on replan: {:?}",
        replan.diff_plan.issues
    );
    assert!(
        replan.diff_plan.issues.is_empty(),
        "expected 0 issues on replan, got {:?}",
        replan.diff_plan.issues
    );
    assert!(
        replan.diff_plan.actions.is_empty(),
        "I1 violation: expected 0 actions on immediate replan, got {:?}",
        replan.diff_plan.actions
    );

    let baseline = plan_store
        .load_baseline(&job.job_id)
        .expect("load baseline");
    for (p, bytes) in expected_paths {
        let rp = rel(p);
        assert_eq!(read_ep(left, &rp).await, *bytes, "left content for {p}");
        assert_eq!(read_ep(right, &rp).await, *bytes, "right content for {p}");
        let b = baseline
            .get(&rp)
            .unwrap_or_else(|| panic!("missing baseline entry for {p}"));
        if let Some(alg) = expected_hash_alg {
            let bh = b
                .hash
                .as_ref()
                .unwrap_or_else(|| panic!("expected baseline hash for {p}"));
            assert_eq!(
                bh.alg, alg,
                "baseline hash algorithm mismatch for {p}: got {:?}, expected {alg:?}",
                bh.alg
            );
            assert_eq!(*bh, compute_bytes_hash(bytes, alg));
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_bidirectional_onedrive_pair_test(
    tag: &str,
    left: Arc<dyn StorageEndpoint>,
    left_cfg: EndpointConfig,
    verify_policy: VerifyPolicy,
) {
    let od_srv = StatefulMockGraphServer::start().await;
    let (od_ep, _) = od_srv.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let right: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    right.probe_root().await.expect("OneDrive probe");
    let right_cfg = EndpointConfig::onedrive("personal", None);

    let state_dir = TempDir::new(tag);
    let db_path = state_dir.join("state.db");
    let mut store = StateStore::open(&db_path).expect("open StateStore");
    let versioning = if left.capabilities().supports_atomic_rename {
        VersioningPolicy::PermanentDelete
    } else {
        VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        }
    };
    let job = make_job(
        &mut store,
        &left_cfg,
        &right_cfg,
        SyncMode::TwoWay,
        verify_policy,
        versioning,
    );
    let shared_store = Arc::new(Mutex::new(store));
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // Step 1: Remote -> OneDrive
    let from_left = b"from-remote-payload".as_slice();
    write_ep(left.as_ref(), &rel("from_left.txt"), from_left).await;

    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(&cipher),
    )
    .await
    .expect("Remote -> OneDrive sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert!(
        out1.plan.issues.is_empty(),
        "issues: {:?}",
        out1.plan.issues
    );

    assert_replan_clean_i1(
        &db_path,
        &job,
        left.as_ref(),
        right.as_ref(),
        &[("from_left.txt", from_left)],
        Some(HashAlgorithm::QuickXor),
    )
    .await;

    // Step 2: OneDrive -> Remote (the exact Issue #174 failure direction)
    let from_right = b"from-onedrive-root-file".as_slice();
    let nested = b"from-onedrive-nested-note".as_slice();
    write_ep(right.as_ref(), &rel("from_right.txt"), from_right).await;
    write_ep(right.as_ref(), &rel("sub/note.txt"), nested).await;

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(&cipher),
    )
    .await
    .expect("OneDrive -> Remote sync");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(
        out2.plan.issues.is_empty(),
        "issues: {:?}",
        out2.plan.issues
    );

    assert_replan_clean_i1(
        &db_path,
        &job,
        left.as_ref(),
        right.as_ref(),
        &[
            ("from_left.txt", from_left),
            ("from_right.txt", from_right),
            ("sub/note.txt", nested),
        ],
        Some(HashAlgorithm::QuickXor),
    )
    .await;

    // Step 3: Edit both files independently on opposite sides and re-sync cleanly.
    let from_left_v2 = b"from-remote-payload-v2-updated".as_slice();
    let from_right_v2 = b"from-onedrive-root-file-v2".as_slice();
    write_ep(right.as_ref(), &rel("from_left.txt"), from_left_v2).await;
    write_ep(left.as_ref(), &rel("from_right.txt"), from_right_v2).await;

    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(&cipher),
    )
    .await
    .expect("post-edit bidirectional sync");
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert!(
        out3.plan.issues.is_empty(),
        "issues: {:?}",
        out3.plan.issues
    );

    assert_replan_clean_i1(
        &db_path,
        &job,
        left.as_ref(),
        right.as_ref(),
        &[
            ("from_left.txt", from_left_v2),
            ("from_right.txt", from_right_v2),
            ("sub/note.txt", nested),
        ],
        Some(HashAlgorithm::QuickXor),
    )
    .await;
}

async fn make_s3_left(tag: &str) -> (TestS3Server, Arc<dyn StorageEndpoint>, EndpointConfig) {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::S3,
        RemoteSecretField::SecretAccessKey,
        "s3p",
    )
    .expect("s3 secret key");
    store
        .set_secret(&key, SecretString::from("secret"))
        .await
        .unwrap();
    let ep = S3Endpoint::new(
        "left",
        S3EndpointConfig {
            profile_name: "s3p".to_owned(),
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
    .with_job_id(tag);
    ep.probe_root().await.expect("S3 probe");
    (
        srv,
        Arc::new(ep),
        EndpointConfig::S3 {
            profile: "s3p".to_owned(),
            root_path: None,
        },
    )
}

async fn make_webdav_left(
    tag: &str,
    atomic: bool,
) -> (TestWebDavServer, Arc<dyn StorageEndpoint>, EndpointConfig) {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: atomic,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let ep = WebDavEndpoint::new(
        "left",
        WebDavEndpointConfig {
            profile_name: "davp".to_owned(),
            endpoint_url: srv.endpoint_url(),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .expect("construct WebDavEndpoint")
    .with_job_id(tag);
    ep.probe_root().await.expect("WebDAV probe");
    (
        srv,
        Arc::new(ep),
        EndpointConfig::WebDav {
            profile: "davp".to_owned(),
            root_path: None,
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_174_s3_onedrive_bidirectional_stream_hash_and_readback() {
    for (tag, policy) in [
        ("s3-od-stream", VerifyPolicy::StreamHash),
        ("s3-od-readback", VerifyPolicy::VerifyReadBack),
    ] {
        let (_srv, left, left_cfg) = make_s3_left(tag).await;
        run_bidirectional_onedrive_pair_test(tag, left, left_cfg, policy).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_174_s3_onedrive_size_only_no_hash_unavailable() {
    let (_srv, left, left_cfg) = make_s3_left("s3-od-size-only").await;
    let od_srv = StatefulMockGraphServer::start().await;
    let (od_ep, _) = od_srv.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let right: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    right.probe_root().await.expect("OneDrive probe");
    let right_cfg = EndpointConfig::onedrive("personal", None);

    let state_dir = TempDir::new("s3-od-size-only");
    let db_path = state_dir.join("state.db");
    let mut store = StateStore::open(&db_path).expect("open StateStore");
    let job = make_job(
        &mut store,
        &left_cfg,
        &right_cfg,
        SyncMode::TwoWay,
        VerifyPolicy::SizeOnly,
        VersioningPolicy::PermanentDelete,
    );
    let shared_store = Arc::new(Mutex::new(store));
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    let from_right = b"size-only-onedrive-to-s3".as_slice();
    write_ep(right.as_ref(), &rel("size_only.txt"), from_right).await;

    let out = sync_job_with_endpoints(
        shared_store,
        &job,
        Arc::clone(&left),
        Arc::clone(&right),
        sync_opts(&cipher),
    )
    .await
    .expect("SizeOnly OneDrive -> S3 sync");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert!(out.plan.issues.is_empty(), "issues: {:?}", out.plan.issues);

    assert_replan_clean_i1(
        &db_path,
        &job,
        left.as_ref(),
        right.as_ref(),
        &[("size_only.txt", from_right)],
        Some(HashAlgorithm::QuickXor),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_174_webdav_onedrive_bidirectional_stream_hash_and_readback() {
    for (tag, atomic, policy) in [
        ("dav-od-atomic-stream", true, VerifyPolicy::StreamHash),
        ("dav-od-atomic-readback", true, VerifyPolicy::VerifyReadBack),
        (
            "dav-od-nonatomic-readback",
            false,
            VerifyPolicy::VerifyReadBack,
        ),
    ] {
        let (_srv, left, left_cfg) = make_webdav_left(tag, atomic).await;
        run_bidirectional_onedrive_pair_test(tag, left, left_cfg, policy).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_174_sftp_onedrive_bidirectional_stream_hash() {
    let sftp_root = TempDir::new("sftp-od-root");
    let kh_dir = TempDir::new("sftp-od-kh");
    let srv = TestSftpServer::start(sftp_root.path().to_path_buf(), true)
        .await
        .expect("start mock SFTP server");
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Sftp, RemoteSecretField::Password, "sftpp")
        .expect("sftp secret key");
    store
        .set_secret(&key, SecretString::from("test-pass"))
        .await
        .unwrap();
    let ep = SftpEndpoint::new(
        "left",
        SftpEndpointConfig {
            profile_name: "sftpp".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: srv.port(),
            username: "testuser".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: KnownHostsPolicy::AcceptNew,
            known_hosts_path: kh_dir.join("known_hosts"),
            secret_store: store,
        },
    )
    .expect("construct SftpEndpoint")
    .with_job_id("sftp-od-stream");
    ep.probe_root().await.expect("SFTP probe");
    let left: Arc<dyn StorageEndpoint> = Arc::new(ep);
    let left_cfg = EndpointConfig::Sftp {
        profile: "sftpp".to_owned(),
        root_path: None,
    };

    run_bidirectional_onedrive_pair_test(
        "sftp-od-stream",
        left,
        left_cfg,
        VerifyPolicy::StreamHash,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_174_smb_onedrive_bidirectional_stream_hash() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        supports_atomic_replace: true,
        ..Default::default()
    });
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, "smbp")
        .expect("smb secret key");
    store
        .set_secret(&key, SecretString::from("pw"))
        .await
        .unwrap();
    let ep = backend
        .build_endpoint(
            "left",
            SmbEndpointConfig {
                profile_name: "smbp".to_owned(),
                host: "mock.local".to_owned(),
                port: DEFAULT_SMB_PORT,
                share: "ci".to_owned(),
                domain: None,
                username: "syncuser".to_owned(),
                base_path: None,
                root_path: None,
                require_encryption: false,
                require_signing: true,
                secret_store: store,
            },
        )
        .expect("construct SmbEndpoint")
        .with_job_id("smb-od-stream");
    ep.probe_root().await.expect("SMB probe");
    let left: Arc<dyn StorageEndpoint> = Arc::new(ep);
    let left_cfg = EndpointConfig::Smb {
        profile: "smbp".to_owned(),
        root_path: None,
    };

    run_bidirectional_onedrive_pair_test("smb-od-stream", left, left_cfg, VerifyPolicy::StreamHash)
        .await;
}

/// Wrapper mimicking a remote backend (`supported_hashes = []`) whose `write_stream` always
/// returns a hardcoded `Blake3` `WriteReceipt.verified_hash`, regardless of the source's hash.
struct HardcodedBlake3ReceiptEndpoint {
    inner: Arc<MemoryEndpoint>,
}

#[async_trait]
impl StorageEndpoint for HardcodedBlake3ReceiptEndpoint {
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

    async fn stat(&self, path: &RelPath) -> Result<Option<sumsync_model::FileEntry>, StorageError> {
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
        let mut receipt = self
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
        if verify != VerifyPolicy::SizeOnly {
            let mut rd = self.inner.read_stream(path, 0).await?;
            let mut buf = Vec::new();
            rd.read_to_end(&mut buf)
                .await
                .map_err(|e| StorageError::Transient(e.to_string()))?;
            receipt.verified_hash = Some(compute_bytes_hash(&buf, HashAlgorithm::Blake3));
        }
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
    ) -> Result<sumsync_model::FileEntry, StorageError> {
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
    ) -> Result<sumsync_model::FileEntry, StorageError> {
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
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

/// Wrapper mimicking OneDrive's pre-fetched `QuickXor` hash on `scan`/`stat`.
struct PreHashedQuickXorEndpoint {
    inner: Arc<MemoryEndpoint>,
}

#[async_trait]
impl StorageEndpoint for PreHashedQuickXorEndpoint {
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
        let res = self.inner.scan(cursor).await?;
        match res {
            ScanResult::Full {
                mut snapshot,
                new_cursor,
            } => {
                for (path, entry) in &mut snapshot.entries {
                    if entry.kind == EntryKind::File {
                        entry.hash = Some(
                            self.inner
                                .compute_hash(path, HashAlgorithm::QuickXor)
                                .await?,
                        );
                    }
                }
                Ok(ScanResult::Full {
                    snapshot,
                    new_cursor,
                })
            }
            ScanResult::Delta(b) => Ok(ScanResult::Delta(b)),
        }
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<sumsync_model::FileEntry>, StorageError> {
        let Some(mut entry) = self.inner.stat(path).await? else {
            return Ok(None);
        };
        if entry.kind == EntryKind::File {
            entry.hash = Some(
                self.inner
                    .compute_hash(path, HashAlgorithm::QuickXor)
                    .await?,
            );
        }
        Ok(Some(entry))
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
        let mut receipt = self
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
        // Mirror real `OneDriveEndpoint::write_stream`, which always populates `entry.hash`
        // and `verified_hash` with Graph's server-computed `QuickXorHash`.
        let qx = self
            .inner
            .compute_hash(path, HashAlgorithm::QuickXor)
            .await?;
        receipt.entry.hash = Some(qx.clone());
        receipt.verified_hash = Some(qx);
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
    ) -> Result<sumsync_model::FileEntry, StorageError> {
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
    ) -> Result<sumsync_model::FileEntry, StorageError> {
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
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, max_shrink_iters: 16, ..ProptestConfig::default() })]

    #[test]
    fn prop_issue_174_asymmetric_hash_endpoints_converge_i1(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        verify_policy in prop_oneof![
            Just(VerifyPolicy::StreamHash),
            Just(VerifyPolicy::VerifyReadBack),
            Just(VerifyPolicy::SizeOnly),
        ],
        remote_on_left in any::<bool>(),
        payload in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");
        rt.block_on(async move {
            let mut remote_caps = EndpointCapabilities::s3_object_store();
            remote_caps.preferred_hash = None;
            remote_caps.supported_hashes = Vec::new();
            let mut qx_caps = EndpointCapabilities::onedrive_business();
            qx_caps.supports_delta_scan = false;

            let remote_mem = Arc::new(MemoryEndpoint::new("remote", remote_caps));
            let qx_mem = Arc::new(MemoryEndpoint::new("onedrive", qx_caps));
            let p = rel("asym/file.bin");
            // Seed on the QuickXor side when `TwoWay` or when QuickXor is on Left (Mirror/Update),
            // otherwise seed on the remote side so every case actually copies a file.
            let seed_on_qx = mode == SyncMode::TwoWay || !remote_on_left;
            if seed_on_qx {
                qx_mem
                    .seed_file(&p, payload.clone(), 1_700_000_000_000)
                    .expect("seed qx");
            } else {
                remote_mem
                    .seed_file(&p, payload.clone(), 1_700_000_000_000)
                    .expect("seed remote");
            }

            let remote_ep: Arc<dyn StorageEndpoint> =
                Arc::new(HardcodedBlake3ReceiptEndpoint { inner: remote_mem });
            let qx_ep: Arc<dyn StorageEndpoint> =
                Arc::new(PreHashedQuickXorEndpoint { inner: qx_mem });

            let (left, right, left_cfg, right_cfg) = if remote_on_left {
                (
                    remote_ep,
                    qx_ep,
                    EndpointConfig::S3 {
                        profile: "p".to_owned(),
                        root_path: None,
                    },
                    EndpointConfig::onedrive("od", None),
                )
            } else {
                (
                    qx_ep,
                    remote_ep,
                    EndpointConfig::onedrive("od", None),
                    EndpointConfig::S3 {
                        profile: "p".to_owned(),
                        root_path: None,
                    },
                )
            };

            let state_dir = TempDir::new("prop-i174");
            let db_path = state_dir.join("state.db");
            let mut store = StateStore::open(&db_path).expect("open StateStore");
            let job = make_job(
                &mut store,
                &left_cfg,
                &right_cfg,
                mode,
                verify_policy,
                VersioningPolicy::PermanentDelete,
            );
            let shared_store = Arc::new(Mutex::new(store));

            let out = sync_job_with_endpoints(
                shared_store,
                &job,
                Arc::clone(&left),
                Arc::clone(&right),
                SyncOptions {
                    non_interactive: true,
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("sync succeeds");
            assert_eq!(out.run.status, RunStatus::Completed);
            assert!(out.plan.issues.is_empty(), "issues: {:?}", out.plan.issues);

            assert_replan_clean_i1(
                &db_path,
                &job,
                left.as_ref(),
                right.as_ref(),
                &[("asym/file.bin", &payload)],
                Some(HashAlgorithm::QuickXor),
            )
            .await;
        });
    }
}
