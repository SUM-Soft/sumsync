//! End-to-end [`SftpEndpoint`] integration tests against the in-process filesystem-backed SFTP
//! server ([`sumsync_remote::mock::TestSftpServer`]) over the real `russh` + `russh-sftp` v3
//! protocol (`docs/specs/remote.md` §8.4.1, §8.5).
//!
//! Covers strict `known_hosts` verification, dynamic `posix-rename@openssh.com` atomicity probing,
//! `probe_root` case probing, streaming writes on BOTH the atomic and forced non-atomic paths,
//! scanning, conditional mutations, and temp hygiene.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use secrecy::SecretString;
use sumsync_model::{
    CaseFoldingMode, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, ScanIssue,
    SymlinkPolicy, VerifyPolicy,
};
use sumsync_remote::KnownHostsPolicy;
use sumsync_remote::mock::TestSftpServer;
use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, SecretStore,
    StorageEndpoint, StorageError, WriteReceipt, job_prefix,
};
use tokio::io::AsyncReadExt;

/// Deterministic job id used across these tests (`<job8>` = `testjob1`).
const JOB_ID: &str = "testjob1234";
/// Remote profile name; its password secret key is `sumsync:remote:sftp:password:v1:testprof`.
const PROFILE: &str = "testprof";
const PASSWORD: &str = "test-passw0rd";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn stream_of(bytes: Vec<u8>) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

/// Global monotonic sequence guaranteeing unique temp-dir paths even when parallel tests call
/// `TempDir::new` within the same clock tick (same pid + nanos would otherwise collide and let
/// one test's `Drop` delete another test's live files).
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_sftp_it_{tag}_{}_{nanos}_{seq}",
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

/// A running test server + its `known_hosts` + secret store + a ready [`SftpEndpoint`].
struct TestEnv {
    root: TempDir,
    kh_dir: TempDir,
    server: TestSftpServer,
    store: Arc<MemorySecretStore>,
    known_hosts_path: PathBuf,
}

impl TestEnv {
    async fn new(advertise_posix_rename: bool) -> Self {
        let root = TempDir::new("root");
        let server = TestSftpServer::start(root.path().to_path_buf(), advertise_posix_rename)
            .await
            .expect("start test SFTP server");

        let kh_dir = TempDir::new("kh");
        let known_hosts_path = kh_dir.join("known_hosts");
        // Strict verification: pin the server host key for `[127.0.0.1]:<port>` up front.
        // A `known_hosts` entry is a SINGLE line: `<hosts> <keytype> <base64> [comment]`.
        fs::write(
            &known_hosts_path,
            format!(
                "[127.0.0.1]:{} {}\n",
                server.port(),
                server.host_key_public_openssh().trim()
            ),
        )
        .expect("write known_hosts");

        let store = Arc::new(MemorySecretStore::new());
        store
            .set_secret(
                &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
                SecretString::from(PASSWORD),
            )
            .await
            .expect("store password");

        Self {
            root,
            kh_dir,
            server,
            store,
            known_hosts_path,
        }
    }

    fn endpoint(&self) -> SftpEndpoint {
        self.endpoint_with(|ep| ep)
    }

    fn endpoint_with(&self, f: impl FnOnce(SftpEndpoint) -> SftpEndpoint) -> SftpEndpoint {
        let config = SftpEndpointConfig {
            profile_name: PROFILE.to_owned(),
            host: "127.0.0.1".to_owned(),
            port: self.server.port(),
            username: "testuser".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: KnownHostsPolicy::Strict,
            known_hosts_path: self.known_hosts_path.clone(),
            secret_store: self.store.clone(),
        };
        // Baseline job id + symlink policy are applied BEFORE the caller's `f`, so a
        // test-specific override inside `f` (e.g. `with_symlink_policy(SymlinkPolicy::Follow)`)
        // is never silently overwritten back to the default (issue #108 CI fix).
        let endpoint = SftpEndpoint::new("test", config)
            .expect("build SftpEndpoint")
            .with_job_id(JOB_ID)
            .with_symlink_policy(SymlinkPolicy::Skip);
        f(endpoint)
    }

    /// Writes a file directly into the served root (bypassing SFTP) for test setup/assertions.
    fn seed_local(&self, rel_path: &str, bytes: &[u8]) {
        let full = self.root.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&full, bytes).expect("seed local file");
    }

    fn read_local(&self, rel_path: &str) -> Option<Vec<u8>> {
        fs::read(self.root.join(rel_path)).ok()
    }

    /// Builds an endpoint with an explicit auth method + secret store (`key_file` / agent /
    /// password auth tests).
    fn endpoint_auth(
        &self,
        auth_method: SftpAuthMethod,
        private_key_path: Option<PathBuf>,
        store: Arc<dyn SecretStore>,
    ) -> SftpEndpoint {
        let config = SftpEndpointConfig {
            profile_name: PROFILE.to_owned(),
            host: "127.0.0.1".to_owned(),
            port: self.server.port(),
            username: "testuser".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method,
            private_key_path,
            known_hosts_policy: KnownHostsPolicy::Strict,
            known_hosts_path: self.known_hosts_path.clone(),
            secret_store: store,
        };
        SftpEndpoint::new("test", config)
            .expect("build SftpEndpoint")
            .with_job_id(JOB_ID)
    }
}

fn write_receipt_bytes(receipt: &WriteReceipt) -> u64 {
    receipt.bytes_written
}

// ============================================================================
// Throwaway CLIENT key fixtures (generated ONLY for these tests — not real credentials)
// ============================================================================

/// Throwaway UNENCRYPTED ed25519 client private key (OpenSSH PEM, cipher `none`). Plain
/// `key_file` auth must authenticate over real SSH with ZERO `SecretStore` access.
const PLAIN_CLIENT_KEY_OPENSSH_PEM: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBPursygVFeGP2fmeZ9iwRKuq87tQPeidGRNtSI8TGkcAAAAKAOJ1NmDidT
ZgAAAAtzc2gtZWQyNTUxOQAAACBPursygVFeGP2fmeZ9iwRKuq87tQPeidGRNtSI8TGkcA
AAAEBMLm+aDMxRk1fTfDqAGR3S+eRKmEmNeisYKV3zxnR1ik+6uzKBUV4Y/Z+Z5n2LBEq6
rzu1A96J0ZE21IjxMaRwAAAAGnN1bXN5bmMtdGVzdC1wbGFpbkBleGFtcGxlAQID
-----END OPENSSH PRIVATE KEY-----
";

/// Throwaway ENCRYPTED ed25519 client private key (OpenSSH PEM, aes256-ctr + bcrypt-pbkdf).
/// Its passphrase is stored under `sumsync:remote:sftp:key_passphrase:v1:<profile>`.
const ENCRYPTED_CLIENT_KEY_OPENSSH_PEM: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBstAN3Ju
JgvymvKWP49TQKAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIEpFgnaAOMEt4vPO
qPLCLIEeFmOwtQpTsAT4JvtOjzmgAAAAoJoFaDLsSh62d4Jkjofz7nYCcBdsqGRrw4BPrM
RoF3H1jR5VIODzKb6dSj6CWljkNAYlshuarA4fbgPIRvQnNJCsFd4jXGuCYASB4RUkpp0D
QSGOq1s8DSLWQYMh8a/stNaI9TGWAgPXQ+2OaGgpR6UfR4loYoavuo10ouUWesvPh899rF
XVQyOiYbs/NSNFMkDTxkbKaf4JUzAF0cbMtMY=
-----END OPENSSH PRIVATE KEY-----
";

/// Passphrase of [`ENCRYPTED_CLIENT_KEY_OPENSSH_PEM`] (throwaway test credential).
const CLIENT_KEY_PASSPHRASE: &str = "sumsync-test-passphrase";

/// A [`SecretStore`] wrapper counting every access, proving secretless auth paths (plain
/// unencrypted `key_file` auth) NEVER touch the store (issue #108 headless-safe `key_file`).
#[derive(Clone)]
struct CountingSecretStore {
    inner: Arc<MemorySecretStore>,
    gets: Arc<AtomicUsize>,
}

impl CountingSecretStore {
    fn new(inner: Arc<MemorySecretStore>) -> Self {
        Self {
            inner,
            gets: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn get_count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SecretStore for CountingSecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.inner.get_secret(key).await
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        self.inner.set_secret(key, value).await
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        self.inner.delete_secret(key).await
    }
}

/// Cross-platform best-effort file-symlink creation for test seeding. Returns `false` when the
/// OS refuses (Windows without developer mode / admin privileges), so symlink tests skip
/// cleanly instead of failing spuriously.
#[cfg(unix)]
fn try_create_symlink(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn try_create_symlink(target: &Path, link: &Path) -> bool {
    // Directory targets MUST use `symlink_dir`: a Windows FILE symlink pointing at a
    // directory makes `fs::read_dir` (opendir) fail with `ERROR_DIRECTORY`, which the mock
    // server surfaces as `StatusCode::Failure` and aborts a `Follow` scan — breaking
    // `follow_symlink_directory_cycle_terminates_cleanly` whenever symlink privileges are
    // enabled (issue #108). All callers pass absolute, existing targets.
    let result = if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    };
    result.is_ok()
}

#[cfg(not(any(unix, windows)))]
fn try_create_symlink(_target: &Path, _link: &Path) -> bool {
    false
}

/// Asserts NO `.sumsync.tmp.<job8>.*` temp remnants are left in the served directory `rel_dir`
/// (`""` = the served root) after a failed write (temp hygiene, issue #108).
fn assert_no_temp_leftovers(env: &TestEnv, rel_dir: &str) {
    let dir = if rel_dir.is_empty() {
        env.root.path().to_path_buf()
    } else {
        env.root.join(rel_dir)
    };
    let prefix = format!(".sumsync.tmp.{}", job_prefix(JOB_ID));
    let leftovers: Vec<String> = fs::read_dir(&dir)
        .expect("served directory readable")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(&prefix))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp leftovers in '{rel_dir}': {leftovers:?}"
    );
}

// ============================================================================
// probe_root: atomicity probing + fingerprint
// ============================================================================

#[tokio::test]
async fn probe_root_detects_posix_rename_atomicity() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    // Before probing: conservative non-atomic default (§8.3.2).
    assert!(!endpoint.capabilities().supports_atomic_rename);

    let info = endpoint.probe_root().await.expect("probe_root succeeds");
    assert!(
        !info.fingerprint.is_empty(),
        "fingerprint must be populated"
    );
    assert!(info.root_id.is_none());

    // posix-rename@openssh.com advertised => supports_atomic_rename = true.
    assert!(
        endpoint.capabilities().supports_atomic_rename,
        "atomic rename must be probed true when posix-rename is advertised"
    );
    // §8.4.1 capability profile.
    let caps = endpoint.capabilities();
    assert!(caps.preserves_mtime);
    assert_eq!(caps.mtime_granularity_ms, 1_000);
    assert!(caps.supports_server_side_move);
    assert!(caps.supports_dir_move);
    assert!(caps.supports_symlinks);
    assert!(!caps.supports_delta_scan);
    assert!(caps.preferred_hash.is_none());
    assert!(
        caps.supported_hashes.is_empty(),
        "SFTP advertises no server-side hashes, got {:?}",
        caps.supported_hashes
    );

    env.server.shutdown();
}

#[tokio::test]
async fn probe_root_without_posix_rename_stays_non_atomic() {
    let env = TestEnv::new(false).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root succeeds");
    assert!(
        !endpoint.capabilities().supports_atomic_rename,
        "a server that does not advertise posix-rename MUST stay non-atomic"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn forced_non_atomic_overrides_probed_atomicity() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(SftpEndpoint::with_forced_non_atomic);
    endpoint.probe_root().await.expect("probe_root succeeds");
    assert!(
        !endpoint.capabilities().supports_atomic_rename,
        "with_forced_non_atomic must keep supports_atomic_rename = false even when advertised"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn probe_root_unreachable_host_is_root_unavailable() {
    // Bind a server, then point an endpoint at a closed port.
    let env = TestEnv::new(true).await;
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: "127.0.0.1".to_owned(),
        // Port 1 is (essentially) never an SFTP server => connection refused / unreachable.
        port: 1,
        username: "testuser".to_owned(),
        base_path: Some("/".to_owned()),
        root_path: None,
        auth_method: SftpAuthMethod::Password,
        private_key_path: None,
        known_hosts_policy: KnownHostsPolicy::Strict,
        known_hosts_path: env.known_hosts_path.clone(),
        secret_store: env.store.clone(),
    };
    let endpoint = SftpEndpoint::new("test", config)
        .expect("build endpoint")
        .with_job_id(JOB_ID);
    let err = endpoint.probe_root().await.unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::RootUnavailable(_) | StorageError::Transient(_)
        ),
        "unreachable host must map to RootUnavailable/Transient, got {err:?}"
    );
    env.server.shutdown();
}

// ============================================================================
// streaming writes (atomic + non-atomic) and read-back
// ============================================================================

async fn write_and_verify(env: &TestEnv, endpoint: &SftpEndpoint, rel_path: &str, bytes: &[u8]) {
    // The runner calls `create_dir_all` before writing into a not-yet-existing directory; mirror
    // that here (write_stream requires the parent directory to exist, like `LocalEndpoint`).
    if let Some(parent) = rel(rel_path).parent() {
        endpoint
            .create_dir_all(&parent)
            .await
            .expect("create parent directory");
    }
    // Mirror the runner: `before_commit` supplies the source hash so `StreamHash` verification
    // exercises the temp read-back comparison (SFTP has `preferred_hash == None`).
    let source_hash =
        sumsync_storage::compute_bytes_hash(bytes, sumsync_model::HashAlgorithm::Blake3);
    let receipt = endpoint
        .write_stream(
            "op-write-1",
            &rel(rel_path),
            bytes.len() as u64,
            1_700_000_000_000,
            stream_of(bytes.to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(source_hash),
        )
        .await
        .expect("write_stream succeeds");

    assert_eq!(write_receipt_bytes(&receipt), bytes.len() as u64);
    assert_eq!(receipt.entry.kind, EntryKind::File);
    assert_eq!(receipt.entry.size, bytes.len() as u64);
    assert!(receipt.verified_hash.is_some(), "StreamHash must verify");
    // The bytes landed on the server's filesystem.
    assert_eq!(env.read_local(rel_path).as_deref(), Some(bytes));
}

#[tokio::test]
async fn write_stream_atomic_server_roundtrip() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    assert!(endpoint.capabilities().supports_atomic_rename);

    write_and_verify(&env, &endpoint, "docs/hello.txt", b"hello atomic sftp").await;

    // mtime preserved at 1s granularity.
    let entry = endpoint
        .stat(&rel("docs/hello.txt"))
        .await
        .unwrap()
        .expect("stat");
    assert_eq!(entry.mtime_ms, 1_700_000_000_000 / 1000 * 1000);

    env.server.shutdown();
}

#[tokio::test]
async fn write_stream_non_atomic_server_roundtrip() {
    let env = TestEnv::new(false).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    assert!(!endpoint.capabilities().supports_atomic_rename);

    write_and_verify(&env, &endpoint, "notes.txt", b"non-atomic payload").await;

    env.server.shutdown();
}

#[tokio::test]
async fn write_stream_verify_read_back_detects_corruption() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // `before_commit` returns a source hash that does NOT match the streamed bytes => mismatch.
    let wrong_hash =
        sumsync_storage::compute_bytes_hash(b"different", sumsync_model::HashAlgorithm::Blake3);
    let err = endpoint
        .write_stream(
            "op-vrb",
            &rel("corrupt.txt"),
            5,
            1_700_000_000_000,
            stream_of(b"hello".to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(wrong_hash),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::VerificationMismatch { .. }),
        "VerifyReadBack must surface a mismatch, got {err:?}"
    );
    // The temp file is cleaned up and the target is untouched.
    assert!(env.read_local("corrupt.txt").is_none());
    assert_no_temp_leftovers(&env, "");

    env.server.shutdown();
}

// ============================================================================
// read_stream
// ============================================================================

#[tokio::test]
async fn read_stream_roundtrip() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    let payload: Vec<u8> = (0u8..=255).cycle().take(200_000).collect();
    env.seed_local("big.bin", &payload);

    let mut stream = endpoint
        .read_stream(&rel("big.bin"), 0)
        .await
        .expect("read_stream opens");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read to end");
    assert_eq!(buf, payload);

    env.server.shutdown();
}

// ============================================================================
// scan: regular files, system-folder + temp skipping
// ============================================================================

#[tokio::test]
async fn scan_lists_files_and_skips_system_artifacts() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("alpha.txt", b"a");
    env.seed_local("sub/beta.txt", b"b");
    // System artifacts that MUST be omitted from the snapshot.
    env.seed_local(".sumsync-versions/old.txt", b"versioned");
    env.seed_local(
        &format!(".sumsync.tmp.{}.stale", job_prefix(JOB_ID)),
        b"tmp",
    );

    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };

    let names: Vec<&str> = snapshot.entries.keys().map(RelPath::as_str).collect();
    assert!(names.contains(&"alpha.txt"), "got {names:?}");
    assert!(names.contains(&"sub/beta.txt"), "got {names:?}");
    assert!(
        !names.iter().any(|n| n.contains(".sumsync-versions")),
        "version folder must be skipped: {names:?}"
    );
    assert!(
        !names.iter().any(|n| n.starts_with(".sumsync.tmp.")),
        "reserved temp prefixes must be skipped: {names:?}"
    );

    env.server.shutdown();
}

// ============================================================================
// conditional mutations: move + delete
// ============================================================================

#[tokio::test]
async fn move_and_delete_entry_if_unchanged() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("source.txt", b"payload");
    let source = endpoint
        .stat(&rel("source.txt"))
        .await
        .unwrap()
        .expect("source exists");

    // Move source.txt -> target.txt (target absent => no-clobber).
    let moved = endpoint
        .move_entry_if_unchanged(
            &rel("source.txt"),
            &rel("target.txt"),
            &ExpectedEntryState::from_entry(&source),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move succeeds");
    assert_eq!(moved.path, rel("target.txt"));
    assert_eq!(env.read_local("source.txt"), None);
    assert_eq!(
        env.read_local("target.txt").as_deref(),
        Some(&b"payload"[..])
    );

    // Delete target.txt with a matching expectation.
    let target_entry = endpoint
        .stat(&rel("target.txt"))
        .await
        .unwrap()
        .expect("target exists");
    endpoint
        .delete_entry_if_unchanged(
            &rel("target.txt"),
            &ExpectedEntryState::from_entry(&target_entry),
        )
        .await
        .expect("delete succeeds");
    assert_eq!(env.read_local("target.txt"), None);

    // Deleting an already-absent entry with `exists == false` is idempotent.
    endpoint
        .delete_entry_if_unchanged(&rel("target.txt"), &ExpectedEntryState::absent())
        .await
        .expect("idempotent delete");

    env.server.shutdown();
}

#[tokio::test]
async fn move_refuses_to_clobber_occupied_target_when_expected_absent() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("src.txt", b"new");
    env.seed_local("dst.txt", b"existing");
    let src = endpoint.stat(&rel("src.txt")).await.unwrap().expect("src");

    let err = endpoint
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel("dst.txt"),
            &ExpectedEntryState::from_entry(&src),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "no-clobber move onto an occupied target must fail, got {err:?}"
    );
    // Both files untouched.
    assert_eq!(env.read_local("src.txt").as_deref(), Some(&b"new"[..]));
    assert_eq!(env.read_local("dst.txt").as_deref(), Some(&b"existing"[..]));

    env.server.shutdown();
}

// ============================================================================
// temp hygiene
// ============================================================================

#[tokio::test]
async fn cleanup_temp_files_removes_only_job_scoped_tmp_files() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    let job8 = job_prefix(JOB_ID);
    env.seed_local(&format!(".sumsync.tmp.{job8}.op-1"), b"x");
    env.seed_local(&format!(".sumsync.tmp.{job8}.op-2"), b"y");
    // Other jobs' temps + swap/case artifacts MUST NOT be touched.
    env.seed_local(".sumsync.tmp.otherjob.op-3", b"z");
    env.seed_local(&format!(".sumsync.swap.{job8}.op-1"), b"s");
    env.seed_local(&format!(".sumsync.case.{job8}.op-1"), b"c");

    let removed = endpoint
        .cleanup_temp_files(None)
        .await
        .expect("cleanup succeeds");
    assert_eq!(removed, 2, "only the two job-scoped tmp files are removed");

    assert_eq!(env.read_local(&format!(".sumsync.tmp.{job8}.op-1")), None);
    assert_eq!(env.read_local(&format!(".sumsync.tmp.{job8}.op-2")), None);
    assert_eq!(
        env.read_local(".sumsync.tmp.otherjob.op-3").as_deref(),
        Some(&b"z"[..]),
        "other jobs' temps must survive"
    );
    assert!(
        env.read_local(&format!(".sumsync.swap.{job8}.op-1"))
            .is_some()
    );
    assert!(
        env.read_local(&format!(".sumsync.case.{job8}.op-1"))
            .is_some()
    );

    env.server.shutdown();
}

// ============================================================================
// known_hosts: TOFU + MITM over the wire
// ============================================================================

#[tokio::test]
async fn accept_new_pins_server_host_key_on_first_connection() {
    let env = TestEnv::new(true).await;
    // Point the endpoint at an EMPTY known_hosts under the accept_new policy.
    let empty_kh = env.kh_dir.join("empty_known_hosts");
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: "127.0.0.1".to_owned(),
        port: env.server.port(),
        username: "testuser".to_owned(),
        base_path: Some("/".to_owned()),
        root_path: None,
        auth_method: SftpAuthMethod::Password,
        private_key_path: None,
        known_hosts_policy: KnownHostsPolicy::AcceptNew,
        known_hosts_path: empty_kh.clone(),
        secret_store: env.store.clone(),
    };
    let endpoint = SftpEndpoint::new("test", config)
        .expect("build")
        .with_job_id(JOB_ID);

    endpoint.probe_root().await.expect("TOFU probe_root");
    let pinned = fs::read_to_string(&empty_kh).expect("known_hosts pinned");
    assert!(
        pinned.contains("ssh-ed25519"),
        "pinned key missing: {pinned}"
    );
    assert!(pinned.contains(&format!("[127.0.0.1]:{}", env.server.port())));

    env.server.shutdown();
}

#[tokio::test]
async fn strict_rejects_unknown_host_key_with_fingerprint() {
    let env = TestEnv::new(true).await;
    // Strict policy against an EMPTY known_hosts => fail closed with the fingerprint.
    let empty_kh = env.kh_dir.join("strict_empty");
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: "127.0.0.1".to_owned(),
        port: env.server.port(),
        username: "testuser".to_owned(),
        base_path: Some("/".to_owned()),
        root_path: None,
        auth_method: SftpAuthMethod::Password,
        private_key_path: None,
        known_hosts_policy: KnownHostsPolicy::Strict,
        known_hosts_path: empty_kh,
        secret_store: env.store.clone(),
    };
    let endpoint = SftpEndpoint::new("test", config)
        .expect("build")
        .with_job_id(JOB_ID);
    let err = endpoint.probe_root().await.unwrap_err();
    match err {
        StorageError::PermissionDenied(msg) => {
            assert!(msg.contains("SHA256:"), "must carry the fingerprint: {msg}");
            assert!(
                msg.contains("--accept-new-host-key") || msg.contains("accept_new"),
                "must guide the user: {msg}"
            );
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
    env.server.shutdown();
}

// ============================================================================
// case-folding sanity (platform-dependent narrowing)
// ============================================================================

#[tokio::test]
async fn case_folding_is_narrowed_or_conservative_after_probe() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    let mode = endpoint.capabilities().case_folding;
    assert!(
        matches!(mode, CaseFoldingMode::None | CaseFoldingMode::UnicodeFull),
        "case folding must be a probed/conservative mode, got {mode:?}"
    );
    env.server.shutdown();
}

// ============================================================================
// case-insensitive server mode (I6 dynamic probe determinism on every host OS)
// ============================================================================

#[tokio::test]
async fn case_insensitive_mock_probes_unicode_full_on_every_host() {
    let env = TestEnv::new(true).await;
    // Force case-insensitive aliasing regardless of the host filesystem (Linux case-sensitive
    // ext4 included), so the I6 probe outcome is deterministic cross-platform.
    env.server.set_case_insensitive(true);
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    let caps = endpoint.capabilities();
    assert_eq!(
        caps.case_folding,
        CaseFoldingMode::UnicodeFull,
        "a case-insensitive root must probe UnicodeFull (aliasing detected), got {:?}",
        caps.case_folding
    );
    assert!(
        !caps.supports_case_only_rename,
        "case-insensitive roots must not support case-only renames"
    );
    env.server.shutdown();
}

// Linux-only: this asserts the DEFAULT probe narrows to `CaseFoldingMode::None`, which
// requires a case-SENSITIVE host filesystem. `#[cfg(unix)]` would include macOS, whose
// default APFS is case-INsensitive and would panic the assertion (guaranteed
// `Test (macos-latest)` CI failure, issue #108). ext4 on Linux is case-sensitive.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn case_sensitive_mock_narrows_to_none() {
    let env = TestEnv::new(true).await;
    // Default (flag off): the Linux host filesystem is case-sensitive, so the two-file probe
    // must narrow the conservative UnicodeFull start to CaseFoldingMode::None.
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    assert_eq!(
        endpoint.capabilities().case_folding,
        CaseFoldingMode::None,
        "a case-sensitive root must narrow to None after probing"
    );
    assert!(endpoint.capabilities().supports_case_only_rename);
    env.server.shutdown();
}

// ============================================================================
// key_file authentication over real SSH (plain + encrypted)
// ============================================================================

#[tokio::test]
async fn key_file_plain_auth_needs_zero_secret_store_access() {
    let env = TestEnv::new(true).await;
    let key_path = env.kh_dir.join("plain_client_key");
    fs::write(&key_path, PLAIN_CLIENT_KEY_OPENSSH_PEM).expect("write plain key");

    let counting = CountingSecretStore::new(Arc::new(MemorySecretStore::new()));
    let endpoint = env.endpoint_auth(
        SftpAuthMethod::KeyFile,
        Some(key_path),
        Arc::new(counting.clone()) as Arc<dyn SecretStore>,
    );
    endpoint.probe_root().await.expect("plain key_file auth");
    assert_eq!(
        counting.get_count(),
        0,
        "unencrypted key_file auth must NEVER query the SecretStore (headless-safe)"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn key_file_encrypted_with_stored_passphrase_authenticates() {
    let env = TestEnv::new(true).await;
    let key_path = env.kh_dir.join("enc_client_key");
    fs::write(&key_path, ENCRYPTED_CLIENT_KEY_OPENSSH_PEM).expect("write encrypted key");

    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret(
            &format!("sumsync:remote:sftp:key_passphrase:v1:{PROFILE}"),
            SecretString::from(CLIENT_KEY_PASSPHRASE),
        )
        .await
        .expect("store passphrase");

    let endpoint = env.endpoint_auth(SftpAuthMethod::KeyFile, Some(key_path), store);
    endpoint
        .probe_root()
        .await
        .expect("encrypted key_file auth with the stored passphrase");
    env.server.shutdown();
}

#[tokio::test]
async fn key_file_encrypted_missing_passphrase_fails_closed() {
    let env = TestEnv::new(true).await;
    let key_path = env.kh_dir.join("enc_client_key_missing");
    fs::write(&key_path, ENCRYPTED_CLIENT_KEY_OPENSSH_PEM).expect("write encrypted key");

    // Empty store: no passphrase stored => fail closed with PermissionDenied.
    let endpoint = env.endpoint_auth(
        SftpAuthMethod::KeyFile,
        Some(key_path),
        Arc::new(MemorySecretStore::new()),
    );
    let err = endpoint.probe_root().await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "a missing encrypted-key passphrase must fail closed with PermissionDenied, got {err:?}"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn key_file_encrypted_wrong_passphrase_fails_closed() {
    let env = TestEnv::new(true).await;
    let key_path = env.kh_dir.join("enc_client_key_wrong");
    fs::write(&key_path, ENCRYPTED_CLIENT_KEY_OPENSSH_PEM).expect("write encrypted key");

    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret(
            &format!("sumsync:remote:sftp:key_passphrase:v1:{PROFILE}"),
            SecretString::from("definitely-not-the-passphrase"),
        )
        .await
        .expect("store wrong passphrase");

    let endpoint = env.endpoint_auth(SftpAuthMethod::KeyFile, Some(key_path), store);
    let err = endpoint.probe_root().await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "a wrong encrypted-key passphrase must fail closed with PermissionDenied, got {err:?}"
    );
    env.server.shutdown();
}

// ============================================================================
// write_stream verification policies + compute_temp_hash (I4 / I12 / §8.3.4)
// ============================================================================

#[tokio::test]
async fn stream_hash_populates_blake3_without_rereading_the_temp() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    let payload: Vec<u8> = (0u8..=255).cycle().take(150_000).collect();
    let reads_before = env.server.read_count();
    let source_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let expected_hash_value = source_hash.value.clone();

    let receipt = endpoint
        .write_stream(
            "op-streamhash",
            &rel("sh.txt"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.clone()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(source_hash),
        )
        .await
        .expect("StreamHash write succeeds");

    // §8.3.4: StreamHash populates `verified_hash` with the STREAMED Blake3 of the bytes...
    let verified = receipt.verified_hash.expect("StreamHash must verify");
    assert_eq!(verified.alg, HashAlgorithm::Blake3);
    assert_eq!(verified.value, expected_hash_value);
    // ...and NEVER re-downloads the staged temp over SFTP (SFTP `preferred_hash == None`).
    assert_eq!(
        env.server.read_count(),
        reads_before,
        "StreamHash must not re-read the staged temp over SFTP"
    );
    assert_eq!(
        env.read_local("sh.txt").as_deref(),
        Some(payload.as_slice())
    );
    env.server.shutdown();
}

#[tokio::test]
async fn verify_read_back_success_commits_and_leaves_no_temp() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    let payload = b"readback payload";
    let source_hash = sumsync_storage::compute_bytes_hash(payload, HashAlgorithm::Blake3);
    let receipt = endpoint
        .write_stream(
            "op-vrb-ok",
            &rel("vrb.txt"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(source_hash),
        )
        .await
        .expect("VerifyReadBack success must commit");

    assert!(receipt.verified_hash.is_some());
    assert_eq!(env.read_local("vrb.txt").as_deref(), Some(&payload[..]));
    assert_no_temp_leftovers(&env, "");
    env.server.shutdown();
}

#[tokio::test]
async fn mid_stream_write_failure_leaves_target_intact_and_no_temp() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Existing target must survive a mid-stream upload failure untouched (**I4**).
    env.seed_local("keep.txt", b"original-bytes");
    let existing = endpoint
        .stat(&rel("keep.txt"))
        .await
        .unwrap()
        .expect("existing target");

    // A 300 KiB payload streams in five 64 KiB chunks; failing the 2nd write => mid-stream
    // drop with the target still holding the original bytes.
    let payload: Vec<u8> = (0u8..=255).cycle().take(300_000).collect();
    let source_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    env.server.faults().arm_fail_write_on_nth(2);
    let err = endpoint
        .write_stream(
            "op-midstream-drop",
            &rel("keep.txt"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload),
            Some(&ExpectedEntryState::from_entry(&existing)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(source_hash),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "the injected write fault must surface as a Transient failure, got {err:?}"
    );
    assert_eq!(
        env.read_local("keep.txt").as_deref(),
        Some(&b"original-bytes"[..]),
        "a mid-stream drop must leave the existing target byte-for-byte intact"
    );
    assert_no_temp_leftovers(&env, "");
    env.server.shutdown();
}

#[tokio::test]
async fn pre_commit_hook_rejection_leaves_target_intact_and_no_temp() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("guarded.txt", b"original");
    let existing = endpoint
        .stat(&rel("guarded.txt"))
        .await
        .unwrap()
        .expect("existing target");

    // **I12**: `before_commit` rejects (source changed mid-read / concurrent modification) =>
    // the target commit aborts, the target is untouched, and the staged temp is deleted.
    let payload = b"new-bytes";
    let err = endpoint
        .write_stream(
            "op-hook-reject",
            &rel("guarded.txt"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.to_vec()),
            Some(&ExpectedEntryState::from_entry(&existing)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("guarded.txt"),
                    reason: "source changed mid-read".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "PreCommitHook rejection must surface, got {err:?}"
    );
    assert_eq!(
        env.read_local("guarded.txt").as_deref(),
        Some(&b"original"[..])
    );
    assert_no_temp_leftovers(&env, "");
    env.server.shutdown();
}

#[tokio::test]
async fn compute_temp_hash_hashes_the_staged_temp_in_the_target_parent() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Stage a temp file in the target's PARENT directory (where `write_stream` stages, §8.3.4).
    let job8 = job_prefix(JOB_ID);
    env.seed_local(&format!("docs/.sumsync.tmp.{job8}.op-x"), b"staged-bytes");
    let hash = endpoint
        .compute_temp_hash("op-x", &rel("docs/target.txt"), HashAlgorithm::Blake3)
        .await
        .expect("temp hash of the staged file");
    assert_eq!(
        hash,
        sumsync_storage::compute_bytes_hash(b"staged-bytes", HashAlgorithm::Blake3)
    );

    // A missing staged temp fails closed (never hash a missing entry).
    let err = endpoint
        .compute_temp_hash("op-missing", &rel("docs/target.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Permanent(_)),
        "a missing temp must fail closed, got {err:?}"
    );
    env.server.shutdown();
}

// ============================================================================
// Non-NFC (I11): nested NormalizationCollision + single NFD round-trip
// ============================================================================

/// NFD form: `e` + U+0301 combining acute acute.
const NFD_NOTE: &str = "Cafe\u{301}note.txt";
/// NFC form of the same name (precomposed U+00E9).
const NFC_NOTE: &str = "Caf\u{e9}note.txt";

#[tokio::test]
async fn nested_normalization_collision_reports_prefixed_path_and_omits_both() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Seed one real NFD sibling under `sub/` and inject the NFC variant through the listing
    // overlay so the collision pair is deterministic on EVERY host OS (APFS normalizes,
    // NTFS preserves). Both names NFC-normalize to the same `RelPath`.
    assert_ne!(NFD_NOTE, NFC_NOTE);
    assert_eq!(
        RelPath::new(NFD_NOTE).unwrap().as_str(),
        RelPath::new(NFC_NOTE).unwrap().as_str()
    );
    env.seed_local(&format!("sub/{NFD_NOTE}"), b"nfd-bytes");
    env.server
        .inject_raw_sibling_names("sub", vec![NFC_NOTE.to_owned()]);

    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };

    // The collision is reported with the nested `sub/<name>` prefix (prefixed by `rel_dir`)...
    let collision = snapshot
        .issues
        .iter()
        .find(|i| matches!(i, ScanIssue::NormalizationCollision { .. }))
        .expect("NormalizationCollision issue");
    match collision {
        ScanIssue::NormalizationCollision {
            normalized_path,
            raw_names,
        } => {
            assert_eq!(
                normalized_path.as_str(),
                &format!("sub/{NFC_NOTE}"),
                "nested collisions must carry the `sub/<name>` prefix"
            );
            assert!(
                !raw_names.is_empty(),
                "the collision must list the raw names: {collision:?}"
            );
        }
        _ => unreachable!(),
    }
    // ...and BOTH colliding siblings are omitted from the snapshot (never guessing).
    let normalized_key = RelPath::new(format!("sub/{NFC_NOTE}")).unwrap();
    assert!(
        !snapshot.entries.contains_key(&normalized_key),
        "both colliding siblings must be omitted from the snapshot"
    );
    // The seeded NFD file survives untouched on the server's filesystem.
    assert_eq!(
        env.read_local(&format!("sub/{NFD_NOTE}")).as_deref(),
        Some(&b"nfd-bytes"[..])
    );
    env.server.shutdown();
}

#[tokio::test]
async fn single_nfd_file_roundtrips_scan_read_move_delete() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Seed a single NFD-named file; the sparse `raw_rel` override map must let every operation
    // resolve the real wire name (I11).
    env.seed_local(&format!("docs/{NFD_NOTE}"), b"nfd-payload");

    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    let nfc_key = RelPath::new(format!("docs/{NFD_NOTE}")).unwrap();
    let entry = snapshot
        .entries
        .get(&nfc_key)
        .expect("the NFD file is scanned under its NFC-normalized key");
    assert_eq!(entry.size, b"nfd-payload".len() as u64);

    // Read through the override.
    let mut stream = endpoint
        .read_stream(&nfc_key, 0)
        .await
        .expect("read_stream resolves the raw wire name");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read to end");
    assert_eq!(buf, b"nfd-payload");

    // Move through the override (target absent => no-clobber).
    let moved_to = RelPath::new("docs/moved-note.txt").unwrap();
    let moved = endpoint
        .move_entry_if_unchanged(
            &nfc_key,
            &moved_to,
            &ExpectedEntryState::from_entry(entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move resolves the raw wire name");
    assert_eq!(moved.path.as_str(), "docs/moved-note.txt");
    assert!(env.read_local(&format!("docs/{NFD_NOTE}")).is_none());
    assert_eq!(
        env.read_local("docs/moved-note.txt").as_deref(),
        Some(&b"nfd-payload"[..])
    );

    // Delete through the (now NFC) destination.
    endpoint
        .delete_entry_if_unchanged(&moved_to, &ExpectedEntryState::from_entry(&moved))
        .await
        .expect("delete succeeds");
    assert!(env.read_local("docs/moved-note.txt").is_none());
    env.server.shutdown();
}

/// NFD form of a directory name: `e` + U+0301 combining acute.
const NFD_DIR_NFD: &str = "Cafe\u{301}notes";
/// NFC form of the same directory name (precomposed U+00E9).
const NFD_DIR_NFC: &str = "Caf\u{e9}notes";

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn create_write_move_symlink_inside_existing_nfd_directory_resolve_mapped_parent() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Seed an EXISTING NFD-named directory with a file inside. On NFC-sensitive wire
    // filesystems (Linux ext4, Windows NTFS) the NFD bytes survive verbatim, so `scan()`
    // records the sparse raw override for the directory; a normalizing host filesystem
    // simply lands the seed under NFC and every operation below still passes.
    assert_ne!(NFD_DIR_NFD, NFD_DIR_NFC);
    env.seed_local(&format!("{NFD_DIR_NFD}/existing.txt"), b"nfd-dir-content");

    // Scan records the NFD directory (and its child) under the NFC-normalized keys.
    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    let nfc_dir = rel(NFD_DIR_NFC);
    assert!(
        snapshot.entries.contains_key(&nfc_dir),
        "the NFD directory must be scanned under its NFC key, got {:?}",
        snapshot.entries.keys().collect::<Vec<_>>()
    );
    assert!(
        snapshot
            .entries
            .contains_key(&nfc_dir.join_path(&rel("existing.txt"))),
        "the file inside the NFD directory must be scanned"
    );

    // 1. `write_stream` a NEW file inside the existing NFD directory: the temp must stage
    //    under the real (NFD) wire parent and the commit must resolve the SAME parent —
    //    the old exact-match-only `remote_path` resolved the target under the nonexistent
    //    NFC parent (`Café/new.txt`) and failed with `NoSuchFile` (issue #108).
    let new_file = nfc_dir.join_path(&rel("new.txt"));
    let payload = b"written-into-nfd-dir";
    let source_hash = sumsync_storage::compute_bytes_hash(payload, HashAlgorithm::Blake3);
    let receipt = endpoint
        .write_stream(
            "op-nfd-write",
            &new_file,
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(source_hash),
        )
        .await
        .expect("write_stream inside an existing NFD directory");
    assert_eq!(receipt.entry.path, new_file);
    assert_eq!(
        env.read_local(&format!("{NFD_DIR_NFD}/new.txt")).as_deref(),
        Some(&payload[..]),
        "the new file must land under the real (NFD) wire parent"
    );

    // The written file round-trips through `stat` / `read_stream` (ancestor-walk resolution).
    let stat = endpoint
        .stat(&new_file)
        .await
        .unwrap()
        .expect("stat new file");
    assert_eq!(stat.size, payload.len() as u64);
    let mut stream = endpoint
        .read_stream(&new_file, 0)
        .await
        .expect("read_stream resolves the NFD parent");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read to end");
    assert_eq!(buf, payload);

    // 2. `create_dir_all` a NEW subdirectory inside the NFD directory.
    let sub_dir = nfc_dir.join_path(&rel("subdir"));
    endpoint
        .create_dir_all(&sub_dir)
        .await
        .expect("create_dir_all inside an existing NFD directory");
    assert!(
        env.root.join(NFD_DIR_NFD).join("subdir").is_dir(),
        "the new subdirectory must be created under the real (NFD) wire parent"
    );

    // 3. `move_entry_if_unchanged` a file INTO the NFD directory, then delete it again
    //    (the moved leaf has no override of its own — the ancestor walk must keep
    //    resolving its NFD parent).
    env.seed_local("move-src.txt", b"moved-into-nfd");
    let src_entry = endpoint
        .stat(&rel("move-src.txt"))
        .await
        .unwrap()
        .expect("move source");
    let moved_to = nfc_dir.join_path(&rel("moved.txt"));
    let moved = endpoint
        .move_entry_if_unchanged(
            &rel("move-src.txt"),
            &moved_to,
            &ExpectedEntryState::from_entry(&src_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move into an existing NFD directory");
    assert_eq!(moved.path, moved_to);
    assert!(env.read_local("move-src.txt").is_none());
    assert_eq!(
        env.read_local(&format!("{NFD_DIR_NFD}/moved.txt"))
            .as_deref(),
        Some(&b"moved-into-nfd"[..])
    );
    endpoint
        .delete_entry_if_unchanged(&moved_to, &ExpectedEntryState::from_entry(&moved))
        .await
        .expect("delete the moved file through the NFD parent");
    assert!(
        env.read_local(&format!("{NFD_DIR_NFD}/moved.txt"))
            .is_none()
    );

    // 4. `create_symlink` inside the NFD directory (probe OS symlink support first —
    //    Windows without developer mode / admin privileges refuses).
    let probe_ok = try_create_symlink(
        &env.root.join(NFD_DIR_NFD).join("existing.txt"),
        &env.root.join(NFD_DIR_NFD).join("probe_link.txt"),
    );
    let _ = fs::remove_file(env.root.join(NFD_DIR_NFD).join("probe_link.txt"));
    if probe_ok {
        let link_rel = nfc_dir.join_path(&rel("link.txt"));
        endpoint
            .create_symlink(&link_rel, "existing.txt", &ExpectedEntryState::absent())
            .await
            .expect("create_symlink inside an existing NFD directory");
        let link_path = env.root.join(NFD_DIR_NFD).join("link.txt");
        assert!(
            link_path.symlink_metadata().is_ok(),
            "the symlink must be created under the real (NFD) wire parent"
        );
        assert_eq!(
            fs::read_link(&link_path).ok().and_then(|target| target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())),
            Some("existing.txt".to_owned()),
            "the link must point at `existing.txt` inside the NFD directory"
        );
    } else {
        eprintln!("skipping symlink-into-NFD-directory step: OS refuses symlink creation");
    }

    // Temp hygiene: no `.sumsync.tmp.<job8>.*` remnants inside the NFD directory.
    assert_no_temp_leftovers(&env, NFD_DIR_NFD);
    env.server.shutdown();
}

// ============================================================================
// SymlinkPolicy::Follow (cycle guard, read-through, root-escape containment)
// ============================================================================

#[tokio::test]
async fn follow_symlink_directory_cycle_terminates_cleanly() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // Seed a mutual directory cycle: `aa/twin -> ../bb` and `bb/twin -> ../aa`. The visited
    // canonical-directory guard must make the Follow scan terminate (issue #108).
    env.seed_local("aa/inner.txt", b"a");
    env.seed_local("bb/inner.txt", b"b");
    if !try_create_symlink(&env.root.join("bb"), &env.root.join("aa/twin"))
        || !try_create_symlink(&env.root.join("aa"), &env.root.join("bb/twin"))
    {
        eprintln!("skipping symlink cycle test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    let result = tokio::time::timeout(Duration::from_secs(60), endpoint.scan(None))
        .await
        .expect("the Follow scan MUST terminate (no infinite symlink recursion)")
        .expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    // Both real directories and their files are present exactly once.
    assert!(snapshot.entries.contains_key(&rel("aa")));
    assert!(snapshot.entries.contains_key(&rel("bb")));
    assert!(snapshot.entries.contains_key(&rel("aa/inner.txt")));
    assert!(snapshot.entries.contains_key(&rel("bb/inner.txt")));
    env.server.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn follow_symlink_before_real_directory_scans_both_subtrees() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // The real directory `z_real` + a directory symlink `a_link -> z_real` + a true cycle
    // `z_real/back -> z_real` (resolving into an ACTIVE ancestor). `a_link` sorts
    // alphabetically BEFORE `z_real`: the old global `visited` set marked
    // canonical(z_real) visited while following `a_link`, then SKIPPED traversing the
    // real `z_real` directory — omitting its entire subtree from the snapshot (TwoWay
    // would then delete `z_real/*` from the peer: I2 silent data loss, issue #108). The
    // DFS ancestor stack must scan BOTH subtrees while cycles still terminate.
    env.seed_local("z_real/inside.txt", b"real-inside");
    env.seed_local("z_real/second/deep.txt", b"deep-inside");
    if !try_create_symlink(&env.root.join("z_real"), &env.root.join("a_link"))
        || !try_create_symlink(
            &env.root.join("z_real"),
            &env.root.join("z_real").join("back"),
        )
    {
        eprintln!("skipping a_link/z_real scan test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    let result = tokio::time::timeout(Duration::from_secs(60), endpoint.scan(None))
        .await
        .expect("the Follow scan MUST terminate (no infinite symlink recursion)")
        .expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    // BOTH the followed link subtree AND the real directory subtree are present ...
    assert!(snapshot.entries.contains_key(&rel("a_link")));
    assert!(snapshot.entries.contains_key(&rel("a_link/inside.txt")));
    assert!(
        snapshot
            .entries
            .contains_key(&rel("a_link/second/deep.txt"))
    );
    assert!(snapshot.entries.contains_key(&rel("z_real")));
    assert!(snapshot.entries.contains_key(&rel("z_real/inside.txt")));
    assert!(
        snapshot
            .entries
            .contains_key(&rel("z_real/second/deep.txt"))
    );
    // ... while the true cycle (canonical target is an ACTIVE ancestor) terminates as a
    // raw, never-dereferenced symlink entry.
    assert_eq!(
        snapshot.entries.get(&rel("z_real/back")).map(|e| e.kind),
        Some(EntryKind::Symlink),
        "a symlink resolving into an ACTIVE ancestor must be recorded raw (cycle guard)"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn follow_symlink_file_streams_through_the_link() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("real.txt", b"symlinked-content");
    if !try_create_symlink(&env.root.join("real.txt"), &env.root.join("link.txt")) {
        eprintln!("skipping symlink read test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    // Under Follow, `read_stream` on the symlink dereferences to the root-contained target.
    let mut stream = endpoint
        .read_stream(&rel("link.txt"), 0)
        .await
        .expect("read_stream follows the symlink");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read to end");
    assert_eq!(buf, b"symlinked-content");
    env.server.shutdown();
}

#[tokio::test]
async fn follow_symlink_escaping_root_fails_closed() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // Target OUTSIDE the served root; the in-root link must fail closed on read AND be
    // recorded as a raw (never dereferenced) symlink during scan.
    let outside = env.kh_dir.join("outside-target.txt");
    fs::write(&outside, b"outside-root-bytes").expect("write outside target");
    if !try_create_symlink(&outside, &env.root.join("escape.txt")) {
        eprintln!("skipping symlink escape test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    let err = endpoint
        .read_stream(&rel("escape.txt"), 0)
        .await
        .err()
        .expect("an escaping symlink must fail closed");
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "an escaping symlink must fail closed with PermissionDenied, got {err:?}"
    );

    // Scan records the escaping symlink as a raw Symlink entry (escape guard) and succeeds.
    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    let entry = snapshot.entries.get(&rel("escape.txt")).expect("raw entry");
    assert_eq!(entry.kind, EntryKind::Symlink);
    env.server.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn follow_regular_file_under_escaping_dir_fails_closed() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // `escape_dir -> <outside directory>` with a REGULAR FILE `secret.txt` beneath it:
    // `lstat` reports `FileType::File` for `escape_dir/secret.txt` (intermediate symlinks
    // are followed by the OS), so the old symlink-only containment check leaked metadata
    // (and opened the file) OUTSIDE the canonical sync root (issue #108). `stat` and
    // `read_stream` must canonicalize via REALPATH and fail closed with PermissionDenied.
    let outside = env.kh_dir.join("outside_dir");
    fs::create_dir_all(&outside).expect("create outside dir");
    fs::write(outside.join("secret.txt"), b"outside-secret").expect("write outside secret");
    if !try_create_symlink(&outside, &env.root.join("escape_dir")) {
        eprintln!("skipping escaping-dir stat/read test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    let stat_err = endpoint
        .stat(&rel("escape_dir/secret.txt"))
        .await
        .expect_err("stat of a file beneath an escaping symlink dir must fail closed");
    assert!(
        matches!(stat_err, StorageError::PermissionDenied(_)),
        "stat must fail closed with PermissionDenied, got {stat_err:?}"
    );

    // NOTE: `.err().expect()` (not `expect_err`) for `read_stream`: its `Ok` type
    // (`BoxAsyncRead`) is not `Debug`, so `expect_err` cannot be used (and the
    // `clippy::err_expect` lint does not fire for non-`Debug` `Ok` types).
    let read_err = endpoint
        .read_stream(&rel("escape_dir/secret.txt"), 0)
        .await
        .err()
        .expect("read_stream of a file beneath an escaping symlink dir must fail closed");
    assert!(
        matches!(read_err, StorageError::PermissionDenied(_)),
        "read_stream must fail closed with PermissionDenied, got {read_err:?}"
    );

    // `stat` on a NON-EXISTENT path under Follow still returns `Ok(None)` (never an
    // error): the containment guard never runs for absent entries.
    assert!(
        endpoint
            .stat(&rel("definitely-missing.txt"))
            .await
            .unwrap()
            .is_none()
    );

    // Contained entries must NOT be falsely rejected — regression guard for the Windows
    // verbatim `\\?\` backslash canonicalization (a contained target must stay contained).
    env.seed_local("safe/ok.txt", b"contained");
    let ok = endpoint
        .stat(&rel("safe/ok.txt"))
        .await
        .unwrap()
        .expect("contained stat");
    assert_eq!(ok.kind, EntryKind::File);
    let mut ok_stream = endpoint
        .read_stream(&rel("safe/ok.txt"), 0)
        .await
        .expect("contained read_stream opens");
    let mut ok_buf = Vec::new();
    ok_stream
        .read_to_end(&mut ok_buf)
        .await
        .expect("read contained file");
    assert_eq!(ok_buf, b"contained");
    env.server.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn follow_dangling_symlink_and_vanished_paths_fail_closed() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // Vanished / never-existing paths: `stat` returns `Ok(None)` (lstat reports
    // `NoSuchFile` — the containment guard never runs for absent entries), and
    // `read_stream` errors. (No symlink needed — this part runs on every OS.)
    assert!(
        endpoint
            .stat(&rel("gone.txt"))
            .await
            .expect("stat on a vanished path must not error")
            .is_none()
    );
    assert!(endpoint.read_stream(&rel("gone.txt"), 0).await.is_err());

    // Dangling symlink whose target's PARENT chain is missing: REALPATH cannot
    // canonicalize it (real OpenSSH answers `SSH2_FX_NO_SUCH_FILE`; the mock mirrors that
    // fail-closed semantics). The client must NEVER echo an uncanonicalized path through
    // the containment guard (issue #108): `stat` records the raw link, `read_stream` fails
    // closed, and `scan` records the raw entry.
    if !try_create_symlink(Path::new("no_such_dir/file.txt"), &env.root.join("dangle")) {
        eprintln!("skipping dangling-symlink test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    // `stat` records the raw symlink entry — never dereferenced, never an error.
    let stat = endpoint
        .stat(&rel("dangle"))
        .await
        .expect("stat on a dangling symlink must record the raw entry, not error")
        .expect("dangling entry present");
    assert_eq!(stat.kind, EntryKind::Symlink);
    // Windows `CreateSymbolicLinkW` may normalize the stored target separators (`\` vs `/`),
    // so accept BOTH forms to keep `windows-latest` green (issue #108 CI fix).
    assert!(
        matches!(
            stat.symlink_target.as_deref(),
            Some("no_such_dir/file.txt" | "no_such_dir\\file.txt")
        ),
        "the raw link must keep its target string, got {:?}",
        stat.symlink_target
    );

    // `read_stream` fails closed — it must NEVER stream or open an uncanonicalized path.
    assert!(
        endpoint.read_stream(&rel("dangle"), 0).await.is_err(),
        "read_stream on a dangling symlink must fail closed"
    );

    // `scan` records the raw entry (the symlink branch records raw when canonicalization
    // fails) and the scan succeeds.
    let result = endpoint.scan(None).await.expect("scan succeeds");
    let sumsync_storage::ScanResult::Full { snapshot, .. } = result else {
        panic!("SFTP scan must be a full snapshot");
    };
    assert_eq!(
        snapshot.entries.get(&rel("dangle")).map(|e| e.kind),
        Some(EntryKind::Symlink),
        "the dangling symlink must be recorded raw (never dereferenced)"
    );

    // A vanished path under an escaping symlink dir: `stat` still returns `Ok(None)`
    // (lstat resolves the escape, the leaf is absent — fail closed WITHOUT erroring),
    // while an EXISTING file under the same escape stays `PermissionDenied` (the
    // Cycle-2 containment remains enforced).
    let outside = env.kh_dir.join("outside_dir_gone");
    fs::create_dir_all(&outside).expect("create outside dir");
    fs::write(outside.join("secret.txt"), b"secret").expect("write outside secret");
    if try_create_symlink(&outside, &env.root.join("escape_dir_gone")) {
        assert!(
            endpoint
                .stat(&rel("escape_dir_gone/vanished.txt"))
                .await
                .expect("stat on a vanished path under an escaping dir must not error")
                .is_none()
        );
        let err = endpoint
            .stat(&rel("escape_dir_gone/secret.txt"))
            .await
            .expect_err("an existing file under an escaping dir must fail closed");
        assert!(
            matches!(err, StorageError::PermissionDenied(_)),
            "expected PermissionDenied, got {err:?}"
        );
    } else {
        eprintln!("skipping escaping-dir vanished-path checks: OS refuses symlink creation");
    }
    env.server.shutdown();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn follow_symlink_leaf_under_escaping_dir_fails_closed_on_the_link_itself() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Follow));
    endpoint.probe_root().await.expect("probe_root");

    // `escape_dir -> <outside directory>` plus a regular file inside the root (the target
    // for the back-into-root link). Issue #108 (Cycle 4): `stat` / `read_stream` under
    // `Follow` never verified that `path.parent()` stays inside `canonical_root` before
    // handling a symlink LEAF — so a dangling link under an escaping dir leaked its
    // outside `symlink_target` metadata via `Ok(Some(entry))`, and a link under
    // `escape_dir/` pointing back INTO the root bypassed ancestor containment.
    let outside = env.kh_dir.join("outside_dir_leaf");
    fs::create_dir_all(&outside).expect("create outside dir");
    env.seed_local("real.txt", b"root-content");
    if !try_create_symlink(&outside, &env.root.join("escape_dir")) {
        eprintln!("skipping escaping-dir link-leaf test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    // (a) A DANGLING symlink under the escaping dir (`escape_dir/dangle ->
    // no_such_dir/file.txt`, whose parent chain is missing too): REALPATH cannot
    // canonicalize the resolved target at all, so the old code fell into its
    // `let Ok else` branch and LEAKED the outside `symlink_target` metadata via
    // `Ok(Some(entry))`; the parent containment check must fire FIRST and fail closed.
    if !try_create_symlink(
        Path::new("no_such_dir/file.txt"),
        &env.root.join("escape_dir").join("dangle"),
    ) {
        eprintln!("skipping dangling-leaf step: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }
    let stat_err = endpoint
        .stat(&rel("escape_dir/dangle"))
        .await
        .expect_err("stat on a dangling symlink under an escaping dir must fail closed");
    assert!(
        matches!(stat_err, StorageError::PermissionDenied(_)),
        "stat must fail closed with PermissionDenied, got {stat_err:?}"
    );
    let read_err = endpoint
        .read_stream(&rel("escape_dir/dangle"), 0)
        .await
        .err()
        .expect("read_stream on a dangling symlink under an escaping dir must fail closed");
    assert!(
        matches!(read_err, StorageError::PermissionDenied(_)),
        "read_stream must fail closed with PermissionDenied, got {read_err:?}"
    );

    // (b) A symlink under the escaping dir pointing BACK INTO the root
    // (`escape_dir/backlink -> <root>/real.txt`): the old code followed the target back
    // inside the root (bypassing ancestor containment entirely); the parent check must
    // fail closed instead.
    if !try_create_symlink(
        &env.root.join("real.txt"),
        &env.root.join("escape_dir").join("backlink"),
    ) {
        eprintln!("skipping backlink step: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }
    let stat_err = endpoint
        .stat(&rel("escape_dir/backlink"))
        .await
        .expect_err("stat on a back-into-root symlink under an escaping dir must fail closed");
    assert!(
        matches!(stat_err, StorageError::PermissionDenied(_)),
        "stat must fail closed with PermissionDenied, got {stat_err:?}"
    );
    let read_err = endpoint
        .read_stream(&rel("escape_dir/backlink"), 0)
        .await
        .err()
        .expect("read_stream on a back-into-root symlink under an escaping dir must fail closed");
    assert!(
        matches!(read_err, StorageError::PermissionDenied(_)),
        "read_stream must fail closed with PermissionDenied, got {read_err:?}"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn create_symlink_preserves_target_and_link_order() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // Probe OS symlink support first (Windows without developer mode / admin privileges
    // refuses); skip cleanly when the platform cannot create symlinks.
    env.seed_local("sym_probe_target.txt", b"p");
    let probe_ok = try_create_symlink(
        &env.root.join("sym_probe_target.txt"),
        &env.root.join("sym_probe_link.txt"),
    );
    let _ = fs::remove_file(env.root.join("sym_probe_link.txt"));
    let _ = fs::remove_file(env.root.join("sym_probe_target.txt"));
    if !probe_ok {
        eprintln!("skipping create_symlink test: OS refuses symlink creation");
        env.server.shutdown();
        return;
    }

    env.seed_local("symlink-target.txt", b"t");
    // OpenSSH's SSH_FXP_SYMLINK carries (targetpath, linkpath); the client must create the
    // link AT `link.txt` POINTING TO `symlink-target.txt` (argument-order regression, #108).
    endpoint
        .create_symlink(
            &rel("link.txt"),
            "symlink-target.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("create_symlink");

    let stat = endpoint
        .stat(&rel("link.txt"))
        .await
        .unwrap()
        .expect("stat");
    assert_eq!(stat.kind, EntryKind::Symlink);
    assert_eq!(
        stat.symlink_target.as_deref(),
        Some("symlink-target.txt"),
        "the symlink must point at the TARGET (not be swapped with the link path)"
    );
    // The target file itself was NOT replaced by the link.
    assert_eq!(
        env.read_local("symlink-target.txt").as_deref(),
        Some(&b"t"[..])
    );
    env.server.shutdown();
}

// ============================================================================
// known_hosts: concurrent TOFU pinning (no corruption / no dropped entries)
// ============================================================================

#[tokio::test]
async fn concurrent_accept_new_pinning_preserves_existing_entries() {
    let env = TestEnv::new(true).await;
    // Pre-pin an unrelated host entry that MUST survive concurrent TOFU pinning of the server
    // host (issue #108: no data loss / no corruption under concurrency).
    let kh_path = env.kh_dir.join("concurrent_known_hosts");
    fs::write(
        &kh_path,
        format!(
            "preexisting.example {}\n",
            env.server.host_key_public_openssh().trim()
        ),
    )
    .expect("pre-pin");

    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret(
            &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
            SecretString::from(PASSWORD),
        )
        .await
        .expect("store password");

    // Four endpoints with the AcceptNew policy connect to the SAME unknown host concurrently.
    let host_token = format!("[127.0.0.1]:{}", env.server.port());
    let mut tasks = Vec::new();
    for idx in 0..4u32 {
        let store = Arc::clone(&store);
        let kh_path = kh_path.clone();
        let port = env.server.port();
        let host_token = host_token.clone();
        let job_id = format!("tofu-job-{idx}");
        tasks.push(tokio::spawn(async move {
            let kh_for_assert = kh_path.clone();
            let config = SftpEndpointConfig {
                profile_name: PROFILE.to_owned(),
                host: "127.0.0.1".to_owned(),
                port,
                username: "testuser".to_owned(),
                base_path: Some("/".to_owned()),
                root_path: None,
                auth_method: SftpAuthMethod::Password,
                private_key_path: None,
                known_hosts_policy: KnownHostsPolicy::AcceptNew,
                known_hosts_path: kh_path,
                secret_store: store,
            };
            let endpoint = SftpEndpoint::new("test", config)
                .expect("build endpoint")
                .with_job_id(&job_id);
            endpoint.probe_root().await.expect("TOFU connect");
            // The pinned entry must name the expected host token.
            let content = fs::read_to_string(&kh_for_assert).expect("known_hosts readable");
            assert!(
                content.contains(&host_token),
                "pinned host token missing: {content}"
            );
        }));
    }
    for task in tasks {
        task.await.expect("TOFU task");
    }

    // Exactly ONE entry for the server host (no duplicate/race lines) + the pre-existing
    // entry preserved.
    let content = fs::read_to_string(&kh_path).expect("known_hosts readable");
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    let host_lines = lines.iter().filter(|l| l.starts_with(&host_token)).count();
    assert_eq!(
        host_lines, 1,
        "concurrent TOFU pinning must produce exactly one host entry: {content}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("preexisting.example")),
        "the pre-existing entry must survive concurrent pinning: {content}"
    );
    env.server.shutdown();
}

// ============================================================================
// Issue #134 regression tests: ancestor containment, O_EXCL, timeouts & I10
// ============================================================================

#[tokio::test]
async fn escaping_ancestor_symlink_blocked_across_all_ops_in_skip_mode() {
    let env = TestEnv::new(true).await;
    let outside = TempDir::new("outside-anc");
    let sentinel_path = outside.join("victim.txt");
    let original = b"outside-victim-bytes".to_vec();
    fs::write(&sentinel_path, &original).expect("write outside sentinel");

    let escape_link = env.root.join("escape");
    if !try_create_symlink(outside.path(), &escape_link) {
        env.server.shutdown();
        return;
    }
    env.seed_local("inside.txt", b"inside");

    let ep = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Skip));
    let victim_rel = rel("escape/victim.txt");
    let new_rel = rel("escape/created.txt");

    // 1. stat (Skip mode)
    assert!(matches!(
        ep.stat(&victim_rel).await,
        Err(StorageError::PermissionDenied(_))
    ));
    // 2. read_stream (Skip mode)
    assert!(matches!(
        ep.read_stream(&victim_rel, 0).await,
        Err(StorageError::PermissionDenied(_))
    ));
    // 3. write_stream
    assert!(matches!(
        ep.write_stream(
            "op-esc-w",
            &victim_rel,
            3,
            1_700_000_000,
            stream_of(b"bad".to_vec()),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await,
        Err(StorageError::PermissionDenied(_))
    ));
    // 4. move_entry_if_unchanged (both target and source)
    assert!(matches!(
        ep.move_entry_if_unchanged(
            &rel("inside.txt"),
            &new_rel,
            &ExpectedEntryState::absent(),
            &ExpectedEntryState::absent(),
        )
        .await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(matches!(
        ep.move_entry_if_unchanged(
            &victim_rel,
            &rel("stolen.txt"),
            &ExpectedEntryState::absent(),
            &ExpectedEntryState::absent(),
        )
        .await,
        Err(StorageError::PermissionDenied(_))
    ));
    // 5. delete_entry_if_unchanged
    assert!(matches!(
        ep.delete_entry_if_unchanged(&victim_rel, &ExpectedEntryState::absent())
            .await,
        Err(StorageError::PermissionDenied(_))
    ));
    // 6. create_symlink (all policies)
    assert!(matches!(
        ep.create_symlink(&new_rel, "inside.txt", &ExpectedEntryState::absent())
            .await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Outside sentinel must be completely untouched and nothing created outside.
    assert_eq!(fs::read(&sentinel_path).unwrap(), original);
    assert!(!outside.join("created.txt").exists());
    env.server.shutdown();
}

#[tokio::test]
async fn write_stream_existing_temp_returns_precondition_failed_without_deleting_it() {
    let env = TestEnv::new(true).await;
    let ep = env.endpoint();
    ep.probe_root().await.unwrap();

    let job8 = job_prefix(JOB_ID);
    let preexisting = format!(".sumsync.tmp.{job8}.collop");
    env.seed_local(&preexisting, b"other-owner-temp");

    let err = ep
        .write_stream(
            "collop",
            &rel("target.txt"),
            3,
            1_700_000_000,
            stream_of(b"new".to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed on O_EXCL temp collision, got: {err:?}"
    );
    assert_eq!(
        env.read_local(&preexisting).as_deref(),
        Some(&b"other-owner-temp"[..]),
        "pre-existing temp file must NOT be deleted on O_EXCL collision"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn cleanup_temp_files_propagates_root_errors() {
    let env = TestEnv::new(true).await;
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: "127.0.0.1".to_owned(),
        port: env.server.port(),
        username: "testuser".to_owned(),
        base_path: Some("/does-not-exist-root".to_owned()),
        root_path: None,
        auth_method: SftpAuthMethod::Password,
        private_key_path: None,
        known_hosts_policy: KnownHostsPolicy::Strict,
        known_hosts_path: env.known_hosts_path.clone(),
        secret_store: env.store.clone(),
    };
    let ep = SftpEndpoint::new("missing-root", config)
        .unwrap()
        .with_job_id(JOB_ID);

    assert!(
        matches!(
            ep.cleanup_temp_files(None).await,
            Err(StorageError::RootUnavailable(_))
        ),
        "cleanup_temp_files must propagate missing-root error instead of returning Ok(0)"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn connect_session_bounds_stalled_handshake_with_connect_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled listener");
    let port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        // Accept TCP and hold the socket open without sending an SSH banner.
        let (_sock, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let kh_dir = TempDir::new("stalled-kh");
    let store = Arc::new(MemorySecretStore::new());
    store
        .set_secret(
            &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
            SecretString::from(PASSWORD),
        )
        .await
        .unwrap();

    let ep = SftpEndpoint::new(
        "stalled",
        SftpEndpointConfig {
            profile_name: PROFILE.to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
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
    .unwrap()
    .with_job_id(JOB_ID)
    .with_connect_timeout(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let err = ep.probe_root().await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(err, StorageError::Transient(_)),
        "stalled handshake must fail with Transient timeout, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "connect_timeout was not enforced (took {elapsed:?})"
    );
    accept_task.abort();
}

#[tokio::test]
async fn scan_fails_closed_on_vanished_subdirectory_mid_scan() {
    let env = TestEnv::new(true).await;
    env.seed_local("sub/keep.txt", b"data");
    env.server.add_vanished_dir("sub");

    let ep = env.endpoint();
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "vanished subdir mid-scan must abort with Transient (I10), got: {err:?}"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn connect_session_bounds_stalled_auth_with_connect_timeout() {
    let env = TestEnv::new(true).await;
    // Stall strictly inside `auth_password` (AFTER TCP + KEX + `known_hosts` complete).
    env.server.set_auth_delay(Duration::from_secs(5));

    let ep = env.endpoint_with(|ep| ep.with_connect_timeout(Duration::from_millis(400)));
    let started = std::time::Instant::now();
    let err = ep.probe_root().await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(err, StorageError::Transient(_)),
        "post-KEX stalled auth must fail with Transient timeout, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "connect_timeout did not bound post-KEX auth stall (took {elapsed:?})"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn cleanup_temp_files_propagates_subdir_opendir_and_readdir_errors() {
    let env = TestEnv::new(true).await;
    env.seed_local("fail_open/file.txt", b"data");
    env.server.add_fail_opendir_dir("fail_open");

    let ep = env.endpoint();
    assert!(
        matches!(
            ep.cleanup_temp_files(None).await,
            Err(StorageError::Transient(_))
        ),
        "cleanup_temp_files must propagate subdir opendir StatusCode::Failure instead of returning Ok(0)"
    );
    env.server.shutdown();

    let env2 = TestEnv::new(true).await;
    env2.seed_local("fail_read/file.txt", b"data");
    env2.server.add_fail_readdir_dir("fail_read");

    let ep2 = env2.endpoint();
    assert!(
        matches!(
            ep2.cleanup_temp_files(None).await,
            Err(StorageError::Transient(_))
        ),
        "cleanup_temp_files must propagate subdir readdir StatusCode::Failure instead of returning Ok(0)"
    );
    env2.server.shutdown();
}

#[tokio::test]
async fn wrong_password_and_unauthorized_public_key_are_rejected_without_secret_leak() {
    let env = TestEnv::new(true).await;
    env.server
        .set_expected_password(Some(("testuser", PASSWORD)));

    // 1. Wrong password must fail closed with PermissionDenied and never echo the secret.
    let bad_store = Arc::new(MemorySecretStore::new());
    bad_store
        .set_secret(
            &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
            SecretString::from("wrong-secret-password-xyz"),
        )
        .await
        .unwrap();
    let bad_pw_ep = env.endpoint_auth(SftpAuthMethod::Password, None, bad_store);
    let err = bad_pw_ep.probe_root().await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied for wrong password, got {err:?}"
    );
    assert!(!err.to_string().contains("wrong-secret-password-xyz"));
    assert!(!err.to_string().contains(PASSWORD));

    // 2. Unauthorized public key must fail closed with PermissionDenied.
    env.server.set_authorized_public_keys(Some(Vec::new()));
    let key_dir = TempDir::new("unauth-key");
    let key_path = key_dir.join("id_ed25519");
    fs::write(&key_path, PLAIN_CLIENT_KEY_OPENSSH_PEM).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let empty_store = Arc::new(MemorySecretStore::new());
    let key_ep = env.endpoint_auth(SftpAuthMethod::KeyFile, Some(key_path), empty_store);
    let key_err = key_ep.probe_root().await.unwrap_err();
    assert!(
        matches!(key_err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied for unauthorized public key, got {key_err:?}"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn mid_session_credential_revocation_fails_on_pool_reconnect() {
    let env = TestEnv::new(true).await;
    env.server
        .set_expected_password(Some(("testuser", PASSWORD)));
    env.seed_local("hello.txt", b"world");

    let ep = env.endpoint();
    ep.probe_root().await.expect("initial probe succeeds");
    assert!(ep.stat(&rel("hello.txt")).await.unwrap().is_some());

    // Revoke the password on the server AND drop active pooled sessions.
    env.server
        .set_expected_password(Some(("testuser", "rotated-new-password")));
    env.server.drop_active_sessions();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Next operation must evict the dead session, reconnect, and fail closed with PermissionDenied.
    let err = ep.stat(&rel("hello.txt")).await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied after mid-session credential revocation, got {err:?}"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn tcp_drop_triggers_pool_reconnect_and_recovers() {
    let env = TestEnv::new(true).await;
    env.seed_local("reconnect.txt", b"survives-drop");

    let ep = env.endpoint();
    ep.probe_root().await.expect("initial probe succeeds");

    // Arm a one-shot transport drop on the next SFTP op (simulating TCP RST / SSH channel drop).
    env.server.faults().arm_drop_next_transport_op();
    let mut rd = match ep.read_stream(&rel("reconnect.txt"), 0).await {
        Ok(r) => r,
        Err(err) => {
            assert!(
                matches!(err, StorageError::Transient(_)),
                "dropped channel must surface Transient, got {err:?}"
            );
            // Retry MUST transparently open a fresh pooled session and succeed.
            ep.read_stream(&rel("reconnect.txt"), 0)
                .await
                .expect("retry after pool reconnect succeeds")
        }
    };
    let mut buf = Vec::new();
    if rd.read_to_end(&mut buf).await.is_err() {
        let mut rd2 = ep
            .read_stream(&rel("reconnect.txt"), 0)
            .await
            .expect("retry after read drop succeeds");
        buf.clear();
        rd2.read_to_end(&mut buf).await.expect("read retry payload");
    }
    assert_eq!(buf, b"survives-drop");
    env.server.shutdown();
}

#[tokio::test]
async fn crash_01_rename_commits_on_server_before_response_drop() {
    let env = TestEnv::new(true).await;
    env.seed_local("src.txt", b"committed-payload");

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");
    let src_entry = ep.stat(&rel("src.txt")).await.unwrap().expect("src exists");

    // Arm CRASH-01: server executes posix-rename on disk, then tears down TCP before OK reply.
    env.server.faults().arm_drop_after_rename_commit();
    let err = ep
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel("dst.txt"),
            &ExpectedEntryState::from_entry(&src_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "response drop after rename commit must return Transient, got {err:?}"
    );

    // Reconnect and confirm the remote commit actually landed on disk.
    assert!(ep.stat(&rel("src.txt")).await.unwrap().is_none());
    assert!(ep.stat(&rel("dst.txt")).await.unwrap().is_some());
    assert_eq!(
        env.read_local("dst.txt").as_deref(),
        Some(&b"committed-payload"[..])
    );
    env.server.shutdown();
}

#[tokio::test]
async fn multi_batch_readdir_drop_fails_closed() {
    let env = TestEnv::new(true).await;
    for i in 0..5 {
        env.seed_local(&format!("file_{i}.txt"), format!("payload-{i}").as_bytes());
    }
    env.server.set_readdir_batch_size(2);
    // Batch 1 returns 2 entries; batch 2 fails with StatusCode::Failure!
    env.server.faults().arm_fail_readdir_on_nth_call(2);

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");
    let discovered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let options = sumsync_storage::ScanOptions {
        discovered: Some(std::sync::Arc::clone(&discovered)),
        ..Default::default()
    };
    let err = ep.scan_with_options(None, &options).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "multi-batch readdir failure must fail closed with Transient, got {err:?}"
    );
    assert_eq!(
        discovered.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the first batch is counted before the listing completes"
    );

    // Once disarmed, scanning reads all 5 entries across multiple batches cleanly.
    env.server.faults().disarm_fail_readdir_on_nth_call();
    let sumsync_storage::ScanResult::Full { snapshot, .. } =
        ep.scan(None).await.expect("scan succeeds")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries.len(), 5);
    env.server.shutdown();
}

#[tokio::test]
async fn write_stream_rejects_ancestor_swapped_to_escaping_symlink_in_pre_commit_hook() {
    let env = TestEnv::new(true).await;
    let outside = TempDir::new("phase6-outside");
    let outside_dir = outside.path().to_path_buf();
    let sub_dir = env.root.join("sub");
    std::fs::create_dir_all(&sub_dir).expect("create sub/");
    let backup_dir = env.root.join("sub_backup");
    let outside_sentinel = outside_dir.join("sentinel.txt");
    std::fs::write(&outside_sentinel, b"must-survive").expect("write outside sentinel");

    // Probe symlink capability before running.
    let probe_link = env.root.join("_probe_dir_link");
    if !try_create_symlink(&outside_dir, &probe_link) {
        eprintln!("skipping SFTP Phase 6 ancestor swap test: OS refuses symlink creation");
        let _ = std::fs::remove_dir_all(&outside_dir);
        env.server.shutdown();
        return;
    }
    let _ = std::fs::remove_file(&probe_link);
    let _ = std::fs::remove_dir(&probe_link);

    let ep = env.endpoint_with(|ep| ep.with_symlink_policy(SymlinkPolicy::Skip));
    ep.probe_root().await.expect("probe succeeds");

    let payload = b"payload-must-not-escape";
    let hook_sub = sub_dir.clone();
    let hook_backup = backup_dir.clone();
    let hook_outside = outside_dir.clone();
    let err = ep
        .write_stream(
            "op-swap-anc",
            &rel("sub/target.txt"),
            payload.len() as u64,
            1_700_000_000_000,
            Box::pin(Cursor::new(payload.to_vec())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let s = hook_sub.clone();
                let b = hook_backup.clone();
                let o = hook_outside.clone();
                Box::pin(async move {
                    std::fs::rename(&s, &b).expect("move real sub/ aside");
                    assert!(
                        try_create_symlink(&o, &s),
                        "swap sub/ to symlink pointing outside root"
                    );
                    Ok(None)
                })
            }),
        )
        .await
        .expect_err("Phase 6 must reject ancestor swapped to escaping symlink");

    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied when ancestor escapes root in Phase 6, got {err:?}"
    );
    assert!(
        !outside_dir.join("target.txt").exists(),
        "outside directory must not receive committed target.txt"
    );
    assert_eq!(
        std::fs::read(&outside_sentinel).expect("outside sentinel intact"),
        b"must-survive"
    );
    // Clean up symlink before removing temp dirs.
    let _ = std::fs::remove_file(&sub_dir);
    let _ = std::fs::remove_dir(&sub_dir);
    let _ = std::fs::remove_dir_all(&outside_dir);
    env.server.shutdown();
}

#[tokio::test]
async fn scan_fails_closed_when_directory_vanishes_between_readdir_and_lstat() {
    let env = TestEnv::new(true).await;
    std::fs::create_dir_all(env.root.join("z_vanishing_dir")).expect("create dir");
    env.seed_local("z_vanishing_dir/child.txt", b"important");

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");
    env.server
        .faults()
        .arm_hide_lstat_suffix_once("z_vanishing_dir");

    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "vanished directory between readdir and lstat must fail closed with Transient, got {err:?}"
    );
    env.server.shutdown();
}

#[tokio::test]
async fn sftp_idempotent_stat_and_read_stream_reconnect_transparently_on_transport_drop() {
    use sumsync_remote::common::RetryPolicy;

    let env = TestEnv::new(true).await;
    env.seed_local("note.txt", b"sftp-retry-ok");

    let ep = env.endpoint().with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    });
    ep.probe_root().await.expect("probe succeeds");

    // 1. Transport drop during idempotent scan (`readdir`) reconnects automatically on the same call.
    env.server.faults().arm_drop_next_transport_op();
    let sumsync_storage::ScanResult::Full { snapshot, .. } = ep
        .scan(None)
        .await
        .expect("scan must reconnect transparently on broken session drop")
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("note.txt")));

    // 2. Subsequent stat and read_stream succeed cleanly on the reconnected pool.
    let entry = ep
        .stat(&rel("note.txt"))
        .await
        .expect("stat succeeds after reconnect")
        .expect("note.txt exists");
    assert_eq!(entry.size, b"sftp-retry-ok".len() as u64);

    let mut rd = ep
        .read_stream(&rel("note.txt"), 0)
        .await
        .expect("read_stream succeeds after reconnect");
    let mut got = Vec::new();
    rd.read_to_end(&mut got).await.expect("read payload");
    assert_eq!(got, b"sftp-retry-ok");

    env.server.shutdown();
}

#[tokio::test]
async fn case_insensitive_sftp_upload_120_files_is_o_n_without_per_file_readdir_scans() {
    let env = TestEnv::new(true).await;
    env.server.set_case_insensitive(true);
    env.seed_local("pkg/se-FI.d.ts", b"seed");
    env.seed_local("pkg/st.js", b"seed");
    env.seed_local("pkg/sv.js.map", b"seed");
    env.seed_local("pkg/th.d.ts", b"seed");

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe_root succeeds");
    assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);

    // 1. Cold directory (no prior scan): uploading 120 new files must `opendir`/`readdir` `pkg/` ONCE.
    env.server.reset_dir_counts();
    for i in 0..120 {
        let name = format!("pkg/locale_{i:03}_sk.js");
        let payload = format!("export const id = {i};");
        ep.write_stream(
            &format!("op-cold-{i}"),
            &rel(&name),
            payload.len() as u64,
            1_700_001_000,
            stream_of(payload.into_bytes()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("cold SFTP upload succeeds");
    }
    assert_eq!(
        env.server.opendir_count(),
        1,
        "cold upload of 120 files into one case-insensitive SFTP dir must perform 1 opendir, not O(N)"
    );

    // 2. Warm directory (after scan): uploading 120 more files must perform ZERO extra opendir/readdir calls.
    let _ = ep.scan(None).await.expect("scan succeeds");
    env.server.reset_dir_counts();
    for i in 120..240 {
        let name = format!("pkg/locale_{i:03}_sk.js.map");
        let payload = format!("{{\"i\":{i}}}");
        ep.write_stream(
            &format!("op-warm-{i}"),
            &rel(&name),
            payload.len() as u64,
            1_700_002_000,
            stream_of(payload.into_bytes()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("warm SFTP upload succeeds");
    }
    assert_eq!(
        env.server.opendir_count(),
        0,
        "warm upload of 120 files after scan() must perform 0 extra opendir calls"
    );
    assert_eq!(
        env.server.readdir_count(),
        0,
        "warm upload of 120 files after scan() must perform 0 extra readdir calls"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn case_insensitive_sftp_rejects_ascii_non_ascii_and_unicode_full_folding_collisions() {
    let env = TestEnv::new(true).await;
    env.server.set_case_insensitive(true);
    env.seed_local("docs/Readme.md", b"orig-readme");
    env.seed_local("docs/Caf\u{00E9}.txt", b"orig-cafe");
    env.seed_local("docs/Stra\u{00DF}e.txt", b"orig-strasse");
    env.seed_local("docs/\u{0130}.txt", b"orig-dotted-i");
    env.seed_local("docs/\u{017F}treet.txt", b"orig-long-s");
    env.seed_local("docs/\u{FB01}.txt", b"orig-fi");

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");
    let _ = ep.scan(None).await.expect("scan warms cache");
    env.server.reset_dir_counts();

    let colliding_targets = [
        "docs/readme.md",
        "docs/CAF\u{00C9}.txt",
        "docs/STRASSE.txt",
        "docs/i\u{0307}.txt",
        "docs/street.txt",
        "docs/fi.txt",
    ];
    for (idx, target) in colliding_targets.iter().enumerate() {
        let err = ep
            .write_stream(
                &format!("op-col-{idx}"),
                &rel(target),
                3,
                1_700_001_000,
                stream_of(b"bad".to_vec()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect_err("case-colliding SFTP write must fail closed");
        assert!(
            matches!(err, StorageError::PreconditionFailed { .. }),
            "expected PreconditionFailed for '{target}', got: {err:?}"
        );
    }

    // All collision rejections above used the warm cache with zero extra opendir/readdir calls.
    assert_eq!(env.server.opendir_count(), 0);
    assert_eq!(env.server.readdir_count(), 0);

    // Originals remain untouched.
    assert_eq!(
        env.read_local("docs/Readme.md").as_deref(),
        Some(&b"orig-readme"[..])
    );
    assert_eq!(
        env.read_local("docs/Stra\u{00DF}e.txt").as_deref(),
        Some(&b"orig-strasse"[..])
    );
    assert_eq!(
        env.read_local("docs/\u{0130}.txt").as_deref(),
        Some(&b"orig-dotted-i"[..])
    );

    // create_symlink onto a UnicodeFull case-colliding name fails closed with PreconditionFailed.
    let sym_err = ep
        .create_symlink(
            &rel("docs/STRASSE.txt"),
            "Readme.md",
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("colliding symlink create must fail closed");
    assert!(matches!(sym_err, StorageError::PreconditionFailed { .. }));

    // move_entry_if_unchanged onto a UnicodeFull case-colliding name fails closed with PreconditionFailed.
    env.seed_local("docs/other.txt", b"other");
    let _ = ep.scan(None).await.expect("rescan");
    let other_entry = ep.stat(&rel("docs/other.txt")).await.unwrap().unwrap();
    let move_err = ep
        .move_entry_if_unchanged(
            &rel("docs/other.txt"),
            &rel("docs/STRASSE.txt"),
            &ExpectedEntryState::from_entry(&other_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("move onto UnicodeFull colliding sibling must fail closed");
    assert!(matches!(move_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        env.read_local("docs/other.txt").as_deref(),
        Some(&b"other"[..])
    );

    env.server.shutdown();
}

#[tokio::test]
async fn case_insensitive_sftp_lost_ack_after_rename_invalidates_case_cache() {
    let env = TestEnv::new(true).await;
    env.server.set_case_insensitive(true);
    env.seed_local("dir/keep.txt", b"keep");

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");
    let _ = ep.scan(None).await.expect("scan warms dir/ cache");

    // Arm a lost-ACK crash: server commits `dir/Straße.txt` on disk, then drops the session
    // before sending OK back to the client.
    env.server.faults().arm_drop_after_rename_commit();
    let err = ep
        .write_stream(
            "op-lost-ack",
            &rel("dir/Stra\u{00DF}e.txt"),
            7,
            1_700_001_000,
            stream_of(b"strasse".to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("lost-ACK write must return Transient");
    assert!(matches!(err, StorageError::Transient(_)));
    assert_eq!(
        env.read_local("dir/Stra\u{00DF}e.txt").as_deref(),
        Some(&b"strasse"[..])
    );

    // Because the failed commit unconditionally invalidated `dir/`, a subsequent non-native
    // `dir/STRASSE.txt` write must re-list `dir/`, see `Straße.txt`, and fail closed (**I6**).
    let collide_err = ep
        .write_stream(
            "op-after-lost-ack",
            &rel("dir/STRASSE.txt"),
            3,
            1_700_002_000,
            stream_of(b"bad".to_vec()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("STRASSE.txt must fail closed after lost-ACK commit of Straße.txt");
    assert!(
        matches!(collide_err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed, got {collide_err:?}"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn cleanup_temp_file_is_o1_without_readdir_and_preserves_swap_case() {
    use sumsync_storage::{case_file_name, job_prefix, swap_file_name, temp_file_name};

    let env = TestEnv::new(true).await;
    let job_id = "sftp-o1-cleanup-job";
    let job8 = job_prefix(job_id);
    let tmp_name = temp_file_name(&job8, "op-target");
    let other_tmp = temp_file_name(&job8, "op-other");
    let swap_name = swap_file_name(&job8, "op-target");
    let case_name = case_file_name(&job8, "op-target");

    env.seed_local(&format!("a/b/{tmp_name}"), b"partial");
    env.seed_local(&format!("a/b/{other_tmp}"), b"other");
    env.seed_local(&format!("a/b/{swap_name}"), b"swap");
    env.seed_local(&format!("a/b/{case_name}"), b"case");
    env.seed_local("unrelated/keep.txt", b"keep");

    let ep = env.endpoint_with(|ep| ep.with_job_id(job_id));
    ep.probe_root().await.expect("probe succeeds");

    // Any `readdir` call will immediately fail the test.
    env.server.faults().arm_fail_readdir_on_nth_call(1);

    assert!(
        ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-target")
            .await
            .expect("targeted SFTP cleanup succeeds without readdir")
    );
    assert!(
        !ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-target")
            .await
            .expect("repeat targeted SFTP cleanup is idempotent")
    );
    assert!(
        !ep.cleanup_temp_file(&rel("missing/file.txt"), "op-target")
            .await
            .expect("missing parent returns Ok(false)")
    );
    assert!(env.read_local(&format!("a/b/{tmp_name}")).is_none());
    assert!(env.read_local(&format!("a/b/{other_tmp}")).is_some());
    assert!(env.read_local(&format!("a/b/{swap_name}")).is_some());
    assert!(env.read_local(&format!("a/b/{case_name}")).is_some());
    assert!(env.read_local("unrelated/keep.txt").is_some());

    // Refuse symlink at temp path without deleting its target.
    let outside = TempDir::new("sftp-clean-outside");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"keep-me").unwrap();
    let sym_name = temp_file_name(&job8, "op-sym");
    let sym_path = env.root.join("a/b").join(&sym_name);
    if try_create_symlink(&secret, &sym_path) {
        assert!(matches!(
            ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-sym").await,
            Err(StorageError::PermissionDenied(_))
        ));
        assert_eq!(std::fs::read(&secret).unwrap(), b"keep-me");
    }

    env.server.shutdown();
}

#[tokio::test]
async fn scan_fans_out_concurrently_across_pool_bounded_by_max_concurrency() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use sumsync_storage::{ScanOptions, ScanResult};

    let env = TestEnv::new(true).await;
    for i in 0..6 {
        env.seed_local(&format!("d{i}/f{i}.txt"), b"ok");
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    env.server.set_opendir_barrier(["d0", "d1", "d2"], barrier);
    env.server.reset_peak_opendir_in_flight();

    let ep = env.endpoint().with_max_concurrency(3);
    let discovered = Arc::new(AtomicUsize::new(0));
    let options = ScanOptions {
        prune_rules: None,
        discovered: Some(Arc::clone(&discovered)),
    };

    let ScanResult::Full { snapshot, .. } = tokio::time::timeout(
        Duration::from_secs(10),
        ep.scan_with_options(None, &options),
    )
    .await
    .expect("concurrent SFTP scan must not deadlock on 3-way opendir barrier")
    .expect("scan succeeds") else {
        panic!("expected Full scan");
    };

    let peak = env.server.peak_opendir_in_flight();
    assert!(
        (2..=3).contains(&peak),
        "expected peak opendir in-flight in [2, 3], got {peak}"
    );
    assert_eq!(snapshot.entries.len(), 12, "6 dirs + 6 files");
    assert!(discovered.load(Ordering::Relaxed) >= 12);

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_deterministic_ordering_issues_pruning_and_barriers() {
    use std::time::Duration;
    use sumsync_model::policy::FilterRules;
    use sumsync_storage::{ScanOptions, ScanResult};

    let env = TestEnv::new(true).await;
    env.seed_local("alpha/a.txt", b"a");
    env.seed_local("beta/b.txt", b"b");
    env.seed_local("gamma/g.txt", b"g");
    env.seed_local("denied/secret.txt", b"s");
    env.seed_local("excluded/skip.txt", b"x");
    env.server.add_unreadable_dir("denied");
    env.server.inject_raw_sibling_names(
        "alpha",
        vec!["caf\u{00E9}.txt".to_owned(), "cafe\u{0301}.txt".to_owned()],
    );
    env.server.inject_raw_sibling_names(
        "gamma",
        vec![
            "r\u{00E9}sume.txt".to_owned(),
            "re\u{0301}sume.txt".to_owned(),
        ],
    );

    let rules = Arc::new(
        FilterRules {
            include_globs: Vec::new(),
            exclude_globs: vec!["excluded/**".to_owned()],
            min_size: None,
            max_size: None,
        }
        .compile(None)
        .expect("compile filter rules"),
    );
    let options = ScanOptions::pruned_by(rules);

    let serial_ep = env.endpoint().with_max_concurrency(1);
    let ScanResult::Full {
        snapshot: serial_snap,
        ..
    } = serial_ep
        .scan_with_options(None, &options)
        .await
        .expect("serial SFTP scan")
    else {
        panic!("expected Full scan");
    };

    // Stagger opendir completion order in reverse of lexicographic order.
    env.server
        .set_opendir_delay("alpha", Duration::from_millis(80));
    env.server
        .set_opendir_delay("beta", Duration::from_millis(25));
    env.server
        .set_opendir_delay("gamma", Duration::from_millis(5));

    let conc_ep = env.endpoint().with_max_concurrency(4);
    let ScanResult::Full {
        snapshot: conc_snap,
        ..
    } = conc_ep
        .scan_with_options(None, &options)
        .await
        .expect("concurrent SFTP scan")
    else {
        panic!("expected Full scan");
    };

    assert_eq!(conc_snap.entries, serial_snap.entries);
    assert_eq!(
        conc_snap.pruned_excluded_dirs,
        serial_snap.pruned_excluded_dirs
    );
    assert_eq!(conc_snap.issues, serial_snap.issues);
    assert!(conc_snap.pruned_excluded_dirs.contains(&rel("excluded")));
    assert!(!conc_snap.entries.contains_key(&rel("excluded/skip.txt")));
    assert!(!conc_snap.entries.contains_key(&rel("denied/secret.txt")));
    assert!(
        !conc_snap
            .entries
            .contains_key(&rel("alpha/caf\u{00E9}.txt"))
    );
    assert!(
        !conc_snap
            .entries
            .contains_key(&rel("gamma/r\u{00E9}sume.txt"))
    );
    assert!(conc_snap.entries.contains_key(&rel("beta/b.txt")));

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_follow_symlinks_diamond_and_ancestor_cycle() {
    use sumsync_storage::ScanResult;

    let env = TestEnv::new(true).await;
    let outside = TempDir::new("sftp-conc-follow-outside");
    std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();

    env.seed_local("shared/data.txt", b"shared-data");
    env.seed_local("cycle/leaf.txt", b"leaf");
    let shared_dir = env.root.join("shared");
    let cycle_dir = env.root.join("cycle");

    if !try_create_symlink(&shared_dir, &env.root.join("a_link_shared"))
        || !try_create_symlink(&shared_dir, &env.root.join("b_link_shared"))
        || !try_create_symlink(&cycle_dir, &cycle_dir.join("self_loop"))
        || !try_create_symlink(outside.path(), &env.root.join("escape"))
    {
        env.server.shutdown();
        return;
    }

    let serial_ep = env
        .endpoint()
        .with_symlink_policy(SymlinkPolicy::Follow)
        .with_max_concurrency(1);
    let ScanResult::Full {
        snapshot: serial_snap,
        ..
    } = serial_ep.scan(None).await.expect("serial follow scan")
    else {
        panic!("expected Full scan");
    };

    let conc_ep = env
        .endpoint()
        .with_symlink_policy(SymlinkPolicy::Follow)
        .with_max_concurrency(4);
    let ScanResult::Full {
        snapshot: conc_snap,
        ..
    } = conc_ep.scan(None).await.expect("concurrent follow scan")
    else {
        panic!("expected Full scan");
    };

    let serial_keys: Vec<_> = serial_snap.entries.keys().cloned().collect();
    let conc_keys: Vec<_> = conc_snap.entries.keys().cloned().collect();
    assert_eq!(conc_keys, serial_keys);
    assert!(conc_snap.entries.contains_key(&rel("shared/data.txt")));
    assert!(
        conc_snap
            .entries
            .contains_key(&rel("a_link_shared/data.txt"))
    );
    assert!(
        conc_snap
            .entries
            .contains_key(&rel("b_link_shared/data.txt"))
    );
    assert!(conc_snap.entries.contains_key(&rel("cycle/leaf.txt")));
    assert_eq!(
        conc_snap.entries.get(&rel("cycle/self_loop")).unwrap().kind,
        EntryKind::Symlink,
        "ancestor cycle must remain a raw symlink without recursing"
    );
    assert_eq!(
        conc_snap.entries.get(&rel("escape")).unwrap().kind,
        EntryKind::Symlink,
        "escaping symlink must remain raw"
    );
    assert!(!conc_snap.entries.contains_key(&rel("escape/secret.txt")));

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_vanished_subdir_fails_closed() {
    let env = TestEnv::new(true).await;
    for i in 0..4 {
        env.seed_local(&format!("v{i}/f.txt"), b"ok");
    }
    env.server.add_vanished_dir("v2");

    let ep = env.endpoint().with_max_concurrency(4);
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "vanished subdir under concurrent SFTP scan must fail closed with Transient (I10), got: {err:?}"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_cancellation_stops_promptly_without_poisoning_pool() {
    use std::time::Duration;

    let env = TestEnv::new(true).await;
    for i in 0..6 {
        env.seed_local(&format!("c{i}/f.txt"), b"ok");
        env.server
            .set_opendir_delay(format!("c{i}"), Duration::from_secs(30));
    }

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let ep = env
        .endpoint()
        .with_max_concurrency(2)
        .with_cancel_signal(cancel_rx);

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = cancel_tx.send(true);
    });

    let err = tokio::time::timeout(Duration::from_secs(5), ep.scan(None))
        .await
        .expect("cancelled SFTP scan must abort promptly")
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(ref msg) if msg.contains("cancelled")),
        "expected cancellation error, got: {err:?}"
    );

    // Subsequent `stat` on the SAME endpoint (which had in-flight sessions aborted during scan
    // cancellation) must succeed cleanly without reusing a poisoned pooled session.
    let entry = tokio::time::timeout(Duration::from_secs(5), ep.stat(&rel("c0/f.txt")))
        .await
        .expect("stat after cancelled scan must not hang")
        .expect("stat after cancelled scan must succeed")
        .expect("c0/f.txt exists");
    assert_eq!(entry.size, 2);

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_respects_uncancellable_cleanup_scope() {
    use sumsync_storage::ScanResult;

    let env = TestEnv::new(true).await;
    for i in 0..4 {
        env.seed_local(&format!("u{i}/f.txt"), b"ok");
    }

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let _ = cancel_tx.send(true);
    let ep = env
        .endpoint()
        .with_max_concurrency(4)
        .with_cancel_signal(cancel_rx);

    let ScanResult::Full { snapshot, .. } =
        sumsync_storage::with_uncancellable_cleanup(ep.scan(None))
            .await
            .expect("concurrent SFTP scan inside cleanup scope must ignore cancel signal")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries.len(), 8, "4 dirs + 4 files");

    env.server.shutdown();
}

#[tokio::test]
async fn scan_concurrent_follow_symlink_realpath_transport_drop_retries_instead_of_dropping_subtree()
 {
    use sumsync_storage::ScanResult;

    let env = TestEnv::new(true).await;
    env.seed_local("target_dir/important.txt", b"must-not-vanish");
    let target_dir = env.root.join("target_dir");
    if !try_create_symlink(&target_dir, &env.root.join("link_dir")) {
        env.server.shutdown();
        return;
    }

    env.server
        .faults()
        .arm_drop_realpath_suffix_once("link_dir");
    let ep = env
        .endpoint()
        .with_symlink_policy(SymlinkPolicy::Follow)
        .with_max_concurrency(2)
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 2,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            request_timeout: std::time::Duration::from_secs(5),
            connect_timeout: std::time::Duration::from_secs(5),
        });

    let ScanResult::Full { snapshot, .. } = ep
        .scan(None)
        .await
        .expect("transport drop on followed symlink REALPATH must retry and succeed")
    else {
        panic!("expected Full scan");
    };
    assert!(
        snapshot
            .entries
            .contains_key(&rel("link_dir/important.txt")),
        "followed symlink subtree must not be silently omitted on transport drop (I2)"
    );

    env.server.shutdown();
}

// ============================================================================
// Pipelined SFTP read/write & short-read server coverage (Issue #153)
// ============================================================================

/// Source reader that emits fixed small chunks (simulating short `AsyncRead::read` returns so we
/// can verify `write_stream` accumulates up to `64 KiB` before sending each SFTP `WRITE` packet).
struct ChunkedSourceReader {
    data: Vec<u8>,
    pos: usize,
    max_chunk: usize,
}

impl tokio::io::AsyncRead for ChunkedSourceReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = self.data.len().saturating_sub(self.pos);
        if remaining == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let take = remaining.min(self.max_chunk).min(buf.remaining());
        let end = self.pos + take;
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        std::task::Poll::Ready(Ok(()))
    }
}

fn pipelined_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i.wrapping_mul(53).wrapping_add(17)) & 0xff).expect("masked"))
        .collect()
}

#[tokio::test]
async fn pipelined_multi_mib_upload_download_and_verify_read_back_match_blake3() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // 4 MiB + 13 bytes spans > 4 full 16-request pipeline windows with a partial tail chunk.
    let payload = pipelined_payload(4 * 1024 * 1024 + 13);
    let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);

    // 1. StreamHash upload + pipelined read_stream download.
    let receipt_sh = endpoint
        .write_stream(
            "op-pipe-sh",
            &rel("multi-sh.bin"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.clone()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("multi-MiB StreamHash upload");
    assert_eq!(receipt_sh.bytes_written, payload.len() as u64);
    assert_eq!(receipt_sh.verified_hash, Some(expected_hash.clone()));

    let mut downloaded = Vec::new();
    let mut reader = endpoint
        .read_stream(&rel("multi-sh.bin"), 0)
        .await
        .expect("read_stream open");
    reader.read_to_end(&mut downloaded).await.expect("read all");
    assert_eq!(downloaded, payload);

    // 2. VerifyReadBack exercises pipelined `hash_remote_file` before commit.
    let receipt_vrb = endpoint
        .write_stream(
            "op-pipe-vrb",
            &rel("multi-vrb.bin"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload.clone()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("multi-MiB VerifyReadBack upload");
    assert_eq!(receipt_vrb.bytes_written, payload.len() as u64);
    assert_eq!(receipt_vrb.verified_hash, Some(expected_hash));
    assert_no_temp_leftovers(&env, "");

    // 3. Exact-EOF read_stream returns 0 bytes cleanly.
    let mut eof_buf = Vec::new();
    let reads_before_eof = env.server.read_count();
    let mut eof_reader = endpoint
        .read_stream(&rel("multi-sh.bin"), payload.len() as u64)
        .await
        .expect("read_stream at exact EOF");
    eof_reader
        .read_to_end(&mut eof_buf)
        .await
        .expect("read EOF");
    assert_eq!(eof_buf, [] as [u8; 0]);
    assert_eq!(
        env.server.read_count(),
        reads_before_eof,
        "exact-EOF read_stream must not issue wasted SFTP READ RPCs"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn pipelined_write_accumulates_short_source_reads_to_64k() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // 1 MiB delivered in 4 KiB AsyncRead returns must produce exactly 16 x 64 KiB WRITE RPCs.
    let payload = pipelined_payload(1024 * 1024);
    let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let writes_before = env.server.write_count();

    let source: BoxAsyncRead = Box::pin(ChunkedSourceReader {
        data: payload.clone(),
        pos: 0,
        max_chunk: 4 * 1024,
    });
    let receipt = endpoint
        .write_stream(
            "op-accum",
            &rel("accum.bin"),
            payload.len() as u64,
            1_700_000_000_000,
            source,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash),
        )
        .await
        .expect("accumulated upload succeeds");
    assert_eq!(receipt.bytes_written, payload.len() as u64);
    assert_eq!(
        env.server.write_count() - writes_before,
        16,
        "short 4 KiB reads must accumulate into 64 KiB SFTP WRITE packets"
    );
    assert_eq!(
        env.read_local("accum.bin").as_deref(),
        Some(payload.as_slice())
    );

    env.server.shutdown();
}

#[tokio::test]
async fn pipelined_read_and_hash_handle_short_sftp_read_caps() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    // 1.5 MiB + 777 bytes against servers capping reads at 32 KiB, 17_000 bytes, and 4 KiB.
    let payload = pipelined_payload(1_572_864 + 777);
    let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    env.seed_local("short.bin", &payload);

    for cap in [32 * 1024, 17_000, 4 * 1024] {
        env.server.set_max_read_len(cap);

        // Full read from offset 0.
        let mut out = Vec::new();
        let mut reader = endpoint
            .read_stream(&rel("short.bin"), 0)
            .await
            .expect("open short read");
        reader.read_to_end(&mut out).await.expect("read all");
        assert_eq!(
            out, payload,
            "short-read cap {cap} must preserve exact bytes from offset 0"
        );

        // Mid-file read from non-aligned offset.
        let offset = 123_457u64;
        let mut tail = Vec::new();
        let mut tail_reader = endpoint
            .read_stream(&rel("short.bin"), offset)
            .await
            .expect("open mid-file short read");
        tail_reader.read_to_end(&mut tail).await.expect("read tail");
        assert_eq!(
            tail,
            payload[usize::try_from(offset).expect("fits")..],
            "short-read cap {cap} must preserve exact bytes from non-zero offset"
        );

        // VerifyReadBack / compute_temp_hash over short-read server.
        let receipt = endpoint
            .write_stream(
                &format!("op-short-{cap}"),
                &rel(&format!("vrb-short-{cap}.bin")),
                payload.len() as u64,
                1_700_000_000_000,
                stream_of(payload.clone()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::with_hash(expected_hash.clone()),
            )
            .await
            .expect("VerifyReadBack over short-read server");
        assert_eq!(receipt.verified_hash, Some(expected_hash.clone()));
    }
    assert_no_temp_leftovers(&env, "");

    env.server.shutdown();
}

#[tokio::test]
async fn pipelined_write_overflow_midstream_fault_and_hook_abort_clean_up_temp() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    env.seed_local("target.bin", b"untouched-original");
    let existing = endpoint
        .stat(&rel("target.bin"))
        .await
        .unwrap()
        .expect("existing target");
    let expected_target = ExpectedEntryState::from_entry(&existing);

    // 1. Source yields MORE bytes than `total_size` after filling > 1 pipeline window.
    let big_payload = pipelined_payload(2 * 1024 * 1024 + 100);
    let declared_size = 2 * 1024 * 1024u64;
    let err = endpoint
        .write_stream(
            "op-overflow",
            &rel("target.bin"),
            declared_size,
            1_700_000_000_000,
            stream_of(big_payload.clone()),
            Some(&expected_target),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::VerificationMismatch { .. }),
        "expected VerificationMismatch on bytes_written > total_size, got {err:?}"
    );
    assert_eq!(
        env.read_local("target.bin").as_deref(),
        Some(&b"untouched-original"[..])
    );
    assert_no_temp_leftovers(&env, "");

    // 2. Mid-stream write fault inside a multi-MiB pipelined upload (fails on 10th write).
    env.server.faults().arm_fail_write_on_nth(10);
    let err = endpoint
        .write_stream(
            "op-pipe-fault",
            &rel("target.bin"),
            big_payload.len() as u64,
            1_700_000_000_000,
            stream_of(big_payload.clone()),
            Some(&expected_target),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    env.server.faults().disarm_fail_write();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on mid-stream write failure, got {err:?}"
    );
    assert_eq!(
        env.read_local("target.bin").as_deref(),
        Some(&b"untouched-original"[..])
    );
    assert_no_temp_leftovers(&env, "");

    // 3. PreCommitHook abort after all pipelined writes drained.
    let err = endpoint
        .write_stream(
            "op-pipe-hook-abort",
            &rel("target.bin"),
            big_payload.len() as u64,
            1_700_000_000_000,
            stream_of(big_payload),
            Some(&expected_target),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("target.bin"),
                    reason: "source mutated mid-read".to_owned(),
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
        env.read_local("target.bin").as_deref(),
        Some(&b"untouched-original"[..])
    );
    assert_no_temp_leftovers(&env, "");

    env.server.shutdown();
}

#[tokio::test]
async fn verify_read_back_rejects_oversized_temp_including_zero_byte_target() {
    use std::io::Write;

    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    let job8 = endpoint.job8().to_owned();

    // Case 1: declared `total_size == 0`, temp file corrupted with trailing bytes before Phase 5.
    let empty_hash = sumsync_storage::compute_bytes_hash(&[], HashAlgorithm::Blake3);
    let temp_zero = env
        .root
        .join(&format!(".sumsync.tmp.{job8}.op-zero-corrupt"));
    let err = endpoint
        .write_stream(
            "op-zero-corrupt",
            &rel("zero.bin"),
            0,
            1_700_000_000_000,
            stream_of(Vec::new()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new({
                let temp_zero = temp_zero.clone();
                let empty_hash = empty_hash.clone();
                move || {
                    let temp_zero = temp_zero.clone();
                    let empty_hash = empty_hash.clone();
                    async move {
                        let mut f = fs::OpenOptions::new()
                            .append(true)
                            .open(&temp_zero)
                            .expect("open staged zero temp");
                        f.write_all(b"trailing-corruption")
                            .expect("corrupt staged temp");
                        Ok(Some(empty_hash))
                    }
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::VerificationMismatch { .. }),
        "VerifyReadBack must reject oversized 0-byte temp file, got {err:?}"
    );
    assert!(env.read_local("zero.bin").is_none());
    assert_no_temp_leftovers(&env, "");

    // Case 2: non-empty declared `total_size` (128 KiB), temp file has trailing garbage appended.
    let payload = pipelined_payload(128 * 1024);
    let payload_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let temp_nonempty = env.root.join(&format!(".sumsync.tmp.{job8}.op-grown-temp"));
    let err = endpoint
        .write_stream(
            "op-grown-temp",
            &rel("nonempty.bin"),
            payload.len() as u64,
            1_700_000_000_000,
            stream_of(payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new({
                let temp_nonempty = temp_nonempty.clone();
                let payload_hash = payload_hash.clone();
                move || {
                    let temp_nonempty = temp_nonempty.clone();
                    let payload_hash = payload_hash.clone();
                    async move {
                        let mut f = fs::OpenOptions::new()
                            .append(true)
                            .open(&temp_nonempty)
                            .expect("open staged temp");
                        f.write_all(b"extra-bytes-past-eof")
                            .expect("append trailing bytes");
                        Ok(Some(payload_hash))
                    }
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::VerificationMismatch { .. }),
        "VerifyReadBack must reject oversized non-empty temp file, got {err:?}"
    );
    assert!(env.read_local("nonempty.bin").is_none());
    assert_no_temp_leftovers(&env, "");

    env.server.shutdown();
}

#[tokio::test]
async fn compute_temp_hash_hashes_true_eof_when_lstat_underreports_size() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");
    let job8 = endpoint.job8().to_owned();

    let payload = pipelined_payload(150_000);
    let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let temp_name = format!(".sumsync.tmp.{job8}.op-stale-temp");
    env.seed_local(&temp_name, &payload);

    for fake_size in [0u64, 17u64, 64 * 1024] {
        env.server
            .set_override_lstat_size(Some((&temp_name, fake_size)));
        let got = endpoint
            .compute_temp_hash("op-stale-temp", &rel("file.bin"), HashAlgorithm::Blake3)
            .await
            .expect("compute_temp_hash succeeds");
        assert_eq!(
            got, expected_hash,
            "compute_temp_hash must hash to true EOF even when lstat reports {fake_size} bytes"
        );
    }
    env.server.set_override_lstat_size(None);

    env.server.shutdown();
}

#[tokio::test]
async fn read_stream_handles_omitted_attr_size_and_fails_on_truncation_or_growth() {
    let env = TestEnv::new(true).await;
    let endpoint = env.endpoint();
    endpoint.probe_root().await.expect("probe_root");

    let payload = pipelined_payload(200_000);
    env.seed_local("dynamic.bin", &payload);

    // 1. Server omits `SSH_FILEXFER_ATTR_SIZE` (`size: None`) -> MUST stream full file to EOF.
    env.server.set_omit_attr_size(true);
    let mut out = Vec::new();
    let mut reader = endpoint
        .read_stream(&rel("dynamic.bin"), 0)
        .await
        .expect("open read_stream without attrs.size");
    reader
        .read_to_end(&mut out)
        .await
        .expect("read full file without attrs.size");
    assert_eq!(
        out, payload,
        "omitted attrs.size must never truncate read_stream to 0 bytes"
    );
    let offset = 70_000usize;
    let mut tail = Vec::new();
    let mut tail_reader = endpoint
        .read_stream(&rel("dynamic.bin"), offset as u64)
        .await
        .expect("open offset read_stream without attrs.size");
    tail_reader
        .read_to_end(&mut tail)
        .await
        .expect("read tail without attrs.size");
    assert_eq!(tail, payload[offset..]);
    env.server.set_omit_attr_size(false);

    // 2. Mid-read truncation: `lstat` claims more bytes than exist on disk -> MUST fail closed.
    env.server
        .set_override_lstat_size(Some(("dynamic.bin", payload.len() as u64 + 100)));
    let mut truncated_reader = endpoint
        .read_stream(&rel("dynamic.bin"), 0)
        .await
        .expect("open read_stream");
    let mut buf = Vec::new();
    let err = truncated_reader
        .read_to_end(&mut buf)
        .await
        .expect_err("mid-read truncation must fail closed");
    assert!(
        err.to_string().contains("truncated"),
        "expected truncation error, got {err}"
    );

    // 3. Mid-read growth: `lstat` claims fewer bytes than exist on disk -> MUST fail closed.
    env.server
        .set_override_lstat_size(Some(("dynamic.bin", payload.len() as u64 - 100)));
    let mut grown_reader = endpoint
        .read_stream(&rel("dynamic.bin"), 0)
        .await
        .expect("open read_stream");
    let mut buf = Vec::new();
    let err = grown_reader
        .read_to_end(&mut buf)
        .await
        .expect_err("mid-read growth must fail closed");
    assert!(
        err.to_string().contains("grew"),
        "expected growth error, got {err}"
    );
    env.server.set_override_lstat_size(None);

    env.server.shutdown();
}

#[tokio::test]
async fn sftp_list_dir_and_list_root_dir_contract() {
    let env = TestEnv::new(true).await;
    env.seed_local("top.txt", b"top");
    env.seed_local("sub/a.txt", b"alpha");
    env.seed_local("sub/nested/deep.txt", b"deep");
    std::fs::create_dir_all(env.root.join("empty")).unwrap();

    let ep = env.endpoint();
    ep.probe_root().await.expect("probe succeeds");

    // 1. Missing directory, regular file, and path under a regular-file ancestor return Ok(None).
    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt/child")).await.unwrap().is_none());

    // 2. Empty directory returns Ok(Some([])).
    let empty = ep
        .list_dir(&rel("empty"))
        .await
        .unwrap()
        .expect("empty exists");
    assert_eq!(empty.len(), 0);

    // 3. Non-recursive listing of `sub`.
    let sub = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
    let mut sub_summary: Vec<(String, EntryKind)> = sub
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_summary.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_summary,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File),
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    // 4. list_root_dir lists immediate root entries non-recursively.
    let root = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<String> = root.iter().map(|e| e.path.as_str().to_owned()).collect();
    root_names.sort();
    assert_eq!(
        root_names,
        vec!["empty".to_owned(), "sub".to_owned(), "top.txt".to_owned()]
    );

    // 5. Symlink handling: symlink child is reported without following, list_dir on symlink returns
    //    Ok(None), and symlink ancestor fails closed with PermissionDenied.
    let link_path = env.root.join("sub/dir_link");
    if try_create_symlink(&env.root.join("sub/nested"), &link_path) {
        let with_link = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
        assert!(
            with_link
                .iter()
                .any(|e| e.path == rel("sub/dir_link") && e.kind == EntryKind::Symlink)
        );
        assert!(ep.list_dir(&rel("sub/dir_link")).await.unwrap().is_none());
        assert!(matches!(
            ep.list_dir(&rel("sub/dir_link/deep.txt"))
                .await
                .unwrap_err(),
            StorageError::PermissionDenied(_)
        ));
    }

    // 6. NFC collision fails closed with StorageError::Permanent when host FS allows distinct NFC/NFD.
    let nfc_dir = env.root.join("nfc_box");
    std::fs::create_dir_all(&nfc_dir).unwrap();
    std::fs::write(nfc_dir.join("Caf\u{00E9}.txt"), b"nfc").unwrap();
    let wrote_distinct = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(nfc_dir.join("Cafe\u{0301}.txt"))
        .is_ok();
    if wrote_distinct {
        assert!(matches!(
            ep.list_dir(&rel("nfc_box")).await.unwrap_err(),
            StorageError::Permanent(_)
        ));
    }

    env.server.shutdown();
}
