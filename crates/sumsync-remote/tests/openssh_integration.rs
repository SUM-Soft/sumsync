//! Real external OpenSSH `sshd` integration test for the pure-Rust SFTP backend
//! (`docs/specs/remote.md` §8.4.1, §8.5; Issue #108). Marked `#[ignore]` and driven entirely by
//! environment variables (matching how SumSync gates real-server tests), so it never runs in
//! standard CI but a developer (or a CI Docker OpenSSH service) can run it directly:
//!
//! ```text
//! cargo test -p sumsync-remote --test openssh_integration -- --ignored
//! ```
//!
//! # Environment variables
//!
//! | Variable | Required | Meaning |
//! |---|---|---|
//! | `SUMSYNC_OPENSSH_HOST` | yes | remote host name or address |
//! | `SUMSYNC_OPENSSH_PORT` | no | SSH port (default `22`) |
//! | `SUMSYNC_OPENSSH_USER` | yes | SSH username |
//! | `SUMSYNC_OPENSSH_KEY` | no | path to an OpenSSH/PEM private key (encrypted keys fetch their passphrase from the in-memory secret store) |
//! | `SUMSYNC_OPENSSH_PASSWORD` | no | SSH password (used when `SUMSYNC_OPENSSH_KEY` is unset) |
//! | `SUMSYNC_OPENSSH_ROOT` | no | base path on the server (default: the effective root) |
//!
//! Either `SUMSYNC_OPENSSH_KEY` or `SUMSYNC_OPENSSH_PASSWORD` must be set. When the env vars are
//! absent the test skips cleanly (diagnostic on stderr), so `-- --ignored` never fails spuriously
//! without a live server.
//!
//! Covers: `probe_root()` connectivity + `posix-rename@openssh.com` detection, `known_hosts` TOFU
//! (`accept_new`) + strict verification + MITM rejection, atomic overwrite via `posix-rename`, the
//! forced non-atomic delete+rename fallback, and `create_symlink`/`stat` round-tripping (which
//! validates OpenSSH's `SSH_FXP_SYMLINK` `(targetpath, linkpath)` argument order). The
//! Local <-> real OpenSSH SFTP **sync** invariants (I1/I2/I4) live in
//! `sumsync-runner/tests/step_8b_sftp_e2e.rs::real_openssh_local_sftp_sync_i1_i2_i4` (the strict
//! DAG forbids `sumsync-remote` depending on `sumsync-runner`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_model::{ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy};
use sumsync_remote::KnownHostsPolicy;
use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig, format_host_port};
use sumsync_storage::{
    CheckpointCallback, MemorySecretStore, PreCommitHook, SecretStore, StorageEndpoint,
    StorageError,
};

/// Throwaway ed25519 PUBLIC key used as the "wrong" host key for the MITM-rejection check (the
/// public counterpart of the in-repo test client key — not a real credential, and definitively
/// NOT the live server's host key).
const WRONG_HOST_KEY_OPENSSH: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE+6uzKBUV4Y/Z+Z5n2LBEq6rzu1A96J0ZE21IjxMaRw sumsync-test-plain@example";

/// Remote profile name for the live test (secret keys derive from it).
const PROFILE: &str = "openssh-live-it";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

/// Global monotonic sequence for unique temp-dir paths.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_openssh_it_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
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

/// Resolved live-server connection settings from the environment (see module docs).
struct OpenSshSettings {
    host: String,
    port: u16,
    user: String,
    auth: Auth,
    root: Option<String>,
}

enum Auth {
    KeyFile(PathBuf),
    Password(SecretString),
}

impl OpenSshSettings {
    /// Reads the env vars; returns `None` when the required vars are absent (the test skips).
    fn from_env() -> Option<Self> {
        let host = std::env::var("SUMSYNC_OPENSSH_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let user = std::env::var("SUMSYNC_OPENSSH_USER")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let port = std::env::var("SUMSYNC_OPENSSH_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(22);
        let root = std::env::var("SUMSYNC_OPENSSH_ROOT")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let key = std::env::var("SUMSYNC_OPENSSH_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let password = std::env::var("SUMSYNC_OPENSSH_PASSWORD")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let auth = match (key, password) {
            (Some(key), _) => Auth::KeyFile(key),
            (None, Some(pw)) => Auth::Password(SecretString::from(pw)),
            (None, None) => return None,
        };
        Some(Self {
            host,
            port,
            user,
            auth,
            root,
        })
    }

    /// Builds an [`SftpEndpoint`] against the live server with the given `known_hosts` policy/path
    /// and optional forced non-atomic rename.
    async fn endpoint(
        &self,
        known_hosts_path: PathBuf,
        policy: KnownHostsPolicy,
        forced_non_atomic: bool,
    ) -> SftpEndpoint {
        let (auth_method, private_key_path) = match &self.auth {
            Auth::KeyFile(path) => (SftpAuthMethod::KeyFile, Some(path.clone())),
            Auth::Password(_) => (SftpAuthMethod::Password, None),
        };
        let secret_store = std::sync::Arc::new(MemorySecretStore::new());
        if let Auth::Password(pw) = &self.auth {
            secret_store
                .set_secret(
                    &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
                    pw.clone(),
                )
                .await
                .expect("store live password");
        }
        let config = SftpEndpointConfig {
            profile_name: PROFILE.to_owned(),
            host: self.host.clone(),
            port: self.port,
            username: self.user.clone(),
            base_path: self.root.clone(),
            root_path: None,
            auth_method,
            private_key_path,
            known_hosts_policy: policy,
            known_hosts_path,
            secret_store,
        };
        let mut endpoint = SftpEndpoint::new("right", config).expect("build endpoint");
        if forced_non_atomic {
            endpoint = endpoint.with_forced_non_atomic();
        }
        endpoint
    }
}

/// Streams `content` into `path` via `write_stream` (with `StreamHash` + a matching source hash).
async fn write_file(
    endpoint: &SftpEndpoint,
    path: &RelPath,
    content: &[u8],
    expected: &ExpectedEntryState,
) {
    let hash = sumsync_storage::compute_bytes_hash(content, HashAlgorithm::Blake3);
    endpoint
        .write_stream(
            "op-live",
            path,
            content.len() as u64,
            1_700_000_000_000,
            Box::pin(std::io::Cursor::new(content.to_vec())),
            Some(expected),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(hash),
        )
        .await
        .expect("write_stream against the live server");
}

/// Reads a file back from the live server through `read_stream`.
async fn read_file(endpoint: &SftpEndpoint, path: &RelPath) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut stream = endpoint
        .read_stream(path, 0)
        .await
        .expect("read_stream from the live server");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read to end");
    buf
}

/// Deletes a live-server test artifact with a MATCHING precondition: `stat` the path
/// first and pass `ExpectedEntryState::from_entry(&entry)` when it exists. Passing
/// `ExpectedEntryState::absent()` for an existing entry always fails with
/// `PreconditionFailed`, leaving `sumsync-live-{atomic,nonatomic,link}.txt` behind and
/// breaking repeat runs (issue #108). The cleanup is asserted to succeed.
async fn delete_live_artifact(endpoint: &SftpEndpoint, path: &RelPath) {
    let expected = match endpoint
        .stat(path)
        .await
        .expect("stat live artifact before cleanup")
    {
        Some(entry) => ExpectedEntryState::from_entry(&entry),
        None => ExpectedEntryState::absent(),
    };
    endpoint
        .delete_entry_if_unchanged(path, &expected)
        .await
        .unwrap_or_else(|err| panic!("live artifact cleanup failed for '{path}': {err:?}"));
}

#[tokio::test]
#[ignore = "opt-in real OpenSSH sshd integration; requires SUMSYNC_OPENSSH_HOST/USER + (KEY|PASSWORD) env vars (see module docs)"]
#[allow(clippy::too_many_lines)]
async fn real_openssh_protocol_probe_known_hosts_rename_and_symlink() {
    let Some(settings) = OpenSshSettings::from_env() else {
        eprintln!(
            "skipping real OpenSSH test: set SUMSYNC_OPENSSH_HOST + SUMSYNC_OPENSSH_USER + \
             (SUMSYNC_OPENSSH_KEY | SUMSYNC_OPENSSH_PASSWORD) — see the module docs"
        );
        return;
    };

    let kh_dir = TempDir::new("kh");
    let host_token = format_host_port(&settings.host, settings.port);

    // ---- 1. known_hosts TOFU (`accept_new`) pins the live server host key. ----
    let kh_tofu = kh_dir.join("tofu_known_hosts");
    let tofu_endpoint = settings
        .endpoint(kh_tofu.clone(), KnownHostsPolicy::AcceptNew, false)
        .await;
    let info = tofu_endpoint.probe_root().await.expect("TOFU probe_root");
    assert!(
        !info.fingerprint.is_empty(),
        "probe_root must return a fingerprint"
    );
    let pinned = fs::read_to_string(&kh_tofu).expect("known_hosts pinned by TOFU");
    assert!(
        pinned.contains(&host_token),
        "TOFU must pin the live host token '{host_token}': {pinned}"
    );
    assert!(
        pinned.contains("ssh-"),
        "pinned line must carry a host key: {pinned}"
    );

    // ---- 2. Strict verification passes against the TOFU-pinned known_hosts. ----
    let strict_endpoint = settings
        .endpoint(kh_tofu.clone(), KnownHostsPolicy::Strict, false)
        .await;
    strict_endpoint
        .probe_root()
        .await
        .expect("strict probe_root against the pinned key");

    // ---- 3. MITM rejection: a WRONG key pinned for the live host fails closed (strict). ----
    let kh_mitm = kh_dir.join("mitm_known_hosts");
    fs::write(&kh_mitm, format!("{host_token} {WRONG_HOST_KEY_OPENSSH}\n"))
        .expect("write MITM known_hosts");
    let mitm_endpoint = settings
        .endpoint(kh_mitm, KnownHostsPolicy::Strict, false)
        .await;
    let mitm_err = mitm_endpoint.probe_root().await.unwrap_err();
    match mitm_err {
        StorageError::PermissionDenied(msg) => {
            let lower = msg.to_lowercase();
            assert!(
                lower.contains("mismatch") || lower.contains("man-in-the-middle"),
                "a changed host key must fail closed as a MITM mismatch: {msg}"
            );
        }
        other => panic!("expected PermissionDenied MITM mismatch, got {other:?}"),
    }

    // ---- 4. posix-rename@openssh.com detection + ATOMIC overwrite. ----
    // OpenSSH advertises posix-rename@openssh.com => supports_atomic_rename = true.
    assert!(
        strict_endpoint.capabilities().supports_atomic_rename,
        "OpenSSH advertises posix-rename@openssh.com; atomic rename must be detected true"
    );
    let atomic_path = rel("sumsync-live-atomic.txt");
    write_file(
        &strict_endpoint,
        &atomic_path,
        b"atomic-v1",
        &ExpectedEntryState::absent(),
    )
    .await;
    assert_eq!(
        read_file(&strict_endpoint, &atomic_path).await,
        b"atomic-v1"
    );
    // Overwrite through the atomic posix-rename path (expected target exists).
    let existing = strict_endpoint
        .stat(&atomic_path)
        .await
        .unwrap()
        .expect("atomic file exists");
    write_file(
        &strict_endpoint,
        &atomic_path,
        b"atomic-v2-overwritten",
        &ExpectedEntryState::from_entry(&existing),
    )
    .await;
    assert_eq!(
        read_file(&strict_endpoint, &atomic_path).await,
        b"atomic-v2-overwritten",
        "the atomic posix-rename overwrite must converge byte-for-byte"
    );

    // ---- 5. Forced non-atomic fallback (delete+rename) overwrite. ----
    let nonatomic_endpoint = settings
        .endpoint(kh_tofu.clone(), KnownHostsPolicy::Strict, true)
        .await;
    nonatomic_endpoint
        .probe_root()
        .await
        .expect("non-atomic probe_root");
    assert!(
        !nonatomic_endpoint.capabilities().supports_atomic_rename,
        "with_forced_non_atomic must keep supports_atomic_rename = false"
    );
    let na_path = rel("sumsync-live-nonatomic.txt");
    write_file(
        &nonatomic_endpoint,
        &na_path,
        b"na-v1",
        &ExpectedEntryState::absent(),
    )
    .await;
    let na_existing = nonatomic_endpoint
        .stat(&na_path)
        .await
        .unwrap()
        .expect("non-atomic file exists");
    write_file(
        &nonatomic_endpoint,
        &na_path,
        b"na-v2-overwritten",
        &ExpectedEntryState::from_entry(&na_existing),
    )
    .await;
    assert_eq!(
        read_file(&nonatomic_endpoint, &na_path).await,
        b"na-v2-overwritten",
        "the forced non-atomic delete+rename overwrite must converge byte-for-byte"
    );

    // ---- 6. create_symlink + stat round-trip (validates SSH_FXP_SYMLINK argument order). ----
    // The link must be created AT `sumsync-live-link.txt` POINTING TO the atomic target file
    // (not swapped). Real OpenSSH may restrict symlink creation; surface any error loudly.
    let link_path = rel("sumsync-live-link.txt");
    // Pre-clean a leftover link from a previous run with a MATCHING precondition (a
    // previous run may have been interrupted before its own cleanup), then create.
    delete_live_artifact(&strict_endpoint, &link_path).await;
    strict_endpoint
        .create_symlink(
            &link_path,
            "sumsync-live-atomic.txt",
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("create_symlink on the live server");
    let link_stat = strict_endpoint
        .stat(&link_path)
        .await
        .unwrap()
        .expect("symlink stat");
    assert_eq!(
        link_stat.symlink_target.as_deref(),
        Some("sumsync-live-atomic.txt"),
        "the symlink must point at the TARGET (OpenSSH SSH_FXP_SYMLINK argument order)"
    );
    // Cleanup the live artifacts (awaited + asserted so the deletes actually run; a
    // leftover artifact must never survive a successful run and break repeat runs).
    delete_live_artifact(&strict_endpoint, &link_path).await;
    delete_live_artifact(&strict_endpoint, &atomic_path).await;
    delete_live_artifact(&nonatomic_endpoint, &na_path).await;
}

/// Multi-MiB pipelined upload/download, `VerifyReadBack`, exact BLAKE3 equality, mid-stream
/// overflow (`bytes_written > total_size`), and `PreCommitHook` abort temp cleanup against a real
/// OpenSSH `sshd` (Issue #153).
#[tokio::test]
#[ignore = "opt-in real OpenSSH sshd integration; requires SUMSYNC_OPENSSH_HOST/USER + (KEY|PASSWORD) env vars (see module docs)"]
#[allow(clippy::too_many_lines)]
async fn real_openssh_pipelined_multi_mib_and_abort_cleanup() {
    let Some(settings) = OpenSshSettings::from_env() else {
        eprintln!(
            "skipping real OpenSSH pipelined test: set SUMSYNC_OPENSSH_HOST + SUMSYNC_OPENSSH_USER + \
             (SUMSYNC_OPENSSH_KEY | SUMSYNC_OPENSSH_PASSWORD) — see the module docs"
        );
        return;
    };

    let kh_dir = TempDir::new("kh-pipe");
    let endpoint = settings
        .endpoint(
            kh_dir.join("known_hosts"),
            KnownHostsPolicy::AcceptNew,
            false,
        )
        .await;
    endpoint.probe_root().await.expect("probe_root");

    let pipe_path = rel("sumsync-live-pipelined.bin");
    delete_live_artifact(&endpoint, &pipe_path).await;

    // 3 MiB + 137 bytes spans multiple full 16-request pipeline windows + partial tail chunk.
    let payload: Vec<u8> = (0usize..(3 * 1024 * 1024 + 137))
        .map(|i| u8::try_from((i.wrapping_mul(41).wrapping_add(19)) & 0xff).expect("masked"))
        .collect();
    let expected_hash = sumsync_storage::compute_bytes_hash(&payload, HashAlgorithm::Blake3);

    // 1. Multi-MiB VerifyReadBack upload (pipelines both write and read-back hash RPCs).
    let receipt = endpoint
        .write_stream(
            "op-live-pipe-vrb",
            &pipe_path,
            payload.len() as u64,
            1_700_000_000_000,
            Box::pin(std::io::Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_hash.clone()),
        )
        .await
        .expect("live multi-MiB VerifyReadBack upload");
    assert_eq!(receipt.bytes_written, payload.len() as u64);
    assert_eq!(receipt.verified_hash, Some(expected_hash));

    // 2. Multi-MiB pipelined read_stream download matches byte-for-byte.
    let downloaded = read_file(&endpoint, &pipe_path).await;
    assert_eq!(downloaded, payload, "live pipelined download mismatch");

    let existing = endpoint
        .stat(&pipe_path)
        .await
        .expect("stat pipelined file")
        .expect("exists");
    let expected_existing = ExpectedEntryState::from_entry(&existing);

    // 3. bytes_written > total_size aborts and cleans up temp, leaving target intact.
    let err = endpoint
        .write_stream(
            "op-live-overflow",
            &pipe_path,
            (2 * 1024 * 1024) as u64,
            1_700_000_000_000,
            Box::pin(std::io::Cursor::new(payload.clone())),
            Some(&expected_existing),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::VerificationMismatch { .. }),
        "expected VerificationMismatch on overflow, got {err:?}"
    );
    assert_eq!(
        endpoint
            .cleanup_temp_files(Some("op-live-overflow"))
            .await
            .expect("cleanup overflow"),
        0,
        "overflow write must clean up its staged temp file"
    );

    // 4. PreCommitHook abort leaves target intact and cleans up staged temp.
    let err = endpoint
        .write_stream(
            "op-live-hook-abort",
            &pipe_path,
            payload.len() as u64,
            1_700_000_000_000,
            Box::pin(std::io::Cursor::new(payload.clone())),
            Some(&expected_existing),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("sumsync-live-pipelined.bin"),
                    reason: "simulated mid-read source mutation".to_owned(),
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
        endpoint
            .cleanup_temp_files(Some("op-live-hook-abort"))
            .await
            .expect("cleanup hook abort"),
        0,
        "PreCommitHook abort must clean up its staged temp file"
    );
    assert_eq!(read_file(&endpoint, &pipe_path).await, payload);

    delete_live_artifact(&endpoint, &pipe_path).await;
}
