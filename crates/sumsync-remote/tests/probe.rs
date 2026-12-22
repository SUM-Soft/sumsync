//! Tests for the shared dynamic two-file case-sensitivity probe
//! (`sumsync_remote::common::probe_case_sensitivity`, `docs/specs/remote.md` §8.3.1,
//! Invariant **I6**): case-sensitive narrowing from a `UnicodeFull` start, case-insensitive
//! aliasing fallback, read-only / I/O-error fail-safe fallback, and guaranteed O(1) cleanup.
//!
//! The probe is driven through the raw [`sumsync_storage::CaseProbeOps`] trait — no
//! `write_stream` staging (which would self-collide when the staging op-id equals the probe
//! filename), no `UnicodeFull` case-collision preconditions (which would pin every
//! not-yet-probed endpoint to the fallback even on case-sensitive roots), and no recursive
//! `cleanup_temp_files` scans.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sumsync_model::{CaseFoldingMode, EndpointCapabilities, RelPath, SymlinkPolicy};
use sumsync_remote::common::probe_case_sensitivity;
use sumsync_storage::{CaseProbeOps, LocalEndpoint, StorageEndpoint, StorageError};

// ============================================================================
// Mock endpoint simulating remote case-folding behaviors
// ============================================================================

/// Simulated remote case behavior for [`MockEndpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockBehavior {
    /// Strictly case-sensitive keys (exact-name matching): both probe names coexist.
    CaseSensitive,
    /// Case-insensitive keys (ASCII-folded matching): both probe names alias to ONE entry
    /// (last write wins), simulating case-insensitive NAS/SFTP/WebDAV roots.
    CaseInsensitive,
    /// Every probe write fails with `PermissionDenied` (read-only / denied mount).
    WriteDenied,
    /// Writes succeed but probe reads fail (simulates post-write read errors).
    ReadDenied,
}

/// Minimal deterministic [`CaseProbeOps`] mock. Like every un-probed remote backend it
/// starts from `CaseFoldingMode::UnicodeFull` capabilities; the raw probe ops deliberately
/// apply NO case-folding preconditions (the probe IS the case-behavior detector).
struct MockEndpoint {
    behavior: MockBehavior,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    removes: Arc<Mutex<usize>>,
}

impl MockEndpoint {
    fn new(behavior: MockBehavior) -> Self {
        Self {
            behavior,
            files: Arc::new(Mutex::new(HashMap::new())),
            removes: Arc::new(Mutex::new(0)),
        }
    }

    fn files(&self) -> HashMap<String, Vec<u8>> {
        self.files.lock().unwrap().clone()
    }

    fn removes(&self) -> usize {
        *self.removes.lock().unwrap()
    }

    fn storage_key(&self, path: &RelPath) -> String {
        match self.behavior {
            MockBehavior::CaseInsensitive => path.as_str().to_ascii_lowercase(),
            _ => path.as_str().to_owned(),
        }
    }
}

#[async_trait]
impl CaseProbeOps for MockEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        if self.behavior == MockBehavior::WriteDenied {
            return Err(StorageError::PermissionDenied(
                "mock write denied".to_owned(),
            ));
        }
        self.files
            .lock()
            .unwrap()
            .insert(self.storage_key(path), content.to_vec());
        Ok(())
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        if self.behavior == MockBehavior::ReadDenied {
            return Err(StorageError::Transient("mock read denied".to_owned()));
        }
        self.files
            .lock()
            .unwrap()
            .get(&self.storage_key(path))
            .cloned()
            .ok_or_else(|| StorageError::Permanent(format!("mock probe file '{path}' not found")))
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .contains_key(&self.storage_key(path)))
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        *self.removes.lock().unwrap() += 1;
        self.files.lock().unwrap().remove(&self.storage_key(path));
        Ok(())
    }
}

// ============================================================================
// Mock-based probe tests (deterministic on every platform)
// ============================================================================

const JOB_ID: &str = "probe-job-01";

#[tokio::test]
async fn case_sensitive_root_narrows_to_none_from_unicode_full_start() {
    // The raw probe ops apply NO case-folding preconditions, so a case-sensitive root
    // narrows to `None` regardless of the endpoint's (un-probed) UnicodeFull start —
    // see `local_endpoint_probe_narrows_from_unicode_full_on_case_sensitive_root` for the
    // real-endpoint proof.
    let ep = MockEndpoint::new(MockBehavior::CaseSensitive);

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    assert_eq!(mode, CaseFoldingMode::None);
    // O(1) cleanup: exactly two direct removes (never recursive cleanup scans)...
    assert_eq!(
        ep.removes(),
        2,
        "cleanup must remove exactly the two probe files"
    );
    // ...and no probe leftovers.
    assert!(ep.files().is_empty(), "probe leftovers: {:?}", ep.files());
}

#[tokio::test]
async fn case_insensitive_aliasing_falls_back_to_unicode_full() {
    let ep = MockEndpoint::new(MockBehavior::CaseInsensitive);

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    // Both probe writes alias to the SAME entry (last write wins with marker "A"), so the
    // read-back detects the collision and retains the conservative fail-safe default (I6).
    assert_eq!(mode, CaseFoldingMode::UnicodeFull);
    assert_eq!(ep.removes(), 2);
    assert!(ep.files().is_empty(), "probe leftovers: {:?}", ep.files());
}

#[tokio::test]
async fn write_denied_falls_back_conservatively() {
    let ep = MockEndpoint::new(MockBehavior::WriteDenied);

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    assert_eq!(mode, CaseFoldingMode::UnicodeFull);
    // Cleanup still runs (O(1), idempotent) even though no probe file exists.
    assert_eq!(ep.removes(), 2);
    assert!(ep.files().is_empty());
}

#[tokio::test]
async fn read_error_still_cleans_up_and_falls_back() {
    let ep = MockEndpoint::new(MockBehavior::ReadDenied);

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    // Writes succeeded but read-back failed; guaranteed cleanup MUST still run.
    assert_eq!(mode, CaseFoldingMode::UnicodeFull);
    assert_eq!(ep.removes(), 2);
    assert!(ep.files().is_empty(), "probe leftovers: {:?}", ep.files());
}

// ============================================================================
// Real LocalEndpoint probe tests (raw CaseProbeOps, no staging / no pre-checks)
// ============================================================================

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_remote_probe_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create probe temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn count_caseprobe_leftovers(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read probe dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains("caseprobe"))
        .count()
}

/// The probe MUST narrow a `UnicodeFull`-starting endpoint to `CaseFoldingMode::None` on a
/// case-sensitive root (Linux ext4 CI) and retain `CaseFoldingMode::UnicodeFull` on
/// case-insensitive roots (Windows NTFS), with O(1) cleanup leaving the root empty. A
/// `write_stream`-based probe with `UnicodeFull` case-collision pre-checks would wrongly
/// force `UnicodeFull` here and is caught by the Linux assertion.
#[tokio::test]
async fn local_endpoint_probe_narrows_from_unicode_full_on_case_sensitive_root() {
    let dir = TempDir::new("host");
    let ep = LocalEndpoint::new("local", &dir.path)
        .expect("open local endpoint")
        .with_job_id(JOB_ID)
        .with_symlink_policy(SymlinkPolicy::Skip)
        // Start from UnicodeFull (like every un-probed remote backend / macOS APFS default):
        // the raw probe ops must NOT apply case-collision pre-checks against this.
        .with_capabilities(EndpointCapabilities::macos_apfs());
    assert_eq!(
        ep.capabilities().case_folding,
        CaseFoldingMode::UnicodeFull,
        "test endpoint must start from UnicodeFull"
    );

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    #[cfg(target_os = "linux")]
    assert_eq!(
        mode,
        CaseFoldingMode::None,
        "Linux CI roots (ext4) are case-sensitive; a UnicodeFull-start endpoint MUST narrow \
         to CaseFoldingMode::None (case-collision pre-checks would wrongly pin UnicodeFull)"
    );
    #[cfg(target_os = "windows")]
    assert_eq!(
        mode,
        CaseFoldingMode::UnicodeFull,
        "Windows NTFS roots are case-insensitive; the probe MUST retain CaseFoldingMode::UnicodeFull"
    );
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    assert!(
        matches!(mode, CaseFoldingMode::None | CaseFoldingMode::UnicodeFull),
        "macOS APFS case behavior is volume-dependent; either mode is acceptable"
    );

    // The probe result is stable across repeated probes.
    let mode_again = probe_case_sensitivity(&ep, JOB_ID).await;
    assert_eq!(mode, mode_again);

    // O(1) cleanup: both probe files removed, root left empty (no recursive-scan remnants).
    assert_eq!(
        count_caseprobe_leftovers(&dir.path),
        0,
        "probe must clean up all probe temp files"
    );
    assert_eq!(
        std::fs::read_dir(&dir.path)
            .expect("read probe dir")
            .count(),
        0,
        "probe cleanup must leave the root empty"
    );
}

/// Returns `true` when the process can read a `0o000` file (root / `CAP_DAC_OVERRIDE`),
/// which would bypass the read-only permission test below.
#[cfg(unix)]
fn running_with_dac_bypass() -> bool {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("dac-check");
    let probe_file = dir.path.join("dac-probe");
    if std::fs::write(&probe_file, b"x").is_err() {
        return false;
    }
    let _ = std::fs::set_permissions(&probe_file, std::fs::Permissions::from_mode(0o000));
    let readable = std::fs::File::open(&probe_file).is_ok();
    let _ = std::fs::remove_file(&probe_file);
    readable
}

#[cfg(unix)]
#[tokio::test]
async fn read_only_local_root_falls_back_to_unicode_full() {
    use std::os::unix::fs::PermissionsExt;

    if running_with_dac_bypass() {
        // Root / CAP_DAC_OVERRIDE bypasses DAC mode bits; the permission probe would be
        // meaningless, so skip the strict fallback assertion.
        return;
    }

    let dir = TempDir::new("read-only");
    let ep = LocalEndpoint::new("local", &dir.path)
        .expect("open local endpoint")
        .with_job_id(JOB_ID)
        .with_symlink_policy(SymlinkPolicy::Skip);

    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o555))
        .expect("make root read-only");

    let mode = probe_case_sensitivity(&ep, JOB_ID).await;

    // Restore write permissions BEFORE asserting so cleanup can run on every platform.
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700))
        .expect("restore root permissions");

    assert_eq!(
        mode,
        CaseFoldingMode::UnicodeFull,
        "read-only roots MUST retain the conservative fail-safe case folding (I6)"
    );
    assert_eq!(count_caseprobe_leftovers(&dir.path), 0);
}

// ============================================================================
// Issue #134 regression tests: concurrency, cleanup fail-closed & symlink traps
// ============================================================================

/// `CaseProbeOps` mock that returns `PermissionDenied` on every `probe_remove` call.
struct RemoveDeniedEndpoint {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

#[async_trait]
impl CaseProbeOps for RemoveDeniedEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        self.files
            .lock()
            .unwrap()
            .insert(path.as_str().to_owned(), content.to_vec());
        Ok(())
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        self.files
            .lock()
            .unwrap()
            .get(path.as_str())
            .cloned()
            .ok_or_else(|| StorageError::Permanent(format!("missing '{path}'")))
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        Ok(self.files.lock().unwrap().contains_key(path.as_str()))
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        Err(StorageError::PermissionDenied(format!(
            "cannot remove probe file '{path}'"
        )))
    }
}

#[tokio::test]
async fn cleanup_failure_fails_closed_to_unicode_full_and_reports_errors() {
    let ep = RemoveDeniedEndpoint {
        files: Arc::new(Mutex::new(HashMap::new())),
    };
    let outcome = sumsync_remote::common::probe_case_sensitivity_with_report(&ep, JOB_ID).await;
    assert_eq!(
        outcome.mode,
        CaseFoldingMode::UnicodeFull,
        "cleanup failure must fail closed to UnicodeFull even on a case-sensitive mock (I6)"
    );
    assert_eq!(
        outcome.cleanup_errors.len(),
        2,
        "both cleanup failures must be collected and surfaced: {:?}",
        outcome.cleanup_errors
    );
}

/// Deterministic interleaving mock: pauses Caller A after its `probe_write(upper)` until Caller B
/// writes its own lowercase probe file, reproducing the exact static-filename race from #134 on a
/// case-insensitive store.
struct InterleavingCaseInsensitiveMock {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    a_upper_written: Arc<tokio::sync::Notify>,
    b_lower_written: Arc<tokio::sync::Notify>,
    a_nonce: String,
    b_nonce: String,
}

#[async_trait]
impl CaseProbeOps for InterleavingCaseInsensitiveMock {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let key = path.as_str().to_ascii_lowercase();
        let name = path.as_str();
        self.files.lock().unwrap().insert(key, content.to_vec());
        if name.contains(&self.a_nonce) && name.ends_with("-A") {
            self.a_upper_written.notify_one();
            self.b_lower_written.notified().await;
        } else if name.contains(&self.b_nonce) && name.ends_with("-a") {
            self.b_lower_written.notify_one();
        }
        Ok(())
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let key = path.as_str().to_ascii_lowercase();
        self.files
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| StorageError::Permanent(format!("missing '{path}'")))
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let key = path.as_str().to_ascii_lowercase();
        Ok(self.files.lock().unwrap().contains_key(&key))
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let key = path.as_str().to_ascii_lowercase();
        self.files.lock().unwrap().remove(&key);
        Ok(())
    }
}

#[tokio::test]
async fn concurrent_case_probes_on_case_insensitive_mock_retain_unicode_full() {
    let a_nonce = "aaaa1111bbbb2222cccc3333dddd4444".to_owned();
    let b_nonce = "eeee5555ffff66667777888899990000".to_owned();
    let ep = Arc::new(InterleavingCaseInsensitiveMock {
        files: Arc::new(Mutex::new(HashMap::new())),
        a_upper_written: Arc::new(tokio::sync::Notify::new()),
        b_lower_written: Arc::new(tokio::sync::Notify::new()),
        a_nonce: a_nonce.clone(),
        b_nonce: b_nonce.clone(),
    });

    let ep_a = Arc::clone(&ep);
    let ep_b = Arc::clone(&ep);
    let task_a = tokio::spawn(async move {
        sumsync_remote::common::probe_case_sensitivity_with_nonce(ep_a.as_ref(), JOB_ID, &a_nonce)
            .await
    });
    let task_b = tokio::spawn(async move {
        ep_b.a_upper_written.notified().await;
        sumsync_remote::common::probe_case_sensitivity_with_nonce(ep_b.as_ref(), JOB_ID, &b_nonce)
            .await
    });

    let (res_a, res_b) = tokio::join!(task_a, task_b);
    assert_eq!(res_a.unwrap().mode, CaseFoldingMode::UnicodeFull);
    assert_eq!(res_b.unwrap().mode, CaseFoldingMode::UnicodeFull);
    assert!(
        ep.files.lock().unwrap().is_empty(),
        "concurrent probes must leave zero probe residue"
    );
}

/// Returns `true` when symlink creation succeeds on the current host (may fail on Windows without
/// Developer Mode / elevated privileges).
fn try_symlink_file(target: &std::path::Path, link: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[tokio::test]
async fn local_endpoint_probe_refuses_symlink_trap_and_preserves_outside_sentinel() {
    let dir = TempDir::new("local-symlink-root");
    let outside = TempDir::new("local-symlink-outside");
    let sentinel = outside.path.join("sentinel.txt");
    let original = b"outside-sentinel-do-not-touch".to_vec();
    std::fs::write(&sentinel, &original).expect("write sentinel");

    let job8 = sumsync_storage::job_prefix(JOB_ID);
    let nonce = "1234567890abcdef1234567890abcdef";
    let lower_name = sumsync_storage::temp_file_name(&job8, &format!("caseprobe-{nonce}-a"));
    let link_path = dir.path.join(&lower_name);
    if !try_symlink_file(&sentinel, &link_path) {
        return;
    }

    let ep = LocalEndpoint::new("local", &dir.path)
        .expect("open local endpoint")
        .with_job_id(JOB_ID)
        .with_symlink_policy(SymlinkPolicy::Skip);

    let lower_rel = RelPath::new(&lower_name).unwrap();
    assert!(ep.probe_write(&lower_rel, b"clobber").await.is_err());
    assert!(ep.probe_read(&lower_rel).await.is_err());
    assert!(!ep.probe_exists(&lower_rel).await.unwrap());
    assert!(matches!(
        ep.probe_remove(&lower_rel).await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Also verify the full driver fails closed on the trapped nonce.
    let outcome =
        sumsync_remote::common::probe_case_sensitivity_with_nonce(&ep, JOB_ID, nonce).await;
    assert_eq!(outcome.mode, CaseFoldingMode::UnicodeFull);
    assert_ne!(outcome.cleanup_errors, [] as [String; 0]);

    assert_eq!(
        std::fs::read(&sentinel).expect("read sentinel"),
        original,
        "outside sentinel MUST remain completely untouched"
    );
}

#[tokio::test]
async fn sftp_endpoint_probe_refuses_symlink_trap_and_preserves_outside_sentinel() {
    use secrecy::SecretString;
    use sumsync_remote::KnownHostsPolicy;
    use sumsync_remote::mock::TestSftpServer;
    use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig};
    use sumsync_storage::{MemorySecretStore, SecretStore};

    let root = TempDir::new("sftp-symlink-root");
    let outside = TempDir::new("sftp-symlink-outside");
    let sentinel = outside.path.join("sentinel.txt");
    let original = b"sftp-outside-sentinel-do-not-touch".to_vec();
    std::fs::write(&sentinel, &original).expect("write sentinel");

    let job8 = sumsync_storage::job_prefix(JOB_ID);
    let nonce = "fedcba0987654321fedcba0987654321";
    let lower_name = sumsync_storage::temp_file_name(&job8, &format!("caseprobe-{nonce}-a"));
    if !try_symlink_file(&sentinel, &root.path.join(&lower_name)) {
        return;
    }

    let server = TestSftpServer::start(root.path.clone(), true)
        .await
        .expect("start sftp server");
    let kh_dir = TempDir::new("sftp-symlink-kh");
    let kh_path = kh_dir.path.join("known_hosts");
    std::fs::write(
        &kh_path,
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
            "sumsync:remote:sftp:password:v1:probeprof",
            SecretString::from("pw"),
        )
        .await
        .unwrap();

    let ep = SftpEndpoint::new(
        "sftp-probe",
        SftpEndpointConfig {
            profile_name: "probeprof".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: server.port(),
            username: "testuser".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: KnownHostsPolicy::Strict,
            known_hosts_path: kh_path,
            secret_store: store,
        },
    )
    .unwrap()
    .with_job_id(JOB_ID);

    let lower_rel = RelPath::new(&lower_name).unwrap();
    assert!(matches!(
        ep.probe_write(&lower_rel, b"clobber").await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(matches!(
        ep.probe_read(&lower_rel).await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(!ep.probe_exists(&lower_rel).await.unwrap());
    assert!(matches!(
        ep.probe_remove(&lower_rel).await,
        Err(StorageError::PermissionDenied(_))
    ));

    let outcome =
        sumsync_remote::common::probe_case_sensitivity_with_nonce(&ep, JOB_ID, nonce).await;
    assert_eq!(outcome.mode, CaseFoldingMode::UnicodeFull);
    assert_ne!(outcome.cleanup_errors, [] as [String; 0]);

    assert_eq!(
        std::fs::read(&sentinel).expect("read sentinel"),
        original,
        "outside sentinel MUST remain completely untouched"
    );
    server.shutdown();
}
