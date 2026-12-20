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
