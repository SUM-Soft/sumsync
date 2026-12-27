//! In-process, filesystem-backed SFTP v3 server for SumSync integration tests
//! (`docs/specs/remote.md` §8.5). Built on `russh 0.67` (pure-Rust SSH server) +
//! `russh-sftp 4.0` (`russh_sftp::server`), serving a local temporary directory as the SFTP root.
//!
//! This is test infrastructure modelled on `sumsync-onedrive::mock` (the stateful Graph mock):
//! it lets the `sumsync-remote` and `sumsync-runner` test suites exercise the real SFTP protocol
//! end-to-end — strict `known_hosts` verification, dynamic `posix-rename@openssh.com` atomicity
//! probing, case-sensitivity probing, streaming writes, conditional mutations, and Local <-> SFTP
//! sync invariants (**I1**-**I4**, **I6**, **I8**, **I10**-**I12**) — on Windows, Linux, and macOS
//! without shelling out to an external `sshd`.
//!
//! The server accepts every username and accepts both password and public-key authentication
//! (tests configure `known_hosts` / agent / password auth explicitly). `advertise_posix_rename`
//! toggles whether `posix-rename@openssh.com` is advertised during `SSH_FXP_VERSION`, so the same
//! harness exercises both the atomic-rename and the forced non-atomic fallback paths.
//!
//! Deterministic fault/mode hooks (all cross-platform: Windows, Linux, macOS):
//! - [`TestSftpServer::add_unreadable_dir`]: configured relative paths deny `opendir` with
//!   `StatusCode::PermissionDenied` (**I10** subtree-barrier testing).
//! - [`TestSftpServer::faults`]: [`MockFaults`] arms a rename outage and/or a mid-stream write
//!   drop (fail-on-rename / fail-after-N-writes) for **I3** / **I4** crash + mid-stream tests.
//! - [`TestSftpServer::set_case_insensitive`]: case-insensitive path resolution (**I6** dynamic
//!   `probe_root()` + `CaseCollision` testing on Linux and Windows alike).
//! - [`TestSftpServer::inject_raw_sibling_names`]: raw/non-NFC listing-name injection so NFC
//!   collision pairs round-trip deterministically even on host filesystems that normalize or
//!   alias variant names (macOS APFS).
//! - [`TestSftpServer::read_count`] / [`TestSftpServer::write_count`]: request counters proving
//!   `StreamHash` writes never re-read the staged temp.
//!
//! The `russh` / `russh-sftp` server handler traits are RPITIT (they return `impl Future`), so
//! their synchronous filesystem hooks are necessarily written as `async fn`; the resulting
//! `unused_async_trait_impl` warning is a structural false positive here and is allowed
//! module-wide.
#![allow(clippy::unused_async_trait_impl)]

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use russh::keys::ssh_key::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// Throwaway ed25519 host key (OpenSSH PEM) generated ONLY for these tests — not a real
/// credential. The matching public key is what clients must pin in `known_hosts`.
const TEST_HOST_KEY_OPENSSH_PEM: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACASxvb9xAxb3JEDhyf0GTI4sYeH5OmvmEetStqOsXswrQAAAJgCg9j9AoPY
/QAAAAtzc2gtZWQyNTUxOQAAACASxvb9xAxb3JEDhyf0GTI4sYeH5OmvmEetStqOsXswrQ
AAAECkAL380MKMsBygz4A28YTXIJ37oxFyXyGWlsUWp0pe/xLG9v3EDFvckQOHJ/QZMjix
h4fk6a+YR61K2o6xezCtAAAAEGhvc3Rfa2V5QGV4YW1wbGUBAgMEBQ==
-----END OPENSSH PRIVATE KEY-----
";

/// `posix-rename@openssh.com` extension name (mirrors the client encoder; no flags on the wire).
const POSIX_RENAME: &str = "posix-rename@openssh.com";

/// Test-only fault-injection knobs shared by every session of a [`TestSftpServer`], making
/// crash / mid-stream-drop (**I3** / **I4**) scenarios deterministic on Windows, Linux, and
/// macOS. All counters are atomic so tests can arm/disarm faults while the server is live.
#[derive(Debug, Default)]
pub struct MockFaults {
    /// When armed, every `RENAME` / `posix-rename@openssh.com` request fails with
    /// `StatusCode::Failure` (simulating a server-side rename outage).
    fail_rename: AtomicBool,
    /// When non-zero, the Nth `WRITE` request after arming (1-based) AND every subsequent write
    /// fail with `StatusCode::Failure` until disarmed — a deterministic mid-stream upload drop
    /// that survives executor transient retries. `0` = disabled.
    fail_write_on_nth: AtomicUsize,
    /// WRITE ordinal counter, RESET on every `arm_fail_write_on_nth` so the armed Nth write is
    /// deterministic regardless of prior server traffic (e.g. `probe_root` case-probe writes).
    write_ordinal: AtomicUsize,
    /// One-shot CRASH-01 fault: perform the next `rename` / `posix-rename` on disk, then drop
    /// the SSH/TCP session BEFORE sending `SSH_FXP_STATUS OK` back to the client.
    drop_after_rename_commit: AtomicBool,
    /// One-shot transport fault: drop the SSH/TCP session immediately when the next SFTP op
    /// arrives (without executing it), exercising pool reconnect.
    drop_next_transport_op: AtomicBool,
    /// When non-zero, the Nth `readdir` call (1-based, reset on `arm_fail_readdir_on_nth_call`)
    /// fails with `StatusCode::Failure` — for multi-batch `readdir` drop testing.
    fail_readdir_on_nth_call: AtomicUsize,
    /// Ordinal counter for `readdir` calls.
    readdir_ordinal: AtomicUsize,
    /// Optional path suffix whose next `lstat` returns `StatusCode::NoSuchFile` (simulating an
    /// entry vanishing between `readdir` and `lstat`, issue #143).
    hide_lstat_suffix_once: std::sync::Mutex<Option<String>>,
    /// Optional path suffix whose next `realpath` drops the SSH/TCP transport (testing **I2**
    /// retry/fail-closed behavior instead of silently degrading a followed symlink).
    drop_realpath_suffix_once: std::sync::Mutex<Option<String>>,
}

impl MockFaults {
    /// Arms `fail_rename`: every rename/posix-rename request fails until disarmed.
    pub fn arm_fail_rename(&self) {
        self.fail_rename.store(true, Ordering::SeqCst);
    }

    /// Disarms `fail_rename`.
    pub fn disarm_fail_rename(&self) {
        self.fail_rename.store(false, Ordering::SeqCst);
    }

    /// Whether `fail_rename` is currently armed.
    #[must_use]
    pub fn fail_rename_armed(&self) -> bool {
        self.fail_rename.load(Ordering::SeqCst)
    }

    /// Arms one-shot CRASH-01: the next `rename` / `posix-rename` commits on disk and then
    /// immediately tears down the active SSH/TCP session before returning `SSH_FXP_STATUS OK`.
    pub fn arm_drop_after_rename_commit(&self) {
        self.drop_after_rename_commit.store(true, Ordering::SeqCst);
    }

    fn take_drop_after_rename_commit(&self) -> bool {
        self.drop_after_rename_commit.swap(false, Ordering::SeqCst)
    }

    /// Arms a one-shot transport drop on the next SFTP op (`read`, `write`, `lstat`, `rename`,
    /// `opendir`, or `readdir`).
    pub fn arm_drop_next_transport_op(&self) {
        self.drop_next_transport_op.store(true, Ordering::SeqCst);
    }

    fn take_drop_next_transport_op(&self) -> bool {
        self.drop_next_transport_op.swap(false, Ordering::SeqCst)
    }

    /// Arms a one-shot `NoSuchFile` response on the next `lstat` whose path ends with `suffix`.
    pub fn arm_hide_lstat_suffix_once(&self, suffix: &str) {
        if let Ok(mut slot) = self.hide_lstat_suffix_once.lock() {
            *slot = Some(suffix.to_owned());
        }
    }

    fn take_hide_lstat_match(&self, path: &str) -> bool {
        let Ok(mut slot) = self.hide_lstat_suffix_once.lock() else {
            return false;
        };
        if let Some(ref suffix) = *slot
            && path.ends_with(suffix.as_str())
        {
            *slot = None;
            return true;
        }
        false
    }

    /// Arms a one-shot transport drop on the next `realpath` whose path ends with `suffix`.
    pub fn arm_drop_realpath_suffix_once(&self, suffix: &str) {
        if let Ok(mut slot) = self.drop_realpath_suffix_once.lock() {
            *slot = Some(suffix.to_owned());
        }
    }

    fn take_drop_realpath_match(&self, path: &str) -> bool {
        let Ok(mut slot) = self.drop_realpath_suffix_once.lock() else {
            return false;
        };
        let normalized = path.replace('\\', "/");
        if slot
            .as_deref()
            .is_some_and(|suffix| normalized.ends_with(suffix))
        {
            *slot = None;
            return true;
        }
        false
    }

    /// Arms a `readdir` failure on the `n`th `readdir` call after arming (1-based).
    pub fn arm_fail_readdir_on_nth_call(&self, n: usize) {
        debug_assert!(n >= 1, "fail_readdir_on_nth_call must be >= 1");
        self.fail_readdir_on_nth_call
            .store(n.max(1), Ordering::SeqCst);
        self.readdir_ordinal.store(0, Ordering::SeqCst);
    }

    /// Disarms `fail_readdir_on_nth_call`.
    pub fn disarm_fail_readdir_on_nth_call(&self) {
        self.fail_readdir_on_nth_call.store(0, Ordering::SeqCst);
    }

    fn should_fail_readdir_call(&self) -> bool {
        let nth = self.fail_readdir_on_nth_call.load(Ordering::SeqCst);
        if nth == 0 {
            return false;
        }
        let ordinal = self.readdir_ordinal.fetch_add(1, Ordering::SeqCst) + 1;
        ordinal >= nth
    }

    /// Arms the mid-stream write drop: the `n`th `WRITE` request AFTER ARMING fails with
    /// `StatusCode::Failure`, and EVERY subsequent write fails too while armed — so the armed
    /// op fails deterministically even if the executor retries a transient failure (a one-shot
    /// fault would let the retry succeed). The `n-1` writes before the armed write still land,
    /// making this a true mid-stream drop (**I4**). Disarm with `disarm_fail_write`.
    /// `n` must be `>= 1`.
    pub fn arm_fail_write_on_nth(&self, n: usize) {
        debug_assert!(n >= 1, "fail_write_on_nth must be >= 1");
        self.fail_write_on_nth.store(n.max(1), Ordering::SeqCst);
        self.write_ordinal.store(0, Ordering::SeqCst);
    }

    /// Disarms the write-drop fault.
    pub fn disarm_fail_write(&self) {
        self.fail_write_on_nth.store(0, Ordering::SeqCst);
    }

    /// Whether a write-drop fault is armed.
    #[must_use]
    pub fn fail_write_armed(&self) -> bool {
        self.fail_write_on_nth.load(Ordering::SeqCst) != 0
    }

    /// Called by the handler for every `WRITE` request: returns `true` when this write must
    /// fail (the armed Nth write since arming AND every write after it, until disarmed),
    /// `false` otherwise.
    fn should_fail_write(&self) -> bool {
        let nth = self.fail_write_on_nth.load(Ordering::SeqCst);
        if nth == 0 {
            return false;
        }
        let ordinal = self.write_ordinal.fetch_add(1, Ordering::SeqCst) + 1;
        ordinal >= nth
    }
}

/// Mutable + observable server state shared (via `Arc`) by every spawned session handler, so
/// tests can configure and observe the server across connections.
#[derive(Debug)]
struct ServerShared {
    /// Whether `posix-rename@openssh.com` is advertised (immutable after `start`).
    advertise_posix_rename: bool,
    /// Case-insensitive path resolution mode (**I6**): every path segment resolves to the
    /// actual on-disk sibling name under a case-insensitive match, mirroring Win32/macOS
    /// case-insensitive path resolution deterministically on every host OS.
    case_insensitive: AtomicBool,
    /// Relative paths (from the served root) whose `opendir` must fail with
    /// `StatusCode::PermissionDenied` (unreadable-subtree barrier, **I10**).
    unreadable_dirs: StdMutex<Vec<PathBuf>>,
    /// Relative paths (from the served root) whose `opendir` must fail with
    /// `StatusCode::NoSuchFile` (simulates a subdirectory vanishing mid-scan, **I10**).
    vanished_dirs: StdMutex<Vec<PathBuf>>,
    /// Relative paths (from the served root) whose `opendir` must fail with `StatusCode::Failure`
    /// (simulates non-`Eof`/non-`NoSuchFile`/non-`PermissionDenied` directory errors).
    fail_opendir_dirs: StdMutex<Vec<PathBuf>>,
    /// Relative paths (from the served root) whose `readdir` must fail with `StatusCode::Failure`.
    fail_readdir_dirs: StdMutex<Vec<PathBuf>>,
    /// Optional delay injected inside `auth_password` (post-KEX stall for timeout testing).
    auth_delay: StdMutex<Option<std::time::Duration>>,
    /// Optional delay injected inside `SSH_FXP_INIT` (simulates slow `sftp-server` spin-up).
    init_delay: StdMutex<Option<std::time::Duration>>,
    /// Optional required `(username, password)` pair for `auth_password`.
    expected_password: StdMutex<Option<(String, String)>>,
    /// Optional allow-list of `(username, openssh_public_key_prefix)` pairs for `auth_publickey`.
    /// When `Some`, only matching keys are accepted (empty vec rejects all public keys).
    authorized_keys: StdMutex<Option<Vec<(String, String)>>>,
    /// When non-zero, caps the number of entries returned per `readdir` call (multi-batch test).
    readdir_batch_size: AtomicUsize,
    /// When non-zero, caps the number of bytes returned per `SSH_FXP_READ` reply (simulating
    /// short-read SFTP servers, e.g. `32 KiB` caps).
    max_read_len: AtomicUsize,
    /// When `true`, `lstat`/`stat`/`fstat` omit `SSH_FILEXFER_ATTR_SIZE` (`size: None`).
    omit_attr_size: AtomicBool,
    /// Optional override for the `attrs.size` reported by `lstat` on paths ending with `suffix`
    /// (simulating mid-read truncation/growth or stale `lstat` size in `compute_temp_hash`).
    override_lstat_size: StdMutex<Option<(String, u64)>>,
    /// Generation channel incremented to tear down active SSH/TCP sessions immediately.
    drop_sessions_tx: tokio::sync::watch::Sender<u64>,
    /// Extra raw `readdir` listing names per served directory (keyed by the local directory
    /// path), used to seed NFC-collision pairs deterministically on host filesystems that
    /// normalize or alias variant names (e.g. macOS APFS). Listing-only: colliding siblings
    /// are omitted by `scan()` before any `lstat`, so dummy attrs never leave the listing.
    raw_sibling_overlay: StdMutex<HashMap<PathBuf, Vec<String>>>,
    /// Fault-injection knobs (see [`MockFaults`]).
    faults: MockFaults,
    /// Observability: total `READ` requests served (proves `StreamHash` never re-reads).
    reads: AtomicUsize,
    /// Observability: total `WRITE` requests served.
    writes: AtomicUsize,
    /// Observability: total `OPENDIR` requests served.
    opendirs: AtomicUsize,
    /// Observability: current concurrent `OPENDIR` calls in flight.
    opendir_in_flight: AtomicUsize,
    /// Observability: peak concurrent `OPENDIR` calls observed since last reset.
    peak_opendir_in_flight: AtomicUsize,
    /// Optional per-directory delay applied inside `opendir` (relative paths).
    opendir_delays: StdMutex<HashMap<PathBuf, std::time::Duration>>,
    /// Optional barrier waited on by matching directories inside `opendir` (relative paths).
    opendir_barrier: StdMutex<
        Option<(
            std::collections::HashSet<PathBuf>,
            Arc<tokio::sync::Barrier>,
        )>,
    >,
    /// Observability: total `READDIR` requests served.
    readdirs: AtomicUsize,
}

impl ServerShared {
    fn new(advertise_posix_rename: bool) -> Self {
        let (drop_sessions_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            advertise_posix_rename,
            case_insensitive: AtomicBool::new(false),
            unreadable_dirs: StdMutex::new(Vec::new()),
            vanished_dirs: StdMutex::new(Vec::new()),
            fail_opendir_dirs: StdMutex::new(Vec::new()),
            fail_readdir_dirs: StdMutex::new(Vec::new()),
            auth_delay: StdMutex::new(None),
            init_delay: StdMutex::new(None),
            expected_password: StdMutex::new(None),
            authorized_keys: StdMutex::new(None),
            readdir_batch_size: AtomicUsize::new(0),
            max_read_len: AtomicUsize::new(0),
            omit_attr_size: AtomicBool::new(false),
            override_lstat_size: StdMutex::new(None),
            drop_sessions_tx,
            raw_sibling_overlay: StdMutex::new(HashMap::new()),
            faults: MockFaults::default(),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            opendirs: AtomicUsize::new(0),
            opendir_in_flight: AtomicUsize::new(0),
            peak_opendir_in_flight: AtomicUsize::new(0),
            opendir_delays: StdMutex::new(HashMap::new()),
            opendir_barrier: StdMutex::new(None),
            readdirs: AtomicUsize::new(0),
        }
    }

    fn trigger_drop_sessions(&self) {
        self.drop_sessions_tx
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Translates an SFTP path to a local path under the served root (chroot-clamped),
    /// optionally resolving segments case-insensitively against existing siblings.
    ///
    /// A client echoing back the server's OWN `REALPATH` reply (a canonical host path —
    /// `fs::canonicalize` form on this host, e.g. `\\?\C:\...` verbatim backslash paths on
    /// Windows or `/private/var/...` when the served root is reached through a macOS
    /// `/var -> /private/var` symlink) is mapped back under the served root instead of being
    /// joined onto it (`<root>/tmp/...` / `<root>\\?\C:\...` would fail with `NoSuchFile`);
    /// see [`strip_canonical_root_prefix`] (issue #108 CI fix).
    fn translate(&self, root: &Path, sftp_path: &str) -> PathBuf {
        let case_insensitive = self.case_insensitive.load(Ordering::SeqCst);
        let effective =
            strip_canonical_root_prefix(root, sftp_path).unwrap_or_else(|| sftp_path.to_owned());
        let mut path = root.to_path_buf();
        for segment in effective.split(SFTP_PATH_SEPARATORS) {
            match segment {
                "" | "." => {}
                ".." => {
                    // Clamp at the root (never escape the served directory).
                    if path.parent().is_some_and(|parent| parent.starts_with(root)) {
                        path.pop();
                    }
                }
                other => {
                    // A segment that itself carries a Windows path prefix or root (e.g.
                    // `C:` / `\\?\...` leftovers of a FOREIGN canonical echo) would REPLACE
                    // the whole path via `Path::push` — clamp it like `..` so the foreign
                    // echo resolves to a non-existent path UNDER the served root
                    // (`NoSuchFile`) instead of escaping the chroot or resolving to the
                    // root's own metadata (issue #108 CI fix). On Unix no segment can carry
                    // a prefix/root after the `/`-split, so POSIX filenames with colons
                    // (`C:foo.txt`) keep resolving as literal names.
                    let segment_path = Path::new(other);
                    if segment_path.has_root()
                        || matches!(segment_path.components().next(), Some(Component::Prefix(_)))
                    {
                        continue;
                    }
                    if case_insensitive {
                        let resolved = resolve_case_insensitive_sibling(&path, other);
                        path.push(resolved);
                    } else {
                        path.push(other);
                    }
                }
            }
        }
        // Chroot safety net: `Path::push` REPLACES the whole path when the argument is
        // absolute — clamp anything that escaped back to the root so the chroot contract
        // holds for every caller (issue #108 CI fix).
        if !path.starts_with(root) {
            return root.to_path_buf();
        }
        path
    }

    /// Whether `local` (under the root) is configured to fail `opendir` with `StatusCode::Failure`.
    fn is_fail_opendir(&self, root: &Path, local: &Path) -> bool {
        let Some(rel) = local.strip_prefix(root).ok().map(Path::to_path_buf) else {
            return false;
        };
        let Ok(dirs) = self.fail_opendir_dirs.lock() else {
            return false;
        };
        dirs.iter().any(|dir| dir == &rel)
    }

    /// Whether `local` (under the root) is configured to fail `readdir` with `StatusCode::Failure`.
    fn is_fail_readdir(&self, root: &Path, local: &Path) -> bool {
        let Some(rel) = local.strip_prefix(root).ok().map(Path::to_path_buf) else {
            return false;
        };
        let Ok(dirs) = self.fail_readdir_dirs.lock() else {
            return false;
        };
        dirs.iter().any(|dir| dir == &rel)
    }

    /// Whether `local` (under the root) is configured as a vanished directory (**I10**).
    fn is_vanished(&self, root: &Path, local: &Path) -> bool {
        let Some(rel) = local.strip_prefix(root).ok().map(Path::to_path_buf) else {
            return false;
        };
        let Ok(dirs) = self.vanished_dirs.lock() else {
            return false;
        };
        dirs.iter().any(|dir| dir == &rel)
    }

    /// Whether `local` (under the root) is configured as an unreadable directory (**I10**).
    fn is_unreadable(&self, root: &Path, local: &Path) -> bool {
        let Some(rel) = local.strip_prefix(root).ok().map(Path::to_path_buf) else {
            return false;
        };
        let Ok(dirs) = self.unreadable_dirs.lock() else {
            return false;
        };
        dirs.iter().any(|dir| dir == &rel)
    }

    /// Extra raw listing names injected for `local` (empty when none were injected).
    fn overlay_names(&self, local: &Path) -> Vec<String> {
        self.raw_sibling_overlay
            .lock()
            .map(|overlay| overlay.get(local).cloned().unwrap_or_default())
            .unwrap_or_default()
    }
}

/// Resolves `name` against the real children of `dir`, returning the actual on-disk name when
/// a case-insensitive match exists (mirroring Win32/macOS case-insensitive path resolution);
/// otherwise `name` verbatim (new-entry creation keeps the caller's case). ASCII folding is
/// sufficient and deterministic for the mock's test corpus.
fn resolve_case_insensitive_sibling(dir: &Path, name: &str) -> String {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return name.to_owned();
    };
    for entry in read_dir.flatten() {
        let existing = entry.file_name().to_string_lossy().into_owned();
        if existing.eq_ignore_ascii_case(name) {
            return existing;
        }
    }
    name.to_owned()
}

/// Strips the canonical-root prefix from `sftp_path` when the client echoes back a canonical
/// host path under the served root (the server's own `REALPATH` reply — OpenSSH answers
/// `SSH_FXP_REALPATH` with the canonicalized path, and this mock answers with
/// [`fs::canonicalize`] output). Handles the Windows verbatim `\\?\` prefix and `\`
/// separators (Windows canonical replies) alongside `/`-separated Unix forms, including the
/// macOS `/var -> /private/var` alias where `fs::canonicalize(root)` differs from the served
/// path.
///
/// Returns `Some(relative)` when `sftp_path` IS the canonical root or nested strictly inside
/// it (separator-bounded prefix match — a `<root>lookalike` sibling NEVER matches), and
/// `None` otherwise, leaving the ordinary chroot-clamped segment walk untouched: a canonical
/// path under a DIFFERENT root is never stripped, so the chroot stays intact.
fn strip_canonical_root_prefix(root: &Path, sftp_path: &str) -> Option<String> {
    let canonical_root = fs::canonicalize(root).ok()?;
    let root_key = normalize_for_prefix_match(canonical_root.to_string_lossy().as_ref());
    let candidate_key = normalize_for_prefix_match(sftp_path);
    let rest = candidate_key.strip_prefix(root_key.as_str())?;
    if !rest.is_empty() && !rest.starts_with('/') {
        // Lookalike prefix (e.g. `/rootlookalike/x.txt`): not contained — fail closed.
        return None;
    }
    Some(rest.trim_start_matches('/').to_owned())
}

/// Separator set for walking SFTP paths: `/` everywhere (the SFTP wire separator); Windows
/// additionally splits on `\` because Windows canonical replies use backslashes and a
/// backslash is never a valid Windows filename character — this keeps a foreign verbatim
/// `\\?\C:\...` echo (which otherwise arrives as a single separator-less segment) from
/// escaping the served root via `Path::push`'s absolute-replacement semantics (issue #108
/// CI fix).
#[cfg(windows)]
const SFTP_PATH_SEPARATORS: [char; 2] = ['/', '\\'];
#[cfg(not(windows))]
const SFTP_PATH_SEPARATORS: [char; 1] = ['/'];

/// Normalizes a path string for canonical-root prefix comparison ONLY: converts `\` to `/`
/// (Windows canonical replies use backslashes) and strips the `\\?\` verbatim device prefix.
/// The original `sftp_path` is never rewritten — backslashes are legal filename characters
/// on Unix, and both sides are normalized consistently, so a Unix root directory whose name
/// contains `\` still strips correctly.
fn normalize_for_prefix_match(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .strip_prefix("//?/")
        .map_or_else(|| normalized.clone(), str::to_owned)
}

/// A running in-process SFTP server bound to an ephemeral loopback port, serving `root`.
pub struct TestSftpServer {
    port: u16,
    root: PathBuf,
    host_key: PrivateKey,
    shared: Arc<ServerShared>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl TestSftpServer {
    /// Binds an ephemeral loopback port and spawns the SSH + SFTP server serving `root`.
    ///
    /// When `advertise_posix_rename` is `true`, the SFTP `SSH_FXP_VERSION` response advertises
    /// `posix-rename@openssh.com` (atomic rename); otherwise the server runs in legacy non-atomic
    /// mode so clients exercise the non-atomic fallback path.
    ///
    /// # Errors
    /// Returns [`io::Error`] when the listener cannot be bound or the embedded host key cannot be
    /// parsed.
    pub async fn start(root: PathBuf, advertise_posix_rename: bool) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        let host_key = PrivateKey::from_openssh(TEST_HOST_KEY_OPENSSH_PEM)
            .map_err(|err| io::Error::other(format!("test host key parse failed: {err}")))?;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();

        let mut config = russh::server::Config::default();
        config.auth_rejection_time = std::time::Duration::from_millis(0);
        config.auth_rejection_time_initial = Some(std::time::Duration::from_millis(0));
        config.keys = vec![host_key.clone()];
        let config = Arc::new(config);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let shared = Arc::new(ServerShared::new(advertise_posix_rename));
        let root_for_task = root.clone();
        let shared_for_task = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            run_accept_loop(
                listener,
                config,
                root_for_task,
                shared_for_task,
                shutdown_rx,
            )
            .await;
        });

        Ok(Self {
            port,
            root,
            host_key,
            shared,
            shutdown_tx,
            task,
        })
    }

    /// The loopback port the server is bound to.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The loopback host clients connect to.
    #[must_use]
    pub const fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    /// The served root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether `posix-rename@openssh.com` is advertised.
    #[must_use]
    pub fn advertises_posix_rename(&self) -> bool {
        self.shared.advertise_posix_rename
    }

    /// The server host key's OpenSSH public-key line (for `known_hosts` pinning).
    pub fn host_key_public_openssh(&self) -> String {
        self.host_key
            .public_key()
            .to_openssh()
            .unwrap_or_else(|_| String::new())
    }

    /// The server host key's public [`PublicKey`].
    #[must_use]
    pub fn host_key_public(&self) -> PublicKey {
        self.host_key.public_key().clone()
    }

    /// The shared fault-injection knobs (rename outage / mid-stream write drop, **I3**/**I4**).
    #[must_use]
    pub fn faults(&self) -> &MockFaults {
        &self.shared.faults
    }

    /// Enables/disables case-insensitive path resolution (**I6**): every path segment resolves
    /// to the actual on-disk sibling name under a case-insensitive match, deterministically on
    /// every host OS (Linux/macOS/Windows alike).
    pub fn set_case_insensitive(&self, enabled: bool) {
        self.shared
            .case_insensitive
            .store(enabled, Ordering::SeqCst);
    }

    /// Whether case-insensitive path resolution is enabled.
    #[must_use]
    pub fn case_insensitive(&self) -> bool {
        self.shared.case_insensitive.load(Ordering::SeqCst)
    }

    /// Configures an artificial post-KEX delay inside `auth_password` so timeout tests can verify
    /// end-to-end bounding of `connect_session`.
    pub fn set_auth_delay(&self, delay: std::time::Duration) {
        *self
            .shared
            .auth_delay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(delay);
    }

    /// Configures an artificial delay inside `SSH_FXP_INIT` so timeout tests can verify
    /// `sftp.init()` honors `connect_timeout` above `request_timeout_secs`.
    pub fn set_init_delay(&self, delay: std::time::Duration) {
        *self
            .shared
            .init_delay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(delay);
    }

    /// Requires matching `(user, password)` in `auth_password`; passing `None` clears validation.
    pub fn set_expected_password(&self, creds: Option<(&str, &str)>) {
        *self
            .shared
            .expected_password
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            creds.map(|(u, p)| (u.to_owned(), p.to_owned()));
    }

    /// Requires matching `(user, openssh_public_key)` in `auth_publickey`; passing `None` clears
    /// validation, and `Some(vec![])` rejects all public keys.
    pub fn set_authorized_public_keys(&self, keys: Option<Vec<(String, String)>>) {
        *self
            .shared
            .authorized_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = keys;
    }

    /// Resets the observed peak concurrent `OPENDIR` counter to `0`.
    pub fn reset_peak_opendir_in_flight(&self) {
        self.shared
            .peak_opendir_in_flight
            .store(0, Ordering::SeqCst);
    }

    /// Returns the peak number of concurrent `OPENDIR` calls observed since last reset.
    #[must_use]
    pub fn peak_opendir_in_flight(&self) -> usize {
        self.shared.peak_opendir_in_flight.load(Ordering::SeqCst)
    }

    /// Configures an artificial async delay inside `opendir` for `rel_path`.
    pub fn set_opendir_delay(&self, rel_path: impl AsRef<Path>, delay: std::time::Duration) {
        let mut map = self
            .shared
            .opendir_delays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(rel_path.as_ref().to_path_buf(), delay);
    }

    /// Configures a barrier waited on inside `opendir` for every relative directory in `dirs`.
    pub fn set_opendir_barrier<I, P>(&self, dirs: I, barrier: Arc<tokio::sync::Barrier>)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let set = dirs.into_iter().map(|p| p.as_ref().to_path_buf()).collect();
        *self
            .shared
            .opendir_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((set, barrier));
    }

    /// Clears any configured `opendir` barrier.
    pub fn clear_opendir_barrier(&self) {
        *self
            .shared
            .opendir_barrier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Caps entries returned per `readdir` call (`0` = return all remaining entries at once).
    pub fn set_readdir_batch_size(&self, batch_size: usize) {
        self.shared
            .readdir_batch_size
            .store(batch_size, Ordering::SeqCst);
    }

    /// Caps bytes returned per `SSH_FXP_READ` response (`0` = honor full requested length),
    /// allowing tests to simulate short-read SFTP servers (e.g., `32 KiB` caps).
    pub fn set_max_read_len(&self, max_len: usize) {
        self.shared.max_read_len.store(max_len, Ordering::SeqCst);
    }

    /// Configures whether `lstat`/`stat`/`fstat` omit `SSH_FILEXFER_ATTR_SIZE` (`size: None`).
    pub fn set_omit_attr_size(&self, omit: bool) {
        self.shared.omit_attr_size.store(omit, Ordering::SeqCst);
    }

    /// Overrides `attrs.size` on `lstat` calls whose path ends with `suffix` (`None` clears).
    pub fn set_override_lstat_size(&self, override_size: Option<(&str, u64)>) {
        if let Ok(mut slot) = self.shared.override_lstat_size.lock() {
            *slot = override_size.map(|(suffix, size)| (suffix.to_owned(), size));
        }
    }

    /// Immediately drops all active SSH/TCP sessions (forcing clients to reconnect via pool).
    pub fn drop_active_sessions(&self) {
        self.shared.trigger_drop_sessions();
    }

    /// Configures `rel` to return `StatusCode::Failure` on `opendir`.
    pub fn add_fail_opendir_dir(&self, rel: &str) {
        let mut dirs = self
            .shared
            .fail_opendir_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let normalized = PathBuf::from(rel);
        if !dirs.contains(&normalized) {
            dirs.push(normalized);
        }
    }

    /// Configures `rel` to return `StatusCode::Failure` on `readdir`.
    pub fn add_fail_readdir_dir(&self, rel: &str) {
        let mut dirs = self
            .shared
            .fail_readdir_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let normalized = PathBuf::from(rel);
        if !dirs.contains(&normalized) {
            dirs.push(normalized);
        }
    }

    /// Configures `rel` (a path relative to the served root) to return `StatusCode::NoSuchFile`
    /// on `opendir` (simulates a subdirectory vanishing mid-scan after appearing in its parent
    /// listing, **I10**).
    pub fn add_vanished_dir(&self, rel: &str) {
        let mut dirs = self
            .shared
            .vanished_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let normalized = PathBuf::from(rel);
        if !dirs.contains(&normalized) {
            dirs.push(normalized);
        }
    }

    /// Configures `rel` (a path relative to the served root, e.g. `"locked"`) as an unreadable
    /// directory: `opendir` on it (and therefore its listing) fails with
    /// `StatusCode::PermissionDenied` (**I10** subtree-barrier testing).
    pub fn add_unreadable_dir(&self, rel: &str) {
        let mut dirs = self
            .shared
            .unreadable_dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let normalized = PathBuf::from(rel);
        if !dirs.contains(&normalized) {
            dirs.push(normalized);
        }
    }

    /// Injects extra raw `readdir` listing names for the served directory `dir_rel` (relative to
    /// the root), so NFC-collision pairs (e.g. an NFD + an NFC sibling) can be seeded
    /// deterministically on host filesystems that normalize or alias variant names. The names
    /// are listing-only (dummy attrs): `scan()` omits colliding siblings before any `lstat`, so
    /// they are never opened, stat-ed, or mutated.
    pub fn inject_raw_sibling_names(&self, dir_rel: &str, names: Vec<String>) {
        let dir = self.root.join(dir_rel);
        let mut overlay = self
            .shared
            .raw_sibling_overlay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        overlay.entry(dir).or_default().extend(names);
    }

    /// Total `READ` requests served so far (observability: proves a `StreamHash` write never
    /// re-downloads the staged temp).
    #[must_use]
    pub fn read_count(&self) -> usize {
        self.shared.reads.load(Ordering::SeqCst)
    }

    /// Total `WRITE` requests served so far.
    #[must_use]
    pub fn write_count(&self) -> usize {
        self.shared.writes.load(Ordering::SeqCst)
    }

    /// Total `OPENDIR` requests served so far.
    #[must_use]
    pub fn opendir_count(&self) -> usize {
        self.shared.opendirs.load(Ordering::SeqCst)
    }

    /// Total `READDIR` requests served so far.
    #[must_use]
    pub fn readdir_count(&self) -> usize {
        self.shared.readdirs.load(Ordering::SeqCst)
    }

    /// Resets the `OPENDIR` and `READDIR` request counters.
    pub fn reset_dir_counts(&self) {
        self.shared.opendirs.store(0, Ordering::SeqCst);
        self.shared.readdirs.store(0, Ordering::SeqCst);
    }

    /// Requests a graceful shutdown of the accept loop and aborts the spawned task. [`Drop`]
    /// also signals shutdown as a safety net, so the task never outlives the server handle.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

impl fmt::Debug for TestSftpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestSftpServer")
            .field("port", &self.port)
            .field("root", &self.root)
            .field(
                "advertise_posix_rename",
                &self.shared.advertise_posix_rename,
            )
            .finish_non_exhaustive()
    }
}

impl Drop for TestSftpServer {
    fn drop(&mut self) {
        // Best-effort: signal shutdown so the accept loop stops even if `shutdown()` was not called.
        let _ = self.shutdown_tx.send(true);
    }
}

/// Accept loop: spawns a background SSH session per accepted connection via `russh::server::run_stream`.
async fn run_accept_loop(
    listener: TcpListener,
    config: Arc<russh::server::Config>,
    root: PathBuf,
    shared: Arc<ServerShared>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let mut shutdown_rx = shutdown_rx.clone();
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, _peer)) => {
                        let config = config.clone();
                        let root = root.clone();
                        let shared = Arc::clone(&shared);
                        tokio::spawn(async move {
                            let mut drop_rx = shared.drop_sessions_tx.subscribe();
                            let initial_gen = *drop_rx.borrow();
                            let handler = SftpSessionHandler {
                                root,
                                shared,
                                channels: Arc::new(Mutex::new(HashMap::new())),
                            };
                            let (session_handle, session_fut) =
                                match russh::server::start_stream(config, socket, handler).await {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        eprintln!("sumsync test SFTP session start error: {err:?}");
                                        return;
                                    }
                                };
                            let _keep_handle = session_handle;
                            tokio::pin!(session_fut);
                            tokio::select! {
                                res = &mut session_fut => {
                                    if let Err(err) = res {
                                        eprintln!("sumsync test SFTP session error: {err:?}");
                                    }
                                }
                                _ = drop_rx.wait_for(|g| *g != initial_gen) => {
                                    // Immediately drop session future / TCP socket without flushing replies.
                                }
                            }
                        });
                    }
                    Err(err) => {
                        eprintln!("sumsync test SFTP accept error: {err}");
                        return;
                    }
                }
            }
        }
    }
}

// ============================================================================
// SSH session handler (auth + channel + SFTP subsystem)
// ============================================================================

#[derive(Clone)]
struct SftpSessionHandler {
    root: PathBuf,
    shared: Arc<ServerShared>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Handler for SftpSessionHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let delay = self
            .shared
            .auth_delay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_owned();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let expected = self
            .shared
            .expected_password
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some((exp_user, exp_pw)) = expected
            && (user != exp_user || password != exp_pw)
        {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            });
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let authorized = self
            .shared
            .authorized_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(keys) = authorized {
            let offered = public_key.public_key.to_openssh().unwrap_or_default();
            let offered_core = offered
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            let matched = keys.iter().any(|(exp_user, exp_key)| {
                let exp_core = exp_key
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                user == exp_user && !offered_core.is_empty() && offered_core == exp_core
            });
            if !matched {
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }
        }
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let channel = {
            let mut channels = self.channels.lock().await;
            channels.remove(&channel_id)
        };
        let Some(channel) = channel else {
            session.channel_failure(channel_id)?;
            return Ok(());
        };
        session.channel_success(channel_id)?;
        let sftp_handler = SftpFileHandler {
            root: self.root.clone(),
            shared: Arc::clone(&self.shared),
            handles: HashMap::new(),
            next_handle: 1,
        };
        // `russh_sftp::server::run` spawns the SFTP request loop on the channel stream.
        russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
        Ok(())
    }
}

// ============================================================================
// Filesystem-backed SFTP file handler
// ============================================================================

enum HandleKind {
    File(fs::File),
    Dir {
        entries: Vec<(String, FileAttributes)>,
        cursor: usize,
        fail_readdir: bool,
    },
}

struct SftpFileHandler {
    root: PathBuf,
    shared: Arc<ServerShared>,
    handles: HashMap<SftpHandle, HandleKind>,
    next_handle: u64,
}

impl SftpFileHandler {
    /// Translates an SFTP path (absolute or relative) to a local path under the served root,
    /// clamping any `..` traversal at the root so the server is effectively chroot-ed.
    fn translate(&self, sftp_path: &str) -> PathBuf {
        self.shared.translate(&self.root, sftp_path)
    }

    fn next_handle(&mut self) -> SftpHandle {
        let id = self.next_handle;
        self.next_handle += 1;
        SftpHandle::from(format!("h{id}"))
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

fn err_status(id: u32, code: StatusCode) -> Status {
    Status {
        id,
        status_code: code,
        error_message: code.to_string(),
        language_tag: "en-US".to_owned(),
    }
}

/// Builds the `REALPATH` reply carrying a single canonicalized filename.
fn realpath_name_reply(id: u32, canonical: &Path) -> Name {
    Name {
        id,
        files: vec![File {
            filename: canonical.to_string_lossy().into_owned(),
            longname: String::new(),
            attrs: FileAttributes::dummy(),
        }],
    }
}

/// Fail-closed `REALPATH` resolution of `local` (mirrors OpenSSH's `realpath(3)`-backed
/// `process_realpath`, which answers `SSH2_FX_NO_SUCH_FILE` when the path cannot be
/// canonicalized): an uncanonicalized reply must NEVER be echoed, because the client's
/// containment guards (`follow_contained`) would then observe a non-canonical path that can
/// falsely pass containment (issue #108).
///
/// When the final component is missing but its parent canonicalizes, the resolved parent +
/// the final name is returned (the newer OpenSSH `sftp_realpath()` behavior) — ONLY when
/// `local` itself is ABSENT. A dangling symlink canonicalizes to NOTHING: it must fail
/// closed with `NotFound` (mapped to `StatusCode::NoSuchFile`) instead of claiming the link
/// itself resolved inside the root, which would let the client's containment guard pass a
/// never-existing path through (issue #108 CI fix).
fn realpath_local(local: &Path) -> io::Result<PathBuf> {
    if let Ok(canonical) = fs::canonicalize(local) {
        return Ok(canonical);
    }
    if local
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        // Dangling symlink: canonicalize failed because the TARGET is missing — fail closed,
        // never fall back to `parent + leaf` for an existing (but dangling) link.
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "dangling symlink cannot be canonicalized",
        ));
    }
    match (local.parent(), local.file_name()) {
        (Some(parent), Some(leaf)) => {
            fs::canonicalize(parent).map(|canonical_parent| canonical_parent.join(leaf))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "path cannot be canonicalized",
        )),
    }
}

/// Builds [`FileAttributes`] from local metadata (type bits + size + 1s-granularity mtime/atime).
fn attrs_from_metadata(local: &Path, meta: &fs::Metadata, is_symlink: bool) -> FileAttributes {
    let mtime = meta.modified().ok().and_then(unix_secs);
    let atime = meta.accessed().ok().and_then(unix_secs);
    // SFTP `permissions` carries the file-type bits (`FileAttributes::file_type()` reads them
    // back) OR-ed with the rwx/sticky bits.
    let type_bit = if is_symlink {
        0xA000
    } else if meta.is_dir() {
        0x4000
    } else {
        0x8000
    };
    let attrs = FileAttributes {
        size: Some(meta.len()),
        mtime,
        atime,
        permissions: Some(permission_bits(meta, is_symlink) | type_bit),
        ..FileAttributes::default()
    };
    let _ = local;
    attrs
}

fn unix_secs(time: std::time::SystemTime) -> Option<u32> {
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u32::try_from(d.as_secs()).ok())
}

#[cfg(unix)]
fn permission_bits(meta: &fs::Metadata, _is_symlink: bool) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    // `PermissionsExt::mode()` already returns `mode_t` (a `u32` on all supported Unix targets).
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn permission_bits(meta: &fs::Metadata, is_symlink: bool) -> u32 {
    if is_symlink {
        0o777
    } else if meta.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}

impl russh_sftp::server::Handler for SftpFileHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let delay = *self
            .shared
            .init_delay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut version = Version::new();
        if self.shared.advertise_posix_rename {
            version
                .extensions
                .insert(POSIX_RENAME.to_owned(), "1".to_owned());
        }
        Ok(version)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let local = self.translate(&filename);
        let mut options = fs::OpenOptions::new();
        options.read(pflags.contains(OpenFlags::READ));
        options.write(pflags.contains(OpenFlags::WRITE));
        options.append(pflags.contains(OpenFlags::APPEND));
        if pflags.contains(OpenFlags::EXCLUDE) {
            options.create_new(true);
        } else if pflags.contains(OpenFlags::CREATE) {
            options.create(true);
        }
        if pflags.contains(OpenFlags::TRUNCATE) {
            options.truncate(true);
        }
        // A read-only open must not require write access; default to read when no write flags set.
        if !options_requested_write(pflags) {
            options.read(true);
        }
        let file = options.open(&local).map_err(|err| map_io_to_status(&err))?;
        let handle = self.next_handle();
        self.handles.insert(handle.clone(), HandleKind::File(file));
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(ok_status(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        if self.shared.faults.take_drop_next_transport_op() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        self.shared.reads.fetch_add(1, Ordering::SeqCst);
        let Some(HandleKind::File(file)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::NoSuchFile);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let cap = self.shared.max_read_len.load(Ordering::SeqCst);
        let effective_len = if cap == 0 {
            len as usize
        } else {
            (len as usize).min(cap)
        };
        let mut data = vec![0u8; effective_len];
        let mut filled = 0usize;
        while filled < data.len() {
            match file.read(&mut data[filled..]) {
                Ok(0) => break, // EOF
                Ok(n) => filled += n,
                Err(_) => return Err(StatusCode::Failure),
            }
        }
        if filled == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(filled);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        if self.shared.faults.take_drop_next_transport_op() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        // Fault injection (**I4**): the armed Nth write (counted since arming) fails once —
        // a deterministic mid-stream upload drop.
        if self.shared.faults.should_fail_write() {
            return Err(StatusCode::Failure);
        }
        self.shared.writes.fetch_add(1, Ordering::SeqCst);
        let Some(HandleKind::File(file)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::NoSuchFile);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        file.write_all(&data).map_err(|_| StatusCode::Failure)?;
        file.flush().map_err(|_| StatusCode::Failure)?;
        Ok(ok_status(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        if self.shared.faults.take_hide_lstat_match(&path) {
            return Err(StatusCode::NoSuchFile);
        }
        let local = self.translate(&path);
        let meta = fs::symlink_metadata(&local).map_err(|err| map_io_to_status(&err))?;
        let is_symlink = local
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink());
        let mut attrs = attrs_from_metadata(&local, &meta, is_symlink);
        if self.shared.omit_attr_size.load(Ordering::SeqCst) {
            attrs.size = None;
        }
        if let Ok(slot) = self.shared.override_lstat_size.lock()
            && let Some((ref suffix, fake_size)) = *slot
            && path.replace('\\', "/").ends_with(suffix.as_str())
        {
            attrs.size = Some(fake_size);
        }
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let Some(HandleKind::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::NoSuchFile);
        };
        let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
        let local = std::path::PathBuf::new();
        Ok(Attrs {
            id,
            attrs: attrs_from_metadata(&local, &meta, false),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.translate(&path);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&local)
            .map_err(|err| map_io_to_status(&err))?;
        if let Some(mtime) = attrs.mtime {
            let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
            file.set_modified(modified)
                .map_err(|_| StatusCode::Failure)?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let Some(HandleKind::File(file)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::NoSuchFile);
        };
        if let Some(mtime) = attrs.mtime {
            let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::from(mtime));
            file.set_modified(modified)
                .map_err(|_| StatusCode::Failure)?;
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        struct InFlightGuard(Arc<ServerShared>);
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                self.0.opendir_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
        }

        self.shared.opendirs.fetch_add(1, Ordering::SeqCst);
        let local = self.translate(&path);
        let cur_in_flight = self.shared.opendir_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let _in_flight = InFlightGuard(Arc::clone(&self.shared));
        let mut peak = self.shared.peak_opendir_in_flight.load(Ordering::SeqCst);
        while cur_in_flight > peak {
            match self.shared.peak_opendir_in_flight.compare_exchange_weak(
                peak,
                cur_in_flight,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }

        if let Ok(rel) = local.strip_prefix(&self.root) {
            let barrier = self
                .shared
                .opendir_barrier
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .and_then(|(dirs, b)| dirs.contains(rel).then(|| Arc::clone(b)));
            if let Some(b) = barrier {
                b.wait().await;
            }
            let delay = self
                .shared
                .opendir_delays
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(rel)
                .copied();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
        }

        // Fault injection (**I10**): configured unreadable / vanished directories.
        if self.shared.is_unreadable(&self.root, &local) {
            return Err(StatusCode::PermissionDenied);
        }
        if self.shared.is_vanished(&self.root, &local) {
            return Err(StatusCode::NoSuchFile);
        }
        if self.shared.is_fail_opendir(&self.root, &local) {
            return Err(StatusCode::Failure);
        }
        let fail_readdir = self.shared.is_fail_readdir(&self.root, &local);
        let read_dir = fs::read_dir(&local).map_err(|err| map_io_to_status(&err))?;
        let mut entries = Vec::new();
        for entry in read_dir {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = entry.metadata() else { continue };
            let is_symlink = entry.file_type().is_ok_and(|ft| ft.is_symlink());
            entries.push((name, attrs_from_metadata(&local, &meta, is_symlink)));
        }
        // Test-only raw-name overlay: merge injected listing names (NFC-collision seeding) with
        // dummy attrs — colliding siblings are omitted by `scan()` before any `lstat`, so these
        // names are never stat-ed, opened, or mutated.
        for name in self.shared.overlay_names(&local) {
            entries.push((name, FileAttributes::dummy()));
        }
        let handle = self.next_handle();
        self.handles.insert(
            handle.clone(),
            HandleKind::Dir {
                entries,
                cursor: 0,
                fail_readdir,
            },
        );
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        self.shared.readdirs.fetch_add(1, Ordering::SeqCst);
        if self.shared.faults.take_drop_next_transport_op() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        let Some(HandleKind::Dir {
            entries,
            cursor,
            fail_readdir,
        }) = self.handles.get_mut(&handle)
        else {
            return Err(StatusCode::NoSuchFile);
        };
        if *fail_readdir || self.shared.faults.should_fail_readdir_call() {
            return Err(StatusCode::Failure);
        }
        if *cursor >= entries.len() {
            return Err(StatusCode::Eof);
        }
        let batch_size = self.shared.readdir_batch_size.load(Ordering::SeqCst);
        let end = if batch_size == 0 {
            entries.len()
        } else {
            (*cursor + batch_size).min(entries.len())
        };
        let batch: Vec<File> = entries[*cursor..end]
            .iter()
            .map(|(name, attrs)| File::new(name.clone(), attrs.clone()))
            .collect();
        *cursor = end;
        Ok(Name { id, files: batch })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let local = self.translate(&filename);
        fs::remove_file(&local).map_err(|err| map_io_to_status(&err))?;
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let local = self.translate(&path);
        fs::create_dir(&local).map_err(|err| map_io_to_status(&err))?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        let local = self.translate(&path);
        fs::remove_dir(&local).map_err(|err| map_io_to_status(&err))?;
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        if self.shared.faults.take_drop_realpath_match(&path) {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        let local = self.translate(&path);
        realpath_local(&local)
            .map_err(|err| map_io_to_status(&err))
            .map(|canonical| realpath_name_reply(id, &canonical))
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let local = self.translate(&path);
        let meta = fs::metadata(&local).map_err(|err| map_io_to_status(&err))?;
        Ok(Attrs {
            id,
            attrs: attrs_from_metadata(&local, &meta, false),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        if self.shared.faults.take_drop_next_transport_op() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        // Fault injection (**I3**/**I4**): a simulated server-side rename outage.
        if self.shared.faults.fail_rename_armed() {
            return Err(StatusCode::Failure);
        }
        let from = self.translate(&oldpath);
        let to = self.translate(&newpath);
        // Standard SFTP v3 RENAME is no-clobber: fail when the destination exists.
        if to.symlink_metadata().is_ok() {
            return Err(StatusCode::Failure);
        }
        fs::rename(&from, &to).map_err(|err| map_io_to_status(&err))?;
        if self.shared.faults.take_drop_after_rename_commit() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        Ok(ok_status(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let local = self.translate(&path);
        let target = fs::read_link(&local).map_err(|err| map_io_to_status(&err))?;
        Ok(Name {
            id,
            files: vec![File {
                filename: target.to_string_lossy().into_owned(),
                longname: String::new(),
                attrs: FileAttributes::dummy(),
            }],
        })
    }

    async fn symlink(
        &mut self,
        id: u32,
        linkpath: String,
        targetpath: String,
    ) -> Result<Status, Self::Error> {
        // OpenSSH's SSH_FXP_SYMLINK carries (targetpath, linkpath) on the wire: the FIRST string
        // is the raw symlink target (never translated under the chroot root, so relative targets
        // survive), and the SECOND is the link to create. russh-sftp surfaces the wire strings as
        // (linkpath, targetpath), so the raw target arrives in `linkpath` and the link to create
        // in `targetpath`.
        let raw_target = PathBuf::from(linkpath);
        let link = self.translate(&targetpath);
        create_symlink(&raw_target, &link).map_err(|err| map_io_to_status(&err))?;
        Ok(ok_status(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request != POSIX_RENAME {
            return Err(StatusCode::OpUnsupported);
        }
        if self.shared.faults.take_drop_next_transport_op() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        // Fault injection (**I3**/**I4**): a simulated server-side rename outage.
        if self.shared.faults.fail_rename_armed() {
            return Ok(Packet::Status(err_status(id, StatusCode::Failure)));
        }
        // OpenSSH's posix-rename@openssh.com is a bare rename(2): `oldpath` + `newpath` only
        // (NO flags), always atomically overwriting an existing destination, and it answers with
        // SSH_FXP_STATUS (not ExtendedReply).
        let (oldpath, newpath) = decode_posix_rename(&data).ok_or(StatusCode::BadMessage)?;
        let from = self.translate(&oldpath);
        let to = self.translate(&newpath);
        if from.symlink_metadata().is_err() {
            return Ok(Packet::Status(err_status(id, StatusCode::NoSuchFile)));
        }
        fs::rename(&from, &to).map_err(|err| map_io_to_status(&err))?;
        if self.shared.faults.take_drop_after_rename_commit() {
            self.shared.trigger_drop_sessions();
            std::future::pending::<()>().await;
        }
        Ok(Packet::Status(ok_status(id)))
    }
}

fn options_requested_write(pflags: OpenFlags) -> bool {
    pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::APPEND)
}

fn map_io_to_status(err: &io::Error) -> StatusCode {
    match err.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        // `AlreadyExists` (no-clobber create) and every other failure map to the generic code.
        _ => StatusCode::Failure,
    }
}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_symlink(target: &Path, link: &Path) -> io::Result<()> {
    // Best effort: directory symlinks vs file symlinks; Windows may require privileges.
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(not(any(unix, windows)))]
fn create_symlink(_target: &Path, _link: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks unsupported on this platform",
    ))
}

/// Decodes a `posix-rename@openssh.com` request body: `string oldpath`, `string newpath` (OpenSSH
/// carries no flags). Returns `None` when the body is malformed.
fn decode_posix_rename(data: &[u8]) -> Option<(String, String)> {
    let mut pos = 0usize;
    let oldpath = read_ssh_string(data, &mut pos)?;
    let newpath = read_ssh_string(data, &mut pos)?;
    Some((oldpath, newpath))
}

fn read_ssh_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if data.len() - *pos < 4 {
        return None;
    }
    let len =
        u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]) as usize;
    *pos += 4;
    if data.len() - *pos < len {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec()).ok()?;
    *pos += len;
    Some(s)
}

// ============================================================================
// Unit tests: canonical-root translate round-trip + fail-closed REALPATH
// (issue #108 CI fix — regression guards that run WITHOUT OS symlink privileges)
// ============================================================================

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{ServerShared, create_symlink, realpath_local, strip_canonical_root_prefix};

    /// Unique served-root directory for the unit tests below (removed on drop). The unique
    /// name mirrors the integration-test `TempDir` pattern (pid + nanos + sequence) so
    /// parallel unit tests never collide.
    struct TestRoot(std::path::PathBuf);

    impl TestRoot {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "sumsync_mock_unit_{tag}_{}_{nanos}_{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create mock unit-test root");
            Self(path)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A client echoing back the server's own `REALPATH` reply (a canonical host path) must
    /// resolve under the served root again — on Windows these echoes are verbatim `\\?\`
    /// backslash paths, on macOS the served root may be reached through the `/var ->
    /// /private/var` alias, and on Linux they are plain `/tmp/...` paths (issue #108 CI fix).
    #[test]
    fn translate_resolves_canonical_root_echoes_back_under_root() {
        let root = TestRoot::new("echo");
        fs::write(root.0.join("real.txt"), b"content").expect("seed real.txt");
        fs::create_dir(root.0.join("sub")).expect("create sub");
        fs::write(root.0.join("sub").join("nested.txt"), b"nested").expect("seed nested.txt");
        let shared = ServerShared::new(true);
        let canonical_root = fs::canonicalize(&root.0).expect("canonicalize root");

        // Single-segment canonical echo (the `REALPATH` reply for `real.txt`).
        let echoed = canonical_root.join("real.txt");
        assert_eq!(
            shared.translate(&root.0, &echoed.to_string_lossy()),
            root.0.join("real.txt"),
            "a canonical REALPATH echo must resolve under the served root"
        );

        // Echo of the canonical root itself resolves to the served root.
        assert_eq!(
            shared.translate(&root.0, &canonical_root.to_string_lossy()),
            root.0
        );

        // Multi-segment canonical echo.
        let echoed_nested = canonical_root.join("sub").join("nested.txt");
        assert_eq!(
            shared.translate(&root.0, &echoed_nested.to_string_lossy()),
            root.0.join("sub").join("nested.txt")
        );

        // Ordinary client-built SFTP paths stay untouched by the canonical strip.
        assert_eq!(
            shared.translate(&root.0, "/real.txt"),
            root.0.join("real.txt")
        );
        assert_eq!(
            shared.translate(&root.0, "/sub/nested.txt"),
            root.0.join("sub").join("nested.txt")
        );

        // `..` traversal still clamps at the root (chroot intact): `/../../etc/passwd`
        // resolves to `<root>/etc/passwd`, never above the served directory.
        assert_eq!(
            shared.translate(&root.0, "/../../etc/passwd"),
            root.0.join("etc").join("passwd")
        );
    }

    /// A canonical path under a DIFFERENT root must NEVER be stripped: the chroot stays
    /// intact and the echoed path resolves to a non-existent path under the served root.
    #[test]
    fn translate_never_strips_a_canonical_prefix_under_a_different_root() {
        let root = TestRoot::new("chroot");
        let other = TestRoot::new("other");
        fs::write(other.0.join("secret.txt"), b"secret").expect("seed outside secret");
        let shared = ServerShared::new(true);
        let other_canonical = fs::canonicalize(&other.0).expect("canonicalize other root");

        let echoed = other_canonical.join("secret.txt");
        let translated = shared.translate(&root.0, &echoed.to_string_lossy());
        assert!(
            translated.starts_with(&root.0),
            "a foreign canonical path must stay chrooted under the served root, got {translated:?}"
        );
        assert!(
            !translated.exists(),
            "a foreign canonical path must never resolve to the outside file"
        );
    }

    /// Separator-bounded prefix matching: the exact canonical root, nested canonical paths,
    /// and lookalike prefixes behave correctly on every host OS.
    #[test]
    fn strip_canonical_root_prefix_matches_separator_bounded() {
        let root = TestRoot::new("strip");
        let canonical = fs::canonicalize(&root.0).expect("canonicalize root");

        // Exact root echo -> empty relative path.
        assert_eq!(
            strip_canonical_root_prefix(&root.0, &canonical.to_string_lossy()),
            Some(String::new())
        );
        // Nested canonical echo -> `/`-joined relative path (Windows `\` separators are
        // normalized on every platform).
        assert_eq!(
            strip_canonical_root_prefix(
                &root.0,
                &canonical.join("a").join("b.txt").to_string_lossy()
            ),
            Some("a/b.txt".to_owned())
        );
        // Lookalike prefix (`<root>lookalike/...`) NEVER matches.
        let lookalike = format!("{}lookalike/x.txt", canonical.to_string_lossy());
        assert_eq!(strip_canonical_root_prefix(&root.0, &lookalike), None);
        // Ordinary client-built SFTP paths never match.
        assert_eq!(strip_canonical_root_prefix(&root.0, "/a/b.txt"), None);
        assert_eq!(strip_canonical_root_prefix(&root.0, "relative"), None);
    }

    /// Windows-only: the mock's `REALPATH` replies are verbatim `\\?\` backslash paths; the
    /// strip must handle them (the generic echo test above exercises this on `windows-latest`
    /// CI, this test pins the verbatim premise explicitly).
    #[cfg(windows)]
    #[test]
    fn translate_strips_windows_verbatim_canonical_echoes() {
        let root = TestRoot::new("verbatim");
        fs::create_dir(root.0.join("sub")).expect("create sub");
        fs::write(root.0.join("sub").join("real.txt"), b"x").expect("seed nested");
        let shared = ServerShared::new(true);
        let canonical = fs::canonicalize(&root.0).expect("canonicalize root");
        assert!(
            canonical.to_string_lossy().starts_with(r"\\?\"),
            "test premise: Windows canonicalize must answer verbatim `\\?\\` paths"
        );
        let echoed = format!("{}\\sub\\real.txt", canonical.to_string_lossy());
        assert_eq!(
            shared.translate(&root.0, &echoed),
            root.0.join("sub").join("real.txt")
        );
    }

    /// Unix-only: serves the root through a symlinked parent (the macOS `/var ->
    /// /private/var` alias): `fs::canonicalize(root)` differs from the served path, and a
    /// canonical echo must still strip cleanly back onto the served path. Symlink creation
    /// needs no privileges on Unix, so this runs on every Linux/macOS CI job.
    #[cfg(unix)]
    #[test]
    fn translate_strips_prefix_when_canonicalize_changes_it() {
        let outer = TestRoot::new("alias-outer");
        let real_parent = outer.0.join("real");
        fs::create_dir(&real_parent).expect("create real parent");
        std::os::unix::fs::symlink(&real_parent, outer.0.join("alias"))
            .expect("create alias symlink");
        let served = outer.0.join("alias").join("child");
        fs::create_dir(&served).expect("create served root through alias");
        fs::write(served.join("real.txt"), b"x").expect("seed real.txt");

        let shared = ServerShared::new(true);
        let canonical = fs::canonicalize(&served).expect("canonicalize served root");
        assert_ne!(
            canonical, served,
            "test premise: canonicalize must change the served path (alias)"
        );
        let echoed = canonical.join("real.txt");
        assert_eq!(
            shared.translate(&served, &echoed.to_string_lossy()),
            served.join("real.txt"),
            "a canonical echo under an alias-reached root must strip back onto the served path"
        );
    }

    /// `realpath_local` canonicalizes existing files/directories exactly like
    /// `fs::canonicalize` (no symlink privileges needed).
    #[test]
    fn realpath_local_canonicalizes_existing_paths() {
        let root = TestRoot::new("realpath");
        fs::write(root.0.join("real.txt"), b"x").expect("seed real.txt");
        fs::create_dir(root.0.join("sub")).expect("create sub");

        assert_eq!(
            realpath_local(&root.0.join("real.txt")).expect("canonicalize file"),
            fs::canonicalize(root.0.join("real.txt")).expect("fs::canonicalize file")
        );
        assert_eq!(
            realpath_local(&root.0.join("sub")).expect("canonicalize dir"),
            fs::canonicalize(root.0.join("sub")).expect("fs::canonicalize dir")
        );
    }

    /// `realpath_local` applies the missing-final-component fallback ONLY when `local` itself
    /// is absent (the newer OpenSSH `sftp_realpath()` behavior), and fails closed when the
    /// parent chain cannot canonicalize (no symlink privileges needed).
    #[test]
    fn realpath_local_falls_back_to_parent_plus_leaf_only_for_absent_paths() {
        let root = TestRoot::new("realpath-missing");

        // Missing final component with a canonicalizable parent: resolved parent + leaf.
        let missing = root.0.join("gone.txt");
        assert_eq!(
            realpath_local(&missing).expect("fallback reply"),
            fs::canonicalize(&root.0)
                .expect("canonicalize parent")
                .join("gone.txt")
        );

        // Missing parent chain: fail closed.
        let missing_deep = root.0.join("no_dir").join("gone.txt");
        assert!(
            realpath_local(&missing_deep).is_err(),
            "an uncanonicalizable path must fail closed"
        );
    }

    /// A dangling symlink (`dangle -> no_such_dir/file.txt`, whose parent chain is missing
    /// too) canonicalizes to NOTHING: `realpath_local` MUST fail closed with `NotFound`
    /// instead of claiming the link itself resolved inside the root (issue #108 CI fix).
    /// Skips cleanly when the OS refuses symlink creation (non-elevated Windows) — the
    /// integration suite covers the dangling branch on the privileged CI runners.
    #[test]
    fn realpath_local_fails_closed_on_dangling_symlink() {
        let root = TestRoot::new("realpath-dangle");
        let link = root.0.join("dangle");
        if create_symlink(std::path::Path::new("no_such_dir/file.txt"), &link).is_err() {
            eprintln!("skipping dangling-symlink realpath test: OS refuses symlink creation");
            return;
        }
        let err = realpath_local(&link).expect_err("a dangling symlink must fail closed");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "the dangling link must map to SSH2_FX_NO_SUCH_FILE, got {err:?}"
        );
    }
}
