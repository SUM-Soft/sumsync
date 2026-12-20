//! Strict OpenSSH `known_hosts` host-key verification for the pure-Rust SFTP backend
//! (`docs/specs/remote.md` §8.4.1).
//!
//! Implements the three security-critical host-key behaviors:
//!
//! - **`strict` (default):** fails closed on unknown host keys with
//!   [`StorageError::PermissionDenied`], carrying the server key's `SHA256:...` fingerprint plus
//!   actionable guidance to verify the key out-of-band and either add it to `known_hosts` or
//!   re-run with `--accept-new-host-key`.
//! - **`accept_new` (TOFU):** atomically pins previously unseen host keys into an owner-only
//!   `known_hosts` file (`0600` on Unix; owner-only DACL inherited on Windows) via temp+rename.
//! - **Changed host key:** ALWAYS fails closed with a loud MITM mismatch error in BOTH policies,
//!   showing expected vs. received fingerprints and host details.
//!
//! Host matching delegates to russh's tested OpenSSH parser
//! ([`russh::keys::known_hosts::known_host_keys_path`]), which supports plain hostnames,
//! `[host]:port` for non-22 ports, comma-separated host lists, hashed `|1|<salt>|<hash>`
//! (HMAC-SHA1) hostnames, comments, and blank lines. This module adds symlink rejection,
//! readability fail-closed checks, SHA-256 fingerprints, and atomic owner-only TOFU pinning.
//! Host keys are public material, so fingerprints/paths in errors are never secret.

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use russh::keys::PublicKeyBase64;
use russh::keys::ssh_key::PublicKey;
use sumsync_storage::{Sha256Hasher, StorageError};

/// Host-key verification policy for an SFTP connection (`docs/specs/remote.md` §8.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KnownHostsPolicy {
    /// Strict verification (default): fails closed on unknown host keys with SHA-256 fingerprint
    /// guidance; never writes to `known_hosts`.
    #[default]
    Strict,
    /// Trust-on-first-use: atomically pins previously unseen host keys into `known_hosts`.
    /// A changed host key ALWAYS fails closed as a MITM mismatch in this policy too.
    AcceptNew,
}

impl KnownHostsPolicy {
    /// Returns the canonical lowercase identifier persisted in `remotes.json`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::AcceptNew => "accept_new",
        }
    }
}

/// Monotonic sequence for unique TOFU temp filenames within one process.
static PIN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serializes TOFU `known_hosts` pinning across concurrent sessions in one process so the
/// read-modify-write of the pin file can never interleave (issue #108): a second session
/// connecting to the same host re-checks under this lock whether the key was already pinned
/// (=> verified, idempotent no-write) or a DIFFERENT key was recorded (=> MITM mismatch, fail
/// closed — never clobber a recorded host key). Cross-process races are mitigated by the
/// atomic temp+rename persistence in [`KnownHostsVerifier::write_atomic_owner_only`].
static PIN_LOCK: Mutex<()> = Mutex::new(());

/// Strict OpenSSH `known_hosts` verifier bound to one file path and policy (§8.4.1).
#[derive(Debug, Clone)]
pub struct KnownHostsVerifier {
    path: PathBuf,
    policy: KnownHostsPolicy,
}

impl KnownHostsVerifier {
    /// Creates a verifier for `path` (typically `<state_dir>/known_hosts`) under `policy`.
    #[must_use]
    pub fn new(path: PathBuf, policy: KnownHostsPolicy) -> Self {
        Self { path, policy }
    }

    /// Verifies the SSH server's `key` for `host`:`port` against `known_hosts`.
    ///
    /// Returns `Ok(())` when the key matches a recorded entry (or, under [`KnownHostsPolicy::AcceptNew`],
    /// after atomically pinning it as a new host key). Fails closed with
    /// [`StorageError::PermissionDenied`] when:
    /// - the host is unknown under `Strict` (carrying the `SHA256:...` fingerprint + guidance),
    /// - the host is known but the presented key differs from every recorded key (MITM mismatch,
    ///   showing expected vs. received fingerprints) in BOTH policies,
    /// - the `known_hosts` file is a symlink or unreadable (fail-closed).
    pub fn verify(&self, host: &str, port: u16, key: &PublicKey) -> Result<(), StorageError> {
        self.reject_unsafe_file()?;

        let recorded = russh::keys::known_hosts::known_host_keys_path(host, port, &self.path)
            .map_err(|err| {
                StorageError::PermissionDenied(format!(
                    "failed to read known_hosts '{}': {err}",
                    self.path.display()
                ))
            })?;

        // Exact match against any recorded key for this host => verified.
        if recorded.iter().any(|(_, recorded_key)| recorded_key == key) {
            return Ok(());
        }

        let host_port = format_host_port(host, port);
        let received = sha256_fingerprint(key);

        // Host has recorded entries but NONE matches the presented key => changed key / MITM.
        // ALWAYS fail closed, in both strict and accept_new policies.
        if !recorded.is_empty() {
            let expected: Vec<String> = recorded
                .iter()
                .map(|(_, recorded_key)| sha256_fingerprint(recorded_key))
                .collect();
            return Err(self.mitm_mismatch_error(&host_port, &expected, &received));
        }

        // Unknown host (no recorded entries for this host).
        match self.policy {
            KnownHostsPolicy::Strict => Err(StorageError::PermissionDenied(format!(
                "unknown SSH host key for {host_port}: the server presented {received}, which is \
                 not recorded in '{}'. Verify this fingerprint out-of-band (e.g. `ssh-keyscan \
                 {host_port}` or ask the server administrator), then either add it to '{}' or \
                 re-run with `--accept-new-host-key` (known_hosts_policy = \"accept_new\") to \
                 trust-on-first-use pin it.",
                self.path.display(),
                self.path.display(),
            ))),
            KnownHostsPolicy::AcceptNew => self.pin(host, port, key),
        }
    }

    /// Builds the loud MITM mismatch error shared by `verify` and the locked re-check inside
    /// `pin` (issue #108). Host keys are public material, so fingerprints/paths are never secret.
    fn mitm_mismatch_error(
        &self,
        host_port: &str,
        expected: &[String],
        received: &str,
    ) -> StorageError {
        StorageError::PermissionDenied(format!(
            "SSH host key mismatch for {host_port}: the server presented {received}, but '{}' \
             records {expected:?} for this host. This indicates a man-in-the-middle attack or a \
             legitimately rotated host key. Verify the server's current fingerprint out-of-band \
             (e.g. `ssh-keyscan {host_port}` or the server admin), then update '{}' if the key \
             legitimately changed.",
            self.path.display(),
            self.path.display(),
        ))
    }

    /// Rejects symlinked or unreadable `known_hosts` files (fail-closed) before any matching.
    fn reject_unsafe_file(&self) -> Result<(), StorageError> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to verify against symlinked known_hosts at '{}'",
                        self.path.display()
                    )));
                }
                // Confirm readability so an unreadable file fails closed instead of being treated
                // as "no entries" (which would let `accept_new` re-pin over a protected file).
                fs::File::open(&self.path).map_err(|err| {
                    if err.kind() == ErrorKind::PermissionDenied {
                        StorageError::PermissionDenied(format!(
                            "known_hosts '{}' is not readable: {err}",
                            self.path.display()
                        ))
                    } else {
                        map_io_error(&err, &self.path)
                    }
                })?;
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_io_error(&err, &self.path)),
        }
    }

    /// Atomically pins `key` for `host`:`port` into the owner-only `known_hosts` file (TOFU).
    ///
    /// Serialized across concurrent sessions in this process via [`PIN_LOCK`], and every
    /// read-modify-write step fails closed: only [`ErrorKind::NotFound`] counts as "no entries
    /// yet" (any other read error — `PermissionDenied`, `EBUSY`, invalid UTF-8 — surfaces as an
    /// error instead of silently wiping all existing pinned host keys), and the locked re-check
    /// never overwrites a recorded key (issue #108).
    fn pin(&self, host: &str, port: u16, key: &PublicKey) -> Result<(), StorageError> {
        let _pin_guard = PIN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Read-modify-write the file WITHOUT swallowing read errors: only `NotFound` means
        // "no entries yet"; every other failure fails closed instead of silently wiping all
        // existing pinned host keys.
        let mut content = String::new();
        match fs::read_to_string(&self.path) {
            Ok(existing) => content = existing,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(map_io_error(&err, &self.path)),
        }

        // Re-check under the lock: a concurrent session may have pinned the very same key
        // already (=> verified, idempotent no-write), or a DIFFERENT key for this host (=>
        // MITM mismatch, fail closed — never clobber a recorded host key).
        let recorded = russh::keys::known_hosts::known_host_keys_path(host, port, &self.path)
            .map_err(|err| {
                StorageError::PermissionDenied(format!(
                    "failed to read known_hosts '{}': {err}",
                    self.path.display()
                ))
            })?;
        if recorded.iter().any(|(_, recorded_key)| recorded_key == key) {
            return Ok(());
        }
        if !recorded.is_empty() {
            let expected: Vec<String> = recorded
                .iter()
                .map(|(_, recorded_key)| sha256_fingerprint(recorded_key))
                .collect();
            let received = sha256_fingerprint(key);
            let host_port = format_host_port(host, port);
            return Err(self.mitm_mismatch_error(&host_port, &expected, &received));
        }

        let host_port = format_host_port(host, port);
        let openssh_line = key.to_openssh().map_err(|err| {
            StorageError::PermissionDenied(format!("failed to encode host key for pinning: {err}"))
        })?;

        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&host_port);
        content.push(' ');
        content.push_str(&openssh_line);
        content.push('\n');

        self.write_atomic_owner_only(&content)
    }

    /// Writes `content` to `known_hosts` atomically: a brand-new owner-only temp file in the same
    /// directory (`0600` on Unix; owner-only DACL inherited on Windows), fsync'd, then renamed over
    /// the target (replacing any prior content). Cleans up the temp file on any failure.
    fn write_atomic_owner_only(&self, content: &str) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent).map_err(|err| map_io_error(&err, parent))?;
        }

        let temp = self.temp_pin_path();
        let write_res = (|| -> io::Result<()> {
            let mut file = create_new_owner_only_file(&temp)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&temp);
            return Err(map_io_error(&err, &temp));
        }

        fs::rename(&temp, &self.path).map_err(|err| {
            let _ = fs::remove_file(&temp);
            map_io_error(&err, &self.path)
        })?;
        Ok(())
    }

    /// Builds a unique, collision-resistant temp path beside `known_hosts` (same directory so the
    /// final rename stays atomic on the same filesystem).
    fn temp_pin_path(&self) -> PathBuf {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = self.path.file_name().map_or_else(
            || "known_hosts".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = PIN_SEQ.fetch_add(1, Ordering::Relaxed);
        dir.join(format!(
            "{file_name}.tmp.{}.{}.{}",
            std::process::id(),
            nanos,
            seq
        ))
    }
}

/// Creates a brand-new regular file exclusively with owner-only permissions (`0600` on Unix).
///
/// On Windows, a newly created file inside the owner-only state directory inherits the protected
/// owner-only DACL (`[CurrentUser, SYSTEM]` with `OBJECT_INHERIT_ACE`), so plain `create_new`
/// yields an owner-only file without Win32 FFI (which `#![forbid(unsafe_code)]` forbids here).
fn create_new_owner_only_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
    }
}

/// Formats the OpenSSH `known_hosts` host token: bare `host` for port 22, `[host]:port` otherwise.
#[must_use]
pub fn format_host_port(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Computes the OpenSSH `SHA256:<base64-nopad>` fingerprint of `key` (host keys are public).
#[must_use]
pub fn sha256_fingerprint(key: &PublicKey) -> String {
    let blob = key.public_key_bytes();
    let mut hasher = Sha256Hasher::new();
    hasher.update(&blob);
    let digest = hasher.finalize_bytes();
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

fn map_io_error(err: &io::Error, path: &Path) -> StorageError {
    match err.kind() {
        ErrorKind::PermissionDenied => StorageError::PermissionDenied(format!(
            "permission denied accessing '{}': {err}",
            path.display()
        )),
        ErrorKind::NotFound => {
            StorageError::RootUnavailable(format!("'{}' is missing: {err}", path.display()))
        }
        _ => StorageError::Transient(format!("I/O error accessing '{}': {err}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use russh::keys::ssh_key::PublicKey;
    use sumsync_storage::StorageError;

    use super::{KnownHostsPolicy, KnownHostsVerifier, format_host_port, sha256_fingerprint};

    /// Throwaway OpenSSH test fixtures generated for these unit tests — NOT real credentials.
    const HOST_PUBLIC: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBLG9v3EDFvckQOHJ/QZMjixh4fk6a+YR61K2o6xezCt host_key@example";
    const MITM_PUBLIC: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA1z/HKBDB9bUObAIkI8UQmXvwSjJsD7pw1yQwi/aU4D mitm_key@example";
    /// `ssh-keygen -H`-hashed entry for `hashedhost.example` + [`HOST_PUBLIC`].
    const HASHED_ENTRY: &str = "|1|KV1GvB5kE+gzbMh2O9273sZBylk=|g6a32wf6SlKaHcGsf9fw9RXJ/fI= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBLG9v3EDFvckQOHJ/QZMjixh4fk6a+YR61K2o6xezCt";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "sumsync_known_hosts_{tag}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Parses the bare base64 blob (no comment) so the test key matches what russh's
    /// `known_hosts` parser produces (`comment == ""`, exactly like a real SSH host key).
    fn parse_bare_key(public_line: &str) -> PublicKey {
        let b64 = public_line
            .split(' ')
            .nth(1)
            .expect("public key line must contain a base64 field");
        russh::keys::parse_public_key_base64(b64).expect("valid test key")
    }

    fn host_key() -> PublicKey {
        parse_bare_key(HOST_PUBLIC)
    }

    fn mitm_key() -> PublicKey {
        parse_bare_key(MITM_PUBLIC)
    }

    fn verifier(dir: &TempDir, policy: KnownHostsPolicy) -> KnownHostsVerifier {
        KnownHostsVerifier::new(dir.join("known_hosts"), policy)
    }

    fn permission_denied_msg(err: StorageError) -> String {
        match err {
            StorageError::PermissionDenied(msg) => msg,
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
    }

    #[test]
    fn fingerprint_is_sha256_base64_no_pad_and_deterministic() {
        let fp = sha256_fingerprint(&host_key());
        assert!(fp.starts_with("SHA256:"), "got {fp}");
        let body = &fp["SHA256:".len()..];
        // A 32-byte SHA-256 digest encodes to exactly 43 base64 chars without padding.
        assert_eq!(body.len(), 43, "expected 43-char base64 body, got {body}");
        assert_eq!(fp, sha256_fingerprint(&host_key()), "must be deterministic");
        assert_ne!(
            sha256_fingerprint(&host_key()),
            sha256_fingerprint(&mitm_key()),
            "distinct keys must have distinct fingerprints"
        );
    }

    #[test]
    fn format_host_port_matches_openssh_conventions() {
        assert_eq!(format_host_port("nas.example", 22), "nas.example");
        assert_eq!(format_host_port("nas.example", 2222), "[nas.example]:2222");
    }

    #[test]
    fn strict_unknown_host_fails_closed_with_fingerprint_and_guidance() {
        let dir = TempDir::new("strict_unknown");
        // No known_hosts file exists at all.
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        let msg = permission_denied_msg(v.verify("nas.example", 22, &host_key()).unwrap_err());
        let fp = sha256_fingerprint(&host_key());
        assert!(
            msg.contains(&fp),
            "error must carry the SHA-256 fingerprint: {msg}"
        );
        assert!(
            msg.contains("nas.example"),
            "error must name the host: {msg}"
        );
        assert!(
            msg.contains("--accept-new-host-key") || msg.contains("accept_new"),
            "error must point at the TOFU escape hatch: {msg}"
        );
        assert!(
            msg.contains("known_hosts"),
            "error must reference known_hosts: {msg}"
        );
    }

    #[test]
    fn strict_known_host_matches() {
        let dir = TempDir::new("strict_known");
        fs::write(
            dir.join("known_hosts"),
            format!("nas.example {HOST_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v.verify("nas.example", 22, &host_key()).is_ok());
    }

    #[test]
    fn strict_changed_key_fails_closed_as_mitm() {
        let dir = TempDir::new("strict_mitm");
        fs::write(
            dir.join("known_hosts"),
            format!("nas.example {HOST_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        let msg = permission_denied_msg(v.verify("nas.example", 22, &mitm_key()).unwrap_err());
        assert!(
            msg.contains(&sha256_fingerprint(&host_key())),
            "must show the expected (recorded) fingerprint: {msg}"
        );
        assert!(
            msg.contains(&sha256_fingerprint(&mitm_key())),
            "must show the received fingerprint: {msg}"
        );
        assert!(
            msg.to_lowercase().contains("mismatch") || msg.contains("man-in-the-middle"),
            "must be a loud MITM mismatch error: {msg}"
        );
    }

    #[test]
    fn accept_new_pins_unknown_host_atomically_and_subsequent_verify_passes() {
        let dir = TempDir::new("accept_new");
        let kh_path = dir.join("known_hosts");
        let v = verifier(&dir, KnownHostsPolicy::AcceptNew);
        // First connection to an unknown host: trust-on-first-use pins the key.
        assert!(v.verify("nas.example", 22, &host_key()).is_ok());

        let content = fs::read_to_string(&kh_path).expect("known_hosts must be created");
        assert!(
            content.contains("ssh-ed25519"),
            "pinned line missing: {content}"
        );
        assert!(
            content.contains("nas.example"),
            "pinned host missing: {content}"
        );

        // A fresh STRICT verifier (a new process) now matches the pinned key.
        let v2 = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v2.verify("nas.example", 22, &host_key()).is_ok());

        // No temp pin file may remain beside the target (atomic temp+rename cleanup).
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp pin leftovers: {leftovers:?}");

        // Unix: the pinned file is owner-only (0600).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&kh_path).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "known_hosts must be owner-only, got {mode:o}"
            );
        }
    }

    #[test]
    fn accept_new_changed_key_fails_closed() {
        let dir = TempDir::new("accept_new_mitm");
        fs::write(
            dir.join("known_hosts"),
            format!("nas.example {HOST_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::AcceptNew);
        // Even under TOFU, a changed key for an already-known host fails closed.
        let msg = permission_denied_msg(v.verify("nas.example", 22, &mitm_key()).unwrap_err());
        assert!(msg.contains(&sha256_fingerprint(&host_key())), "{msg}");
        assert!(msg.contains(&sha256_fingerprint(&mitm_key())), "{msg}");
    }

    #[test]
    fn nonstandard_port_uses_bracket_format() {
        let dir = TempDir::new("port");
        fs::write(
            dir.join("known_hosts"),
            format!("[nas.example]:2222 {HOST_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        // Port 2222 matches the `[host]:2222` entry.
        assert!(v.verify("nas.example", 2222, &host_key()).is_ok());
        // Port 22 does NOT match the bracketed entry (different host_port token).
        assert!(v.verify("nas.example", 22, &host_key()).is_err());
    }

    #[test]
    fn hashed_host_entries_match() {
        let dir = TempDir::new("hashed");
        fs::write(dir.join("known_hosts"), format!("{HASHED_ENTRY}\n")).unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v.verify("hashedhost.example", 22, &host_key()).is_ok());
        // A different host does not match the hashed entry.
        assert!(v.verify("otherhost.example", 22, &host_key()).is_err());
    }

    #[test]
    fn comma_separated_host_lists_match() {
        let dir = TempDir::new("comma");
        fs::write(
            dir.join("known_hosts"),
            format!("host1.example,host2.example {HOST_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v.verify("host1.example", 22, &host_key()).is_ok());
        assert!(v.verify("host2.example", 22, &host_key()).is_ok());
        assert!(v.verify("host3.example", 22, &host_key()).is_err());
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let dir = TempDir::new("comments");
        fs::write(
            dir.join("known_hosts"),
            format!(
                "# generated by ssh-keyscan\n\nnas.example {HOST_PUBLIC}\n   \n# trailing comment\n"
            ),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v.verify("nas.example", 22, &host_key()).is_ok());
    }

    #[test]
    fn multiple_key_types_for_one_host_match_the_presented_key() {
        let dir = TempDir::new("multi_type");
        // Two entries for the same host: the host key plus the mitm key (a different blob).
        fs::write(
            dir.join("known_hosts"),
            format!("nas.example {HOST_PUBLIC}\nnas.example {MITM_PUBLIC}\n"),
        )
        .unwrap();
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        assert!(v.verify("nas.example", 22, &host_key()).is_ok());
        assert!(v.verify("nas.example", 22, &mitm_key()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_known_hosts_is_rejected() {
        let dir = TempDir::new("symlink");
        let real = dir.join("real_known_hosts");
        fs::write(&real, format!("nas.example {HOST_PUBLIC}\n")).unwrap();
        let link = dir.join("known_hosts");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");
        let v = verifier(&dir, KnownHostsPolicy::Strict);
        let msg = permission_denied_msg(v.verify("nas.example", 22, &host_key()).unwrap_err());
        assert!(
            msg.contains("symlink"),
            "must reject symlinked known_hosts: {msg}"
        );
    }

    #[test]
    fn unreadable_known_hosts_fails_closed_under_accept_new() {
        // A directory in place of the known_hosts file cannot be read; accept_new must not
        // silently treat it as "no entries" and re-pin over it.
        let dir = TempDir::new("unreadable");
        fs::create_dir(dir.join("known_hosts")).unwrap();
        let v = verifier(&dir, KnownHostsPolicy::AcceptNew);
        let err = v.verify("nas.example", 22, &host_key()).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::PermissionDenied(_) | StorageError::Transient(_)
            ),
            "expected fail-closed error, got {err:?}"
        );
    }

    #[test]
    fn path_helper_is_rooted_in_temp_dir() {
        // Sanity: the verifier path is the configured known_hosts path.
        let dir = TempDir::new("path");
        let v = KnownHostsVerifier::new(dir.join("custom_known_hosts"), KnownHostsPolicy::Strict);
        assert!(v.path.ends_with("custom_known_hosts"));
        assert!(Path::new(v.path.as_path()).is_absolute());
    }

    #[test]
    fn pin_preserves_existing_entries_and_appends() {
        // TOFU pinning of a SECOND host must preserve the first host's recorded entry (no
        // data loss during read-modify-write, issue #108).
        let dir = TempDir::new("pin_preserve");
        let kh = dir.join("known_hosts");
        fs::write(&kh, format!("nas.example {HOST_PUBLIC}\n")).unwrap();
        let v = verifier(&dir, KnownHostsPolicy::AcceptNew);
        // Pin another host directly (bypassing verify's unknown-host gate).
        v.pin("other.example", 22, &host_key())
            .expect("pin second host");
        let content = fs::read_to_string(&kh).unwrap();
        assert!(
            content.contains("nas.example"),
            "first entry lost: {content}"
        );
        assert!(
            content.contains("other.example"),
            "second entry missing: {content}"
        );
        // Strict verification still matches BOTH hosts afterwards.
        let strict = KnownHostsVerifier::new(kh, KnownHostsPolicy::Strict);
        assert!(strict.verify("nas.example", 22, &host_key()).is_ok());
        assert!(strict.verify("other.example", 22, &host_key()).is_ok());
    }

    #[test]
    fn pin_read_error_fails_closed_without_wiping() {
        // A non-`NotFound` read error (here: a DIRECTORY in place of the file, which fails
        // `read_to_string` on every OS) must fail closed instead of silently wiping existing
        // pinned host keys (the old `if let Ok(existing)` bug, issue #108).
        let dir = TempDir::new("pin_read_err");
        let kh = dir.join("known_hosts");
        fs::create_dir(&kh).unwrap();
        let v = verifier(&dir, KnownHostsPolicy::AcceptNew);
        let err = v.pin("nas.example", 22, &host_key()).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::PermissionDenied(_) | StorageError::Transient(_)
            ),
            "expected a fail-closed error, got {err:?}"
        );
        // The path was NOT replaced by a regular file (no wipe/overwrite happened)...
        assert!(kh.is_dir(), "pin() must not replace an unreadable path");
        // ...and no temp pin file was left behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp pin leftovers: {leftovers:?}");
    }

    #[test]
    fn concurrent_pin_tasks_do_not_corrupt_or_drop_entries() {
        // Concurrent TOFU pinning across threads (the in-process `PIN_LOCK` serializes the
        // read-modify-write) must never corrupt or drop entries: pinning N distinct hosts
        // concurrently alongside a pre-existing entry yields every host exactly once.
        let dir = TempDir::new("pin_concurrent");
        let kh = dir.join("known_hosts");
        fs::write(&kh, format!("host0.example {HOST_PUBLIC}\n")).unwrap();
        let v = std::sync::Arc::new(verifier(&dir, KnownHostsPolicy::AcceptNew));

        let mut handles = Vec::new();
        for idx in 1..8usize {
            let v = std::sync::Arc::clone(&v);
            handles.push(std::thread::spawn(move || {
                v.pin(&format!("host{idx}.example"), 22, &host_key())
                    .expect("concurrent pin");
            }));
        }
        for handle in handles {
            handle.join().expect("pin thread");
        }

        let content = fs::read_to_string(&kh).unwrap();
        for idx in 0..8usize {
            let host = format!("host{idx}.example");
            let count = content
                .lines()
                .filter(|line| line.starts_with(&host))
                .count();
            assert_eq!(
                count, 1,
                "host '{host}' must appear exactly once (no corruption/dupes): {content}"
            );
        }
    }
}
