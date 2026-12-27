//! Pure-Rust SFTP backend (`SftpEndpoint`) (`docs/specs/remote.md` §8.1, §8.3, §8.4.1).
//!
//! Implements the [`sumsync_storage::StorageEndpoint`] + [`sumsync_storage::CaseProbeOps`]
//! contracts over an SFTP v3 server using `russh 0.67` (pure-Rust SSH transport, `ring` backend
//! — zero `aws-lc-sys` / `libssh2-sys` / OpenSSL) and `russh-sftp 4.0`:
//!
//! - **Strict `known_hosts` host-key verification** (`strict` / `accept_new` TOFU / MITM fail-closed;
//!   see the `known_hosts` verification module).
//! - **`key_file` / `ssh_agent` / `password` authentication** with secrets fetched from the shared
//!   [`SecretStore`] and wrapped in `secrecy::SecretString` (never logged or echoed).
//! - **Bounded, reconnecting SFTP session pool** matching `max_concurrency` (§8.4.1).
//! - **Dynamic capability probing** in [`sumsync_storage::StorageEndpoint::probe_root`]: shared
//!   sensitivity probe (§8.3.1, Invariant **I6**) and `posix-rename@openssh.com` extension
//!   inspection for `supports_atomic_rename` (§8.3.2).
//! - **Scan correctness** (§8.3.3): NFC collision detection, directory `PermissionDenied` subtree
//!   barriers (**I10**), system-folder / reserved-temp skipping, and `SymlinkPolicy` handling.
//! - **Streaming atomic/non-atomic writes** (§8.4.1): `.sumsync.tmp.<job8>.<op_id>` staging ->
//!   `SETSTAT` mtime -> `PreCommitHook` -> optional `VerifyReadBack` -> `posix-rename` (atomic) or
//!   versioned/authorized non-atomic delete+rename (**I4**, **I12**).
//!
//! # Strict Dependency DAG
//! Depends ONLY on `sumsync-model` and `sumsync-storage` within the workspace (NEVER
//! `sumsync-state` / `sumsync-engine` / `sumsync-runner` / `sumsync-onedrive`, even in
//! dev-dependencies), and stays free of OpenSSL / `native-tls` / `aws-lc-sys` / `libssh2-sys`.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sumsync_model::{
    CaseFoldingMode, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, RelPath,
    SymlinkPolicy,
};
use sumsync_storage::{SecretStore, StorageError, job_prefix, temp_file_name};

use crate::case_cache::DirCaseCache;
use crate::common::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_REQUEST_TIMEOUT_SECS, MIN_REQUEST_TIMEOUT_SECS,
    RemoteProtocol, RemoteSecretField, RetryPolicy, is_cancel_active, remote_secret_key,
    sleep_backoff_cancellable, validate_remote_base_path,
};

mod connect;
mod known_hosts;
mod ops;
mod probe_ops;

pub use connect::SftpAuthMethod;
pub use known_hosts::{KnownHostsPolicy, format_host_port, sha256_fingerprint};

use connect::{SessionGuard, SessionSpec, SftpPool};
use known_hosts::KnownHostsVerifier;
use russh_sftp::protocol::{FileAttributes, FileType};

/// Default maximum number of concurrent SFTP sessions/channels (§8.4.1: bounded `<= 4`).
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;

/// Streaming chunk size for SFTP uploads and downloads (`64 KiB`, matching `LocalEndpoint` and
/// well within SFTP v3 interoperability limits).
pub const SFTP_STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum number of concurrent in-flight SFTP `WRITE` requests per worker (`16 × 64 KiB = 1 MiB`
/// in flight; strictly `<= 10 MiB` per-worker budget per `docs/SPEC.md` §13).
pub const SFTP_WRITE_PIPELINE_DEPTH: usize = 16;

/// Maximum number of concurrent in-flight SFTP `READ` requests per worker (`16 × 64 KiB = 1 MiB`
/// in flight; strictly `<= 10 MiB` per-worker budget per `docs/SPEC.md` §13).
pub const SFTP_READ_PIPELINE_DEPTH: usize = 16;

/// Bounded read-ahead channel depth for `SftpEndpoint::read_stream` (`8 × 64 KiB = 512 KiB`
/// queued between the background pump and the consumer).
pub const SFTP_READER_CAPACITY: usize = 8;

/// Non-secret connection metadata plus the [`SecretStore`] resolving a profile's secrets
/// (`docs/specs/remote.md` §8.2.2). Secret material (passwords, key passphrases) is NEVER stored
/// here — it is fetched on demand from `secret_store` under the versioned keys
/// `sumsync:remote:sftp:{password,key_passphrase}:v1:<profile>`.
#[derive(Clone)]
pub struct SftpEndpointConfig {
    /// Remote profile name (`[A-Za-z0-9._-]{1,64}`), used to derive the secret-store keys.
    pub profile_name: String,
    /// Remote host name or address.
    pub host: String,
    /// SSH port (default `22`).
    pub port: u16,
    /// SSH username.
    pub username: String,
    /// Optional base path on the remote host (POSIX; validated, no `..` traversal).
    pub base_path: Option<String>,
    /// Optional subfolder root inside the base path (from `sftp://<profile>/<root_path>`).
    pub root_path: Option<RelPath>,
    /// Authentication method.
    pub auth_method: SftpAuthMethod,
    /// OpenSSH/PEM private key path (path only, never key material) for [`SftpAuthMethod::KeyFile`].
    pub private_key_path: Option<PathBuf>,
    /// Host-key verification policy (default [`KnownHostsPolicy::Strict`]).
    pub known_hosts_policy: KnownHostsPolicy,
    /// `known_hosts` file path (defaults to `<state_dir>/known_hosts`).
    pub known_hosts_path: PathBuf,
    /// Active secret store resolving the profile's password / key passphrase.
    pub secret_store: Arc<dyn SecretStore>,
}

impl fmt::Debug for SftpEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpEndpointConfig")
            .field("profile_name", &self.profile_name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("base_path", &self.base_path)
            .field("root_path", &self.root_path)
            .field("auth_method", &self.auth_method)
            .field("private_key_path", &self.private_key_path)
            .field("known_hosts_policy", &self.known_hosts_policy)
            .field("known_hosts_path", &self.known_hosts_path)
            .field("secret_store", &"<redacted>")
            .finish()
    }
}

/// Probed/dynamic runtime capability state mutated by `probe_root`, plus the sparse
/// NFC-`RelPath` -> raw on-wire relative path override map populated by `scan()` (§8.3.3).
#[derive(Debug, Clone)]
pub(crate) struct RuntimeState {
    capabilities: EndpointCapabilities,
    root_fingerprint: Option<String>,
    /// Sparse overrides for entries whose on-wire name differs from their NFC `RelPath` (e.g. a
    /// single NFD-named file on an NFC-sensitive Linux server). Consulted by `remote_path` so
    /// lstat / read / write / move / delete all resolve the real wire path; cleaned on the
    /// delete/move mutations (the next `scan()` re-populates it from the wire).
    raw_rel: HashMap<RelPath, String>,
}

/// Pure-Rust SFTP [`sumsync_storage::StorageEndpoint`] over a bounded, reconnecting session pool.
pub struct SftpEndpoint {
    pub(crate) id: String,
    pub(crate) spec: Arc<SessionSpec>,
    pub(crate) pool: SftpPool,
    pub(crate) job8: String,
    pub(crate) version_folder: String,
    pub(crate) symlink_policy: SymlinkPolicy,
    pub(crate) base_path: Option<String>,
    pub(crate) root_path: Option<RelPath>,
    pub(crate) state: Arc<RwLock<RuntimeState>>,
    pub(crate) case_cache: Arc<DirCaseCache>,
    pub(crate) force_non_atomic: bool,
    pub(crate) max_concurrency: usize,
    pub(crate) retry_policy: RetryPolicy,
    pub(crate) cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl fmt::Debug for SftpEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpEndpoint")
            .field("id", &self.id)
            .field("job8", &self.job8)
            .field("version_folder", &self.version_folder)
            .field("symlink_policy", &self.symlink_policy)
            .field("base_path", &self.base_path)
            .field("root_path", &self.root_path)
            .field("capabilities", &self.capabilities_snapshot())
            .field("force_non_atomic", &self.force_non_atomic)
            .field("max_concurrency", &self.max_concurrency)
            .field("connect_timeout", &self.spec.connect_timeout)
            .field("request_timeout", &self.request_timeout())
            // `spec` (holds the `SecretStore`), `pool`, and `state` are intentionally omitted.
            .finish_non_exhaustive()
    }
}

impl SftpEndpoint {
    /// Opens an [`SftpEndpoint`] for `config`, validating the non-secret connection metadata and
    /// building the bounded session pool. No network connection is made until the first operation.
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] when `host`/`username` are empty or `base_path` fails
    /// [`validate_remote_base_path`], and [`StorageError::Permanent`] when the profile-derived
    /// secret-store keys are invalid.
    pub fn new(id: impl Into<String>, config: SftpEndpointConfig) -> Result<Self, StorageError> {
        if config.host.trim().is_empty() {
            return Err(StorageError::Permanent(
                "SFTP host must not be empty".to_owned(),
            ));
        }
        if config.username.trim().is_empty() {
            return Err(StorageError::Permanent(
                "SFTP username must not be empty".to_owned(),
            ));
        }
        if config.port == 0 {
            return Err(StorageError::Permanent(
                "SFTP port must not be 0".to_owned(),
            ));
        }

        let base_path = match config.base_path.as_deref() {
            Some(raw) => {
                validate_remote_base_path(raw)
                    .map_err(|err| StorageError::Permanent(err.to_string()))?;
                let normalized = raw.trim_end_matches('/').to_owned();
                if normalized.is_empty() {
                    Some("/".to_owned())
                } else {
                    Some(normalized)
                }
            }
            None => None,
        };

        let password_secret_key = remote_secret_key(
            RemoteProtocol::Sftp,
            RemoteSecretField::Password,
            &config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;
        let passphrase_secret_key = remote_secret_key(
            RemoteProtocol::Sftp,
            RemoteSecretField::KeyPassphrase,
            &config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;

        let verifier =
            KnownHostsVerifier::new(config.known_hosts_path.clone(), config.known_hosts_policy);

        let sftp_config = russh_sftp::client::Config {
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            ..russh_sftp::client::Config::default()
        };

        let spec = Arc::new(SessionSpec {
            host: config.host.clone(),
            port: config.port,
            username: config.username.clone(),
            auth_method: config.auth_method,
            private_key_path: config.private_key_path.clone(),
            known_hosts: verifier,
            secret_store: Arc::clone(&config.secret_store),
            password_secret_key,
            passphrase_secret_key,
            connect_timeout: std::time::Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            sftp_config,
        });

        let max_concurrency = DEFAULT_MAX_CONCURRENCY;
        let pool = SftpPool::new(Arc::clone(&spec), max_concurrency);

        Ok(Self {
            id: id.into(),
            spec,
            pool,
            job8: job_prefix("default0"),
            version_folder: sumsync_model::policy::DEFAULT_VERSIONS_FOLDER.to_owned(),
            symlink_policy: SymlinkPolicy::Skip,
            base_path,
            root_path: config.root_path,
            state: Arc::new(RwLock::new(RuntimeState {
                capabilities: sftp_capabilities(),
                root_fingerprint: None,
                raw_rel: HashMap::new(),
            })),
            case_cache: Arc::new(DirCaseCache::default()),
            force_non_atomic: false,
            max_concurrency,
            retry_policy: RetryPolicy::bounded_defaults(),
            cancel: None,
        })
    }

    /// Configures the job identifier used to derive the 8-character `<job8>` temp-file prefix.
    #[must_use]
    pub fn with_job_id(mut self, job_id: &str) -> Self {
        self.job8 = job_prefix(job_id);
        self
    }

    /// Sets the version folder name skipped during `scan()` and temp cleanup
    /// (defaults to `.sumsync-versions`).
    #[must_use]
    pub fn with_version_folder(mut self, folder: impl Into<String>) -> Self {
        let folder = folder.into();
        if !folder.is_empty() {
            self.version_folder = folder;
        }
        self
    }

    /// Configures the [`SymlinkPolicy`] applied during scanning and file access.
    #[must_use]
    pub const fn with_symlink_policy(mut self, policy: SymlinkPolicy) -> Self {
        self.symlink_policy = policy;
        self
    }

    /// Overrides the bounded SFTP session pool size (clamped to `>= 1`; rebuilds the pool).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        let max_concurrency = max_concurrency.max(1);
        self.pool = SftpPool::new(Arc::clone(&self.spec), max_concurrency);
        self.max_concurrency = max_concurrency;
        self
    }

    /// Overrides the end-to-end SSH/SFTP session establishment timeout (default: `30s`; rebuilds
    /// the pool).
    #[must_use]
    pub fn with_connect_timeout(mut self, connect_timeout: std::time::Duration) -> Self {
        let mut spec = (*self.spec).clone();
        spec.connect_timeout = connect_timeout;
        let spec = Arc::new(spec);
        self.pool = SftpPool::new(Arc::clone(&spec), self.max_concurrency);
        self.spec = spec;
        self
    }

    /// Returns the configured end-to-end SSH/SFTP session establishment timeout.
    #[must_use]
    pub fn connect_timeout(&self) -> std::time::Duration {
        self.spec.connect_timeout
    }

    /// Overrides the per-RPC SFTP request timeout (default: `30s`, `DEFAULT_REQUEST_TIMEOUT_MS`;
    /// rounds sub-second durations upward and clamps to `>= 1s`, updating `sftp_config` and
    /// rebuilding the session pool).
    #[must_use]
    pub fn with_request_timeout(mut self, request_timeout: std::time::Duration) -> Self {
        let secs = if request_timeout.subsec_nanos() > 0 {
            request_timeout.as_secs().saturating_add(1)
        } else {
            request_timeout.as_secs()
        }
        .max(MIN_REQUEST_TIMEOUT_SECS);
        let mut spec = (*self.spec).clone();
        spec.sftp_config.request_timeout_secs = secs;
        let spec = Arc::new(spec);
        self.pool = SftpPool::new(Arc::clone(&spec), self.max_concurrency);
        self.spec = spec;
        self.retry_policy.request_timeout = std::time::Duration::from_secs(secs);
        self
    }

    /// Returns the configured per-RPC SFTP request timeout.
    #[must_use]
    pub fn request_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.spec.sftp_config.request_timeout_secs)
    }

    /// Overrides the bounded retry/backoff policy used for transient connect and idempotent
    /// session reconnect retries.
    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Overrides the maximum retry attempts after an initial retryable failure (default: `3`,
    /// [`crate::common::DEFAULT_MAX_RETRIES`]; `0` disables retries) without clobbering
    /// `connect_timeout`, `request_timeout`, `base_delay`, or `max_delay`.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.retry_policy.max_retries = max_retries;
        self
    }

    /// Returns the configured maximum retry attempts after an initial retryable failure.
    #[must_use]
    pub const fn max_retries(&self) -> u32 {
        self.retry_policy.max_retries
    }

    /// Attaches a cooperative cancel signal (`true` when cancelled) so reconnect retry backoff
    /// sleeps stop promptly on shutdown.
    #[must_use]
    pub fn with_cancel_signal(mut self, cancel: tokio::sync::watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Forces `supports_atomic_rename = false` regardless of the server's advertised extensions,
    /// exercising the non-atomic fallback path (versioning / `allow_non_atomic_overwrite` + Case C
    /// recovery per **I4**) in integration tests.
    #[must_use]
    pub const fn with_forced_non_atomic(mut self) -> Self {
        self.force_non_atomic = true;
        self
    }

    /// Returns the derived 8-character `<job8>` temp-file prefix.
    #[must_use]
    pub fn job8(&self) -> &str {
        &self.job8
    }

    /// Returns the configured [`SymlinkPolicy`].
    #[must_use]
    pub const fn symlink_policy(&self) -> SymlinkPolicy {
        self.symlink_policy
    }

    pub(crate) fn capabilities_snapshot(&self) -> EndpointCapabilities {
        read_state(&self.state).capabilities.clone()
    }

    /// Returns the remote root as an SFTP server path (absolute when `base_path` is set, otherwise
    /// relative to the server's effective root). `"."` when no base path / root path is configured.
    pub(crate) fn remote_root(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(base) = &self.base_path {
            parts.push(base.as_str());
        }
        if let Some(root) = &self.root_path {
            for seg in root.segments() {
                parts.push(seg);
            }
        }
        if parts.is_empty() {
            ".".to_owned()
        } else {
            join_server_paths(&parts)
        }
    }

    /// Builds the SFTP server path for a root-relative [`RelPath`]. When `scan()` discovered the
    /// entry under a non-NFC on-wire name, the sparse `raw_rel` override map wins so lstat /
    /// read / write / move / delete all resolve the real wire path (§8.3.3, **I2**/**I11**).
    ///
    /// The override walk substitutes the **longest mapped ancestor prefix**, not just an exact
    /// `rel` hit: a NEW file or subdirectory created inside an existing non-NFC (e.g. NFD)
    /// directory has no override of its own, but its parent's override names the real wire
    /// parent — staging the temp under the NFD parent while committing under the nonexistent
    /// NFC parent would fail with `NoSuchFile` on NFC-sensitive servers (issue #108). The
    /// deepest mapped hit wins (an override is always a full raw path from the sync root) and
    /// the remaining segments are appended verbatim.
    pub(crate) fn remote_path(&self, rel: &RelPath) -> String {
        let state = read_state(&self.state);
        let mut parts: Vec<&str> = Vec::new();
        if let Some(base) = &self.base_path {
            parts.push(base.as_str());
        }
        if let Some(root) = &self.root_path {
            for seg in root.segments() {
                parts.push(seg);
            }
        }

        // Walk `rel` itself, then each ancestor deepest-first; the first mapped raw prefix wins.
        let raw_hit = resolve_raw_rel(&state.raw_rel, rel);
        // Keep the remainder alive until AFTER `join_server_paths` consumes `parts`.
        let rest = raw_hit
            .as_ref()
            .and_then(|(_, mapped)| rel.strip_prefix(mapped));

        match raw_hit {
            Some((raw_rel, _)) => {
                parts.push(raw_rel);
                if let Some(ref rest) = rest {
                    for seg in rest.segments() {
                        parts.push(seg);
                    }
                }
            }
            None => {
                for seg in rel.segments() {
                    parts.push(seg);
                }
            }
        }
        join_server_paths(&parts)
    }

    /// Records a sparse NFC-`RelPath` -> raw on-wire relative path override discovered by
    /// `scan()` (§8.3.3). No-op when the raw wire name already equals the NFC form.
    pub(crate) fn record_raw_rel(&self, rel: &RelPath, raw_rel: &str) {
        if raw_rel.is_empty() || raw_rel == rel.as_str() {
            return;
        }
        write_state(&self.state)
            .raw_rel
            .insert(rel.clone(), raw_rel.to_owned());
    }

    /// Builds the SFTP server path of the job-scoped temp file
    /// `.sumsync.tmp.<job8>.<op_id>` staged in `path.parent()` — the SAME directory as the
    /// target entry — so the final `posix-rename` / `rename` commit stays within one
    /// filesystem / subvolume (never `EXDEV` across NAS subvolumes, issue #108, §8.3.4). The
    /// parent's sparse `raw_rel` override is honored so non-NFC (e.g. NFD) parent directories
    /// resolve to their real wire path.
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] when `op_id` / the derived temp name is not a valid
    /// host path segment.
    pub(crate) fn temp_remote_path(
        &self,
        path: &RelPath,
        op_id: &str,
    ) -> Result<String, StorageError> {
        validate_host_segment(op_id)?;
        let temp_name = temp_file_name(&self.job8, op_id);
        // Validate the temp leaf as a path segment (rejects separators / control characters
        // an `op_id` could smuggle in).
        let temp_seg = RelPath::new(&temp_name).map_err(|err| {
            StorageError::Permanent(format!("invalid temp op_id '{op_id}': {err}"))
        })?;
        let parent_remote = match path.parent() {
            Some(parent) => self.remote_path(&parent),
            None => self.remote_root(),
        };
        if parent_remote.is_empty() || parent_remote == "." {
            Ok(temp_seg.as_str().to_owned())
        } else {
            Ok(join_server_paths(&[
                parent_remote.as_str(),
                temp_seg.as_str(),
            ]))
        }
    }

    /// Returns the raw on-wire override for `rel`, if `scan()` recorded one.
    pub(crate) fn raw_rel_override(&self, rel: &RelPath) -> Option<String> {
        read_state(&self.state).raw_rel.get(rel).cloned()
    }

    /// Returns the raw on-wire leaf segment for `rel` (from `raw_rel` override when present,
    /// else `rel.file_name()`).
    pub(crate) fn raw_leaf(&self, rel: &RelPath) -> String {
        self.raw_rel_override(rel)
            .and_then(|raw| raw.rsplit('/').next().map(str::to_owned))
            .unwrap_or_else(|| rel.file_name().to_owned())
    }

    /// Drops the raw-name override for `rel` AND every descendant. Called after mutations that
    /// delete or move entries; the next `scan()` re-populates the map from the wire.
    pub(crate) fn forget_raw_rel(&self, rel: &RelPath) {
        let mut state = write_state(&self.state);
        state.raw_rel.remove(rel);
        state
            .raw_rel
            .retain(|key, _| key != rel && !key.is_descendant_of(rel));
    }

    /// Clears ALL recorded raw-name overrides. Called at the start of every full `scan()` so
    /// stale overrides from previous scans (entries since deleted, moved, or renamed out of
    /// band) can never linger; the scan re-populates the map from the wire (§8.3.3).
    pub(crate) fn clear_raw_rel(&self) {
        write_state(&self.state).raw_rel.clear();
    }

    /// Re-homes the raw overrides of a successfully renamed entry: `from`'s override (and every
    /// recorded descendant) is dropped, and descendants of a moved directory are re-keyed under
    /// `to` with their raw wire prefixes rewritten (`from_wire`/rest -> `to_wire`/rest) so later
    /// operations keep resolving the moved subtree's real wire names. `rename(2)` places the
    /// moved entry at the destination path, so `to`'s wire leaf is `to`'s own override leaf when
    /// one was recorded, else its NFC leaf — `to` therefore keeps an existing override (it names
    /// the wire path the rename created) or needs none. Called after a successful
    /// [`sumsync_storage::StorageEndpoint::move_entry_if_unchanged`]; the next `scan()`
    /// re-populates the map from the wire (§8.3.3, issue #108).
    ///
    /// The source and destination wire prefixes are resolved through the SAME
    /// longest-mapped-ancestor walk as [`SftpEndpoint::remote_path`]
    /// ([`resolve_full_raw_rel`]): when `from`/`to` sit inside an existing non-NFC (e.g. NFD)
    /// directory WITHOUT an exact override of their own, an exact-match-only lookup would
    /// resolve `to`'s prefix to the nonexistent NFC parent and re-home the moved subtree's
    /// descendants under a corrupted wire path — overriding the (correct) ancestor walk for
    /// later same-run operations with `NoSuchFile` (issue #108).
    pub(crate) fn move_raw_rel(&self, from: &RelPath, to: &RelPath) {
        let mut state = write_state(&self.state);

        // The source's and destination's FULL raw wire paths (exact override, else longest
        // mapped ancestor prefix + remaining segments, else the NFC form): identical to what
        // `remote_path` resolved for the rename that just ran.
        let from_raw = resolve_full_raw_rel(&state.raw_rel, from);
        let to_raw = resolve_full_raw_rel(&state.raw_rel, to);

        // Drop `from` (its override no longer names any wire entry after the rename) and
        // re-home every recorded descendant under `to`; `to`'s own entry (if any) is retained
        // untouched by the `retain` below.
        let mut moved: Vec<(RelPath, String)> = Vec::new();
        state.raw_rel.retain(|key, value| {
            if key == from {
                return false;
            }
            if let Some(suffix) = key.strip_prefix(from) {
                let new_value = match value.strip_prefix(&from_raw) {
                    // Only rewrite when the raw value really sits under `from_raw` (a
                    // separator-bounded descendant), never for a same-length prefix lookalike.
                    Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                        format!("{to_raw}{rest}")
                    }
                    _ => value.clone(),
                };
                let new_key = to.join_path(&suffix);
                if new_value != new_key.as_str() {
                    moved.push((new_key, new_value));
                }
                return false;
            }
            true
        });
        for (key, value) in moved {
            state.raw_rel.insert(key, value);
        }
    }

    /// Returns `true` when an SFTP `acquire()` error is a retryable transient connect drop
    /// (excluding timeout expirations so stalled handshakes/auth/init never multiply the
    /// configured timeout by `1 + max_retries`).
    fn is_retryable_sftp_connect_err(err: &StorageError) -> bool {
        match err {
            StorageError::Transient(msg) => !msg.contains("timed out"),
            _ => false,
        }
    }

    /// Acquires a leased session from the bounded pool, retrying bounded transient connect errors
    /// (§8.3.5, §8.4.1). Never retries `PermissionDenied`, `RootUnavailable`, `Permanent`, or
    /// end-to-end `connect_timeout` expirations.
    pub(crate) async fn acquire(&self) -> Result<SessionGuard, StorageError> {
        self.retry_policy
            .retry_with_cancel_if(
                "SFTP connect",
                self.cancel.as_ref(),
                Self::is_retryable_sftp_connect_err,
                || self.pool.acquire(),
            )
            .await
    }

    /// Runs a safe, idempotent SFTP operation with bounded reconnect retries when either
    /// `pool.acquire()` fails with a retryable `Transient` connect drop OR the operation fails
    /// with `Transient` on a broken session (`guard.is_broken() == true`).
    ///
    /// The broken `SessionGuard` is dropped (closing/evicting it) before sleeping and retrying
    /// with a fresh session. Never retries protocol-level errors on healthy sessions,
    /// `connect_timeout` expirations, `PermissionDenied`, `PreconditionFailed`,
    /// `RootUnavailable`, or `Permanent`.
    pub(crate) async fn with_idempotent_session_retry<T, F, Fut>(
        &self,
        op_label: &str,
        mut op: F,
    ) -> Result<T, StorageError>
    where
        F: FnMut(SessionGuard) -> Fut,
        Fut: std::future::Future<Output = Result<T, (bool, StorageError)>>,
    {
        let mut attempt = 0_u32;
        loop {
            let guard = match self.pool.acquire().await {
                Ok(guard) => guard,
                Err(err) => {
                    if !Self::is_retryable_sftp_connect_err(&err)
                        || is_cancel_active(self.cancel.as_ref())
                        || !self.retry_policy.should_retry(attempt, true)
                    {
                        return Err(err);
                    }
                    let delay = self.retry_policy.jittered_delay(attempt, None);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                        return Err(StorageError::Transient(format!(
                            "{op_label} cancelled during reconnect backoff"
                        )));
                    }
                    continue;
                }
            };

            match op(guard).await {
                Ok(val) => return Ok(val),
                Err((broken, err)) => {
                    if !broken
                        || !matches!(err, StorageError::Transient(_))
                        || is_cancel_active(self.cancel.as_ref())
                        || !self.retry_policy.should_retry(attempt, true)
                    {
                        return Err(err);
                    }
                    let delay = self.retry_policy.jittered_delay(attempt, None);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                        return Err(StorageError::Transient(format!(
                            "{op_label} cancelled during reconnect backoff"
                        )));
                    }
                }
            }
        }
    }
}

/// Resolves the longest mapped raw ancestor prefix for `rel` in `raw_rel`: an exact override
/// on `rel` itself wins, else the deepest mapped ancestor's override. An override value is
/// always a full raw path from the sync root, so the segments below the mapped ancestor append
/// verbatim. Returns `(raw_prefix, mapped_ancestor)`.
///
/// Shared by [`SftpEndpoint::remote_path`] and [`SftpEndpoint::move_raw_rel`] so BOTH resolve
/// non-NFC (e.g. NFD) wire paths through the SAME ancestor walk — an exact-match-only lookup
/// would re-home a moved subtree's descendants under a nonexistent NFC parent (issue #108).
pub(crate) fn resolve_raw_rel<'a>(
    raw_rel: &'a HashMap<RelPath, String>,
    rel: &RelPath,
) -> Option<(&'a str, RelPath)> {
    let mut cursor = rel.clone();
    loop {
        if let Some(hit) = raw_rel.get(&cursor) {
            return Some((hit.as_str(), cursor));
        }
        // `?` on the parent walk: a top-level `rel` with no mapped prefix returns `None`.
        cursor = cursor.parent()?;
    }
}

/// Resolves the FULL raw on-wire path of `rel` (relative to the sync root): the longest mapped
/// ancestor prefix plus `rel`'s remaining (NFC) segments, or `rel`'s NFC form when no override
/// is mapped — the same resolution [`SftpEndpoint::remote_path`] applies, minus the base/root
/// prefix.
pub(crate) fn resolve_full_raw_rel(raw_rel: &HashMap<RelPath, String>, rel: &RelPath) -> String {
    match resolve_raw_rel(raw_rel, rel) {
        Some((prefix, mapped)) => {
            let mut out = prefix.to_owned();
            if let Some(rest) = rel.strip_prefix(&mapped) {
                for seg in rest.segments() {
                    out.push('/');
                    out.push_str(seg);
                }
            }
            out
        }
        None => rel.as_str().to_owned(),
    }
}

fn read_state(state: &RwLock<RuntimeState>) -> RwLockReadGuard<'_, RuntimeState> {
    state
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Checks whether the OpenSSH/PEM private key at `path` is encrypted, i.e. loading it requires
/// a passphrase fetched from the [`SecretStore`] (`sumsync:remote:sftp:key_passphrase:v1:<name>`).
/// Unencrypted keys are **secretless**: `key_file` auth never touches the `SecretStore` for them
/// (`docs/specs/remote.md` §8.2.3, §8.4.1 — headless-safe). Callers (the CLI) use this to skip
/// `SecretStore` backend matching for secretless profiles (issue #108).
///
/// # Errors
/// Returns [`StorageError::Permanent`] when the key file cannot be read or parsed at all (a
/// missing/unreadable key fails closed here rather than deferring the diagnostic to connect).
pub fn private_key_is_encrypted(path: &Path) -> Result<bool, StorageError> {
    match russh::keys::load_secret_key(path, None) {
        Ok(_) => Ok(false),
        Err(russh::keys::Error::KeyIsEncrypted) => Ok(true),
        Err(err) => Err(StorageError::Permanent(format!(
            "failed to load SFTP private key '{}': {err}",
            path.display()
        ))),
    }
}

/// Validates that an encrypted OpenSSH/PEM private key at `path` can be decrypted with
/// `passphrase` (never logging or echoing the passphrase).
///
/// # Errors
/// Returns [`StorageError::PermissionDenied`] when the passphrase is rejected or the key cannot
/// be loaded.
pub fn validate_private_key_passphrase(
    path: &Path,
    passphrase: &secrecy::SecretString,
) -> Result<(), StorageError> {
    use secrecy::ExposeSecret;
    russh::keys::load_secret_key(path, Some(passphrase.expose_secret())).map_err(|err| {
        StorageError::PermissionDenied(format!(
            "failed to decrypt SFTP private key '{}': {err}",
            path.display()
        ))
    })?;
    Ok(())
}

fn write_state(state: &RwLock<RuntimeState>) -> RwLockWriteGuard<'_, RuntimeState> {
    state
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Conservative initial SFTP capability profile (§8.4.1): `UnicodeFull` case folding, atomic
/// rename `false` until `posix-rename@openssh.com` is observed, `preserves_mtime` via `SETSTAT`,
/// 1s mtime granularity, symlinks supported, no server-side hashes.
pub(crate) fn sftp_capabilities() -> EndpointCapabilities {
    EndpointCapabilities {
        case_folding: CaseFoldingMode::UnicodeFull,
        supports_server_side_move: true,
        supports_dir_move: true,
        supports_case_only_rename: false,
        supports_delta_scan: false,
        preserves_mtime: true,
        mtime_granularity_ms: 1_000,
        supports_atomic_rename: false,
        supports_symlinks: true,
        preferred_hash: None,
        supported_hashes: Vec::new(),
        max_path_len: None,
        root_prefix_len: 0,
        max_component_len: Some(255),
        disallowed_chars: String::new(),
        forbids_leading_space: false,
        forbids_trailing_space_or_dot: false,
        forbids_windows_reserved_names: false,
        forbids_onedrive_reserved_names: false,
    }
}

/// Joins SFTP server path segments with `/`, collapsing separators and preserving a leading `/`
/// when the first segment is absolute.
pub(crate) fn join_server_paths(parts: &[&str]) -> String {
    let mut out = String::new();
    let mut absolute = false;
    for (idx, part) in parts.iter().enumerate() {
        let starts_abs = part.starts_with('/');
        let trimmed = part.trim_matches('/');
        if idx == 0 && starts_abs {
            absolute = true;
        }
        if trimmed.is_empty() {
            continue;
        }
        if out.is_empty() {
            out.push_str(trimmed);
        } else {
            out.push('/');
            out.push_str(trimmed);
        }
    }
    if absolute { format!("/{out}") } else { out }
}

/// Builds a [`FileEntry`] from SFTP `lstat`/`stat` attributes (lstat semantics: symlinks keep
/// [`EntryKind::Symlink`]; callers populate `symlink_target` via `READLINK`).
pub(crate) fn entry_from_attrs(path: RelPath, attrs: &FileAttributes) -> FileEntry {
    let kind = match attrs.file_type() {
        FileType::Dir => EntryKind::Directory,
        FileType::Symlink => EntryKind::Symlink,
        _ => EntryKind::File,
    };
    let size = if kind == EntryKind::Directory {
        0
    } else {
        attrs.size.unwrap_or(0)
    };
    let mtime_ms = i64::from(attrs.mtime.unwrap_or(0)).saturating_mul(1_000);
    FileEntry {
        path,
        kind,
        size,
        mtime_ms,
        file_id: None,
        etag: None,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: attrs.permissions,
    }
}

/// Verifies an [`ExpectedEntryState`] precondition against the current entry (mirrors
/// `LocalEndpoint` semantics: directories skip `size`/`mtime_ms`; case-colliding siblings block
/// `exists == false` on case-insensitive endpoints).
pub(crate) fn verify_expected_state(
    path: &RelPath,
    expected: &ExpectedEntryState,
    actual: Option<&FileEntry>,
    case_collision_exists: bool,
    capabilities: &EndpointCapabilities,
) -> Result<(), StorageError> {
    if !expected.exists {
        if let Some(existing) = actual {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected entry to be absent, but {:?} exists",
                    existing.kind
                ),
            });
        }
        if !capabilities.is_case_sensitive() && case_collision_exists {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "expected entry to be absent, but a case-colliding sibling exists"
                    .to_owned(),
            });
        }
        return Ok(());
    }

    let Some(actual) = actual else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        });
    };

    if let Some(expected_kind) = expected.kind
        && actual.kind != expected_kind
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected kind {expected_kind:?}, found {:?}", actual.kind),
        });
    }

    if actual.kind != EntryKind::Directory {
        if let Some(expected_size) = expected.size
            && actual.size != expected_size
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected size {expected_size}, found {}", actual.size),
            });
        }
        if let Some(expected_mtime) = expected.mtime_ms
            && actual.mtime_ms != expected_mtime
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected mtime_ms {expected_mtime}, found {}",
                    actual.mtime_ms
                ),
            });
        }
    }

    if let Some(ref expected_fid) = expected.file_id
        && actual.file_id.as_deref() != Some(expected_fid.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "expected file_id '{expected_fid}', found {:?}",
                actual.file_id
            ),
        });
    }

    if let Some(ref expected_etag) = expected.etag
        && actual.etag.as_deref() != Some(expected_etag.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected etag '{expected_etag}', found {:?}", actual.etag),
        });
    }

    if let Some(ref expected_ctag) = expected.ctag
        && actual.ctag.as_deref() != Some(expected_ctag.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected ctag '{expected_ctag}', found {:?}", actual.ctag),
        });
    }

    Ok(())
}

/// Validates a host path segment for use in SFTP temp filenames (rejects `/`, NUL, `.`, `..`).
pub(crate) fn validate_host_segment(segment: &str) -> Result<(), StorageError> {
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\0')
        || segment == "."
        || segment == ".."
    {
        return Err(StorageError::Permanent(format!(
            "invalid SFTP path segment '{segment}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumsync_storage::MemorySecretStore;

    /// A network-free unit endpoint (no operation touches the pool): config validation only.
    fn unit_endpoint() -> SftpEndpoint {
        let config = SftpEndpointConfig {
            profile_name: "unit".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 22,
            username: "unit".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: KnownHostsPolicy::Strict,
            known_hosts_path: PathBuf::from("unit_known_hosts"),
            secret_store: Arc::new(MemorySecretStore::new()),
        };
        SftpEndpoint::new("unit", config).expect("build unit endpoint")
    }

    fn seg(name: &str) -> RelPath {
        RelPath::new(name).expect("valid segment")
    }

    /// Issue #108 (Cycle 3): `move_raw_rel` must re-home a moved subtree's raw overrides
    /// through the SAME longest-mapped-ancestor walk as `remote_path`. Moving a directory
    /// that contains NFD descendants INTO or WITHIN an existing NFD directory must never
    /// resolve `to`'s wire prefix to the nonexistent NFC parent (which would insert a
    /// corrupted exact-match override, shadow the ancestor walk, and break subsequent
    /// same-run operations on those descendants with `NoSuchFile`).
    #[test]
    fn move_raw_rel_rehomes_nfd_descendants_under_mapped_nfd_parent() {
        let endpoint = unit_endpoint();
        // Seed a scan-like state: the NFD directory `Cafénotes` (wire `Cafe\u{0301}notes`)
        // containing `sub_a` with an NFD-named descendant `Résumé.txt` (wire NFD).
        let nfd_dir = seg("Caf\u{e9}notes"); // NFC-normalized key
        let sub_a = nfd_dir.join_path(&seg("sub_a"));
        let nfd_leaf = seg("Re\u{0301}sume.txt"); // NFD wire leaf (NFC key after normalization)
        endpoint.record_raw_rel(&nfd_dir, "Cafe\u{0301}notes");
        endpoint.record_raw_rel(&sub_a, "Cafe\u{0301}notes/sub_a");
        endpoint.record_raw_rel(
            &sub_a.join_path(&nfd_leaf),
            "Cafe\u{0301}notes/sub_a/Re\u{0301}sume.txt",
        );

        // Baseline resolution (exact hit) works pre-move.
        assert_eq!(
            endpoint.remote_path(&sub_a.join_path(&nfd_leaf)),
            "/Cafe\u{0301}notes/sub_a/Re\u{0301}sume.txt"
        );

        // (a) Move `sub_a` -> `sub_b` WITHIN the NFD directory: `to` has no exact override,
        // so its wire prefix MUST resolve through the mapped NFD ancestor.
        let sub_b = nfd_dir.join_path(&seg("sub_b"));
        endpoint.move_raw_rel(&sub_a, &sub_b);
        let moved_leaf = sub_b.join_path(&nfd_leaf);
        assert_eq!(
            endpoint.remote_path(&moved_leaf),
            "/Cafe\u{0301}notes/sub_b/Re\u{0301}sume.txt",
            "the re-homed descendant must keep the real (NFD) wire parent, not a corrupted \
             exact-match NFC-parent override"
        );
        // Stale source overrides are gone.
        assert!(endpoint.raw_rel_override(&sub_a).is_none());
        assert!(
            endpoint
                .raw_rel_override(&sub_a.join_path(&nfd_leaf))
                .is_none()
        );

        // (b) Move a root-level NFC directory `src_dir` (with an NFD descendant) INTO the
        // NFD directory: `to`'s wire prefix must resolve through the mapped NFD ancestor too.
        let src_dir = seg("src_dir");
        let src_leaf = src_dir.join_path(&nfd_leaf);
        endpoint.record_raw_rel(&src_leaf, "src_dir/Re\u{0301}sume.txt");
        let target = nfd_dir.join_path(&src_dir);
        endpoint.move_raw_rel(&src_dir, &target);
        let moved_into = target.join_path(&nfd_leaf);
        assert_eq!(
            endpoint.remote_path(&moved_into),
            "/Cafe\u{0301}notes/src_dir/Re\u{0301}sume.txt",
            "moving into the NFD directory must re-home under the real (NFD) wire parent"
        );
        assert!(endpoint.raw_rel_override(&src_dir).is_none());
    }

    #[test]
    fn with_version_folder_updates_configured_folder() {
        let endpoint = unit_endpoint().with_version_folder(".custom-trash");
        assert_eq!(endpoint.version_folder, ".custom-trash");
        let unchanged = endpoint.with_version_folder("");
        assert_eq!(unchanged.version_folder, ".custom-trash");
    }

    #[test]
    fn default_connect_timeout_is_30s_and_overridable() {
        let endpoint = unit_endpoint();
        assert_eq!(
            endpoint.connect_timeout(),
            std::time::Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS)
        );
        assert_eq!(
            endpoint.connect_timeout(),
            std::time::Duration::from_secs(30)
        );

        let custom = endpoint.with_connect_timeout(std::time::Duration::from_secs(75));
        assert_eq!(custom.connect_timeout(), std::time::Duration::from_secs(75));
    }

    #[test]
    fn default_request_timeout_is_30s_and_with_request_timeout_clamps_and_updates() {
        let endpoint = unit_endpoint();
        assert_eq!(
            endpoint.request_timeout(),
            std::time::Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(
            endpoint.request_timeout(),
            std::time::Duration::from_secs(30)
        );

        // Zero and sub-second durations clamp to >= 1s; fractional durations round up.
        let zero_clamped = endpoint.with_request_timeout(std::time::Duration::ZERO);
        assert_eq!(
            zero_clamped.request_timeout(),
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            zero_clamped.retry_policy.request_timeout,
            std::time::Duration::from_secs(1)
        );

        let sub_sec = zero_clamped.with_request_timeout(std::time::Duration::from_millis(250));
        assert_eq!(sub_sec.request_timeout(), std::time::Duration::from_secs(1));

        let frac_sec = sub_sec.with_request_timeout(std::time::Duration::from_millis(1_500));
        assert_eq!(
            frac_sec.request_timeout(),
            std::time::Duration::from_secs(2)
        );

        let custom = frac_sec.with_request_timeout(std::time::Duration::from_secs(180));
        assert_eq!(
            custom.request_timeout(),
            std::time::Duration::from_secs(180)
        );
        assert_eq!(
            custom.retry_policy.request_timeout,
            std::time::Duration::from_secs(180)
        );
    }

    #[test]
    fn default_max_retries_is_3_and_with_max_retries_preserves_timeouts_and_backoff() {
        let base = unit_endpoint()
            .with_connect_timeout(std::time::Duration::from_secs(45))
            .with_request_timeout(std::time::Duration::from_secs(120));
        assert_eq!(base.max_retries(), crate::common::DEFAULT_MAX_RETRIES);
        assert_eq!(base.max_retries(), 3);
        let orig_base_delay = base.retry_policy.base_delay;
        let orig_max_delay = base.retry_policy.max_delay;

        let updated = base.with_max_retries(0);
        assert_eq!(updated.max_retries(), 0);
        assert_eq!(
            updated.connect_timeout(),
            std::time::Duration::from_secs(45)
        );
        assert_eq!(
            updated.request_timeout(),
            std::time::Duration::from_secs(120)
        );
        assert_eq!(updated.retry_policy.base_delay, orig_base_delay);
        assert_eq!(updated.retry_policy.max_delay, orig_max_delay);

        let raised = updated.with_max_retries(12);
        assert_eq!(raised.max_retries(), 12);
        assert_eq!(raised.connect_timeout(), std::time::Duration::from_secs(45));
        assert_eq!(
            raised.request_timeout(),
            std::time::Duration::from_secs(120)
        );
    }

    #[tokio::test]
    async fn with_request_timeout_rebuilds_pool_and_enforces_sftp_rpc_timeout() {
        use crate::mock::TestSftpServer;
        use secrecy::SecretString;
        use sumsync_storage::{MemorySecretStore, SecretStore, StorageEndpoint};

        let root = std::env::temp_dir().join(format!(
            "sumsync_sftp_req_timeout_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&root).expect("create root");
        let server = TestSftpServer::start(root.clone(), true)
            .await
            .expect("start mock SFTP server");

        let kh_path = root.join("known_hosts");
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
        let key = remote_secret_key(
            RemoteProtocol::Sftp,
            RemoteSecretField::Password,
            "sftp-req-timeout",
        )
        .expect("secret key");
        store
            .set_secret(&key, SecretString::from("pw".to_owned()))
            .await
            .expect("store password");

        let ep = SftpEndpoint::new(
            "sftp-req-timeout",
            SftpEndpointConfig {
                profile_name: "sftp-req-timeout".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: server.port(),
                username: "testuser".to_owned(),
                base_path: None,
                root_path: None,
                auth_method: SftpAuthMethod::Password,
                private_key_path: None,
                known_hosts_policy: KnownHostsPolicy::Strict,
                known_hosts_path: kh_path,
                secret_store: store,
            },
        )
        .expect("construct SftpEndpoint")
        .with_retry_policy(RetryPolicy {
            max_retries: 0,
            ..RetryPolicy::bounded_defaults()
        })
        .with_request_timeout(std::time::Duration::from_secs(1));

        // Delay `opendir(".")` beyond the overridden 1s request timeout (well below the 30s default).
        server.set_opendir_delay("", std::time::Duration::from_secs(4));
        let started = std::time::Instant::now();
        let err = ep
            .scan(None)
            .await
            .expect_err("stalled opendir must time out under 1s with_request_timeout");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, StorageError::Transient(_)),
            "expected Transient timeout error, got: {err:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "SftpEndpoint::with_request_timeout(1s) did not propagate to pool (took {elapsed:?})"
        );

        server.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sftp_connect_retry_predicate_excludes_all_timeout_errors() {
        for msg in [
            "SFTP session establishment to nas:22 timed out after 30s",
            "SFTP request timed out",
            "SSH connection timed out: inactivity",
        ] {
            assert!(
                !SftpEndpoint::is_retryable_sftp_connect_err(&StorageError::Transient(
                    msg.to_owned()
                )),
                "timeout error must not be retried on connect: {msg}"
            );
        }
        assert!(SftpEndpoint::is_retryable_sftp_connect_err(
            &StorageError::Transient("connection reset by peer".to_owned())
        ));
        assert!(!SftpEndpoint::is_retryable_sftp_connect_err(
            &StorageError::PermissionDenied("bad key".to_owned())
        ));
    }
}
