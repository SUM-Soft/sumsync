//! Pure-Rust SMB2/3 backend (`SmbEndpoint`) (`docs/specs/remote.md` §8.1, §8.3, §8.4.4).
//!
//! Implements [`sumsync_storage::StorageEndpoint`] and [`sumsync_storage::CaseProbeOps`] over
//! SMB2/3 using `smb2 0.35` (100% pure Rust, zero `libsmbclient` / OpenSSL / SSPI / `aws-lc-sys`
//! dependencies; SMB1 is strictly forbidden):
//!
//! - **Security (§8.4.4):** enables SMB3 message signing by default (`require_signing = true`)
//!   and supports opt-in SMB3 transport encryption (`require_encryption = true`). Passwords are
//!   fetched from the active [`SecretStore`] under `sumsync:remote:smb:password:v1:<profile>`,
//!   wrapped in `secrecy::SecretString`, and never logged, serialized, or echoed in errors.
//! - **Dynamic capability probing (§8.3.1, §8.3.2):** starts conservatively from
//!   [`EndpointCapabilities::smb_nas()`] (`CaseFoldingMode::UnicodeFull`,
//!   `supports_atomic_rename = true`, `preserves_mtime = true`, `mtime_granularity_ms = 1_000`,
//!   `supports_symlinks = false`). `probe_root()` verifies share & `base_path` reachability,
//!   dynamically probes case sensitivity via the shared [`crate::common::probe_case_sensitivity`]
//!   helper (**I6**), and dynamically probes `FileRenameInformation(ReplaceIfExists)` atomic
//!   replace support (downgrading `supports_atomic_rename = false` when rejected).
//! - **Atomic streaming writes (§8.4.4):** streams in bounded chunks (`<= 10 MiB` per worker) to
//!   `.sumsync.tmp.<job8>.<op_id>`, flushes, sets `LastWriteTime` (`mtime_ms`) via sticky handle
//!   times, invokes `before_commit` strictly after EOF and before rename (**I12**), supports
//!   `VerifyReadBack` pre-rename temp hashing, and commits via `FileRenameInformation`
//!   (`ReplaceIfExists = true`, or versioned/authorized non-atomic fallback when downgraded — **I4**).
//! - **Canonical error mapping (§8.3.5):** maps `STATUS_SHARING_VIOLATION` /
//!   `STATUS_FILE_LOCK_CONFLICT` to [`StorageError::TargetLocked`] with bounded retry backoff,
//!   `STATUS_ACCESS_DENIED` / `STATUS_LOGON_FAILURE` to [`StorageError::PermissionDenied`], and
//!   missing share/path/host unreachable to [`StorageError::RootUnavailable`].
//!
//! # Strict Dependency DAG
//! Depends ONLY on `sumsync-model` and `sumsync-storage` within the workspace (NEVER
//! `sumsync-state` / `sumsync-engine` / `sumsync-runner` / `sumsync-onedrive`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use smb2::pack::FileTime;
use sumsync_model::{EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, RelPath};
use sumsync_storage::{SecretStore, StorageError, job_prefix, temp_file_name};

use crate::case_cache::DirCaseCache;
use crate::common::{
    RemoteProtocol, RemoteSecretField, RetryPolicy, remote_secret_key, validate_remote_base_path,
};

pub(crate) mod client;
mod ops;
mod probe_ops;

use client::{LiveSmbSessionFactory, SmbSessionFactory, SmbSessionOps};
pub use client::{SMB_MAX_STREAM_CHUNK_SIZE, SMB_MIN_STREAM_CHUNK_SIZE, SMB_READER_CAPACITY};

/// Default SMB2/3 TCP port (`docs/specs/remote.md` §8.2.2).
pub const DEFAULT_SMB_PORT: u16 = 445;

/// Default maximum number of concurrent SMB2/3 operations.
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;

/// Difference between the Windows FILETIME epoch (`1601-01-01`) and Unix epoch (`1970-01-01`)
/// in 100-nanosecond intervals.
const FILETIME_UNIX_EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

/// Number of 100-nanosecond intervals in one millisecond.
const FILETIME_TICKS_PER_MS: i128 = 10_000;

/// Non-secret SMB2/3 connection metadata plus the [`SecretStore`] resolving a profile's password
/// (`docs/specs/remote.md` §8.2.2, §8.4.4).
///
/// The password is NEVER stored here — it is fetched on demand from `secret_store` under the
/// versioned key `sumsync:remote:smb:password:v1:<profile_name>`.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SmbEndpointConfig {
    /// Remote profile name (`[A-Za-z0-9._-]{1,64}`), used to derive the secret-store key.
    pub profile_name: String,
    /// SMB server hostname or IP address.
    pub host: String,
    /// SMB TCP port (default `445`).
    pub port: u16,
    /// SMB share name.
    pub share: String,
    /// Optional NT domain or workgroup name.
    pub domain: Option<String>,
    /// SMB username.
    pub username: String,
    /// Optional base path inside the share (validated, no `..` traversal).
    pub base_path: Option<String>,
    /// Optional subfolder root inside the base path (from `smb://<profile>/<root_path>`).
    pub root_path: Option<RelPath>,
    /// Require SMB3 transport encryption (default: `false`).
    pub require_encryption: bool,
    /// Require SMB3 message signing (default: `true`).
    pub require_signing: bool,
    /// Active secret store resolving `sumsync:remote:smb:password:v1:<profile_name>`.
    pub secret_store: Arc<dyn SecretStore>,
}

impl fmt::Debug for SmbEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbEndpointConfig")
            .field("profile_name", &self.profile_name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("share", &self.share)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field("base_path", &self.base_path)
            .field("root_path", &self.root_path)
            .field("require_encryption", &self.require_encryption)
            .field("require_signing", &self.require_signing)
            .field("secret_store", &"<redacted>")
            .finish()
    }
}

/// Dynamic runtime state mutated by `probe_root()` and `scan()`.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeState {
    pub capabilities: EndpointCapabilities,
    pub root_fingerprint: Option<String>,
    /// Sparse NFC `RelPath` -> raw on-wire relative path overrides for entries whose wire name
    /// differs from their NFC form (§8.3.3).
    pub raw_rel: HashMap<RelPath, String>,
}

/// Pure-Rust SMB2/3 [`sumsync_storage::StorageEndpoint`] over `smb2 0.35`.
pub struct SmbEndpoint {
    pub(crate) id: String,
    pub(crate) config: SmbEndpointConfig,
    pub(crate) base_path: Option<String>,
    pub(crate) root_path: Option<RelPath>,
    pub(crate) job8: String,
    pub(crate) version_folder: String,
    pub(crate) max_concurrency: usize,
    pub(crate) force_non_atomic: bool,
    pub(crate) retry_policy: RetryPolicy,
    pub(crate) cancel: Option<tokio::sync::watch::Receiver<bool>>,
    /// Non-`None` when constructed via [`Self::new`] so [`Self::with_connect_timeout`] and
    /// [`Self::with_retry_policy`] rebuild [`LiveSmbSessionFactory`] without overwriting custom
    /// mock factories passed through [`Self::from_factory`].
    pub(crate) live_password_secret_key: Option<String>,
    pub(crate) factory: Arc<dyn SmbSessionFactory>,
    pub(crate) session: tokio::sync::Mutex<Option<Arc<dyn SmbSessionOps>>>,
    pub(crate) state: Arc<RwLock<RuntimeState>>,
    pub(crate) case_cache: Arc<DirCaseCache>,
}

impl fmt::Debug for SmbEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbEndpoint")
            .field("id", &self.id)
            .field("config", &self.config)
            .field("base_path", &self.base_path)
            .field("root_path", &self.root_path)
            .field("job8", &self.job8)
            .field("version_folder", &self.version_folder)
            .field("max_concurrency", &self.max_concurrency)
            .field("force_non_atomic", &self.force_non_atomic)
            .field("retry_policy", &self.retry_policy)
            .field("capabilities", &self.capabilities_snapshot())
            .finish_non_exhaustive()
    }
}

impl SmbEndpoint {
    /// Opens an [`SmbEndpoint`] for `config`, validating non-secret connection metadata.
    /// No network connection is made until the first operation.
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] when `host`, `share`, or `username` is empty,
    /// `port == 0`, `base_path` fails [`validate_remote_base_path`], or `profile_name` fails
    /// validation.
    pub fn new(id: impl Into<String>, config: SmbEndpointConfig) -> Result<Self, StorageError> {
        let base_path = validate_smb_config(&config)?;
        let password_secret_key = remote_secret_key(
            RemoteProtocol::Smb,
            RemoteSecretField::Password,
            &config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;

        let retry_policy = RetryPolicy::bounded_defaults();
        let factory: Arc<dyn SmbSessionFactory> = Arc::new(LiveSmbSessionFactory {
            config: config.clone(),
            password_secret_key: password_secret_key.clone(),
            retry_policy: retry_policy.clone(),
        });

        let mut endpoint = Self::from_factory(id, config, base_path, factory, retry_policy);
        endpoint.live_password_secret_key = Some(password_secret_key);
        Ok(endpoint)
    }

    /// Constructs an [`SmbEndpoint`] backed by a custom [`SmbSessionFactory`] (used by the
    /// in-process mock backend in `smb_mock` and unit/E2E tests).
    pub(crate) fn from_factory(
        id: impl Into<String>,
        config: SmbEndpointConfig,
        base_path: Option<String>,
        factory: Arc<dyn SmbSessionFactory>,
        retry_policy: RetryPolicy,
    ) -> Self {
        let root_path = config.root_path.clone();
        Self {
            id: id.into(),
            config,
            base_path,
            root_path,
            job8: job_prefix("default0"),
            version_folder: sumsync_model::policy::DEFAULT_VERSIONS_FOLDER.to_owned(),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            force_non_atomic: false,
            retry_policy,
            cancel: None,
            live_password_secret_key: None,
            factory,
            session: tokio::sync::Mutex::new(None),
            state: Arc::new(RwLock::new(RuntimeState {
                capabilities: EndpointCapabilities::smb_nas(),
                root_fingerprint: None,
                raw_rel: HashMap::new(),
            })),
            case_cache: Arc::new(DirCaseCache::default()),
        }
    }

    /// Configures the job identifier used to derive the 8-character `<job8>` temp-file prefix.
    #[must_use]
    pub fn with_job_id(mut self, job_id: &str) -> Self {
        self.job8 = job_prefix(job_id);
        self
    }

    /// Overrides the maximum concurrency hint (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Sets the version folder name skipped during `scan()` (defaults to `.sumsync-versions`).
    #[must_use]
    pub fn with_version_folder(mut self, folder: impl Into<String>) -> Self {
        let folder = folder.into();
        if !folder.is_empty() {
            self.version_folder = folder;
        }
        self
    }

    /// Forces `supports_atomic_rename = false` regardless of the server's `ReplaceIfExists`
    /// probe result, exercising the non-atomic fallback path (**I4**) in tests.
    #[must_use]
    pub const fn with_forced_non_atomic(mut self) -> Self {
        self.force_non_atomic = true;
        self
    }

    fn rebuild_live_factory(&mut self) {
        if let Some(ref password_secret_key) = self.live_password_secret_key {
            self.factory = Arc::new(LiveSmbSessionFactory {
                config: self.config.clone(),
                password_secret_key: password_secret_key.clone(),
                retry_policy: self.retry_policy.clone(),
            });
            self.session = tokio::sync::Mutex::new(None);
        }
    }

    /// Overrides the SMB2/3 TCP/session connect timeout (default: `30s`) and rebuilds the live
    /// session factory cleanly.
    #[must_use]
    pub fn with_connect_timeout(mut self, connect_timeout: std::time::Duration) -> Self {
        self.retry_policy.connect_timeout = connect_timeout;
        self.rebuild_live_factory();
        self
    }

    /// Returns the configured SMB2/3 connect timeout.
    #[must_use]
    pub const fn connect_timeout(&self) -> std::time::Duration {
        self.retry_policy.connect_timeout
    }

    /// Overrides the per-RPC SMB2/3 response timeout (default: `30s`,
    /// `DEFAULT_REQUEST_TIMEOUT_MS`; clamps `Duration::ZERO` to `1s`) and rebuilds the live
    /// session factory cleanly so `ClientConfig::response_timeout` and post-connect
    /// `Connection::set_response_timeout` reflect the override.
    #[must_use]
    pub fn with_request_timeout(mut self, request_timeout: std::time::Duration) -> Self {
        let request_timeout = if request_timeout.is_zero() {
            std::time::Duration::from_secs(crate::common::MIN_REQUEST_TIMEOUT_SECS)
        } else {
            request_timeout
        };
        self.retry_policy.request_timeout = request_timeout;
        self.rebuild_live_factory();
        self
    }

    /// Returns the configured per-RPC SMB2/3 response timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> std::time::Duration {
        self.retry_policy.request_timeout
    }

    /// Overrides the bounded retry/backoff policy used for transient and `TargetLocked` retries,
    /// rebuilding the live session factory so connect/request timeouts stay in sync.
    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self.rebuild_live_factory();
        self
    }

    /// Overrides the maximum retry attempts after an initial retryable failure (default: `3`,
    /// [`crate::common::DEFAULT_MAX_RETRIES`]; `0` disables retries) without clobbering
    /// `connect_timeout`, `request_timeout`, `base_delay`, or `max_delay`, rebuilding the live
    /// session factory cleanly.
    #[must_use]
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.retry_policy.max_retries = max_retries;
        self.rebuild_live_factory();
        self
    }

    /// Returns the configured maximum retry attempts after an initial retryable failure.
    #[must_use]
    pub const fn max_retries(&self) -> u32 {
        self.retry_policy.max_retries
    }

    /// Attaches a cooperative cancel signal (`true` when cancelled) so `TargetLocked` retry
    /// backoff sleeps stop promptly on shutdown.
    #[must_use]
    pub fn with_cancel_signal(mut self, cancel: tokio::sync::watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Returns the derived 8-character `<job8>` temp-file prefix.
    #[must_use]
    pub fn job8(&self) -> &str {
        &self.job8
    }

    /// Returns the formatted `host:port` target address (bracketing IPv6 literals).
    #[must_use]
    pub fn server_addr(&self) -> String {
        format_host_port(&self.config.host, self.config.port)
    }

    pub(crate) fn capabilities_snapshot(&self) -> EndpointCapabilities {
        read_state(&self.state).capabilities.clone()
    }

    /// Acquires the active SMB session, connecting lazily on first use.
    pub(crate) async fn get_session(&self) -> Result<Arc<dyn SmbSessionOps>, StorageError> {
        let mut guard = self.session.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }
        let connected = self.factory.connect().await?;
        *guard = Some(Arc::clone(&connected));
        Ok(connected)
    }

    /// Drops the cached SMB session if it is the exact `failed` session instance and `err`
    /// indicates the underlying transport/share died, so the next operation re-establishes a
    /// session through `factory.connect()` (re-enforcing `require_signing` / `require_encryption`)
    /// without evicting a newer session installed concurrently by another task.
    pub(crate) async fn evict_session_if_disconnected(
        &self,
        failed: &Arc<dyn SmbSessionOps>,
        err: &StorageError,
    ) {
        if matches!(
            err,
            StorageError::RootUnavailable(_) | StorageError::Transient(_)
        ) {
            let mut guard = self.session.lock().await;
            if let Some(ref current) = *guard
                && Arc::ptr_eq(current, failed)
            {
                *guard = None;
            }
        }
    }

    /// Acquires the active SMB session, executes `op`, and evicts that exact session instance
    /// (gated by `Arc::ptr_eq`) when `op` returns `RootUnavailable` or `Transient`.
    pub(crate) async fn with_session<T, F, Fut>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(Arc<dyn SmbSessionOps>) -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
    {
        let session = self.get_session().await?;
        let res = op(Arc::clone(&session)).await;
        if let Err(ref err) = res {
            self.evict_session_if_disconnected(&session, err).await;
        }
        res
    }

    /// Returns the share-relative root path (empty string `""` when targeting the share root).
    pub(crate) fn remote_root(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(ref base) = self.base_path {
            parts.push(base.as_str());
        }
        if let Some(ref root) = self.root_path {
            for seg in root.segments() {
                parts.push(seg);
            }
        }
        join_share_paths(&parts)
    }

    /// Builds the share-relative path for a root-relative [`RelPath`], validating every segment
    /// with [`validate_smb_segment`] and honoring sparse `raw_rel` overrides via
    /// longest-mapped-ancestor walk (§8.3.3).
    pub(crate) fn remote_path(&self, rel: &RelPath) -> Result<String, StorageError> {
        let state = read_state(&self.state);
        let mut parts: Vec<&str> = Vec::new();
        if let Some(ref base) = self.base_path {
            for seg in base.split('/') {
                if !seg.is_empty() {
                    validate_smb_segment(seg)?;
                    parts.push(seg);
                }
            }
        }
        if let Some(ref root) = self.root_path {
            for seg in root.segments() {
                validate_smb_segment(seg)?;
                parts.push(seg);
            }
        }

        let raw_hit = resolve_raw_rel(&state.raw_rel, rel);
        let rest = raw_hit
            .as_ref()
            .and_then(|(_, mapped)| rel.strip_prefix(mapped));
        match raw_hit {
            Some((raw_rel, _)) => {
                for seg in raw_rel.split('/') {
                    validate_smb_segment(seg)?;
                    parts.push(seg);
                }
                if let Some(ref rest) = rest {
                    for seg in rest.segments() {
                        validate_smb_segment(seg)?;
                        parts.push(seg);
                    }
                }
            }
            None => {
                for seg in rel.segments() {
                    validate_smb_segment(seg)?;
                    parts.push(seg);
                }
            }
        }
        Ok(join_share_paths(&parts))
    }

    /// Builds the share-relative path of a root-level reserved probe file.
    pub(crate) fn probe_file_path(&self, suffix: &str) -> Result<String, StorageError> {
        validate_smb_segment(suffix)?;
        let name = temp_file_name(&self.job8, suffix);
        let rel = RelPath::new(&name).map_err(|err| {
            StorageError::Permanent(format!("invalid SMB probe file name '{name}': {err}"))
        })?;
        self.remote_path(&rel)
    }

    /// Builds the share-relative path of `.sumsync.tmp.<job8>.<op_id>` staged inside
    /// `path.parent()` so final `FileRenameInformation` stays within the same directory/volume.
    pub(crate) fn temp_remote_path(
        &self,
        path: &RelPath,
        op_id: &str,
    ) -> Result<String, StorageError> {
        validate_smb_segment(op_id)?;
        let temp_name = temp_file_name(&self.job8, op_id);
        let temp_seg = RelPath::new(&temp_name).map_err(|err| {
            StorageError::Permanent(format!("invalid temp op_id '{op_id}': {err}"))
        })?;
        validate_smb_segment(temp_seg.as_str())?;
        let parent_remote = match path.parent() {
            Some(parent) => self.remote_path(&parent)?,
            None => self.remote_root(),
        };
        Ok(join_share_paths(&[
            parent_remote.as_str(),
            temp_seg.as_str(),
        ]))
    }

    pub(crate) fn record_raw_rel(&self, rel: &RelPath, raw_rel: &str) {
        if raw_rel.is_empty() || raw_rel == rel.as_str() {
            return;
        }
        write_state(&self.state)
            .raw_rel
            .insert(rel.clone(), raw_rel.to_owned());
    }

    pub(crate) fn raw_rel_override(&self, rel: &RelPath) -> Option<String> {
        read_state(&self.state).raw_rel.get(rel).cloned()
    }

    pub(crate) fn raw_leaf(&self, rel: &RelPath) -> String {
        self.raw_rel_override(rel)
            .and_then(|raw| raw.rsplit('/').next().map(str::to_owned))
            .unwrap_or_else(|| rel.file_name().to_owned())
    }

    pub(crate) fn forget_raw_rel(&self, rel: &RelPath) {
        let mut state = write_state(&self.state);
        state
            .raw_rel
            .retain(|key, _| key != rel && !key.is_descendant_of(rel));
    }

    pub(crate) fn clear_raw_rel(&self) {
        write_state(&self.state).raw_rel.clear();
    }

    pub(crate) fn move_raw_rel(&self, from: &RelPath, to: &RelPath) {
        let mut state = write_state(&self.state);
        let from_raw = resolve_full_raw_rel(&state.raw_rel, from);
        let to_raw = resolve_full_raw_rel(&state.raw_rel, to);
        let mut moved: Vec<(RelPath, String)> = Vec::new();
        state.raw_rel.retain(|key, value| {
            if key == from {
                return false;
            }
            if let Some(suffix) = key.strip_prefix(from) {
                let new_value = match value.strip_prefix(&from_raw) {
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

    /// Executes an SMB operation with bounded retry backoff on [`StorageError::TargetLocked`]
    /// (`STATUS_SHARING_VIOLATION` / `STATUS_FILE_LOCK_CONFLICT` per §8.3.5 / §8.4.4).
    ///
    /// Delegates to the shared cancellation-aware [`RetryPolicy::retry_with_cancel_if`] helper
    /// (skipping cancellation inside [`sumsync_storage::with_uncancellable_cleanup`]).
    pub(crate) async fn with_lock_retry<T, F, Fut>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
    {
        self.retry_policy
            .retry_with_cancel_if(
                "SMB operation",
                self.cancel.as_ref(),
                |err| matches!(err, StorageError::TargetLocked(_)),
                op,
            )
            .await
    }

    /// Executes a safe, idempotent SMB operation with bounded reconnect retries on
    /// [`StorageError::Transient`] (§8.3.5, §8.4.4), evicting the broken session before each
    /// retry so the next attempt reconnects through `factory.connect()` (re-enforcing
    /// `require_signing` / `require_encryption`).
    ///
    /// Never retries `RootUnavailable`, `PermissionDenied`, `PreconditionFailed`, `Permanent`,
    /// `VerificationMismatch`, or `Unsupported`.
    pub(crate) async fn with_session_retry<T, F, Fut>(&self, mut op: F) -> Result<T, StorageError>
    where
        F: FnMut(Arc<dyn SmbSessionOps>) -> Fut,
        Fut: std::future::Future<Output = Result<T, StorageError>>,
    {
        let mut attempt = 0_u32;
        loop {
            let res = match self.get_session().await {
                Ok(session) => {
                    let out = op(Arc::clone(&session)).await;
                    if let Err(ref err) = out {
                        self.evict_session_if_disconnected(&session, err).await;
                    }
                    out
                }
                Err(err) => Err(err),
            };
            match res {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if !matches!(err, StorageError::Transient(_))
                        || !self.retry_policy.should_retry(attempt, true)
                        || crate::common::is_cancel_active(self.cancel.as_ref())
                    {
                        return Err(err);
                    }
                    let delay = self.retry_policy.jittered_delay(attempt, None);
                    attempt = attempt.saturating_add(1);
                    if crate::common::sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                        return Err(StorageError::Transient(
                            "SMB session operation cancelled during retry backoff".to_owned(),
                        ));
                    }
                }
            }
        }
    }

    /// Helper used by `write_stream` / tests to run a short sleep bounded by `Duration::ZERO` in
    /// tests.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn _retry_delay(&self, attempt: u32) -> std::time::Duration {
        self.retry_policy.backoff_delay(attempt)
    }
}

/// Validates non-secret SMB configuration fields and normalizes `base_path`.
pub(crate) fn validate_smb_config(
    config: &SmbEndpointConfig,
) -> Result<Option<String>, StorageError> {
    if config.host.trim().is_empty() {
        return Err(StorageError::Permanent(
            "SMB host must not be empty".to_owned(),
        ));
    }
    if config.port == 0 {
        return Err(StorageError::Permanent("SMB port must not be 0".to_owned()));
    }
    if config.share.trim().is_empty() {
        return Err(StorageError::Permanent(
            "SMB share must not be empty".to_owned(),
        ));
    }
    if config.share.contains('/') || config.share.contains('\\') || config.share.contains('\0') {
        return Err(StorageError::Permanent(
            "SMB share name must not contain path separators or NUL bytes".to_owned(),
        ));
    }
    if config.username.trim().is_empty() {
        return Err(StorageError::Permanent(
            "SMB username must not be empty".to_owned(),
        ));
    }
    if let Some(ref root) = config.root_path {
        for seg in root.segments() {
            validate_smb_segment(seg)?;
        }
    }
    match config.base_path.as_deref() {
        Some(raw) => {
            validate_remote_base_path(raw)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
            let normalized = raw.trim_matches('/').to_owned();
            for seg in normalized.split('/').filter(|s| !s.is_empty()) {
                validate_smb_segment(seg)?;
            }
            if normalized.is_empty() {
                Ok(None)
            } else {
                Ok(Some(normalized))
            }
        }
        None => Ok(None),
    }
}

/// Formats `host` and `port` into a socket address string, bracketing bare IPv6 literals.
#[must_use]
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        format!("{trimmed}:{port}")
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Converts a Windows [`FileTime`] (100ns ticks since `1601-01-01`) to Unix epoch milliseconds.
#[must_use]
pub fn filetime_to_mtime_ms(ft: FileTime) -> i64 {
    if ft.0 == 0 {
        return 0;
    }
    let delta_100ns = i128::from(ft.0) - FILETIME_UNIX_EPOCH_DIFF_100NS;
    let ms = delta_100ns.div_euclid(FILETIME_TICKS_PER_MS);
    i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX })
}

/// Converts Unix epoch milliseconds to a Windows [`FileTime`] (100ns ticks since `1601-01-01`).
///
/// Dates before the Windows epoch (`1601-01-01`) clamp to [`FileTime::ZERO`].
#[must_use]
pub fn mtime_ms_to_filetime(mtime_ms: i64) -> FileTime {
    let ticks = i128::from(mtime_ms)
        .saturating_mul(FILETIME_TICKS_PER_MS)
        .saturating_add(FILETIME_UNIX_EPOCH_DIFF_100NS);
    if ticks <= 0 {
        return FileTime::ZERO;
    }
    u64::try_from(ticks).map_or(FileTime(i64::MAX as u64), |raw| {
        // MS-FSCC § 2.4.7 forbids negative signed FILETIME values (-1/-2 are handle switches).
        FileTime(raw.min(i64::MAX as u64))
    })
}

/// Joins share-relative path segments with `/`, stripping leading/trailing `/` and skipping
/// empty segments. Does NOT rewrite `\` -> `/`: callers must validate every segment with
/// [`validate_smb_segment`] so malicious server-supplied `..\escape` names are rejected rather
/// than silently rewritten into traversal paths.
pub(crate) fn join_share_paths(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        let trimmed = part.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(trimmed);
    }
    out
}

/// Validates a single SMB path segment for temp/probe filenames (rejects `/`, `\`, NUL, `.`, `..`).
pub(crate) fn validate_smb_segment(segment: &str) -> Result<(), StorageError> {
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || segment == "."
        || segment == ".."
    {
        return Err(StorageError::Permanent(format!(
            "invalid SMB path segment '{segment}'"
        )));
    }
    Ok(())
}

pub(crate) fn resolve_raw_rel<'a>(
    raw_rel: &'a HashMap<RelPath, String>,
    rel: &RelPath,
) -> Option<(&'a str, RelPath)> {
    let mut cursor = rel.clone();
    loop {
        if let Some(hit) = raw_rel.get(&cursor) {
            return Some((hit.as_str(), cursor));
        }
        cursor = cursor.parent()?;
    }
}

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

pub(crate) fn read_state(state: &RwLock<RuntimeState>) -> RwLockReadGuard<'_, RuntimeState> {
    state
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn write_state(state: &RwLock<RuntimeState>) -> RwLockWriteGuard<'_, RuntimeState> {
    state
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Verifies an [`ExpectedEntryState`] precondition against the current SMB entry (directories
/// skip `size`/`mtime_ms`; case-colliding siblings block `exists == false` on case-insensitive
/// shares).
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

/// Returns `true` when `err` indicates the server rejected `FileRenameInformation(ReplaceIfExists)`
/// atomic replace (§8.3.2).
pub(crate) fn is_atomic_replace_rejected(err: &StorageError) -> bool {
    matches!(
        err,
        StorageError::Unsupported { .. }
            | StorageError::PreconditionFailed { .. }
            | StorageError::Permanent(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumsync_model::CaseFoldingMode;
    use sumsync_storage::MemorySecretStore;

    #[test]
    fn filetime_round_trips_unix_timestamps() {
        let samples = [
            0_i64,
            1_000,
            1_704_067_200_000,
            1_766_000_123_456,
            -86_400_000,
        ];
        for ms in samples {
            let ft = mtime_ms_to_filetime(ms);
            assert_eq!(filetime_to_mtime_ms(ft), ms);
        }
        assert_eq!(filetime_to_mtime_ms(FileTime::ZERO), 0);
        // Dates before 1601 clamp to ZERO.
        assert_eq!(mtime_ms_to_filetime(-20_000_000_000_000), FileTime::ZERO);
    }

    #[test]
    fn format_host_port_handles_ipv4_hostname_and_ipv6() {
        assert_eq!(format_host_port("nas.local", 445), "nas.local:445");
        assert_eq!(format_host_port("127.0.0.1", 1445), "127.0.0.1:1445");
        assert_eq!(format_host_port("::1", 445), "[::1]:445");
        assert_eq!(format_host_port("[::1]", 445), "[::1]:445");
    }

    #[test]
    fn debug_redacts_secret_store() {
        let cfg = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "nas.local".to_owned(),
            port: DEFAULT_SMB_PORT,
            share: "sync".to_owned(),
            domain: Some("WORKGROUP".to_owned()),
            username: "backup".to_owned(),
            base_path: Some("/docs".to_owned()),
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("require_signing: true"));
        assert!(dbg.contains("require_encryption: false"));

        let ep = SmbEndpoint::new("nas", cfg).expect("valid config");
        let caps = ep.capabilities_snapshot();
        assert_eq!(caps, EndpointCapabilities::smb_nas());
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
        assert!(caps.supports_atomic_rename);
        assert!(caps.preserves_mtime);
        assert_eq!(caps.mtime_granularity_ms, 1_000);
        assert!(!caps.supports_symlinks);
    }

    #[test]
    fn validate_config_rejects_invalid_fields() {
        let base = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "nas.local".to_owned(),
            port: DEFAULT_SMB_PORT,
            share: "sync".to_owned(),
            domain: None,
            username: "backup".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        };

        let mut bad = base.clone();
        bad.host = "  ".to_owned();
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base.clone();
        bad.port = 0;
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base.clone();
        bad.share = "a/b".to_owned();
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base.clone();
        bad.base_path = Some("../escape".to_owned());
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base.clone();
        bad.base_path = Some(r"sub\..\escape".to_owned());
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base.clone();
        bad.root_path =
            Some(RelPath::new(r"..\escape").expect("RelPath allows backslash on POSIX"));
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));

        let mut bad = base;
        bad.username = String::new();
        assert!(matches!(
            SmbEndpoint::new("nas", bad),
            Err(StorageError::Permanent(_))
        ));
    }

    #[tokio::test]
    async fn with_lock_retry_stops_promptly_on_cancel_signal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let (tx, rx) = tokio::sync::watch::channel(false);
        let cfg = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 445,
            share: "backup".to_owned(),
            domain: None,
            username: "alice".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(sumsync_storage::MemorySecretStore::new()),
        };
        let ep = SmbEndpoint::new("nas", cfg)
            .unwrap()
            .with_retry_policy(RetryPolicy {
                max_retries: 5,
                base_delay: Duration::from_secs(30),
                max_delay: Duration::from_secs(60),
                ..RetryPolicy::bounded_defaults()
            })
            .with_cancel_signal(rx);

        // Even when cancel is ALREADY fired, attempt == 0 MUST run (preserving non-atomic
        // delete -> rename commits and post-cancel victim restore / swap rollback per I2/I3).
        let _ = tx.send(true);
        let calls = AtomicUsize::new(0);
        let ok_res = ep
            .with_lock_retry(|| {
                calls.fetch_add(1, Ordering::AcqRel);
                async { Ok::<u32, StorageError>(42) }
            })
            .await;
        assert_eq!(ok_res.unwrap(), 42);
        assert_eq!(calls.load(Ordering::Acquire), 1);

        // After a TargetLocked error on attempt == 0, cancel stops the 30s backoff promptly.
        let started = std::time::Instant::now();
        let err = ep
            .with_lock_retry(|| async {
                Err::<(), _>(StorageError::TargetLocked(
                    RelPath::new("locked.bin").unwrap(),
                ))
            })
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        assert!(matches!(err, StorageError::Transient(_)));
        assert!(
            elapsed < Duration::from_secs(3),
            "SMB lock retry sleep did not cancel promptly: {elapsed:?}"
        );
    }

    #[test]
    fn default_connect_timeout_is_30s_and_with_connect_timeout_updates_policy_and_live_factory() {
        use crate::common::DEFAULT_CONNECT_TIMEOUT_MS;
        use std::time::Duration;

        let cfg = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: DEFAULT_SMB_PORT,
            share: "backup".to_owned(),
            domain: None,
            username: "alice".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        };

        let ep = SmbEndpoint::new("nas", cfg).expect("valid config");
        assert_eq!(
            ep.connect_timeout(),
            Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS)
        );
        assert_eq!(ep.connect_timeout(), Duration::from_secs(30));

        let custom = ep.with_connect_timeout(Duration::from_secs(90));
        assert_eq!(custom.connect_timeout(), Duration::from_secs(90));
        assert_eq!(custom.retry_policy.connect_timeout, Duration::from_secs(90));
        assert!(custom.live_password_secret_key.is_some());
    }

    #[test]
    fn default_request_timeout_is_30s_and_with_request_timeout_updates_policy_and_live_factory() {
        use crate::common::DEFAULT_REQUEST_TIMEOUT_MS;
        use std::time::Duration;

        let cfg = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: DEFAULT_SMB_PORT,
            share: "backup".to_owned(),
            domain: None,
            username: "alice".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        };

        let ep = SmbEndpoint::new("nas", cfg).expect("valid config");
        assert_eq!(
            ep.request_timeout(),
            Duration::from_millis(DEFAULT_REQUEST_TIMEOUT_MS)
        );
        assert_eq!(ep.request_timeout(), Duration::from_secs(30));

        // Zero clamps to >= 1s.
        let clamped = ep.with_request_timeout(Duration::ZERO);
        assert_eq!(clamped.request_timeout(), Duration::from_secs(1));
        assert_eq!(clamped.retry_policy.request_timeout, Duration::from_secs(1));

        // Custom override propagates cleanly to retry_policy and rebuilds the live factory.
        let custom = clamped.with_request_timeout(Duration::from_secs(180));
        assert_eq!(custom.request_timeout(), Duration::from_secs(180));
        assert_eq!(
            custom.retry_policy.request_timeout,
            Duration::from_secs(180)
        );
        assert!(custom.live_password_secret_key.is_some());
    }

    #[test]
    fn default_max_retries_is_3_and_with_max_retries_preserves_timeouts_and_backoff() {
        use std::time::Duration;

        let cfg = SmbEndpointConfig {
            profile_name: "nas".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: DEFAULT_SMB_PORT,
            share: "backup".to_owned(),
            domain: None,
            username: "alice".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        };

        let ep = SmbEndpoint::new("nas", cfg)
            .expect("valid config")
            .with_connect_timeout(Duration::from_secs(50))
            .with_request_timeout(Duration::from_secs(110));
        assert_eq!(ep.max_retries(), crate::common::DEFAULT_MAX_RETRIES);
        assert_eq!(ep.max_retries(), 3);
        let orig_base_delay = ep.retry_policy.base_delay;
        let orig_max_delay = ep.retry_policy.max_delay;

        let zero = ep.with_max_retries(0);
        assert_eq!(zero.max_retries(), 0);
        assert_eq!(zero.connect_timeout(), Duration::from_secs(50));
        assert_eq!(zero.request_timeout(), Duration::from_secs(110));
        assert_eq!(zero.retry_policy.base_delay, orig_base_delay);
        assert_eq!(zero.retry_policy.max_delay, orig_max_delay);
        assert!(zero.live_password_secret_key.is_some());

        let high = zero.with_max_retries(9);
        assert_eq!(high.max_retries(), 9);
        assert_eq!(high.connect_timeout(), Duration::from_secs(50));
        assert_eq!(high.request_timeout(), Duration::from_secs(110));
    }

    #[tokio::test]
    async fn with_connect_timeout_rebuilds_live_factory_and_enforces_timeout() {
        use secrecy::SecretString;
        use std::time::{Duration, Instant};
        use sumsync_storage::{SecretStore, StorageEndpoint};

        // Bind a local TCP listener that accepts and stalls without sending an SMB2 reply.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling listener");
        let port = listener.local_addr().expect("local addr").port();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let store = Arc::new(MemorySecretStore::new());
        let key = remote_secret_key(
            RemoteProtocol::Smb,
            RemoteSecretField::Password,
            "stall-smb",
        )
        .expect("secret key");
        store
            .set_secret(&key, SecretString::from("pw".to_owned()))
            .await
            .expect("store password");

        let cfg = SmbEndpointConfig {
            profile_name: "stall-smb".to_owned(),
            host: "127.0.0.1".to_owned(),
            port,
            share: "backup".to_owned(),
            domain: None,
            username: "alice".to_owned(),
            base_path: None,
            root_path: None,
            require_encryption: false,
            require_signing: true,
            secret_store: store,
        };

        // Without rebuilding LiveSmbSessionFactory, this would wait 30s instead of ~250ms.
        let ep = SmbEndpoint::new("stall-smb", cfg)
            .expect("valid config")
            .with_connect_timeout(Duration::from_millis(250));

        let started = Instant::now();
        let err = ep
            .probe_root()
            .await
            .expect_err("stalled SMB handshake must time out");
        let elapsed = started.elapsed();

        stall_task.abort();
        assert!(
            matches!(
                err,
                StorageError::RootUnavailable(_) | StorageError::Transient(_)
            ),
            "expected timeout/root error, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "SmbEndpoint::with_connect_timeout did not propagate to LiveSmbSessionFactory (took {elapsed:?})"
        );
    }
}
