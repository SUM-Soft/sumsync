//! Pure-Rust WebDAV backend (`WebDavEndpoint`) (`docs/specs/remote.md` §8.1, §8.3, §8.4.2).
//!
//! Implements [`sumsync_storage::StorageEndpoint`] + [`sumsync_storage::CaseProbeOps`] over
//! RFC 4918 WebDAV using `opendal 0.57` (`services-webdav`, `reqwest-rustls-no-provider-tls`,
//! `executors-tokio`) paired with `rustls 0.23` (`ring` provider — zero OpenSSL / `native-tls` /
//! `aws-lc-sys`):
//!
//! - **TLS enforcement (§8.4.2):** accepts `https://` always; plain `http://` is permitted ONLY
//!   for loopback hosts (`127.0.0.1` / `localhost` / `::1`) or when `allow_insecure_http = true`.
//! - **Secret hygiene (§8.2.2):** fetches optional basic-auth password from [`SecretStore`] under
//!   `sumsync:remote:webdav:password:v1:<profile>`, wrapped in `secrecy::SecretString` and never
//!   logged or echoed in errors. Anonymous/tokenless profiles (no `username`) never touch
//!   `SecretStore`.
//! - **Dynamic capability probing (§8.3.1, §8.3.2):** starts from
//!   [`EndpointCapabilities::non_atomic_webdav()`] (`CaseFoldingMode::UnicodeFull`,
//!   `supports_atomic_rename = false`, `preserves_mtime = false`) and dynamically probes both
//!   case sensitivity (shared [`crate::common::probe_case_sensitivity`]) and atomic `PUT` temp +
//!   `MOVE Overwrite: T` during `probe_root()`, setting `supports_atomic_rename = true` ONLY when
//!   verified (`201 Created`/`204 No Content` and destination contains the source marker).
//! - **Strong vs. weak `ETag`s (§8.4.2):** persists server `ETag` verbatim in `FileEntry.etag`
//!   (NEVER as a `ContentHash`). Sends `If-Match` only for strong `ETag`s (not prefixed with `W/`);
//!   weak or absent `ETag`s fall back to pre-operation `stat()` verification.
//! - **Canonical error mapping (§8.3.5):** maps `423 Locked` -> `TargetLocked`, `412` ->
//!   `PreconditionFailed`, `429`/`503` -> `Throttled` (honoring `Retry-After`), `401`/`403` ->
//!   `PermissionDenied`, unreachable/missing root -> `RootUnavailable`, `500`/`502`/`504`/network
//!   errors -> `Transient`, `400`/`405`/`413` -> `Permanent`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use base64::Engine as _;
use opendal::Operator;
use opendal::layers::HttpClientLayer;
use opendal::raw::HttpClient;
use opendal::services::Webdav;
use secrecy::ExposeSecret;
use sumsync_model::{
    CaseFoldingMode, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, RelPath,
};
use sumsync_storage::{SecretStore, StorageError, job_prefix, temp_file_name};

use crate::common::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS, RemoteFailureKind, RemoteProtocol,
    RemoteSecretField, RetryPolicy, build_http_client, classify_remote_failure,
    extract_opendal_transport_error, remote_secret_key, validate_remote_base_path,
    validate_remote_endpoint_url,
};

mod http;
mod ops;
mod probe_ops;
mod propfind;

pub(crate) use self::http::ensure_rustls_ring_provider;
use self::http::{CapturedHttpResponse, WebDavHttpFetch};
pub(crate) use self::propfind::decode_xml_entities;

/// Default maximum number of concurrent WebDAV operations.
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;

/// Maximum bounded in-memory buffer for small non-atomic WebDAV `PUT` writes (`8 MiB`).
///
/// Atomic WebDAV writes (temp `PUT` + `MOVE`) and non-atomic writes larger than this threshold
/// stream directly in `64 KiB` chunks with `<= 256 KiB` in flight (`docs/SPEC.md` §13).
pub const WEBDAV_STREAM_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Non-secret WebDAV connection metadata plus the [`SecretStore`] resolving an optional password
/// (`docs/specs/remote.md` §8.2.2, §8.4.2).
///
/// Passwords are NEVER stored here — when `username` is `Some(_)`, the password is fetched on
/// demand from `secret_store` under `sumsync:remote:webdav:password:v1:<profile_name>`. Anonymous
/// profiles (`username == None`) never query `secret_store`.
#[derive(Clone)]
pub struct WebDavEndpointConfig {
    /// Remote profile name (`[A-Za-z0-9._-]{1,64}`), used to derive the secret-store key.
    pub profile_name: String,
    /// WebDAV endpoint URL (`https://` required; loopback `http://` or explicit
    /// `allow_insecure_http = true`).
    pub endpoint_url: String,
    /// Optional HTTP Basic Auth username (`None` = anonymous/tokenless endpoint).
    pub username: Option<String>,
    /// Optional base path inside the WebDAV endpoint (validated, no `..` traversal).
    pub base_path: Option<String>,
    /// Optional subfolder root inside the base path (from `webdav://<profile>/<root_path>`).
    pub root_path: Option<RelPath>,
    /// Explicit opt-in for non-loopback plain `http://` endpoints.
    pub allow_insecure_http: bool,
    /// Active secret store resolving the profile's password when `username` is set.
    pub secret_store: Arc<dyn SecretStore>,
}

impl fmt::Debug for WebDavEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavEndpointConfig")
            .field("profile_name", &self.profile_name)
            .field("endpoint_url", &self.endpoint_url)
            .field("username", &self.username)
            .field("base_path", &self.base_path)
            .field("root_path", &self.root_path)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("secret_store", &"<redacted>")
            .finish()
    }
}

/// Dynamic runtime state mutated by `probe_root()`, `scan()`, and directory operations.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeState {
    pub capabilities: EndpointCapabilities,
    pub root_fingerprint: Option<String>,
    /// Sparse NFC `RelPath` -> raw on-wire relative path overrides for entries whose server name
    /// differs from its NFC form (§8.3.3).
    pub raw_rel: HashMap<RelPath, String>,
    /// Normalized directory wire paths (e.g. `"a/b/"`, never `"/"`) known to exist on the server
    /// from `create_dir_all`, `ensure_parent_dirs`, or `scan_with_options`.
    pub ensured_dirs: HashSet<String>,
    /// `true` once `probe_root()` verifies the server strictly rejects `PUT If-None-Match: *`
    /// onto an existing resource with HTTP `412 Precondition Failed`.
    pub supports_if_none_match: bool,
}

/// Pure-Rust WebDAV [`sumsync_storage::StorageEndpoint`] over `opendal 0.57` + `rustls` (`ring`).
pub struct WebDavEndpoint {
    pub(crate) id: String,
    pub(crate) config: WebDavEndpointConfig,
    pub(crate) job_id: String,
    pub(crate) job8: String,
    pub(crate) version_folder: String,
    pub(crate) max_concurrency: usize,
    pub(crate) connect_timeout: Duration,
    pub(crate) read_timeout: Duration,
    pub(crate) normalized_root: String,
    pub(crate) retry_policy: RetryPolicy,
    pub(crate) cancel: Option<tokio::sync::watch::Receiver<bool>>,
    pub(crate) operator: tokio::sync::OnceCell<Operator>,
    pub(crate) stream_client: tokio::sync::OnceCell<reqwest::Client>,
    pub(crate) state: RwLock<RuntimeState>,
}

impl fmt::Debug for WebDavEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let caps = self.capabilities_snapshot();
        f.debug_struct("WebDavEndpoint")
            .field("id", &self.id)
            .field("config", &self.config)
            .field("job_id", &self.job_id)
            .field("version_folder", &self.version_folder)
            .field("max_concurrency", &self.max_concurrency)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("normalized_root", &self.normalized_root)
            .field("capabilities", &caps)
            .finish_non_exhaustive()
    }
}

impl WebDavEndpoint {
    /// Constructs a new [`WebDavEndpoint`] after validating the URL/TLS policy and base path.
    ///
    /// Starts conservatively from [`EndpointCapabilities::non_atomic_webdav()`]
    /// (`CaseFoldingMode::UnicodeFull`, `supports_atomic_rename = false`,
    /// `preserves_mtime = false`). Call `probe_root()` to dynamically probe case sensitivity and
    /// atomic `MOVE Overwrite: T`.
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] when the endpoint URL violates TLS/credential rules or
    /// the base path contains traversal segments.
    pub fn new(id: impl Into<String>, config: WebDavEndpointConfig) -> Result<Self, StorageError> {
        validate_remote_endpoint_url(&config.endpoint_url, config.allow_insecure_http)
            .map_err(|err| StorageError::Permanent(err.to_string()))?;
        if let Some(ref base) = config.base_path {
            validate_remote_base_path(base)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
        }
        let normalized_root = combine_remote_root(
            &config.endpoint_url,
            config.base_path.as_deref(),
            config.root_path.as_ref(),
        );
        let job_id = "default".to_owned();
        let job8 = job_prefix(&job_id);
        Ok(Self {
            id: id.into(),
            config,
            job_id,
            job8,
            version_folder: sumsync_model::policy::DEFAULT_VERSIONS_FOLDER.to_owned(),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            read_timeout: Duration::from_millis(DEFAULT_HTTP_READ_TIMEOUT_MS),
            normalized_root,
            retry_policy: RetryPolicy::bounded_defaults(),
            cancel: None,
            operator: tokio::sync::OnceCell::new(),
            stream_client: tokio::sync::OnceCell::new(),
            state: RwLock::new(RuntimeState {
                capabilities: EndpointCapabilities::non_atomic_webdav(),
                root_fingerprint: None,
                raw_rel: HashMap::new(),
                ensured_dirs: HashSet::new(),
                supports_if_none_match: false,
            }),
        })
    }

    /// Sets the job identifier used to scope `.sumsync.tmp.<job8>.*` temp and probe files.
    #[must_use]
    pub fn with_job_id(mut self, job_id: impl Into<String>) -> Self {
        let job_id = job_id.into();
        self.job8 = job_prefix(&job_id);
        self.job_id = job_id;
        self
    }

    /// Sets the maximum concurrency hint for this endpoint (minimum `1`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Overrides the HTTP TCP/TLS connect timeout (default: `30s`).
    #[must_use]
    pub const fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Returns the configured HTTP TCP/TLS connect timeout.
    #[must_use]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Overrides the per-read idle socket timeout for HTTP requests and streaming transfers
    /// (default: `60s`).
    ///
    /// Uses `reqwest`'s idle `read_timeout` — NOT a whole-request timeout — so slow, actively
    /// flowing transfers are never aborted while bytes continue to arrive.
    #[must_use]
    pub const fn with_read_timeout(mut self, read_timeout: Duration) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    /// Returns the configured per-read idle HTTP socket timeout.
    #[must_use]
    pub const fn read_timeout(&self) -> Duration {
        self.read_timeout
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

    /// Overrides the bounded retry/backoff policy used for transient HTTP and transport retries.
    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Overrides the maximum retry attempts after an initial retryable failure (default: `3`,
    /// [`crate::common::DEFAULT_MAX_RETRIES`]; `0` disables retries) without clobbering
    /// `connect_timeout`, `read_timeout`, `base_delay`, or `max_delay`.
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

    /// Attaches a cooperative cancel signal (`true` when cancelled) so in-flight WebDAV HTTP
    /// requests stop promptly on shutdown without stalling until socket timeouts expire.
    #[must_use]
    pub fn with_cancel_signal(mut self, cancel: tokio::sync::watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        !sumsync_storage::is_in_cleanup_scope()
            && self.cancel.as_ref().is_some_and(|rx| *rx.borrow())
    }

    pub(crate) async fn wait_for_cancel(&self) {
        if sumsync_storage::is_in_cleanup_scope() {
            std::future::pending::<()>().await;
            return;
        }
        crate::common::wait_for_cancel_watch(self.cancel.as_ref()).await;
    }

    pub(crate) fn read_state(&self) -> RwLockReadGuard<'_, RuntimeState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn write_state(&self) -> RwLockWriteGuard<'_, RuntimeState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn capabilities_snapshot(&self) -> EndpointCapabilities {
        self.read_state().capabilities.clone()
    }

    /// Lazily initializes the `opendal::Operator` over `services-webdav` with `rustls` (`ring`).
    ///
    /// Fetches the password from `SecretStore` ONLY when `config.username` is `Some(_)`.
    pub(crate) async fn operator(&self) -> Result<&Operator, StorageError> {
        self.operator
            .get_or_try_init(|| async {
                let (origin, _) = split_url_origin_and_path(&self.config.endpoint_url);
                let mut builder = Webdav::default()
                    .endpoint(&origin)
                    .root(&self.normalized_root)
                    .disable_create_dir(true);

                if let Some(ref username) = self.config.username {
                    let key = remote_secret_key(
                        RemoteProtocol::WebDav,
                        RemoteSecretField::Password,
                        &self.config.profile_name,
                    )
                    .map_err(|err| StorageError::Permanent(err.to_string()))?;
                    let password = self
                        .config
                        .secret_store
                        .get_secret(&key)
                        .await
                        .map_err(|err| {
                            StorageError::PermissionDenied(format!(
                                "failed to read WebDAV password from secret store for profile '{}': {err}",
                                self.config.profile_name
                            ))
                        })?
                        .ok_or_else(|| {
                            StorageError::PermissionDenied(format!(
                                "WebDAV password not found in secret store for profile '{}' (expected key '{key}')",
                                self.config.profile_name
                            ))
                        })?;
                    builder = builder.username(username).password(password.expose_secret());
                }

                let fetch = WebDavHttpFetch::new(
                    self.connect_timeout,
                    self.read_timeout,
                    self.cancel.clone(),
                )
                .map_err(|err| {
                    StorageError::Transient(format!(
                        "failed to initialize pure-Rust HTTP/TLS client for WebDAV: {err}"
                    ))
                })?;
                let op = Operator::new(builder)
                    .map_err(|err| StorageError::Permanent(format!("invalid WebDAV config: {err}")))?
                    .layer(HttpClientLayer::new(HttpClient::with(fetch)))
                    .finish();
                Ok(op)
            })
            .await
    }

    /// Lazily initializes the pure-Rust `reqwest` (`rustls` `ring`) streaming client used for
    /// bounded-memory `PUT` uploads, `PROPFIND`, and RFC 4918 conditional `MOVE`.
    pub(crate) async fn stream_client(&self) -> Result<&reqwest::Client, StorageError> {
        self.stream_client
            .get_or_try_init(|| async {
                // Enforce `redirect::Policy::none()` to prevent credential forwarding across
                // redirects, with explicit connect_timeout and idle read_timeout (NOT whole-request
                // timeout) so slow streaming transfers succeed while stalled connections time out.
                build_http_client(self.connect_timeout, self.read_timeout, false).map_err(|err| {
                    StorageError::Transient(format!(
                        "failed to initialize streaming HTTP/TLS client for WebDAV: {}",
                        err.without_url()
                    ))
                })
            })
            .await
    }

    /// Resolves the HTTP `Authorization: Basic ...` header value from `SecretStore` when
    /// `config.username` is configured. Zeroizes all plaintext intermediates and returns a
    /// `SecretString` so credentials are never logged or leaked (`docs/specs/remote.md` §8.2.2).
    pub(crate) async fn basic_auth_header(
        &self,
    ) -> Result<Option<secrecy::SecretString>, StorageError> {
        let Some(ref username) = self.config.username else {
            return Ok(None);
        };
        let key = remote_secret_key(
            RemoteProtocol::WebDav,
            RemoteSecretField::Password,
            &self.config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;
        let password = self
            .config
            .secret_store
            .get_secret(&key)
            .await
            .map_err(|err| {
                StorageError::PermissionDenied(format!(
                    "failed to read WebDAV password from secret store for profile '{}': {err}",
                    self.config.profile_name
                ))
            })?
            .ok_or_else(|| {
                StorageError::PermissionDenied(format!(
                    "WebDAV password not found in secret store for profile '{}' (expected key '{key}')",
                    self.config.profile_name
                ))
            })?;
        let userpass = zeroize::Zeroizing::new(format!("{username}:{}", password.expose_secret()));
        let encoded = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(userpass.as_bytes()),
        );
        let header = zeroize::Zeroizing::new(format!("Basic {}", encoded.as_str()));
        Ok(Some(secrecy::SecretString::from(header.to_string())))
    }

    /// Converts a `SecretString` `Authorization` value into a sensitive `reqwest::header::HeaderValue`.
    pub(crate) fn sensitive_auth_header(
        auth: &secrecy::SecretString,
    ) -> Result<reqwest::header::HeaderValue, StorageError> {
        let mut val =
            reqwest::header::HeaderValue::from_str(auth.expose_secret()).map_err(|_| {
                StorageError::Permanent(
                    "invalid characters in WebDAV Authorization header".to_owned(),
                )
            })?;
        val.set_sensitive(true);
        Ok(val)
    }

    /// Returns the absolute rooted path (unencoded) for a root-relative wire path (e.g.
    /// `"/dav/sub/file.txt"` or `"/dav/"`).
    pub(crate) fn rooted_abs_path(&self, rel_wire: &str) -> String {
        let root = self.normalized_root.trim_matches('/');
        let rel = rel_wire.trim_matches('/');
        let trailing_slash = rel_wire.ends_with('/');
        match (root.is_empty(), rel.is_empty()) {
            (true, true) => "/".to_owned(),
            (true, false) => {
                if trailing_slash {
                    format!("/{rel}/")
                } else {
                    format!("/{rel}")
                }
            }
            (false, true) => format!("/{root}/"),
            (false, false) => {
                if trailing_slash {
                    format!("/{root}/{rel}/")
                } else {
                    format!("/{root}/{rel}")
                }
            }
        }
    }

    /// Returns the full percent-encoded HTTP(S) URL for a root-relative wire path.
    pub(crate) fn full_url_for_wire(&self, rel_wire: &str) -> String {
        let (origin, _) = split_url_origin_and_path(&self.config.endpoint_url);
        let abs = self.rooted_abs_path(rel_wire);
        format!("{origin}{}", percent_encode_url_path(&abs))
    }

    /// Resolves a normalized [`RelPath`] to its on-wire relative path inside the WebDAV root,
    /// walking `path` and its `parent()` ancestors deepest-first so the longest mapped `raw_rel`
    /// prefix wins (§8.3.3 — avoids creating a duplicate NFC sibling directory alongside an
    /// existing NFD directory).
    pub(crate) fn wire_path(&self, path: &RelPath) -> String {
        let state = self.read_state();
        if let Some(raw) = state.raw_rel.get(path) {
            return raw.clone();
        }
        let mut cursor = path.parent();
        while let Some(ancestor) = cursor {
            if let Some(raw_prefix) = state.raw_rel.get(&ancestor) {
                if let Some(rest) = path.strip_prefix(&ancestor) {
                    return format!("{}/{}", raw_prefix.trim_end_matches('/'), rest.as_str());
                }
                return raw_prefix.clone();
            }
            cursor = ancestor.parent();
        }
        path.as_str().to_owned()
    }

    /// Returns the job-scoped temp file path `.sumsync.tmp.<job8>.<op_id>` (relative to root).
    pub(crate) fn temp_rel_path(&self, op_id: &str) -> Result<RelPath, StorageError> {
        if op_id.is_empty() || op_id == "." || op_id == ".." || op_id.contains(['/', '\\', '\0']) {
            return Err(StorageError::Permanent(format!(
                "invalid temp op_id '{op_id}': must be a non-empty single path segment"
            )));
        }
        let name = temp_file_name(&self.job8, op_id);
        RelPath::new(name).map_err(|err| {
            StorageError::Permanent(format!("invalid temp file name for op '{op_id}': {err}"))
        })
    }

    pub(crate) fn forget_raw_rel(&self, path: &RelPath) {
        let prefix = format!("{}/", path.as_str());
        self.write_state()
            .raw_rel
            .retain(|k, _| k != path && !k.as_str().starts_with(&prefix));
    }

    pub(crate) fn is_dir_ensured(&self, dir_wire: &str) -> bool {
        let norm = normalize_dir_cache_key(dir_wire);
        if norm == "/" {
            return true;
        }
        self.read_state().ensured_dirs.contains(&norm)
    }

    pub(crate) fn mark_dir_ensured(&self, dir_wire: &str) {
        let mut st = self.write_state();
        insert_dir_with_ancestors(&mut st.ensured_dirs, dir_wire);
    }

    pub(crate) fn invalidate_dir_cache(&self, dir_wire: &str) {
        let norm = normalize_dir_cache_key(dir_wire);
        if norm == "/" {
            self.write_state().ensured_dirs.clear();
            return;
        }
        self.write_state()
            .ensured_dirs
            .retain(|cached| cached != &norm && !cached.starts_with(&norm));
    }

    pub(crate) fn supports_if_none_match(&self) -> bool {
        self.read_state().supports_if_none_match
    }

    pub(crate) fn set_supports_if_none_match(&self, supported: bool) {
        self.write_state().supports_if_none_match = supported;
    }

    pub(crate) fn set_case_folding(&self, mode: CaseFoldingMode) {
        let mut st = self.write_state();
        st.capabilities.case_folding = mode;
        st.capabilities.supports_case_only_rename = matches!(mode, CaseFoldingMode::None);
    }

    pub(crate) fn set_atomic_rename(&self, atomic: bool) {
        self.write_state().capabilities.supports_atomic_rename = atomic;
    }

    pub(crate) fn set_root_fingerprint(&self, fingerprint: String) {
        self.write_state().root_fingerprint = Some(fingerprint);
    }
}

// ============================================================================
// URL & root path helpers
// ============================================================================

/// Splits an absolute `http(s)://host[:port][/path]` URL into `(origin, path)`.
pub(crate) fn split_url_origin_and_path(url: &str) -> (String, String) {
    let trimmed = url.trim_end_matches('/');
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if let Some((authority, path)) = rest.split_once('/') {
            return (format!("{scheme}://{authority}"), format!("/{path}"));
        }
        return (trimmed.to_owned(), "/".to_owned());
    }
    (trimmed.to_owned(), "/".to_owned())
}

/// Combines endpoint URL path, optional `base_path`, and optional `root_path` into a single
/// leading-slash normalized WebDAV root path (e.g. `"/dav/sync/photos"`).
fn combine_remote_root(
    endpoint_url: &str,
    base_path: Option<&str>,
    root_path: Option<&RelPath>,
) -> String {
    let (_, url_path) = split_url_origin_and_path(endpoint_url);
    let mut segments: Vec<&str> = Vec::new();
    for seg in url_path.split('/') {
        if !seg.is_empty() {
            segments.push(seg);
        }
    }
    if let Some(base) = base_path {
        for seg in base.split('/') {
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    if let Some(root) = root_path {
        for seg in root.segments() {
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

// ============================================================================
// Strong vs. weak ETag classification (§8.4.2)
// ============================================================================

/// Returns `true` when `etag` is a strong HTTP `ETag` (non-empty and NOT prefixed with `W/` or
/// `w/`). Weak `ETag`s MUST NOT be sent in `If-Match` preconditions (RFC 9110 §8.8.3).
#[must_use]
pub fn is_strong_etag(etag: &str) -> bool {
    let trimmed = etag.trim();
    !trimmed.is_empty() && !trimmed.starts_with("W/") && !trimmed.starts_with("w/")
}

/// Returns `Some(etag)` suitable for an `If-Match` header if and only if `etag` is a strong `ETag`.
#[must_use]
pub fn strong_if_match_value(etag: Option<&str>) -> Option<String> {
    etag.map(str::trim)
        .filter(|e| is_strong_etag(e))
        .map(str::to_owned)
}

/// Compares an earlier `expected` `ETag` against a later `actual` `ETag`, permitting exact
/// trimmed equality or a strictly one-way RFC 9110 weak-to-strong graduation (`W/<tag>` / `w/<tag>`
/// -> strong `<tag>`, as Apache `mod_dav_fs` performs after its 1-second mtime window). Weak
/// `ETag`s are never sent in `If-Match` headers or treated as content hashes.
pub(crate) fn etags_match(expected: &str, actual: &str) -> bool {
    let expected_t = expected.trim();
    let actual_t = actual.trim();
    if expected_t == actual_t {
        return true;
    }
    let Some(inner) = expected_t
        .strip_prefix("W/")
        .or_else(|| expected_t.strip_prefix("w/"))
    else {
        return false;
    };
    is_strong_etag(inner) && inner == actual_t
}

/// Parses an RFC 9110 §14.4 `Content-Range` header of the form `"bytes <start>-<end>/<total>"`.
pub(crate) fn parse_content_range(header: &str) -> Option<(u64, u64, u64)> {
    let spec = header.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = spec.split_once('/')?;
    let total = total_part.trim().parse::<u64>().ok()?;
    let (start_s, end_s) = range_part.trim().split_once('-')?;
    let start = start_s.parse::<u64>().ok()?;
    let end = end_s.parse::<u64>().ok()?;
    if start > end || end >= total {
        return None;
    }
    Some((start, end, total))
}

/// Normalizes a relative directory wire path for `RuntimeState::ensured_dirs` (e.g. `"a/b/"`,
/// never leading `/`, or `"/"` for the root collection).
pub(crate) fn normalize_dir_cache_key(dir_wire: &str) -> String {
    let trimmed = dir_wire.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("{trimmed}/")
    }
}

/// Inserts `dir_wire` and all of its non-root ancestor directories into `cache`.
pub(crate) fn insert_dir_with_ancestors(cache: &mut HashSet<String>, dir_wire: &str) {
    let norm = normalize_dir_cache_key(dir_wire);
    if norm == "/" {
        return;
    }
    let mut cursor = norm.trim_end_matches('/');
    loop {
        cache.insert(format!("{cursor}/"));
        match cursor.rsplit_once('/') {
            Some((parent, _)) if !parent.is_empty() => cursor = parent,
            _ => break,
        }
    }
}

// ============================================================================
// HTTP error & Retry-After mapping (§8.3.5)
// ============================================================================

/// Parses an HTTP `Retry-After` header value in delta-seconds form into `u64` seconds,
/// capped at [`crate::common::MAX_RETRY_AFTER_CAP`] (3,600 s).
///
/// Non-numeric values (such as HTTP-date strings) return `None`, falling back to
/// [`crate::common::DEFAULT_THROTTLE_RETRY_AFTER_SECS`].
#[must_use]
pub fn parse_retry_after_secs(header_value: &str) -> Option<u64> {
    header_value
        .trim()
        .parse::<u64>()
        .ok()
        .map(|secs| secs.min(crate::common::MAX_RETRY_AFTER_CAP.as_secs()))
}

/// Maps a raw HTTP status code from a direct WebDAV request (`PROPFIND`, streaming `PUT`, `MOVE`)
/// into the canonical [`StorageError`] variant (`docs/specs/remote.md` §8.3.5).
pub(crate) fn map_webdav_http_status(
    status: u16,
    detail: &str,
    path: Option<&RelPath>,
    retry_after_secs: Option<u64>,
    is_root_op: bool,
) -> StorageError {
    if status == 404 && is_root_op {
        return StorageError::RootUnavailable(format!(
            "WebDAV root is missing or unreachable (HTTP 404): {detail}"
        ));
    }
    if status == 404 && !is_root_op {
        return StorageError::Transient(format!("WebDAV resource not found (HTTP 404): {detail}"));
    }
    let kind = RemoteFailureKind::from_http_status(status);
    classify_remote_failure(
        kind,
        format!("HTTP {status}: {detail}"),
        path.cloned(),
        retry_after_secs,
    )
}

/// Percent-encodes a WebDAV URL path while preserving `/` separators (RFC 3986 unreserved set).
pub(crate) fn percent_encode_url_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// Maps an `opendal::Error` plus optional captured raw HTTP response metadata into the canonical
/// [`StorageError`] variant (`docs/specs/remote.md` §8.3.5).
pub(crate) fn map_webdav_error(
    err: &opendal::Error,
    captured: &CapturedHttpResponse,
    path: Option<&RelPath>,
    is_root_op: bool,
) -> StorageError {
    let detail =
        extract_opendal_transport_error(err, None, None).unwrap_or_else(|| err.to_string());

    if let Some(status) = captured.last_status
        && status >= 400
    {
        return map_webdav_http_status(
            status,
            &detail,
            path,
            captured.last_retry_after_secs,
            is_root_op,
        );
    }

    // Fallback when no HTTP response was received (DNS/TCP/TLS connect failure, timeout, reset).
    match err.kind() {
        opendal::ErrorKind::PermissionDenied => StorageError::PermissionDenied(detail),
        opendal::ErrorKind::RateLimited => StorageError::Throttled {
            retry_after_secs: captured
                .last_retry_after_secs
                .unwrap_or(crate::common::DEFAULT_THROTTLE_RETRY_AFTER_SECS)
                .min(crate::common::MAX_RETRY_AFTER_CAP.as_secs()),
        },
        opendal::ErrorKind::Unsupported => StorageError::Unsupported {
            endpoint: "webdav".to_owned(),
            op: detail,
        },
        opendal::ErrorKind::ConfigInvalid => StorageError::Permanent(detail),
        _ if is_root_op => StorageError::RootUnavailable(detail),
        _ => StorageError::Transient(detail),
    }
}

/// Verifies an entry's current metadata against `expected`, returning
/// [`StorageError::PreconditionFailed`] on any mismatch.
///
/// For `EntryKind::Directory`, `size` and `mtime_ms` are NOT compared (adding/removing children
/// mutates parent directory metadata). `ETag` is checked verbatim when both are present.
pub(crate) fn verify_expected_state(
    path: &RelPath,
    expected: &ExpectedEntryState,
    actual: Option<&FileEntry>,
    caps: &EndpointCapabilities,
) -> Result<(), StorageError> {
    match (expected.exists, actual) {
        (false, None) => Ok(()),
        (false, Some(entry)) => Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected entry to be absent, found {:?}", entry.kind),
        }),
        (true, None) => Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        }),
        (true, Some(entry)) => {
            if let Some(expected_kind) = expected.kind
                && entry.kind != expected_kind
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("expected kind {expected_kind:?}, found {:?}", entry.kind),
                });
            }
            if entry.kind == EntryKind::Directory {
                return Ok(());
            }
            if let Some(ref expected_etag) = expected.etag
                && let Some(ref actual_etag) = entry.etag
                && !etags_match(expected_etag, actual_etag)
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "ETag mismatch (expected {expected_etag}, found {actual_etag})"
                    ),
                });
            }
            if let Some(expected_size) = expected.size
                && entry.size != expected_size
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "size mismatch (expected {expected_size}, found {})",
                        entry.size
                    ),
                });
            }
            if let Some(expected_mtime) = expected.mtime_ms {
                let tol = i64::try_from(caps.mtime_granularity_ms).unwrap_or(1_000);
                if (entry.mtime_ms - expected_mtime).abs() > tol {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "mtime mismatch (expected {expected_mtime}ms, found {}ms, tolerance {tol}ms)",
                            entry.mtime_ms
                        ),
                    });
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sumsync_storage::MemorySecretStore;

    #[test]
    fn strong_vs_weak_etag_classification() {
        assert!(is_strong_etag("\"abc123\""));
        assert!(is_strong_etag("abc123"));
        assert!(!is_strong_etag("W/\"abc123\""));
        assert!(!is_strong_etag("w/\"abc123\""));
        assert!(!is_strong_etag(""));
        assert!(!is_strong_etag("   "));

        assert_eq!(
            strong_if_match_value(Some("\"abc\"")),
            Some("\"abc\"".to_owned())
        );
        assert_eq!(strong_if_match_value(Some("W/\"abc\"")), None);
        assert_eq!(strong_if_match_value(None), None);

        // One-way weak -> strong graduation is accepted; reverse and mismatched tags fail.
        assert!(etags_match("\"abc\"", "\"abc\""));
        assert!(etags_match("W/\"abc\"", "W/\"abc\""));
        assert!(etags_match("W/\"abc\"", "\"abc\""));
        assert!(etags_match("w/\"abc\"", "\"abc\""));
        assert!(!etags_match("\"abc\"", "W/\"abc\""));
        assert!(!etags_match("W/W/\"abc\"", "W/\"abc\""));
        assert!(!etags_match("W/\"abc\"", "\"def\""));
    }

    #[test]
    fn retry_after_parsing() {
        assert_eq!(parse_retry_after_secs("120"), Some(120));
        assert_eq!(parse_retry_after_secs(" 5 "), Some(5));
        assert_eq!(parse_retry_after_secs("0"), Some(0));
        assert_eq!(
            parse_retry_after_secs("999999"),
            Some(crate::common::MAX_RETRY_AFTER_CAP.as_secs())
        );
        assert_eq!(
            parse_retry_after_secs("Wed, 21 Oct 2015 07:28:00 GMT"),
            None
        );
        assert_eq!(parse_retry_after_secs(""), None);
    }

    #[test]
    fn http_status_error_mapping_matrix() {
        let p = RelPath::new("dir/file.txt").unwrap();
        let op_err = opendal::Error::new(opendal::ErrorKind::Unexpected, "boom");

        let cases = [
            (423, None, "TargetLocked"),
            (412, None, "PreconditionFailed"),
            (429, Some(17), "Throttled"),
            (503, None, "Throttled"),
            (401, None, "PermissionDenied"),
            (403, None, "PermissionDenied"),
            (500, None, "Transient"),
            (502, None, "Transient"),
            (504, None, "Transient"),
            (400, None, "Permanent"),
            (405, None, "Permanent"),
            (413, None, "Permanent"),
        ];

        for (status, retry_after, expected) in cases {
            let cap = CapturedHttpResponse {
                last_status: Some(status),
                last_retry_after_secs: retry_after,
                ..Default::default()
            };
            let mapped = map_webdav_error(&op_err, &cap, Some(&p), false);
            match (expected, mapped) {
                ("TargetLocked", StorageError::TargetLocked(got)) => assert_eq!(got, p),
                ("PreconditionFailed", StorageError::PreconditionFailed { path, .. }) => {
                    assert_eq!(path, p);
                }
                ("Throttled", StorageError::Throttled { retry_after_secs }) => {
                    let want =
                        retry_after.unwrap_or(crate::common::DEFAULT_THROTTLE_RETRY_AFTER_SECS);
                    assert_eq!(retry_after_secs, want);
                }
                ("PermissionDenied", StorageError::PermissionDenied(_))
                | ("Transient", StorageError::Transient(_))
                | ("Permanent", StorageError::Permanent(_)) => {}
                (want, got) => panic!("status {status}: expected {want}, got {got:?}"),
            }
        }
    }

    #[test]
    fn tls_and_loopback_validation() {
        let store = Arc::new(MemorySecretStore::new());
        let mk = |url: &str, allow: bool| {
            WebDavEndpoint::new(
                "dav",
                WebDavEndpointConfig {
                    profile_name: "test".to_owned(),
                    endpoint_url: url.to_owned(),
                    username: None,
                    base_path: None,
                    root_path: None,
                    allow_insecure_http: allow,
                    secret_store: store.clone(),
                },
            )
        };

        assert!(mk("https://nas.example.com/dav", false).is_ok());
        assert!(mk("http://127.0.0.1:8080/dav", false).is_ok());
        assert!(mk("http://localhost:8080/dav", false).is_ok());
        assert!(mk("http://[::1]:8080/dav", false).is_ok());
        assert!(mk("http://nas.example.com/dav", false).is_err());
        assert!(mk("http://nas.example.com/dav", true).is_ok());
        assert!(mk("https://user:secret@nas.example.com/dav", false).is_err());
    }

    #[test]
    fn split_and_combine_root_paths() {
        assert_eq!(
            split_url_origin_and_path("https://nas.local:8443/remote.php/webdav/"),
            (
                "https://nas.local:8443".to_owned(),
                "/remote.php/webdav".to_owned()
            )
        );
        let root = RelPath::new("team/docs").unwrap();
        assert_eq!(
            combine_remote_root("https://nas.local/dav", Some("/base"), Some(&root)),
            "/dav/base/team/docs"
        );
        assert_eq!(combine_remote_root("https://nas.local", None, None), "/");
    }

    #[test]
    fn wire_path_substitutes_longest_nfd_ancestor_prefix() {
        let ep = WebDavEndpoint::new(
            "dav",
            WebDavEndpointConfig {
                profile_name: "test".to_owned(),
                endpoint_url: "https://nas.example.com/dav".to_owned(),
                username: None,
                base_path: None,
                root_path: None,
                allow_insecure_http: false,
                secret_store: Arc::new(MemorySecretStore::new()),
            },
        )
        .unwrap();

        let nfc_dir = RelPath::new("caf\u{00E9}").unwrap();
        let raw_dir = "cafe\u{0301}".to_owned();
        let nfc_nested_dir = RelPath::new("caf\u{00E9}/doss\u{00E9}").unwrap();
        let raw_nested_dir = "cafe\u{0301}/dosse\u{0301}".to_owned();
        {
            let mut st = ep.write_state();
            st.raw_rel.insert(nfc_dir.clone(), raw_dir.clone());
            st.raw_rel
                .insert(nfc_nested_dir.clone(), raw_nested_dir.clone());
        }

        // Exact match.
        assert_eq!(ep.wire_path(&nfc_dir), raw_dir);
        // Child inside single NFD ancestor.
        assert_eq!(
            ep.wire_path(&RelPath::new("caf\u{00E9}/new.txt").unwrap()),
            "cafe\u{0301}/new.txt"
        );
        // Longest ancestor prefix wins for nested NFD directories.
        assert_eq!(
            ep.wire_path(&RelPath::new("caf\u{00E9}/doss\u{00E9}/sub/note.md").unwrap()),
            "cafe\u{0301}/dosse\u{0301}/sub/note.md"
        );
        // Unmapped sibling falls back to NFC verbatim.
        assert_eq!(
            ep.wire_path(&RelPath::new("plain/file.txt").unwrap()),
            "plain/file.txt"
        );
    }

    #[tokio::test]
    async fn webdav_cancel_signal_aborts_stalled_propfind_and_preserves_cleanup_delete() {
        use sumsync_storage::StorageEndpoint;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("slow.bin") {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else if req.starts_with("DELETE ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let (tx, rx) = tokio::sync::watch::channel(false);
        let ep = WebDavEndpoint::new(
            "dav",
            WebDavEndpointConfig {
                profile_name: "test".to_owned(),
                endpoint_url: format!("http://{addr}/dav"),
                username: None,
                base_path: None,
                root_path: None,
                allow_insecure_http: true,
                secret_store: Arc::new(MemorySecretStore::new()),
            },
        )
        .unwrap()
        .with_read_timeout(Duration::from_secs(30))
        .with_cancel_signal(rx);

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = tx.send(true);
        });

        let started = std::time::Instant::now();
        let err = ep
            .stat(&RelPath::new("slow.bin").unwrap())
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        assert!(matches!(err, StorageError::Transient(_)), "got {err:?}");
        assert!(
            elapsed < Duration::from_secs(3),
            "WebDAV PROPFIND did not abort promptly on cancel signal: {elapsed:?}"
        );

        // Uncancellable cleanup DELETE must still run even after cancel fired (I3).
        let del_res = sumsync_storage::with_uncancellable_cleanup(ep.delete_entry_if_unchanged(
            &RelPath::new("tmp.bin").unwrap(),
            &sumsync_model::ExpectedEntryState::absent(),
        ))
        .await;
        // `delete_entry_if_unchanged` first calls `stat_wire`, so the test server responds 204 to the
        // second connection (sufficient to prove `with_uncancellable_cleanup` bypassed cancel).
        assert!(
            !del_res
                .as_ref()
                .err()
                .is_some_and(|e| e.to_string().contains("cancelled")),
            "cleanup scope must not abort WebDAV request with cancelled error: {del_res:?}"
        );
        server.abort();
    }
}
