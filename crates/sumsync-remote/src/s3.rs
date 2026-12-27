//! Pure-Rust S3 and S3-compatible object-store backend (`S3Endpoint`) —
//! `docs/specs/remote.md` §8.1, §8.3, §8.4.3.
//!
//! Implements [`sumsync_storage::StorageEndpoint`] over AWS S3 and S3-compatible providers
//! (`MinIO`, Cloudflare R2, Backblaze B2, Garage, Hetzner Object Storage) using `opendal 0.57`
//! (`services-s3`, `reqwest-rustls-no-provider-tls`, `executors-tokio`) paired with `rustls 0.23`
//! (`ring` provider — zero OpenSSL / `native-tls` / `aws-lc-sys`):
//!
//! - **Capability preset (§8.4.3):** [`EndpointCapabilities::s3_object_store()`]
//!   (`CaseFoldingMode::None`, `supports_case_only_rename = true`, `supports_atomic_rename = true`,
//!   `supports_server_side_move = true`, `supports_dir_move = false`, `preserves_mtime = false`,
//!   `supports_symlinks = false`, `preferred_hash = None`, `supported_hashes = []`,
//!   `max_path_len = Some(1_024)`).
//! - **Secret hygiene (§8.2.2):** fetches `secret_access_key` strictly from [`SecretStore`] under
//!   `sumsync:remote:s3:secret_access_key:v1:<profile>`, wrapped in `secrecy::SecretString` and
//!   never logged or echoed in errors.
//! - **Virtual directories (§8.4.3):** `scan()` synthesizes intermediate `EntryKind::Directory`
//!   entries, recognizes explicit 0-byte `dir/` markers created by `create_dir_all()`, skips
//!   `<version_folder>/` and `.sumsync.tmp.*` / `.sumsync.case.*` / `.sumsync.swap.*` keys, and
//!   refuses to delete non-empty directories (`PreconditionFailed`).
//! - **Single-part & Multipart uploads (§8.3.4, §8.4.3, I4, I12):** files `<= 8 MiB` use single
//!   `PutObject` after `before_commit`; files `> 8 MiB` use S3 Multipart Upload (`8 MiB` parts)
//!   invoking `before_commit` strictly before `CompleteMultipartUpload`, and calling
//!   `AbortMultipartUpload` on any error, cancellation, or `before_commit` failure.
//! - **`ETags` & I1 idempotency (§8.4.3):** S3 `ETag` is stored strictly in `FileEntry.etag` (never
//!   as `ContentHash`). Fresh post-write server `LastModified` + `ETag` are captured via `stat()`
//!   so immediate re-plan yields 0 actions (**I1**).
//! - **Single-file move (§8.4.3):** `move_entry_if_unchanged` uses `CopyObject` + `DeleteObject`
//!   (with pre-op `stat_wire` source verification and `If-Match` / `If-None-Match: *` where
//!   supported) and returns `StorageError::Unsupported` for directories (`supports_dir_move = false`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use opendal::Operator;
use opendal::layers::HttpClientLayer;
use opendal::raw::HttpClient;
use opendal::services::S3;
use secrecy::ExposeSecret;
use sumsync_model::{EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, RelPath};
use sumsync_storage::{SecretStore, StorageError, job_prefix, temp_file_name};

use crate::common::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS, RemoteFailureKind, RemoteProtocol,
    RemoteSecretField, RetryPolicy, build_http_client, classify_remote_failure,
    extract_opendal_transport_error, remote_secret_key, validate_remote_base_path,
    validate_remote_endpoint_url,
};

mod http;
mod list_guard;
mod ops;
mod sigv4;

use self::http::{CapturedS3HttpResponse, S3HttpFetch};

/// Default maximum number of concurrent S3 operations.
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;

/// Single-part upload threshold and minimum multipart upload part size (`8 MiB`, §8.4.3).
pub const S3_MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;

/// Maximum number of parts allowed by AWS S3 Multipart Upload.
pub const S3_MAX_MULTIPART_PARTS: u64 = 10_000;

/// Computes the multipart upload part size for `total_size` bytes.
///
/// Uses [`S3_MULTIPART_PART_SIZE`] (`8 MiB`) for objects up to `80 GiB` and scales upward in
/// `1 MiB` increments above `80 GiB` so the total part count never exceeds
/// [`S3_MAX_MULTIPART_PARTS`] (10,000).
#[must_use]
pub fn multipart_part_size_for(total_size: u64) -> usize {
    let min_part = S3_MULTIPART_PART_SIZE as u64;
    if total_size <= min_part.saturating_mul(S3_MAX_MULTIPART_PARTS) {
        return S3_MULTIPART_PART_SIZE;
    }
    let mib = 1024 * 1024u64;
    let raw = total_size.div_ceil(S3_MAX_MULTIPART_PARTS);
    let rounded = raw.div_ceil(mib).saturating_mul(mib);
    usize::try_from(rounded.max(min_part)).unwrap_or(usize::MAX)
}

/// Non-secret S3 connection metadata plus the [`SecretStore`] resolving `secret_access_key`
/// (`docs/specs/remote.md` §8.2.2, §8.4.3).
///
/// The secret access key is NEVER stored here — it is fetched on demand from `secret_store`
/// under `sumsync:remote:s3:secret_access_key:v1:<profile_name>`.
#[derive(Clone)]
pub struct S3EndpointConfig {
    /// Remote profile name (`[A-Za-z0-9._-]{1,64}`), used to derive the secret-store key.
    pub profile_name: String,
    /// Optional custom endpoint URL (required for MinIO/R2/B2/Garage/Hetzner; `None` for AWS S3).
    pub endpoint_url: Option<String>,
    /// AWS region or S3-compatible region label (e.g. `us-east-1`, `auto`).
    pub region: String,
    /// S3 bucket name.
    pub bucket: String,
    /// Optional base key prefix inside the bucket (validated, no `..` traversal).
    pub base_prefix: Option<String>,
    /// Optional subfolder root inside `base_prefix` (from `s3://<profile>/<root_path>`).
    pub root_path: Option<RelPath>,
    /// S3 access key ID (non-secret identifier).
    pub access_key_id: String,
    /// Use path-style addressing (`https://host/bucket/key`) when `true`; virtual-host style
    /// (`https://bucket.host/key`) when `false`.
    pub path_style: bool,
    /// Explicit opt-in for non-loopback plain `http://` endpoints.
    pub allow_insecure_http: bool,
    /// Active secret store resolving the profile's `secret_access_key`.
    pub secret_store: Arc<dyn SecretStore>,
}

impl fmt::Debug for S3EndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3EndpointConfig")
            .field("profile_name", &self.profile_name)
            .field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("base_prefix", &self.base_prefix)
            .field("root_path", &self.root_path)
            .field("access_key_id", &self.access_key_id)
            .field("path_style", &self.path_style)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("secret_store", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeState {
    pub root_fingerprint: Option<String>,
    /// Probed conditional write/delete support (`If-None-Match: *` + `DeleteObject If-Match`).
    /// Starts `true` and is downgraded to `false` by `probe_root()` when the server ignores
    /// conditional headers (`docs/specs/remote.md` §8.3.2, §8.4.3).
    pub supports_atomic_rename: bool,
    /// Sparse NFC `RelPath` -> raw on-wire relative key overrides for entries whose server key
    /// differs from its NFC form (§8.3.3).
    pub raw_rel: HashMap<RelPath, String>,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            root_fingerprint: None,
            supports_atomic_rename: true,
            raw_rel: HashMap::new(),
        }
    }
}

/// Pure-Rust S3 [`sumsync_storage::StorageEndpoint`] over `opendal 0.57` + `rustls` (`ring`).
pub struct S3Endpoint {
    pub(crate) id: String,
    pub(crate) config: S3EndpointConfig,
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
    pub(crate) copy_client: tokio::sync::OnceCell<reqwest::Client>,
    pub(crate) state: RwLock<RuntimeState>,
}

impl fmt::Debug for S3Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Endpoint")
            .field("id", &self.id)
            .field("config", &self.config)
            .field("job_id", &self.job_id)
            .field("version_folder", &self.version_folder)
            .field("max_concurrency", &self.max_concurrency)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("normalized_root", &self.normalized_root)
            .finish_non_exhaustive()
    }
}

impl S3Endpoint {
    /// Constructs a new [`S3Endpoint`] after validating URL/TLS policy, required fields, and
    /// `base_prefix`.
    ///
    /// # Errors
    /// Returns [`StorageError::Permanent`] when the endpoint URL violates TLS/credential rules,
    /// required identifiers are empty, or `base_prefix` contains traversal segments.
    pub fn new(id: impl Into<String>, config: S3EndpointConfig) -> Result<Self, StorageError> {
        if let Some(ref url) = config.endpoint_url {
            validate_remote_endpoint_url(url, config.allow_insecure_http)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
        }
        if config.bucket.trim().is_empty() {
            return Err(StorageError::Permanent(
                "S3 bucket name must not be empty".to_owned(),
            ));
        }
        if config.region.trim().is_empty() {
            return Err(StorageError::Permanent(
                "S3 region must not be empty".to_owned(),
            ));
        }
        if config.access_key_id.trim().is_empty() {
            return Err(StorageError::Permanent(
                "S3 access_key_id must not be empty".to_owned(),
            ));
        }
        if let Some(ref prefix) = config.base_prefix {
            validate_remote_base_path(prefix)
                .map_err(|err| StorageError::Permanent(err.to_string()))?;
        }

        let normalized_root =
            combine_s3_root(config.base_prefix.as_deref(), config.root_path.as_ref());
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
            copy_client: tokio::sync::OnceCell::new(),
            state: RwLock::new(RuntimeState::default()),
        })
    }

    /// Sets the job identifier used to scope `.sumsync.tmp.<job8>.*` temp files.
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

    /// Overrides the per-read idle socket timeout for HTTP requests, streaming transfers, and
    /// server-side `CopyObject` (default: `60s`).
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

    /// Attaches a cooperative cancel signal (`true` when cancelled) so in-flight S3 HTTP
    /// requests and retry backoff sleeps stop promptly on shutdown.
    #[must_use]
    pub fn with_cancel_signal(mut self, cancel: tokio::sync::watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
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

    /// Fetches the S3 `secret_access_key` strictly from [`SecretStore`] as a `SecretString`.
    pub(crate) async fn secret_access_key(&self) -> Result<secrecy::SecretString, StorageError> {
        let key = remote_secret_key(
            RemoteProtocol::S3,
            RemoteSecretField::SecretAccessKey,
            &self.config.profile_name,
        )
        .map_err(|err| StorageError::Permanent(err.to_string()))?;
        self.config
            .secret_store
            .get_secret(&key)
            .await
            .map_err(|err| {
                StorageError::PermissionDenied(format!(
                    "failed to read S3 secret access key from secret store for profile '{}': {err}",
                    self.config.profile_name
                ))
            })?
            .ok_or_else(|| {
                StorageError::PermissionDenied(format!(
                    "S3 secret access key not found in secret store for profile '{}' (expected key '{key}')",
                    self.config.profile_name
                ))
            })
    }

    /// Joins `normalized_root` and a root-relative wire key into a bucket-relative key (no
    /// leading `/`).
    pub(crate) fn bucket_relative_key(&self, rel_wire: &str) -> String {
        let root = self.normalized_root.trim_matches('/');
        let rel = rel_wire.trim_matches('/');
        match (root.is_empty(), rel.is_empty()) {
            (true, _) => rel.to_owned(),
            (false, true) => root.to_owned(),
            (false, false) => format!("{root}/{rel}"),
        }
    }

    /// Lazily initializes the `opendal::Operator` over `services-s3` with `rustls` (`ring`).
    ///
    /// Retrieves `secret_access_key` strictly from [`SecretStore`] and disables implicit AWS
    /// environment/profile/IMDS discovery so unrelated ambient credentials are never used.
    pub(crate) async fn operator(&self) -> Result<&Operator, StorageError> {
        self.operator
            .get_or_try_init(|| async {
                let secret_key = self.secret_access_key().await?;

                let mut builder = S3::default()
                    .bucket(&self.config.bucket)
                    .region(&self.config.region)
                    .root(&self.normalized_root)
                    .access_key_id(&self.config.access_key_id)
                    .secret_access_key(secret_key.expose_secret())
                    .disable_config_load()
                    .disable_ec2_metadata();

                if let Some(ref endpoint_url) = self.config.endpoint_url {
                    builder = builder.endpoint(endpoint_url);
                }
                if !self.config.path_style {
                    builder = builder.enable_virtual_host_style();
                }

                let fetch = S3HttpFetch::new(
                    self.connect_timeout,
                    self.read_timeout,
                    self.retry_policy.clone(),
                    self.cancel.clone(),
                )
                .map_err(|err| {
                    StorageError::Transient(format!(
                        "failed to initialize pure-Rust HTTP/TLS client for S3: {err}"
                    ))
                })?;
                let op = Operator::new(builder)
                    .map_err(|err| StorageError::Permanent(format!("invalid S3 config: {err}")))?
                    .layer(HttpClientLayer::new(HttpClient::with(fetch)))
                    .finish();
                Ok(op)
            })
            .await
    }

    /// Lazily initializes and reuses the pure-Rust `reqwest::Client` (`rustls` `ring`) for
    /// SigV4-signed `CopyObject` and single-`GET` streaming `GetObject` requests.
    ///
    /// Configures explicit `connect_timeout`, per-read idle `read_timeout`, and
    /// `redirect::Policy::none()` (a SigV4-signed `Host` request must not be redirected).
    pub(crate) async fn copy_client(&self) -> Result<&reqwest::Client, StorageError> {
        self.copy_client
            .get_or_try_init(|| async {
                build_http_client(self.connect_timeout, self.read_timeout, false).map_err(|err| {
                    StorageError::Transient(format!(
                        "failed to initialize HTTP/TLS client for S3 SigV4 HTTP requests: {}",
                        err.without_url()
                    ))
                })
            })
            .await
    }

    /// Resolves a normalized [`RelPath`] to its on-wire relative key inside the S3 root,
    /// walking `path` and its `parent()` ancestors deepest-first so the longest mapped `raw_rel`
    /// prefix wins (§8.3.3).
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

    /// Returns the job-scoped temp key path `.sumsync.tmp.<job8>.<op_id>` (relative to root).
    pub(crate) fn temp_rel_path(&self, op_id: &str) -> Result<RelPath, StorageError> {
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

    pub(crate) fn set_root_fingerprint(&self, fingerprint: String) {
        self.write_state().root_fingerprint = Some(fingerprint);
    }

    pub(crate) fn set_supports_atomic_rename(&self, supported: bool) {
        self.write_state().supports_atomic_rename = supported;
    }
}

/// Combines optional `base_prefix` and optional `root_path` into a leading-slash normalized S3
/// root prefix (e.g. `"/backups/photos"` or `"/"`).
fn combine_s3_root(base_prefix: Option<&str>, root_path: Option<&RelPath>) -> String {
    let mut segments: Vec<&str> = Vec::new();
    if let Some(base) = base_prefix {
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

/// Converts `opendal::Metadata` into a [`FileEntry`] without ever populating `FileEntry.hash`
/// from the S3 `ETag` (§8.4.3).
pub(crate) fn entry_from_metadata(
    path: &RelPath,
    meta: &opendal::Metadata,
    override_etag: Option<&str>,
) -> FileEntry {
    let kind = if meta.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let size = if kind == EntryKind::Directory {
        0
    } else {
        meta.content_length()
    };
    let mtime_ms = meta.last_modified().map_or(0, opendal_timestamp_to_ms);
    let etag = meta
        .etag()
        .map(str::to_owned)
        .or_else(|| override_etag.map(str::to_owned));

    FileEntry {
        path: path.clone(),
        kind,
        size,
        mtime_ms,
        file_id: None,
        etag,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    }
}

/// Converts an OpenDAL timestamp into Unix epoch milliseconds floored to whole-second
/// granularity (`1_000 ms`) so `ListObjectsV2` ISO-8601 `<LastModified>` timestamps (which
/// include sub-second fractional digits on Cloudflare R2 and other S3-compatible providers) match
/// `HeadObject` RFC 7231 `Last-Modified` HTTP-date precision and
/// `EndpointCapabilities::s3_object_store().mtime_granularity_ms = 1_000`
/// (`docs/specs/remote.md` §8.4.3).
fn opendal_timestamp_to_ms(ts: opendal::raw::Timestamp) -> i64 {
    const MAX_EPOCH_SECS: i64 = i64::MAX / 1_000;
    let inner = ts.into_inner();
    let secs = inner.as_second();
    // `jiff::Timestamp::as_second()` truncates toward zero with a negative
    // `subsec_nanosecond()` for pre-epoch fractional instants (e.g.
    // `1969-12-31T23:59:59.456Z` -> `secs = 0, subsec_nanosecond = -544_000_000`).
    // Floor toward -∞ to match RFC 7231 whole-second timestamps across all platforms
    // without going through Windows' 100ns `SystemTime` rounding.
    let floor_secs = if inner.subsec_nanosecond() < 0 {
        secs.saturating_sub(1)
    } else {
        secs
    };
    floor_secs.clamp(-MAX_EPOCH_SECS, MAX_EPOCH_SECS) * 1_000
}

/// Maps an `opendal::Error` plus optional captured raw HTTP metadata into the canonical
/// [`StorageError`] variant (`docs/specs/remote.md` §8.3.5).
pub(crate) fn map_s3_error(
    err: &opendal::Error,
    captured: &CapturedS3HttpResponse,
    path: Option<&RelPath>,
    is_root_op: bool,
) -> StorageError {
    let detail =
        extract_opendal_transport_error(err, None, None).unwrap_or_else(|| err.to_string());

    if detail.contains("NoSuchBucket") {
        return StorageError::RootUnavailable(format!("S3 bucket does not exist: {detail}"));
    }

    if let Some(status) = captured.last_status {
        if status == 404 && is_root_op {
            return StorageError::RootUnavailable(format!(
                "S3 root or bucket is missing or unreachable (HTTP 404): {detail}"
            ));
        }
        if status == 404 && !is_root_op {
            return StorageError::Transient(format!("S3 object not found (HTTP 404): {detail}"));
        }
        // S3 returns 409 ConditionalRequestConflict when concurrent conditional writes race.
        if status == 409
            && let Some(p) = path
        {
            return StorageError::PreconditionFailed {
                path: p.clone(),
                reason: format!("HTTP 409: {detail}"),
            };
        }
        if status >= 400 {
            let kind = RemoteFailureKind::from_http_status(status);
            return classify_remote_failure(
                kind,
                format!("HTTP {status}: {detail}"),
                path.cloned(),
                captured.last_retry_after_secs,
            );
        }
    }

    match err.kind() {
        opendal::ErrorKind::PermissionDenied => StorageError::PermissionDenied(detail),
        opendal::ErrorKind::ConditionNotMatch => match path {
            Some(p) => StorageError::PreconditionFailed {
                path: p.clone(),
                reason: detail,
            },
            None => StorageError::Permanent(detail),
        },
        opendal::ErrorKind::RateLimited => StorageError::Throttled {
            retry_after_secs: captured
                .last_retry_after_secs
                .unwrap_or(crate::common::DEFAULT_THROTTLE_RETRY_AFTER_SECS)
                .min(crate::common::MAX_RETRY_AFTER_CAP.as_secs()),
        },
        opendal::ErrorKind::Unsupported => StorageError::Unsupported {
            endpoint: "s3".to_owned(),
            op: detail,
        },
        opendal::ErrorKind::ConfigInvalid => StorageError::Permanent(detail),
        _ if err.is_temporary() && captured.last_status.is_some() => {
            StorageError::Transient(detail)
        }
        _ if is_root_op => StorageError::RootUnavailable(detail),
        _ => StorageError::Transient(detail),
    }
}

/// Verifies an entry's current metadata against `expected`, returning
/// [`StorageError::PreconditionFailed`] on any mismatch.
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
                && expected_etag.trim() != actual_etag.trim()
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

    fn test_cfg(url: Option<&str>, allow_insecure: bool) -> S3EndpointConfig {
        S3EndpointConfig {
            profile_name: "test-s3".to_owned(),
            endpoint_url: url.map(str::to_owned),
            region: "us-east-1".to_owned(),
            bucket: "my-bucket".to_owned(),
            base_prefix: None,
            root_path: None,
            access_key_id: "AKIAEXAMPLE".to_owned(),
            path_style: true,
            allow_insecure_http: allow_insecure,
            secret_store: Arc::new(MemorySecretStore::new()),
        }
    }

    #[test]
    fn tls_and_config_validation() {
        assert!(S3Endpoint::new("s3", test_cfg(None, false)).is_ok());
        assert!(S3Endpoint::new("s3", test_cfg(Some("https://s3.example.com"), false)).is_ok());
        assert!(S3Endpoint::new("s3", test_cfg(Some("http://127.0.0.1:9000"), false)).is_ok());
        assert!(S3Endpoint::new("s3", test_cfg(Some("http://minio.lan:9000"), false)).is_err());
        assert!(S3Endpoint::new("s3", test_cfg(Some("http://minio.lan:9000"), true)).is_ok());
        assert!(
            S3Endpoint::new(
                "s3",
                test_cfg(Some("https://user:pass@s3.example.com"), false)
            )
            .is_err()
        );

        let mut bad_bucket = test_cfg(None, false);
        bad_bucket.bucket = "   ".to_owned();
        assert!(S3Endpoint::new("s3", bad_bucket).is_err());

        let mut bad_prefix = test_cfg(None, false);
        bad_prefix.base_prefix = Some("a/../b".to_owned());
        assert!(S3Endpoint::new("s3", bad_prefix).is_err());
    }

    #[test]
    fn combine_s3_root_normalizes_segments() {
        let root = RelPath::new("team/docs").unwrap();
        assert_eq!(combine_s3_root(None, None), "/");
        assert_eq!(combine_s3_root(Some("backups"), None), "/backups");
        assert_eq!(
            combine_s3_root(Some("/backups/"), Some(&root)),
            "/backups/team/docs"
        );
    }

    #[test]
    fn map_s3_error_matrix() {
        let p = RelPath::new("dir/file.txt").unwrap();
        let op_err = opendal::Error::new(opendal::ErrorKind::Unexpected, "boom");

        let no_bucket = opendal::Error::new(
            opendal::ErrorKind::ConfigInvalid,
            "S3Error { code: \"NoSuchBucket\" }",
        );
        assert!(matches!(
            map_s3_error(&no_bucket, &CapturedS3HttpResponse::default(), None, true),
            StorageError::RootUnavailable(_)
        ));

        let cases = [
            (401, None, "PermissionDenied"),
            (403, None, "PermissionDenied"),
            (409, None, "PreconditionFailed"),
            (412, None, "PreconditionFailed"),
            (429, Some(12), "Throttled"),
            (503, None, "Throttled"),
            (500, None, "Transient"),
            (502, None, "Transient"),
            (504, None, "Transient"),
            (400, None, "Permanent"),
            (405, None, "Permanent"),
            (413, None, "Permanent"),
        ];

        for (status, retry_after, expected) in cases {
            let cap = CapturedS3HttpResponse {
                last_status: Some(status),
                last_retry_after_secs: retry_after,
                ..Default::default()
            };
            let mapped = map_s3_error(&op_err, &cap, Some(&p), false);
            match (expected, mapped) {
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
    fn capabilities_sets_utf8_root_prefix_len() {
        use sumsync_storage::StorageEndpoint;
        let mk = |base_prefix: Option<&str>, root_path: Option<&str>| {
            S3Endpoint::new(
                "left",
                S3EndpointConfig {
                    profile_name: "p".to_owned(),
                    endpoint_url: None,
                    region: "us-east-1".to_owned(),
                    bucket: "b".to_owned(),
                    base_prefix: base_prefix.map(str::to_owned),
                    root_path: root_path.map(|r| RelPath::new(r).unwrap()),
                    access_key_id: "AKIA".to_owned(),
                    path_style: false,
                    allow_insecure_http: false,
                    secret_store: Arc::new(sumsync_storage::MemorySecretStore::new()),
                },
            )
            .unwrap()
        };

        assert_eq!(mk(None, None).capabilities().root_prefix_len, 0);
        assert_eq!(
            mk(Some("/backups"), Some("café"))
                .capabilities()
                .root_prefix_len,
            "backups/café".len()
        );
    }

    #[test]
    fn opendal_timestamp_to_ms_floors_to_whole_seconds() {
        use opendal::raw::Timestamp;

        // Cloudflare R2 example: ISO-8601 with .456Z matches RFC 7231 HTTP-date whole second.
        let iso: Timestamp = "2026-12-25T16:51:12.456Z".parse().unwrap();
        let http_date = Timestamp::parse_rfc2822("Fri, 25 Dec 2026 16:51:12 GMT").unwrap();
        assert_eq!(
            opendal_timestamp_to_ms(iso),
            opendal_timestamp_to_ms(http_date)
        );
        assert_eq!(opendal_timestamp_to_ms(iso) % 1_000, 0);

        // Epoch, exact whole seconds, sub-second positive boundaries (.001 .. .999).
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(0).unwrap()),
            0
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(1).unwrap()),
            0
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(999).unwrap()),
            0
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(1_000).unwrap()),
            1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(1_001).unwrap()),
            1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(1_999).unwrap()),
            1_000
        );

        // Pre-epoch negative timestamps floor toward -infinity (consistent with RFC 7231 seconds).
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(-1).unwrap()),
            -1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(-544).unwrap()),
            -1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(-999).unwrap()),
            -1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(-1_000).unwrap()),
            -1_000
        );
        assert_eq!(
            opendal_timestamp_to_ms(Timestamp::from_millisecond(-1_001).unwrap()),
            -2_000
        );
        // Sub-millisecond pre-epoch instants floor toward -infinity on all platforms.
        let pre_epoch_ns: Timestamp = "1969-12-31T23:59:59.999999999Z".parse().unwrap();
        assert_eq!(opendal_timestamp_to_ms(pre_epoch_ns), -1_000);
        let pre_epoch_prev_ns: Timestamp = "1969-12-31T23:59:58.999999999Z".parse().unwrap();
        assert_eq!(opendal_timestamp_to_ms(pre_epoch_prev_ns), -2_000);
    }

    #[test]
    fn entry_from_metadata_preserves_etag_without_populating_hash() {
        let p = RelPath::new("dir/index.html").unwrap();
        let mut meta = opendal::Metadata::new(opendal::EntryMode::FILE);
        meta.set_content_length(42);
        meta.set_etag("\"abc123def456\"");
        meta.set_last_modified(
            "2026-12-25T16:51:12.456Z"
                .parse::<opendal::raw::Timestamp>()
                .unwrap(),
        );

        let entry = entry_from_metadata(&p, &meta, None);
        assert_eq!(entry.etag.as_deref(), Some("\"abc123def456\""));
        assert!(entry.hash.is_none());
        assert_eq!(
            entry.mtime_ms,
            opendal_timestamp_to_ms(
                opendal::raw::Timestamp::parse_rfc2822("Fri, 25 Dec 2026 16:51:12 GMT").unwrap()
            )
        );
    }

    proptest::proptest! {
        #[test]
        fn prop_opendal_timestamp_to_ms_aligns_is_idempotent_and_monotonic(
            // Exact valid range for jiff::Timestamp::from_millisecond (-9999..9999),
            // leaving 1s headroom at the lower bound so floored timestamps remain representable.
            a_ms in -377_705_023_200_000i64..=253_402_207_200_000i64,
            b_ms in -377_705_023_200_000i64..=253_402_207_200_000i64,
        ) {
            use opendal::raw::Timestamp;
            let ta = Timestamp::from_millisecond(a_ms).unwrap();
            let tb = Timestamp::from_millisecond(b_ms).unwrap();
            let fa = opendal_timestamp_to_ms(ta);
            let fb = opendal_timestamp_to_ms(tb);

            // Always aligned to 1_000 ms and matches Euclidean floor.
            proptest::prop_assert_eq!(fa % 1_000, 0);
            proptest::prop_assert_eq!(fa, a_ms.div_euclid(1_000) * 1_000);
            // Idempotent.
            let ta_floored = Timestamp::from_millisecond(fa).unwrap();
            proptest::prop_assert_eq!(opendal_timestamp_to_ms(ta_floored), fa);
            // Monotonic.
            if a_ms <= b_ms {
                proptest::prop_assert!(fa <= fb);
            } else {
                proptest::prop_assert!(fa >= fb);
            }
        }
    }
}
