//! Microsoft Graph v1.0 HTTP client foundation (`docs/specs/onedrive.md` §5.2).
//!
//! Features:
//! - Pure-Rust TLS via `reqwest` (`rustls-tls`, zero OpenSSL dependency)
//! - Default base URL `https://graph.microsoft.com/v1.0` and `User-Agent: ISV|SUMsoft|SumSync/<version>`
//! - Bearer token injection via [`AccessTokenProvider`] using [`secrecy::SecretString`]
//! - Strict `429`/`503` `Retry-After` honoring + positive CSPRNG jitter + bounded retries
//! - Per-endpoint concurrency limiting via [`tokio::sync::Semaphore`] (default max 4 in-flight)

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, IF_MATCH, RETRY_AFTER};
use reqwest::{Method, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use sumsync_model::RelPath;
use sumsync_storage::{BoxAsyncRead, StorageError};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{
    format_transport_error, map_graph_error, redact_secret_url_for_log, redact_url_for_log,
};
use crate::retry::{
    Sleeper, TokioSleeper, compute_backoff_delay, compute_jitter, duration_to_retry_after_secs,
    parse_retry_after,
};

/// Default Microsoft Graph v1.0 base URL.
pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Default maximum number of simultaneous in-flight Graph requests per endpoint.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 4;

/// Default maximum retry attempts for `429`/`503`/transient errors.
pub const DEFAULT_MAX_RETRIES: u32 = 5;

/// Default base backoff when a retryable response omits `Retry-After`.
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_secs(1);

/// Default maximum exponential backoff cap when `Retry-After` is absent.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Default upper bound for positive retry jitter.
pub const DEFAULT_MAX_JITTER: Duration = Duration::from_millis(500);

/// Default HTTP connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-request HTTP timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded timeout for best-effort uncancellable cleanup requests (e.g., `DELETE <uploadUrl>`).
const CLEANUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns the Microsoft-compliant ISV `User-Agent` header value (`ISV|SUMsoft|SumSync/<version>`).
pub fn default_user_agent() -> String {
    format!("ISV|SUMsoft|SumSync/{}", env!("CARGO_PKG_VERSION"))
}

/// Async bearer-token supplier for [`GraphClient`].
///
/// Tokens are always returned as [`SecretString`] and must never be logged or exposed in `Debug`.
#[async_trait]
pub trait AccessTokenProvider: Send + Sync {
    /// Returns a current OAuth 2.0 bearer access token wrapped in [`SecretString`].
    async fn access_token(&self) -> Result<SecretString, StorageError>;

    /// Notifies the provider that Graph rejected the current token with `HTTP 401 Unauthorized`.
    ///
    /// Providers that support refresh tokens (e.g., OAuth PKCE / Device Code) may invalidate
    /// their cached access token and return `Ok(true)` to trigger a single retry with a fresh token.
    async fn on_unauthorized(&self) -> Result<bool, StorageError> {
        Ok(false)
    }
}

/// Simple [`AccessTokenProvider`] holding a fixed bearer token wrapped in [`SecretString`].
///
/// Its [`fmt::Debug`] implementation always redacts the token value.
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: SecretString,
}

impl StaticTokenProvider {
    /// Wraps a bearer token string as a [`SecretString`].
    pub fn new(token: impl Into<SecretString>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("token", &"<redacted>")
            .finish()
    }
}

#[async_trait]
impl AccessTokenProvider for StaticTokenProvider {
    async fn access_token(&self) -> Result<SecretString, StorageError> {
        Ok(self.token.clone())
    }
}

/// Configuration for [`GraphClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphClientConfig {
    /// Base URL for relative Graph API paths (default: `https://graph.microsoft.com/v1.0`).
    pub base_url: String,
    /// `User-Agent` header sent on all requests (default: `ISV|SUMsoft|SumSync/<version>`).
    pub user_agent: String,
    /// Maximum concurrent in-flight Graph HTTP requests per endpoint (default: `4`).
    pub max_concurrent_requests: usize,
    /// Maximum retry attempts after the initial request for `429`/`503`/transient failures (default: `5`).
    pub max_retries: u32,
    /// Base exponential backoff duration when `Retry-After` is absent.
    pub base_backoff: Duration,
    /// Upper bound for exponential backoff when `Retry-After` is absent.
    pub max_backoff: Duration,
    /// Maximum positive random jitter added to every retry wait.
    pub max_jitter: Duration,
    /// TCP/TLS connect timeout.
    pub connect_timeout: Duration,
    /// Total timeout per individual HTTP request attempt.
    pub request_timeout: Duration,
}

impl Default for GraphClientConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_GRAPH_BASE_URL.to_owned(),
            user_agent: default_user_agent(),
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_retries: DEFAULT_MAX_RETRIES,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_jitter: DEFAULT_MAX_JITTER,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

impl GraphClientConfig {
    /// Creates a config targeting a custom base URL (useful for mocked Graph tests).
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            ..Self::default()
        }
    }

    /// Overrides the per-request HTTP timeout (applied as whole-request `.timeout()` on JSON
    /// metadata calls and per-read idle `.read_timeout()` on streaming transfers).
    #[must_use]
    pub const fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides the maximum retry attempts after the initial request for `429`/`503`/transient
    /// failures (`0` executes a single attempt with zero retries; default: `5`) without modifying
    /// timeouts, backoff delays, concurrency, or other fields.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }
}

#[derive(Clone)]
enum RequestTarget {
    /// Standard Graph API relative path or same-origin absolute URL (e.g., `@odata.nextLink`).
    Standard(String),
    /// Pre-authenticated capability URL (e.g., OneDrive upload session URL) wrapped in [`SecretString`].
    SecretUrl(SecretString),
}

/// Retryable HTTP request descriptor sent through [`GraphClient`].
#[derive(Clone)]
pub struct GraphRequest {
    pub method: Method,
    target: RequestTarget,
    include_auth: bool,
    /// Optional `If-Match` precondition header value.
    pub if_match: Option<String>,
    /// Additional non-auth request headers.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Optional buffered request body.
    pub body: Option<Bytes>,
    /// Optional [`RelPath`] context used for structured [`StorageError`] mapping (`412`/`423`).
    pub context_path: Option<RelPath>,
}

impl fmt::Debug for GraphRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_target = match &self.target {
            RequestTarget::Standard(raw) if self.include_auth => redact_url_for_log(raw),
            RequestTarget::Standard(raw) => redact_secret_url_for_log(raw),
            RequestTarget::SecretUrl(secret) => redact_secret_url_for_log(secret.expose_secret()),
        };
        f.debug_struct("GraphRequest")
            .field("method", &self.method)
            .field("target", &redacted_target)
            .field("include_auth", &self.include_auth)
            .field("if_match", &self.if_match)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.as_ref().map(Bytes::len))
            .field("context_path", &self.context_path)
            .finish()
    }
}

impl GraphRequest {
    /// Creates a new authenticated request targeting a relative Graph path or same-origin URL.
    pub fn new(method: Method, target: impl Into<String>) -> Self {
        Self {
            method,
            target: RequestTarget::Standard(target.into()),
            include_auth: true,
            if_match: None,
            headers: Vec::new(),
            body: None,
            context_path: None,
        }
    }

    /// Creates a pre-authenticated request (no `Authorization: Bearer` header) using a
    /// [`SecretString`] capability URL (e.g. OneDrive upload session URLs whose secret lives
    /// in the URL path or query string).
    ///
    /// Both the path and query string are redacted in `Debug`, logs, and transport errors.
    pub fn preauthenticated(method: Method, url: SecretString) -> Self {
        Self {
            method,
            target: RequestTarget::SecretUrl(url),
            include_auth: false,
            if_match: None,
            headers: Vec::new(),
            body: None,
            context_path: None,
        }
    }

    /// Creates a pre-authenticated `GET` request (e.g. querying an upload session's `nextExpectedRanges`).
    pub fn get_preauthenticated(url: SecretString) -> Self {
        Self::preauthenticated(Method::GET, url)
    }

    /// Creates a pre-authenticated `PUT` request (e.g. chunk upload to an upload session URL).
    pub fn put_preauthenticated(url: SecretString) -> Self {
        Self::preauthenticated(Method::PUT, url)
    }

    /// Creates a pre-authenticated `DELETE` request (e.g. cancelling an upload session URL).
    pub fn delete_preauthenticated(url: SecretString) -> Self {
        Self::preauthenticated(Method::DELETE, url)
    }

    /// Creates a `GET` request targeting a relative path or same-origin absolute URL.
    pub fn get(target: impl Into<String>) -> Self {
        Self::new(Method::GET, target)
    }

    /// Creates a `POST` request targeting a relative path or same-origin absolute URL.
    pub fn post(target: impl Into<String>) -> Self {
        Self::new(Method::POST, target)
    }

    /// Creates a `PATCH` request targeting a relative path or same-origin absolute URL.
    pub fn patch(target: impl Into<String>) -> Self {
        Self::new(Method::PATCH, target)
    }

    /// Creates a `PUT` request targeting a relative path or same-origin absolute URL.
    pub fn put(target: impl Into<String>) -> Self {
        Self::new(Method::PUT, target)
    }

    /// Creates a `DELETE` request targeting a relative path or same-origin absolute URL.
    pub fn delete(target: impl Into<String>) -> Self {
        Self::new(Method::DELETE, target)
    }

    /// Returns whether this request will attach `Authorization: Bearer <token>`.
    pub const fn includes_auth(&self) -> bool {
        self.include_auth
    }

    /// Attaches an `If-Match` precondition header.
    #[must_use]
    pub fn with_if_match(mut self, etag: impl Into<String>) -> Self {
        self.if_match = Some(etag.into());
        self
    }

    /// Attaches a [`RelPath`] context for error mapping.
    #[must_use]
    pub fn with_context_path(mut self, path: RelPath) -> Self {
        self.context_path = Some(path);
        self
    }

    /// Disables automatic `Authorization: Bearer` injection and marks the target URL as a secret
    /// capability URL whose path and query string are redacted in `Debug`, logs, and errors.
    #[must_use]
    pub fn without_auth(mut self) -> Self {
        self.include_auth = false;
        self.target = match self.target {
            RequestTarget::Standard(raw) => RequestTarget::SecretUrl(SecretString::from(raw)),
            secret @ RequestTarget::SecretUrl(_) => secret,
        };
        self
    }

    /// Attaches a raw byte body and `Content-Type` header.
    #[must_use]
    pub fn with_body(mut self, content_type: &'static str, body: impl Into<Bytes>) -> Self {
        self.headers.push((
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static(content_type),
        ));
        self.body = Some(body.into());
        self
    }

    /// Serializes `value` as JSON and sets `Content-Type: application/json`.
    pub fn with_json<T: serde::Serialize>(mut self, value: &T) -> Result<Self, StorageError> {
        let bytes = serde_json::to_vec(value).map_err(|err| {
            StorageError::Permanent(format!("failed to serialize Graph JSON body: {err}"))
        })?;
        self.headers.push((
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ));
        self.body = Some(Bytes::from(bytes));
        Ok(self)
    }

    /// Appends a custom header to the request.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// Buffered HTTP response returned by [`GraphClient`].
#[derive(Clone)]
pub struct GraphResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl fmt::Debug for GraphResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl GraphResponse {
    /// Returns the response body decoded as lossy UTF-8 text.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Deserializes the response body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, StorageError> {
        serde_json::from_slice(&self.body).map_err(|err| {
            StorageError::Permanent(format!(
                "failed to deserialize Graph JSON response (HTTP {}): {err}",
                self.status.as_u16()
            ))
        })
    }

    /// Converts non-success responses into a mapped [`StorageError`].
    pub fn into_result(self, context_path: Option<&RelPath>) -> Result<Self, StorageError> {
        if self.status.is_success() {
            Ok(self)
        } else {
            let retry_after = extract_retry_after(&self.headers, SystemTime::now())
                .map(duration_to_retry_after_secs);
            Err(map_graph_error(
                self.status,
                &self.body_text(),
                retry_after,
                context_path,
            ))
        }
    }
}

/// Streaming HTTP response returned by [`GraphClient::send_stream`].
///
/// Streams response chunks through a bounded in-memory channel so large downloads never buffer
/// whole files in RAM (`docs/SPEC.md` §13). Dropping `reader` aborts the download pump and
/// immediately releases the concurrency semaphore permit.
pub struct GraphStreamResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub reader: BoxAsyncRead,
}

impl fmt::Debug for GraphStreamResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphStreamResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// Bounded chunk buffer capacity for [`GraphBodyReader`] (at most 4 in-flight HTTP chunks).
const STREAM_CHANNEL_CAPACITY: usize = 4;

struct GraphBodyReader {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
    current: Bytes,
    pump_task: JoinHandle<()>,
}

impl Drop for GraphBodyReader {
    fn drop(&mut self) {
        self.pump_task.abort();
    }
}

impl AsyncRead for GraphBodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.current.is_empty() {
                let to_copy = self.current.len().min(buf.remaining());
                buf.put_slice(&self.current[..to_copy]);
                self.current.advance(to_copy);
                return Poll::Ready(Ok(()));
            }

            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlOrigin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

impl UrlOrigin {
    fn from_url(url: &Url) -> Result<Self, StorageError> {
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(StorageError::Permanent(format!(
                "unsupported URL scheme '{scheme}' (expected http or https)"
            )));
        }
        let Some(host) = url.host_str() else {
            return Err(StorageError::Permanent(
                "URL is missing a valid host".to_owned(),
            ));
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(StorageError::Permanent(
                "URL must not contain embedded userinfo credentials".to_owned(),
            ));
        }
        Ok(Self {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port: url.port_or_known_default(),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ThrottleSnapshot {
    deadline: Option<Instant>,
    active_sleepers: usize,
}

/// Shared `429`/`503` backoff gate across all concurrent requests sharing a [`GraphClient`].
///
/// When any worker receives `429 Too Many Requests` or `503 Service Unavailable`, it publishes
/// a pause window via [`Self::record_and_sleep`] (or [`Self::record_exhausted_throttle`] when
/// retries are exhausted). Sibling workers entering a request await [`Self::wait_if_throttled`]
/// strictly BEFORE acquiring a concurrency semaphore permit so throttling never amplifies
/// concurrent Graph pressure and semaphore slots are never held while sleeping.
#[derive(Debug)]
struct ThrottleCoordinator {
    state: Mutex<ThrottleSnapshot>,
    tx: watch::Sender<ThrottleSnapshot>,
}

struct ActiveThrottleGuard<'a> {
    coordinator: &'a ThrottleCoordinator,
    completed: bool,
}

impl Drop for ActiveThrottleGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .coordinator
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.active_sleepers = guard.active_sleepers.saturating_sub(1);
        if self.completed && guard.active_sleepers == 0 {
            guard.deadline = None;
        }
        let _ = self.coordinator.tx.send_replace(*guard);
    }
}

impl ThrottleCoordinator {
    fn new() -> Self {
        let (tx, _rx) = watch::channel(ThrottleSnapshot::default());
        Self {
            state: Mutex::new(ThrottleSnapshot::default()),
            tx,
        }
    }

    /// Pauses the caller if another concurrent request on this [`GraphClient`] has an active
    /// `429`/`503` backoff window. Fast-paths lock-free when unthrottled.
    async fn wait_if_throttled(
        &self,
        sleeper: &Arc<dyn Sleeper>,
        cancel: &CancellationToken,
    ) -> Result<(), StorageError> {
        let in_cleanup = sumsync_storage::is_in_cleanup_scope();
        let on_cancel = || {
            if in_cleanup {
                Ok(())
            } else {
                Err(StorageError::Transient(
                    "OneDrive request cancelled during throttle wait".to_owned(),
                ))
            }
        };
        if cancel.is_cancelled() {
            return on_cancel();
        }
        let initial = *self.tx.borrow();
        if initial.active_sleepers == 0 && initial.deadline.is_none() {
            return Ok(());
        }

        let mut rx = self.tx.subscribe();
        loop {
            if cancel.is_cancelled() {
                return on_cancel();
            }
            let snap = *rx.borrow_and_update();
            if snap.active_sleepers > 0 {
                let changed = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return on_cancel(),
                    res = rx.changed() => res,
                };
                if changed.is_err() {
                    break;
                }
                continue;
            }
            if let Some(dl) = snap.deadline {
                let now = Instant::now();
                if dl > now {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return on_cancel(),
                        () = sleeper.sleep(dl - now) => {}
                    }
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.active_sleepers == 0 && guard.deadline.is_some_and(|cur| cur <= dl) {
                        guard.deadline = None;
                        let _ = self.tx.send_replace(*guard);
                    }
                    continue;
                }
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.active_sleepers == 0 && guard.deadline.is_some_and(|cur| cur <= now) {
                    guard.deadline = None;
                    let _ = self.tx.send_replace(*guard);
                }
            }
            break;
        }
        Ok(())
    }

    /// Publishes an active throttle window across sibling workers and sleeps for `delay` via
    /// `sleeper`. Cancellation-safe via [`ActiveThrottleGuard`].
    async fn record_and_sleep(
        &self,
        sleeper: &Arc<dyn Sleeper>,
        delay: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), StorageError> {
        let cancellable = !sumsync_storage::is_in_cleanup_scope();
        if cancellable && cancel.is_cancelled() {
            return Err(StorageError::Transient(
                "OneDrive request cancelled during throttle backoff".to_owned(),
            ));
        }
        if delay.is_zero() {
            return Ok(());
        }
        let target = Instant::now() + delay;
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.deadline = Some(guard.deadline.map_or(target, |cur| cur.max(target)));
            guard.active_sleepers = guard.active_sleepers.saturating_add(1);
            let _ = self.tx.send_replace(*guard);
        }
        let mut active_guard = ActiveThrottleGuard {
            coordinator: self,
            completed: false,
        };
        tokio::select! {
            biased;
            () = wait_cancel_if(cancellable, cancel) => {
                return Err(StorageError::Transient(
                    "OneDrive request cancelled during throttle backoff".to_owned(),
                ));
            }
            () = sleeper.sleep(delay) => {}
        }
        active_guard.completed = true;
        Ok(())
    }

    /// Records a throttle deadline when a request hit `429`/`503` on its final attempt and is
    /// returning [`StorageError::Throttled`] without sleeping itself, so sibling workers still
    /// honor the server's `Retry-After` window.
    fn record_exhausted_throttle(&self, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        let target = Instant::now() + delay;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.deadline = Some(guard.deadline.map_or(target, |cur| cur.max(target)));
        let _ = self.tx.send_replace(*guard);
    }
}

/// Microsoft Graph HTTP client enforcing rustls TLS, ISV `User-Agent`, bearer token injection,
/// same-origin auth protection, concurrency limits, strict `429`/`503` `Retry-After` + jitter
/// retries, shared cross-worker throttling coordination, and Graph error mapping.
#[derive(Clone)]
pub struct GraphClient {
    config: GraphClientConfig,
    base_origin: UrlOrigin,
    http: reqwest::Client,
    http_stream: reqwest::Client,
    token_provider: Arc<dyn AccessTokenProvider>,
    concurrency: Arc<Semaphore>,
    throttle: Arc<ThrottleCoordinator>,
    sleeper: Arc<dyn Sleeper>,
    cancel: CancellationToken,
}

impl fmt::Debug for GraphClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphClient")
            .field("base_url", &redact_url_for_log(&self.config.base_url))
            .field("user_agent", &self.config.user_agent)
            .field(
                "max_concurrent_requests",
                &self.config.max_concurrent_requests,
            )
            .field("max_retries", &self.config.max_retries)
            .field("token_provider", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl GraphClient {
    /// Builds a new [`GraphClient`] using the default production [`TokioSleeper`].
    pub fn new(
        config: GraphClientConfig,
        token_provider: Arc<dyn AccessTokenProvider>,
    ) -> Result<Self, StorageError> {
        Self::with_sleeper(config, token_provider, Arc::new(TokioSleeper))
    }

    /// Builds a new [`GraphClient`] with a custom [`Sleeper`] (e.g. for deterministic tests).
    pub fn with_sleeper(
        mut config: GraphClientConfig,
        token_provider: Arc<dyn AccessTokenProvider>,
        sleeper: Arc<dyn Sleeper>,
    ) -> Result<Self, StorageError> {
        if config.max_concurrent_requests == 0 {
            return Err(StorageError::Permanent(
                "GraphClientConfig::max_concurrent_requests must be >= 1".to_owned(),
            ));
        }
        if config.base_url.trim().is_empty() {
            return Err(StorageError::Permanent(
                "GraphClientConfig::base_url must not be empty".to_owned(),
            ));
        }
        if config.user_agent.trim().is_empty() {
            return Err(StorageError::Permanent(
                "GraphClientConfig::user_agent must not be empty".to_owned(),
            ));
        }
        if config.request_timeout.is_zero() {
            return Err(StorageError::Permanent(
                "GraphClientConfig::request_timeout must be > 0".to_owned(),
            ));
        }

        // Normalize surrounding whitespace and trailing slashes on base_url so joining relative paths is unambiguous.
        let normalized_base = config.base_url.trim().trim_end_matches('/').to_owned();
        config.base_url = normalized_base;

        let parsed_base = Url::parse(&config.base_url).map_err(|_| {
            StorageError::Permanent(format!(
                "GraphClientConfig::base_url is not a valid URL: {}",
                redact_url_for_log(&config.base_url)
            ))
        })?;
        if parsed_base.query().is_some() || parsed_base.fragment().is_some() {
            return Err(StorageError::Permanent(
                "GraphClientConfig::base_url must not contain query parameters or fragments"
                    .to_owned(),
            ));
        }
        let base_origin = UrlOrigin::from_url(&parsed_base)?;
        if base_origin.scheme == "http" && !is_loopback_host(&base_origin.host) {
            return Err(StorageError::Permanent(
                "GraphClientConfig::base_url must use https:// for non-loopback hosts".to_owned(),
            ));
        }

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .user_agent(&config.user_agent)
            .referer(false)
            .redirect(build_redirect_policy())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| {
                StorageError::Permanent(format!(
                    "failed to build rustls Graph HTTP client: {}",
                    format_transport_error(err, None, false, |_| true)
                ))
            })?;

        let http_stream = reqwest::Client::builder()
            .use_rustls_tls()
            .user_agent(&config.user_agent)
            .referer(false)
            .redirect(build_redirect_policy())
            .connect_timeout(config.connect_timeout)
            .read_timeout(config.request_timeout)
            .build()
            .map_err(|err| {
                StorageError::Permanent(format!(
                    "failed to build rustls streaming Graph HTTP client: {}",
                    format_transport_error(err, None, false, |_| true)
                ))
            })?;

        let concurrency = Arc::new(Semaphore::new(config.max_concurrent_requests));
        let throttle = Arc::new(ThrottleCoordinator::new());

        Ok(Self {
            config,
            base_origin,
            http,
            http_stream,
            token_provider,
            concurrency,
            throttle,
            sleeper,
            cancel: CancellationToken::new(),
        })
    }

    /// Attaches a cooperative [`CancellationToken`] that interrupts retry/throttle backoffs,
    /// concurrency waits, in-flight HTTP calls, and download stream reads promptly.
    #[must_use]
    pub fn with_cancel_token(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Returns `true` if the attached cooperative cancellation token has been cancelled and the
    /// caller is not inside an uncancellable cleanup/rollback scope (**I3**).
    pub fn is_cancelled(&self) -> bool {
        !sumsync_storage::is_in_cleanup_scope() && self.cancel.is_cancelled()
    }

    async fn wait_cancelled(&self) {
        wait_cancel_if(!sumsync_storage::is_in_cleanup_scope(), &self.cancel).await;
    }

    /// Returns the client's immutable configuration.
    pub fn config(&self) -> &GraphClientConfig {
        &self.config
    }

    /// Sleeps for `delay` via the configured [`Sleeper`], returning early if cancelled.
    pub(crate) async fn sleep_or_cancel(&self, delay: Duration) -> Result<(), StorageError> {
        if self.is_cancelled() {
            return Err(StorageError::Transient(
                "OneDrive request cancelled during retry backoff".to_owned(),
            ));
        }
        tokio::select! {
            biased;
            () = self.wait_cancelled() => Err(StorageError::Transient(
                "OneDrive request cancelled during retry backoff".to_owned(),
            )),
            () = self.sleeper.sleep(delay) => Ok(()),
        }
    }

    /// Sends a single short-timeout, uncancellable cleanup request (e.g., best-effort
    /// `DELETE <uploadUrl>` after cancellation, Invariant **I3**). Never retries and ignores
    /// `self.cancel`, while preserving all origin, auth, redirect, and secret-URL redaction rules.
    pub(crate) async fn send_raw_cleanup(
        &self,
        req: GraphRequest,
    ) -> Result<GraphResponse, StorageError> {
        let redact_path = !req.include_auth || matches!(req.target, RequestTarget::SecretUrl(_));
        let raw_target = match &req.target {
            RequestTarget::Standard(s) => s.as_str(),
            RequestTarget::SecretUrl(secret) => secret.expose_secret(),
        };
        let resolved = resolve_url(&self.config.base_url, raw_target);
        let parsed_url = Url::parse(&resolved).map_err(|_| {
            StorageError::Permanent(format!(
                "invalid Graph cleanup request URL: {}",
                redact_secret_url_for_log(&resolved)
            ))
        })?;
        let target_origin = UrlOrigin::from_url(&parsed_url)?;
        if req.include_auth && target_origin != self.base_origin {
            return Err(StorageError::Permanent(format!(
                "refusing to send bearer token to cross-origin or scheme-mismatched URL: {}",
                redact_secret_url_for_log(&resolved)
            )));
        }

        let builder = self
            .build_request(&self.http, &req, parsed_url)
            .await?
            .timeout(CLEANUP_REQUEST_TIMEOUT);

        let permit = self.concurrency.acquire().await.map_err(|_| {
            StorageError::Permanent("Graph concurrency semaphore closed".to_owned())
        })?;
        let send_outcome = match builder.send().await {
            Ok(resp) => {
                let final_url = resp.url().clone();
                let status = resp.status();
                let headers = resp.headers().clone();
                match resp.bytes().await {
                    Ok(body) => Ok(GraphResponse {
                        status,
                        headers,
                        body,
                    }),
                    Err(err) => Err((err, Some(final_url))),
                }
            }
            Err(err) => Err((err, None)),
        };
        drop(permit);

        match send_outcome {
            Ok(resp) => Ok(resp),
            Err((err, fallback_url)) => {
                let is_off_origin = |url: &Url| {
                    UrlOrigin::from_url(url).map_or(true, |origin| origin != self.base_origin)
                };
                if err.is_redirect() {
                    return Err(StorageError::Permanent(format_transport_error(
                        err,
                        fallback_url.as_ref(),
                        redact_path,
                        is_off_origin,
                    )));
                }
                Err(StorageError::Transient(format_transport_error(
                    err,
                    fallback_url.as_ref(),
                    redact_path,
                    is_off_origin,
                )))
            }
        }
    }

    /// Publishes a shared `429`/`503` throttle pause across all concurrent workers sharing this
    /// [`GraphClient`] and sleeps for `delay` via the client's [`Sleeper`], returning early if
    /// cancelled.
    pub(crate) async fn sleep_for_throttle(&self, delay: Duration) -> Result<(), StorageError> {
        self.throttle
            .record_and_sleep(&self.sleeper, delay, &self.cancel)
            .await
    }

    /// Records a shared `429`/`503` throttle deadline when a worker exhausts retries and returns
    /// [`StorageError::Throttled`] so sibling workers still pause cleanly.
    pub(crate) fn record_exhausted_throttle(&self, delay: Duration) {
        self.throttle.record_exhausted_throttle(delay);
    }

    /// Executes a single HTTP attempt without automatic `429`/`503`/`5xx`/transport retries.
    ///
    /// Preserves all security and concurrency invariants: `rustls` TLS, ISV `User-Agent`,
    /// same-origin bearer auth check, redirect safety, semaphore permit scoping, and secret-URL
    /// redaction. Used by resumable chunked uploads (`upload.rs`) so chunk `PUT`s can observe
    /// `429`/`503`/transient errors directly, honor `Retry-After` + jitter, and adapt chunk size
    /// downward before retrying.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn send_once(
        &self,
        req: &GraphRequest,
        cancellable: bool,
    ) -> Result<GraphResponse, SingleAttemptError> {
        let effective_cancel = cancellable && !sumsync_storage::is_in_cleanup_scope();
        let redact_path = !req.include_auth || matches!(req.target, RequestTarget::SecretUrl(_));
        let raw_target = match &req.target {
            RequestTarget::Standard(s) => s.as_str(),
            RequestTarget::SecretUrl(secret) => secret.expose_secret(),
        };
        let resolved = resolve_url(&self.config.base_url, raw_target);

        let parsed_url = Url::parse(&resolved).map_err(|_| {
            SingleAttemptError::Fatal(StorageError::Permanent(format!(
                "invalid Graph request URL: {}",
                redact_secret_url_for_log(&resolved)
            )))
        })?;
        let target_origin = UrlOrigin::from_url(&parsed_url).map_err(SingleAttemptError::Fatal)?;

        if req.include_auth && target_origin != self.base_origin {
            return Err(SingleAttemptError::Fatal(StorageError::Permanent(format!(
                "refusing to send bearer token to cross-origin or scheme-mismatched URL: {}",
                redact_secret_url_for_log(&resolved)
            ))));
        }

        // Fail closed before fetching or attaching a bearer token if already cancelled.
        if effective_cancel && self.cancel.is_cancelled() {
            return Err(SingleAttemptError::Fatal(StorageError::Transient(
                "OneDrive request cancelled".to_owned(),
            )));
        }

        let builder = self
            .build_request(&self.http, req, parsed_url)
            .await
            .map_err(SingleAttemptError::Fatal)?;

        // Always honor any active shared 429/503 backoff window strictly BEFORE acquiring a
        // permit (even on final-chunk commits during normal uncancelled runs — §5.2).
        // `wait_if_throttled` skips stale windows only inside a post-cancel cleanup scope.
        self.throttle
            .wait_if_throttled(&self.sleeper, &self.cancel)
            .await
            .map_err(SingleAttemptError::Fatal)?;

        let permit = tokio::select! {
            biased;
            () = wait_cancel_if(effective_cancel, &self.cancel) => {
                return Err(SingleAttemptError::Fatal(StorageError::Transient(
                    "OneDrive request cancelled while waiting for concurrency slot".to_owned(),
                )));
            }
            res = self.concurrency.acquire() => res.map_err(|_| {
                SingleAttemptError::Fatal(StorageError::Permanent(
                    "Graph concurrency semaphore closed".to_owned(),
                ))
            })?,
        };

        let send_outcome = tokio::select! {
            biased;
            () = wait_cancel_if(effective_cancel, &self.cancel) => {
                drop(permit);
                return Err(SingleAttemptError::Fatal(StorageError::Transient(
                    "OneDrive request cancelled in flight".to_owned(),
                )));
            }
            res = async {
                match builder.send().await {
                    Ok(resp) => {
                        let final_url = resp.url().clone();
                        let status = resp.status();
                        let headers = resp.headers().clone();
                        match resp.bytes().await {
                            Ok(body) => Ok(GraphResponse {
                                status,
                                headers,
                                body,
                            }),
                            Err(err) => Err((err, Some(final_url))),
                        }
                    }
                    Err(err) => Err((err, None)),
                }
            } => res,
        };
        drop(permit);

        match send_outcome {
            Ok(resp) => Ok(resp),
            Err((err, fallback_url)) => {
                let is_off_origin = |url: &Url| {
                    UrlOrigin::from_url(url).map_or(true, |origin| origin != self.base_origin)
                };
                if err.is_redirect() {
                    return Err(SingleAttemptError::Fatal(StorageError::Permanent(
                        format_transport_error(
                            err,
                            fallback_url.as_ref(),
                            redact_path,
                            is_off_origin,
                        ),
                    )));
                }
                let retryable = is_retryable_transport_error(&err);
                let msg =
                    format_transport_error(err, fallback_url.as_ref(), redact_path, is_off_origin);
                if retryable {
                    Err(SingleAttemptError::RetryableTransport(msg))
                } else {
                    Err(SingleAttemptError::Fatal(StorageError::Transient(msg)))
                }
            }
        }
    }

    async fn build_request(
        &self,
        http: &reqwest::Client,
        req: &GraphRequest,
        parsed_url: Url,
    ) -> Result<reqwest::RequestBuilder, StorageError> {
        let mut builder = http.request(req.method.clone(), parsed_url);

        if req.include_auth {
            let token = self.token_provider.access_token().await?;
            let mut auth_value =
                HeaderValue::from_str(&format!("Bearer {}", token.expose_secret())).map_err(
                    |_| {
                        StorageError::PermissionDenied(
                            "access token contains invalid HTTP header bytes".to_owned(),
                        )
                    },
                )?;
            auth_value.set_sensitive(true);
            builder = builder.header(AUTHORIZATION, auth_value);
        }

        if let Some(etag) = &req.if_match {
            let val = HeaderValue::from_str(etag).map_err(|_| {
                StorageError::Permanent("If-Match eTag contains invalid header bytes".to_owned())
            })?;
            builder = builder.header(IF_MATCH, val);
        }

        for (name, value) in &req.headers {
            builder = builder.header(name, value);
        }

        if let Some(body) = &req.body {
            builder = builder.body(body.clone());
        }

        Ok(builder)
    }

    /// Sends a [`GraphRequest`] and maps any non-`2xx` response into [`StorageError`].
    pub async fn send(&self, req: GraphRequest) -> Result<GraphResponse, StorageError> {
        let context_path = req.context_path.clone();
        let resp = self.send_raw(req).await?;
        resp.into_result(context_path.as_ref())
    }

    /// Sends a `GET` request to `target` and deserializes the JSON body into `T`.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        target: impl Into<String>,
        context_path: Option<RelPath>,
    ) -> Result<T, StorageError> {
        let mut req = GraphRequest::get(target);
        if let Some(path) = context_path {
            req = req.with_context_path(path);
        }
        self.send_json(req).await
    }

    /// Sends a [`GraphRequest`] and deserializes a `2xx` JSON response body into `T`.
    pub async fn send_json<T: DeserializeOwned>(
        &self,
        req: GraphRequest,
    ) -> Result<T, StorageError> {
        let resp = self.send(req).await?;
        resp.json()
    }

    /// Sends a [`GraphRequest`] with concurrency limiting, bearer auth injection, single `401`
    /// refresh retry, and bounded `429`/`503`/transient retries, returning the raw [`GraphResponse`]
    /// for non-retryable statuses so callers can inspect `404` or `304` directly.
    #[allow(clippy::too_many_lines)]
    pub async fn send_raw(&self, req: GraphRequest) -> Result<GraphResponse, StorageError> {
        let redact_path = !req.include_auth || matches!(req.target, RequestTarget::SecretUrl(_));
        let raw_target = match &req.target {
            RequestTarget::Standard(s) => s.as_str(),
            RequestTarget::SecretUrl(secret) => secret.expose_secret(),
        };
        let resolved = resolve_url(&self.config.base_url, raw_target);
        let safe_url = if redact_path {
            redact_secret_url_for_log(&resolved)
        } else {
            redact_url_for_log(&resolved)
        };

        let parsed_url = Url::parse(&resolved).map_err(|_| {
            StorageError::Permanent(format!(
                "invalid Graph request URL: {}",
                redact_secret_url_for_log(&resolved)
            ))
        })?;
        let target_origin = UrlOrigin::from_url(&parsed_url)?;

        // Fail closed before fetching or attaching a bearer token if an authenticated request
        // targets a different scheme, host, or port than `config.base_url`.
        // Always redact the full path here in case a pre-authenticated capability URL was
        // mistakenly passed without `.without_auth()`.
        if req.include_auth && target_origin != self.base_origin {
            return Err(StorageError::Permanent(format!(
                "refusing to send bearer token to cross-origin or scheme-mismatched URL: {}",
                redact_secret_url_for_log(&resolved)
            )));
        }

        let mut attempt: u32 = 0;
        let mut auth_retried = false;

        loop {
            if self.is_cancelled() {
                return Err(StorageError::Transient(
                    "OneDrive request cancelled".to_owned(),
                ));
            }
            let mut builder = self.http.request(req.method.clone(), parsed_url.clone());

            if req.include_auth {
                let token = self.token_provider.access_token().await?;
                let mut auth_value =
                    HeaderValue::from_str(&format!("Bearer {}", token.expose_secret())).map_err(
                        |_| {
                            StorageError::PermissionDenied(
                                "access token contains invalid HTTP header bytes".to_owned(),
                            )
                        },
                    )?;
                auth_value.set_sensitive(true);
                builder = builder.header(AUTHORIZATION, auth_value);
            }

            if let Some(etag) = &req.if_match {
                let val = HeaderValue::from_str(etag).map_err(|_| {
                    StorageError::Permanent(
                        "If-Match eTag contains invalid header bytes".to_owned(),
                    )
                })?;
                builder = builder.header(IF_MATCH, val);
            }

            for (name, value) in &req.headers {
                builder = builder.header(name, value);
            }

            if let Some(body) = &req.body {
                builder = builder.body(body.clone());
            }

            // Honor any active shared 429/503 backoff window strictly BEFORE acquiring a permit.
            self.throttle
                .wait_if_throttled(&self.sleeper, &self.cancel)
                .await?;

            // Acquire concurrency slot strictly around the network round-trip; drop before any retry sleep.
            let permit = tokio::select! {
                biased;
                () = self.wait_cancelled() => {
                    return Err(StorageError::Transient(
                        "OneDrive request cancelled while waiting for concurrency slot".to_owned(),
                    ));
                }
                res = self.concurrency.acquire() => res.map_err(|_| {
                    StorageError::Permanent("Graph concurrency semaphore closed".to_owned())
                })?,
            };

            let send_outcome = tokio::select! {
                biased;
                () = self.wait_cancelled() => {
                    drop(permit);
                    return Err(StorageError::Transient(
                        "OneDrive request cancelled in flight".to_owned(),
                    ));
                }
                res = async {
                    match builder.send().await {
                        Ok(resp) => {
                            let final_url = resp.url().clone();
                            let status = resp.status();
                            let headers = resp.headers().clone();
                            match resp.bytes().await {
                                Ok(body) => Ok(GraphResponse {
                                    status,
                                    headers,
                                    body,
                                }),
                                Err(err) => Err((err, Some(final_url))),
                            }
                        }
                        Err(err) => Err((err, None)),
                    }
                } => res,
            };
            drop(permit);

            let response = match send_outcome {
                Ok(resp) => resp,
                Err((err, fallback_url)) => {
                    if attempt < self.config.max_retries && is_retryable_transport_error(&err) {
                        let base = compute_backoff_delay(
                            attempt,
                            self.config.base_backoff,
                            self.config.max_backoff,
                        );
                        let delay = base.saturating_add(compute_jitter(self.config.max_jitter));
                        tracing::debug!(
                            method = %req.method,
                            url = %safe_url,
                            attempt,
                            delay_ms = delay.as_millis(),
                            "retrying transient Graph transport error"
                        );
                        self.sleep_or_cancel(delay).await?;
                        attempt += 1;
                        continue;
                    }
                    let is_off_origin = |url: &Url| {
                        UrlOrigin::from_url(url).map_or(true, |origin| origin != self.base_origin)
                    };
                    if err.is_redirect() {
                        return Err(StorageError::Permanent(format_transport_error(
                            err,
                            fallback_url.as_ref(),
                            redact_path,
                            is_off_origin,
                        )));
                    }
                    return Err(StorageError::Transient(format_transport_error(
                        err,
                        fallback_url.as_ref(),
                        redact_path,
                        is_off_origin,
                    )));
                }
            };

            // Single 401 Unauthorized refresh retry when supported by the token provider.
            if response.status == StatusCode::UNAUTHORIZED
                && req.include_auth
                && !auth_retried
                && self.token_provider.on_unauthorized().await?
            {
                auth_retried = true;
                continue;
            }

            // Strict 429 / 503 Retry-After honoring + positive jitter + bounded retries.
            if response.status == StatusCode::TOO_MANY_REQUESTS
                || response.status == StatusCode::SERVICE_UNAVAILABLE
            {
                let parsed_retry_after = extract_retry_after(&response.headers, SystemTime::now());
                let base_wait = parsed_retry_after.unwrap_or_else(|| {
                    compute_backoff_delay(
                        attempt,
                        self.config.base_backoff,
                        self.config.max_backoff,
                    )
                });

                if attempt < self.config.max_retries {
                    let delay = base_wait.saturating_add(compute_jitter(self.config.max_jitter));
                    tracing::debug!(
                        method = %req.method,
                        url = %safe_url,
                        status = response.status.as_u16(),
                        attempt,
                        delay_ms = delay.as_millis(),
                        "throttled by Microsoft Graph; honoring Retry-After + jitter"
                    );
                    self.throttle
                        .record_and_sleep(&self.sleeper, delay, &self.cancel)
                        .await?;
                    attempt += 1;
                    continue;
                }

                self.throttle.record_exhausted_throttle(base_wait);
                let retry_after_secs = duration_to_retry_after_secs(base_wait);
                return Err(map_graph_error(
                    response.status,
                    &response.body_text(),
                    Some(retry_after_secs),
                    req.context_path.as_ref(),
                ));
            }

            // Retryable transient 408 / 5xx gateway & server errors.
            if is_retryable_status(response.status) {
                if attempt < self.config.max_retries {
                    let base = compute_backoff_delay(
                        attempt,
                        self.config.base_backoff,
                        self.config.max_backoff,
                    );
                    let delay = base.saturating_add(compute_jitter(self.config.max_jitter));
                    tracing::debug!(
                        method = %req.method,
                        url = %safe_url,
                        status = response.status.as_u16(),
                        attempt,
                        delay_ms = delay.as_millis(),
                        "retrying transient Graph server error"
                    );
                    self.sleep_or_cancel(delay).await?;
                    attempt += 1;
                    continue;
                }

                return Err(map_graph_error(
                    response.status,
                    &response.body_text(),
                    None,
                    req.context_path.as_ref(),
                ));
            }

            return Ok(response);
        }
    }

    /// Sends a [`GraphRequest`] and returns a streaming [`GraphStreamResponse`] for `2xx`
    /// responses without buffering the entire payload in RAM (`docs/SPEC.md` §13).
    ///
    /// Enforces the exact same origin, auth-refresh, `429`/`503` `Retry-After`, transient retry,
    /// redirect-safety, and secret-URL redaction guarantees as [`Self::send`].
    #[allow(clippy::too_many_lines)]
    pub async fn send_stream(
        &self,
        req: GraphRequest,
    ) -> Result<GraphStreamResponse, StorageError> {
        let redact_path = !req.include_auth || matches!(req.target, RequestTarget::SecretUrl(_));
        let raw_target = match &req.target {
            RequestTarget::Standard(s) => s.as_str(),
            RequestTarget::SecretUrl(secret) => secret.expose_secret(),
        };
        let resolved = resolve_url(&self.config.base_url, raw_target);
        let safe_url = if redact_path {
            redact_secret_url_for_log(&resolved)
        } else {
            redact_url_for_log(&resolved)
        };

        let parsed_url = Url::parse(&resolved).map_err(|_| {
            StorageError::Permanent(format!(
                "invalid Graph request URL: {}",
                redact_secret_url_for_log(&resolved)
            ))
        })?;
        let target_origin = UrlOrigin::from_url(&parsed_url)?;

        if req.include_auth && target_origin != self.base_origin {
            return Err(StorageError::Permanent(format!(
                "refusing to send bearer token to cross-origin or scheme-mismatched URL: {}",
                redact_secret_url_for_log(&resolved)
            )));
        }

        let mut attempt: u32 = 0;
        let mut auth_retried = false;

        loop {
            if self.is_cancelled() {
                return Err(StorageError::Transient(
                    "OneDrive streaming request cancelled".to_owned(),
                ));
            }
            let mut builder = self
                .http_stream
                .request(req.method.clone(), parsed_url.clone());

            if req.include_auth {
                let token = self.token_provider.access_token().await?;
                let mut auth_value =
                    HeaderValue::from_str(&format!("Bearer {}", token.expose_secret())).map_err(
                        |_| {
                            StorageError::PermissionDenied(
                                "access token contains invalid HTTP header bytes".to_owned(),
                            )
                        },
                    )?;
                auth_value.set_sensitive(true);
                builder = builder.header(AUTHORIZATION, auth_value);
            }

            if let Some(etag) = &req.if_match {
                let val = HeaderValue::from_str(etag).map_err(|_| {
                    StorageError::Permanent(
                        "If-Match eTag contains invalid header bytes".to_owned(),
                    )
                })?;
                builder = builder.header(IF_MATCH, val);
            }

            for (name, value) in &req.headers {
                builder = builder.header(name, value);
            }

            if let Some(body) = &req.body {
                builder = builder.body(body.clone());
            }

            // Honor any active shared 429/503 backoff window strictly BEFORE acquiring a permit.
            self.throttle
                .wait_if_throttled(&self.sleeper, &self.cancel)
                .await?;

            let permit = tokio::select! {
                biased;
                () = self.wait_cancelled() => {
                    return Err(StorageError::Transient(
                        "OneDrive streaming request cancelled while waiting for concurrency slot".to_owned(),
                    ));
                }
                res = Arc::clone(&self.concurrency).acquire_owned() => res.map_err(|_| {
                    StorageError::Permanent("Graph concurrency semaphore closed".to_owned())
                })?,
            };

            let resp = tokio::select! {
                biased;
                () = self.wait_cancelled() => {
                    drop(permit);
                    return Err(StorageError::Transient(
                        "OneDrive streaming request cancelled in flight".to_owned(),
                    ));
                }
                res = builder.send() => match res {
                    Ok(resp) => resp,
                    Err(err) => {
                        drop(permit);
                        if attempt < self.config.max_retries && is_retryable_transport_error(&err) {
                            let base = compute_backoff_delay(
                                attempt,
                                self.config.base_backoff,
                                self.config.max_backoff,
                            );
                            let delay = base.saturating_add(compute_jitter(self.config.max_jitter));
                            tracing::debug!(
                                method = %req.method,
                                url = %safe_url,
                                attempt,
                                delay_ms = delay.as_millis(),
                                "retrying transient Graph streaming transport error"
                            );
                            self.sleep_or_cancel(delay).await?;
                            attempt += 1;
                            continue;
                        }
                        let is_off_origin = |url: &Url| {
                            UrlOrigin::from_url(url).map_or(true, |origin| origin != self.base_origin)
                        };
                        if err.is_redirect() {
                            return Err(StorageError::Permanent(format_transport_error(
                                err,
                                None,
                                redact_path,
                                is_off_origin,
                            )));
                        }
                        return Err(StorageError::Transient(format_transport_error(
                            err,
                            None,
                            redact_path,
                            is_off_origin,
                        )));
                    }
                },
            };

            let status = resp.status();
            let headers = resp.headers().clone();

            if status.is_success() {
                let final_url = resp.url().clone();
                let reader = spawn_stream_reader(
                    resp,
                    permit,
                    final_url,
                    redact_path,
                    self.base_origin.clone(),
                    self.cancel.clone(),
                );
                return Ok(GraphStreamResponse {
                    status,
                    headers,
                    reader,
                });
            }

            // Non-success response: buffer error body and release concurrency slot immediately.
            let final_url = resp.url().clone();
            let err_body_res = tokio::select! {
                biased;
                () = self.wait_cancelled() => {
                    drop(permit);
                    return Err(StorageError::Transient(
                        "OneDrive streaming request cancelled while reading error body".to_owned(),
                    ));
                }
                res = resp.bytes() => res,
            };
            drop(permit);

            let body = match err_body_res {
                Ok(b) => b,
                Err(err) => {
                    if attempt < self.config.max_retries && is_retryable_transport_error(&err) {
                        let base = compute_backoff_delay(
                            attempt,
                            self.config.base_backoff,
                            self.config.max_backoff,
                        );
                        let delay = base.saturating_add(compute_jitter(self.config.max_jitter));
                        self.sleep_or_cancel(delay).await?;
                        attempt += 1;
                        continue;
                    }
                    let is_off_origin = |url: &Url| {
                        UrlOrigin::from_url(url).map_or(true, |origin| origin != self.base_origin)
                    };
                    return Err(StorageError::Transient(format_transport_error(
                        err,
                        Some(&final_url),
                        redact_path,
                        is_off_origin,
                    )));
                }
            };
            let body_text = String::from_utf8_lossy(&body).into_owned();

            if status == StatusCode::UNAUTHORIZED
                && req.include_auth
                && !auth_retried
                && self.token_provider.on_unauthorized().await?
            {
                auth_retried = true;
                continue;
            }

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let parsed_retry_after = extract_retry_after(&headers, SystemTime::now());
                let base_wait = parsed_retry_after.unwrap_or_else(|| {
                    compute_backoff_delay(
                        attempt,
                        self.config.base_backoff,
                        self.config.max_backoff,
                    )
                });

                if attempt < self.config.max_retries {
                    let delay = base_wait.saturating_add(compute_jitter(self.config.max_jitter));
                    tracing::debug!(
                        method = %req.method,
                        url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        delay_ms = delay.as_millis(),
                        "throttled during Graph streaming request; honoring Retry-After + jitter"
                    );
                    self.throttle
                        .record_and_sleep(&self.sleeper, delay, &self.cancel)
                        .await?;
                    attempt += 1;
                    continue;
                }

                self.throttle.record_exhausted_throttle(base_wait);
                let retry_after_secs = duration_to_retry_after_secs(base_wait);
                return Err(map_graph_error(
                    status,
                    &body_text,
                    Some(retry_after_secs),
                    req.context_path.as_ref(),
                ));
            }

            if is_retryable_status(status) {
                if attempt < self.config.max_retries {
                    let base = compute_backoff_delay(
                        attempt,
                        self.config.base_backoff,
                        self.config.max_backoff,
                    );
                    let delay = base.saturating_add(compute_jitter(self.config.max_jitter));
                    self.sleep_or_cancel(delay).await?;
                    attempt += 1;
                    continue;
                }

                return Err(map_graph_error(
                    status,
                    &body_text,
                    None,
                    req.context_path.as_ref(),
                ));
            }

            let retry_after =
                extract_retry_after(&headers, SystemTime::now()).map(duration_to_retry_after_secs);
            return Err(map_graph_error(
                status,
                &body_text,
                retry_after,
                req.context_path.as_ref(),
            ));
        }
    }
}

fn build_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match check_redirect_allowed(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    })
}

async fn wait_cancel_if(cancellable: bool, cancel: &CancellationToken) {
    if cancellable {
        cancel.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn spawn_stream_reader(
    mut resp: reqwest::Response,
    permit: OwnedSemaphorePermit,
    final_url: Url,
    redact_path: bool,
    base_origin: UrlOrigin,
    cancel: CancellationToken,
) -> BoxAsyncRead {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let pump_task = tokio::spawn(async move {
        let _permit = permit;
        loop {
            let next = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    let _ = tx.send(Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "OneDrive download stream cancelled",
                    ))).await;
                    break;
                }
                chunk = resp.chunk() => chunk,
            };
            match next {
                Ok(Some(chunk)) => {
                    if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let is_off_origin = |url: &Url| {
                        UrlOrigin::from_url(url).map_or(true, |origin| origin != base_origin)
                    };
                    let msg =
                        format_transport_error(err, Some(&final_url), redact_path, is_off_origin);
                    let _ = tx.send(Err(std::io::Error::other(msg))).await;
                    break;
                }
            }
        }
    });

    Box::pin(GraphBodyReader {
        rx,
        current: Bytes::new(),
        pump_task,
    })
}

fn resolve_url(base_url: &str, target: &str) -> String {
    let is_http = target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let is_https = target
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if is_https || is_http {
        target.to_owned()
    } else if target.starts_with('/') {
        format!("{base_url}{target}")
    } else {
        format!("{base_url}/{target}")
    }
}

/// Outcome of a single non-retried HTTP attempt via [`GraphClient::send_once`].
#[derive(Debug)]
pub(crate) enum SingleAttemptError {
    /// Retryable network/timeout/body transport failure (URL already redacted).
    RetryableTransport(String),
    /// Non-retryable configuration, origin, redirect, or auth error.
    Fatal(StorageError),
}

pub(crate) fn extract_retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?;
    parse_retry_after(raw, now)
}

pub(crate) fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn is_retryable_transport_error(err: &reqwest::Error) -> bool {
    !err.is_redirect()
        && (err.is_timeout()
            || err.is_connect()
            || err.is_request()
            || err.is_body()
            || err.is_decode())
}

/// Validates whether a redirect from `previous` hops to `next` is safe to follow.
///
/// Enforces:
/// - Maximum 10 redirect hops
/// - No `https` -> non-`https` downgrade anywhere in the redirect chain
/// - Only `http` or `https` target schemes
fn check_redirect_allowed(previous: &[Url], next: &Url) -> Result<(), &'static str> {
    if previous.len() >= 10 {
        return Err("too many redirects");
    }
    let prev_was_https = previous
        .iter()
        .any(|u| u.scheme().eq_ignore_ascii_case("https"));
    if prev_was_https && !next.scheme().eq_ignore_ascii_case("https") {
        return Err("refusing insecure redirect downgrade from https");
    }
    if !next.scheme().eq_ignore_ascii_case("https") && !next.scheme().eq_ignore_ascii_case("http") {
        return Err("unsupported redirect URL scheme");
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_client_rejects_non_loopback_http_query_fragment_and_userinfo() {
        let token = Arc::new(StaticTokenProvider::new("secret-token"));
        for bad in [
            "http://graph.microsoft.com/v1.0",
            "http://evil.example.com/v1.0",
            "https://graph.microsoft.com/v1.0?foo=bar",
            "https://graph.microsoft.com/v1.0#frag",
            "https://user:pass@graph.microsoft.com/v1.0",
            "ftp://graph.microsoft.com/v1.0",
        ] {
            assert!(
                GraphClient::new(GraphClientConfig::with_base_url(bad), token.clone()).is_err(),
                "expected GraphClient::new to reject unsafe base_url '{bad}'"
            );
        }

        for good in [
            "https://graph.microsoft.com/v1.0",
            "http://127.0.0.1:8080/v1.0",
            "http://localhost:8080/v1.0",
            "http://[::1]:8080/v1.0",
        ] {
            assert!(
                GraphClient::new(GraphClientConfig::with_base_url(good), token.clone()).is_ok(),
                "expected GraphClient::new to accept valid base_url '{good}'"
            );
        }
    }

    #[test]
    fn redirect_policy_blocks_https_downgrade_non_http_and_excess_hops() {
        let https_graph = Url::parse("https://graph.microsoft.com/v1.0/me/drive/items/1/content")
            .expect("valid url");
        let https_cdn =
            Url::parse("https://public.dm.files.1drv.com/y4mSecretDownloadToken").expect("url");
        let http_downgrade =
            Url::parse("http://public.dm.files.1drv.com/y4mSecretDownloadToken").expect("url");
        let ftp_url = Url::parse("ftp://evil.example/file").expect("url");

        // HTTPS -> HTTPS is allowed.
        assert!(check_redirect_allowed(std::slice::from_ref(&https_graph), &https_cdn).is_ok());

        // HTTPS -> HTTP direct downgrade is blocked.
        assert!(
            check_redirect_allowed(std::slice::from_ref(&https_graph), &http_downgrade).is_err()
        );

        // Multi-hop HTTPS -> HTTPS -> HTTP downgrade is blocked.
        assert!(
            check_redirect_allowed(&[https_graph.clone(), https_cdn.clone()], &http_downgrade)
                .is_err()
        );

        // Non-HTTP(S) scheme is blocked.
        assert!(check_redirect_allowed(std::slice::from_ref(&https_graph), &ftp_url).is_err());

        // Exceeding 10 hops is blocked.
        let ten_hops = vec![https_graph; 10];
        assert!(check_redirect_allowed(&ten_hops, &https_cdn).is_err());
    }

    #[tokio::test]
    async fn wait_if_throttled_returns_ok_when_cancelled_mid_wait_in_cleanup_scope() {
        let coord = ThrottleCoordinator::new();
        coord.record_exhausted_throttle(Duration::from_secs(60));
        let sleeper: Arc<dyn Sleeper> = Arc::new(TokioSleeper);
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });

        let started = std::time::Instant::now();
        let res =
            sumsync_storage::with_uncancellable_cleanup(coord.wait_if_throttled(&sleeper, &cancel))
                .await;
        let elapsed = started.elapsed();

        assert!(
            res.is_ok(),
            "cleanup scope must return Ok(()) when cancelled mid-throttle-wait (I3), got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "cleanup wait did not unblock promptly when cancel fired mid-wait: {elapsed:?}"
        );
    }
}
