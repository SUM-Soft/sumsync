//! Task-local HTTP header injection and response metadata capture around `opendal`'s pure-Rust
//! `reqwest` + `rustls` (`ring`) transport (`docs/specs/remote.md` §8.3.5, §8.4.2).
//!
//! `opendal 0.57`'s `services-webdav` backend:
//! - always sends `MOVE` with `Overwrite: T` (no `Overwrite: F` toggle),
//! - does not expose `If-Match` preconditions on `PUT`/`DELETE`/`MOVE`, and
//! - discards `Retry-After` headers when turning HTTP responses into `opendal::Error`.
//!
//! Wrapping `opendal::raw::HttpClient::default()` in [`WebDavHttpFetch`] and attaching it via
//! [`opendal::layers::HttpClientLayer`] solves all three without bypassing `opendal` or adding
//! a second HTTP client:
//! 1. Inside a [`with_http_context`] scope, callers can attach `If-Match` (strong `ETag`s only) and
//!    override `Overwrite` (`F` for no-clobber moves, `T` for atomic overwrite).
//! 2. After every HTTP exchange, the raw status code and `Retry-After` seconds (when `>= 400`)
//!    are recorded into the task-local slot so [`super::map_webdav_error`] preserves exact
//!    §8.3.5 status mapping (`423`, `412`, `429`/`503` + `Retry-After`, `401`/`403`,
//!    `400`/`405`/`413`, `500`/`502`/`504`) and the atomicity probe can verify `201`/`204`.

use std::cell::RefCell;
use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue, IF_MATCH, IF_NONE_MATCH, RETRY_AFTER};
use http::{Request, Response};
use opendal::Buffer;
use opendal::raw::{HttpBody, HttpFetch};

static HEADER_OVERWRITE: HeaderName = HeaderName::from_static("overwrite");
static HEADER_IF: HeaderName = HeaderName::from_static("if");

/// Formats an RFC 4918 §10.4.2 tagged-list `If` precondition header matching a strong destination
/// `ETag`: `If: <dest-uri> (["<etag>"])`.
pub(crate) fn format_rfc4918_if_header(dest_uri: &str, strong_etag: &str) -> String {
    let trimmed = strong_etag.trim();
    let quoted = if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        trimmed.to_owned()
    } else {
        format!("\"{trimmed}\"")
    };
    format!("<{dest_uri}> ([{quoted}])")
}

/// Per-call HTTP header overrides injected by [`WebDavHttpFetch`].
#[derive(Debug, Clone, Default)]
pub(crate) struct HttpRequestOverrides {
    /// Optional `If-Match` header value (MUST be a strong `ETag`, never `W/...`).
    pub if_match: Option<String>,
    /// Optional `If-None-Match` header value (e.g. `"*"` for exclusive `PUT` creation).
    pub if_none_match: Option<&'static str>,
    /// Optional `Overwrite` header override (`"T"` or `"F"`).
    pub overwrite: Option<&'static str>,
    /// Optional RFC 4918 §10.4 tagged-list `If` header value (e.g. `<dest-uri> (["etag"])`).
    pub if_header: Option<String>,
}

/// Raw HTTP response metadata captured by [`WebDavHttpFetch`] for the most recent request
/// inside a [`with_http_context`] scope.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_field_names)]
pub(crate) struct CapturedHttpResponse {
    /// Last HTTP status code returned by the server (e.g. `201`, `204`, `412`, `423`, `429`).
    pub last_status: Option<u16>,
    /// Last `Retry-After` delay (seconds) parsed from a `>= 400` response.
    pub last_retry_after_secs: Option<u64>,
    /// Last `ETag` header returned by the server (verbatim).
    pub last_etag: Option<String>,
    /// Last `Last-Modified` header returned by the server (verbatim).
    pub last_last_modified: Option<String>,
}

/// Combined task-local scope for request overrides and captured response metadata.
#[derive(Debug, Default)]
struct HttpCallState {
    overrides: HttpRequestOverrides,
    captured: CapturedHttpResponse,
}

tokio::task_local! {
    static HTTP_CALL_STATE: RefCell<HttpCallState>;
}

/// Runs `fut` inside a task-local HTTP override + response capture scope, returning both the
/// future's output and the captured metadata from the last HTTP response seen during `fut`.
pub(crate) async fn with_http_context<F, T>(
    overrides: HttpRequestOverrides,
    fut: F,
) -> (T, CapturedHttpResponse)
where
    F: Future<Output = T>,
{
    let state = RefCell::new(HttpCallState {
        overrides,
        captured: CapturedHttpResponse::default(),
    });
    HTTP_CALL_STATE
        .scope(state, async move {
            let output = fut.await;
            let captured = HTTP_CALL_STATE.with(|cell| cell.borrow().captured.clone());
            (output, captured)
        })
        .await
}

/// Ensures the `rustls` `ring` crypto provider is installed as the process default before any
/// HTTPS request is issued (`docs/specs/remote.md` §8.1, §8.4.2 — pure-Rust `ring`, zero
/// OpenSSL/`aws-lc-sys`).
///
/// Idempotent and safe under concurrent initialization; if another crate has already installed a
/// provider, we leave it untouched.
pub(crate) fn ensure_rustls_ring_provider() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        // Spec §8.1 / §8.4.2 mandates pure-Rust `rustls` `ring` (zero `aws-lc-sys` / OpenSSL).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// `opendal::raw::HttpFetch` adapter wrapping a timeout-configured `reqwest 0.12` + `rustls`
/// (`ring`) client.
#[derive(Clone)]
pub(crate) struct WebDavHttpFetch {
    inner: crate::common::TimeoutHttpFetch,
}

impl WebDavHttpFetch {
    /// Creates a new adapter with explicit `connect_timeout`, per-read idle `read_timeout`,
    /// and an optional cooperative cancel signal after ensuring the `rustls` `ring` provider is
    /// initialized.
    pub(crate) fn new(
        connect_timeout: Duration,
        read_timeout: Duration,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> opendal::Result<Self> {
        Ok(Self {
            inner: crate::common::TimeoutHttpFetch::new(connect_timeout, read_timeout, true)?
                .with_cancel_signal(cancel),
        })
    }
}

impl HttpFetch for WebDavHttpFetch {
    async fn fetch(&self, mut req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        // Clear any stale captured status/Retry-After from an earlier request in the same
        // task-local scope so transport errors never inherit a previous HTTP status.
        let _ = HTTP_CALL_STATE.try_with(|cell| {
            cell.borrow_mut().captured = CapturedHttpResponse::default();
        });

        // Apply task-local header overrides scoped strictly to the HTTP methods they govern
        // (never leak `If-Match` onto internal `PROPFIND`/`MKCOL` sub-requests).
        let method = req.method().as_str().to_owned();
        let overrides = HTTP_CALL_STATE
            .try_with(|cell| cell.borrow().overrides.clone())
            .ok();
        if let Some(overrides) = overrides {
            if matches!(method.as_str(), "GET" | "PUT" | "DELETE" | "MOVE")
                && let Some(ref etag) = overrides.if_match
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                req.headers_mut().insert(IF_MATCH, val);
            }
            if method == "PUT"
                && let Some(if_none_match) = overrides.if_none_match
            {
                req.headers_mut()
                    .insert(IF_NONE_MATCH, HeaderValue::from_static(if_none_match));
            }
            if matches!(method.as_str(), "MOVE" | "COPY")
                && let Some(overwrite) = overrides.overwrite
            {
                req.headers_mut().insert(
                    HEADER_OVERWRITE.clone(),
                    HeaderValue::from_static(overwrite),
                );
            }
            if matches!(method.as_str(), "MOVE" | "COPY")
                && let Some(ref if_hdr) = overrides.if_header
                && let Ok(val) = HeaderValue::from_str(if_hdr)
            {
                req.headers_mut().insert(HEADER_IF.clone(), val);
            }
        }

        let resp = self.inner.fetch(req).await?;

        // Capture status, Retry-After, ETag, and Last-Modified before OpenDAL can strip them.
        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(super::parse_retry_after_secs);
        let etag = resp
            .headers()
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let last_modified = resp
            .headers()
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        let _ = HTTP_CALL_STATE.try_with(|cell| {
            let mut st = cell.borrow_mut();
            st.captured.last_status = Some(status);
            st.captured.last_retry_after_secs = retry_after_secs;
            st.captured.last_etag = etag;
            st.captured.last_last_modified = last_modified;
        });

        Ok(resp)
    }
}
