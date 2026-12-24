//! Task-local HTTP header injection, pagination validation, and response metadata capture around
//! `opendal`'s pure-Rust `reqwest` + `rustls` (`ring`) transport for S3 (`docs/specs/remote.md`
//! §8.3.5, §8.4.3).
//!
//! Wrapping `opendal::raw::HttpClient::new()` in [`S3HttpFetch`] and attaching it via
//! [`opendal::layers::HttpClientLayer`] solves four gaps without bypassing `opendal`:
//! 1. Injects non-`x-amz-*` standard `If-Match` on `DELETE` object requests (never on
//!    `AbortMultipartUpload`) and on `GET` object range requests.
//! 2. Preserves raw HTTP status, `Retry-After`, `ETag`, and `Last-Modified` metadata.
//! 3. Guards `ListObjectsV2` pagination against missing/empty or repeated `NextContinuationToken`
//!    (working around `opendal-service-s3 0.57.0`'s infinite loop in `S3ListerV2`, **I10**).
//! 4. Captures the committed `<ETag>` from `CompleteMultipartUpload` XML responses so post-write
//!    `stat_wire` mismatches fail closed.
//!
//! **Never** mutate `x-amz-*` headers here: `S3Core` has already computed AWS `SigV4`.
//! `CopyObject` with `x-amz-copy-source-if-match` is signed directly by [`super::sigv4`].

use std::cell::RefCell;
use std::collections::HashSet;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http::header::{HeaderValue, IF_MATCH, RETRY_AFTER};
use http::{Request, Response};
use opendal::Buffer;
use opendal::raw::oio::Read as _;
use opendal::raw::{HttpBody, HttpFetch};

use super::list_guard::{extract_complete_multipart_etag, validate_list_v2_page};
use crate::common::{
    RetryPolicy, is_cancel_active, is_retryable_http_status, sleep_backoff_cancellable,
};
use crate::webdav::parse_retry_after_secs;

/// Maximum `ListObjectsV2` single-page XML body inspected in memory (`32 MiB`).
const MAX_LIST_PAGE_XML_BYTES: usize = 32 * 1024 * 1024;
/// Maximum `CompleteMultipartUpload` XML body inspected in memory (`1 MiB`).
const MAX_COMPLETE_XML_BYTES: usize = 1024 * 1024;
/// Maximum cumulative backoff sleep allowed when replaying a pre-signed `SigV4` request inside
/// [`S3HttpFetch`]. AWS S3 / `MinIO` / R2 / B2 reject `x-amz-date` skew beyond 15 minutes (900 s)
/// with non-retryable `403 RequestTimeTooSkewed`; capping replay sleep at 10 minutes (600 s)
/// preserves ample drift margin and surfaces long `Retry-After` throttles cleanly as
/// `StorageError::Throttled`.
pub(crate) const MAX_SIGV4_REPLAY_BUDGET: Duration = Duration::from_secs(600);

/// Per-call HTTP header overrides injected by [`S3HttpFetch`].
#[derive(Debug, Clone, Default)]
pub(crate) struct S3HttpRequestOverrides {
    /// Optional `If-Match` header value sent on `DELETE` object requests (never on
    /// `AbortMultipartUpload` which carries `?uploadId=`).
    pub delete_if_match: Option<String>,
    /// Optional `If-Match` header value sent on `GET` object requests (never on bucket listings).
    pub get_if_match: Option<String>,
    /// When `true`, disables automatic retries inside [`S3HttpFetch`] so mutations lacking a
    /// verified server-enforced precondition header cannot silently overwrite or delete
    /// concurrently modified objects after backoff (**I2** / **I12**).
    pub disable_retry: bool,
}

/// Raw HTTP response metadata captured by [`S3HttpFetch`] for the most recent request
/// inside a [`with_s3_http_context`] scope.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_field_names)]
pub(crate) struct CapturedS3HttpResponse {
    /// Last HTTP status code returned by the server.
    pub last_status: Option<u16>,
    /// Last `Retry-After` delay (seconds) parsed from a response header.
    pub last_retry_after_secs: Option<u64>,
    /// Last `ETag` header returned by the server (verbatim).
    pub last_etag: Option<String>,
    /// Committed `<ETag>` parsed from a `CompleteMultipartUploadResult` XML body.
    pub last_complete_etag: Option<String>,
    /// Last `Last-Modified` header returned by the server (verbatim).
    pub last_last_modified: Option<String>,
}

#[derive(Debug, Default)]
struct S3HttpCallState {
    overrides: S3HttpRequestOverrides,
    captured: CapturedS3HttpResponse,
    /// Continuation tokens seen across all `ListObjectsV2` pages inside this task-local scope.
    seen_continuation_tokens: HashSet<String>,
}

tokio::task_local! {
    static S3_HTTP_CALL_STATE: RefCell<S3HttpCallState>;
}

/// Runs `fut` inside a task-local S3 HTTP override + response capture scope.
pub(crate) async fn with_s3_http_context<F, T>(
    overrides: S3HttpRequestOverrides,
    fut: F,
) -> (T, CapturedS3HttpResponse)
where
    F: std::future::IntoFuture<Output = T>,
{
    let state = RefCell::new(S3HttpCallState {
        overrides,
        captured: CapturedS3HttpResponse::default(),
        seen_continuation_tokens: HashSet::new(),
    });
    S3_HTTP_CALL_STATE
        .scope(state, async move {
            let output = fut.into_future().await;
            let captured = S3_HTTP_CALL_STATE.with(|cell| cell.borrow().captured.clone());
            (output, captured)
        })
        .await
}

struct SingleBufferStream {
    item: Option<Bytes>,
}

impl Stream for SingleBufferStream {
    type Item = opendal::Result<Buffer>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.item.take().map(|b| Ok(Buffer::from(b))))
    }
}

fn query_param_value(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_lossy(v));
        }
    }
    None
}

fn has_query_key(query: Option<&str>, key: &str) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let k = pair.split_once('=').map_or(pair, |(k, _)| k);
        k == key
    })
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `opendal::raw::HttpFetch` adapter wrapping a timeout-configured `reqwest 0.12` + `rustls`
/// (`ring`) client with bounded, cancellation-aware [`RetryPolicy`] retries on transient HTTP
/// statuses (`408`/`429`/`500`/`502`/`503`/`504`) and transport errors (§8.3.5, §8.4.3).
#[derive(Clone)]
pub(crate) struct S3HttpFetch {
    inner: crate::common::TimeoutHttpFetch,
    retry_policy: RetryPolicy,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl S3HttpFetch {
    /// Creates a new adapter with explicit `connect_timeout`, per-read idle `read_timeout`,
    /// bounded `retry_policy`, and optional cooperative cancel signal after ensuring the
    /// `rustls` `ring` provider is initialized.
    pub(crate) fn new(
        connect_timeout: Duration,
        read_timeout: Duration,
        retry_policy: RetryPolicy,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> opendal::Result<Self> {
        Ok(Self {
            inner: crate::common::TimeoutHttpFetch::new(connect_timeout, read_timeout, true)?
                .with_cancel_signal(cancel.clone()),
            retry_policy,
            cancel,
        })
    }
}

impl HttpFetch for S3HttpFetch {
    #[allow(clippy::too_many_lines)]
    async fn fetch(&self, mut req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        // Clear any stale captured status/Retry-After from an earlier request in the same
        // task-local scope (while keeping `seen_continuation_tokens` intact across pages!).
        let _ = S3_HTTP_CALL_STATE.try_with(|cell| {
            cell.borrow_mut().captured = CapturedS3HttpResponse::default();
        });

        let method = req.method().as_str().to_owned();
        let query = req.uri().query().map(str::to_owned);
        let is_list_v2 = method == "GET"
            && query_param_value(query.as_deref(), "list-type").as_deref() == Some("2");
        let is_complete_multipart = method == "POST" && has_query_key(query.as_deref(), "uploadId");
        let requested_token = query_param_value(query.as_deref(), "continuation-token");
        let has_upload_id = has_query_key(query.as_deref(), "uploadId");
        let is_list_uploads = has_query_key(query.as_deref(), "uploads");

        let mut disable_retry = false;
        let overrides = S3_HTTP_CALL_STATE
            .try_with(|cell| cell.borrow().overrides.clone())
            .ok();
        if let Some(overrides) = overrides {
            disable_retry = overrides.disable_retry;
            if method == "DELETE"
                && !has_upload_id
                && let Some(ref etag) = overrides.delete_if_match
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                req.headers_mut().insert(IF_MATCH, val);
            }
            if method == "GET"
                && !is_list_v2
                && !is_list_uploads
                && let Some(ref etag) = overrides.get_if_match
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                req.headers_mut().insert(IF_MATCH, val);
            }
        }

        let (parts, body) = req.into_parts();
        let req_method = parts.method;
        let req_uri = parts.uri;
        let req_version = parts.version;
        let req_headers = parts.headers;
        let signed_started = std::time::Instant::now();

        let mut attempt = 0_u32;
        let resp = loop {
            let mut builder = Request::builder()
                .method(req_method.clone())
                .uri(req_uri.clone())
                .version(req_version);
            if let Some(h) = builder.headers_mut() {
                *h = req_headers.clone();
            }
            let attempt_req = builder.body(body.clone()).map_err(|_| {
                opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    "failed to build S3 HTTP request for retry",
                )
            })?;

            match self.inner.fetch(attempt_req).await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    // Never retry `CompleteMultipartUpload` on potentially post-commit gateway
                    // errors (`502`/`504`) so lost-response commits surface as `Transient` and
                    // trigger Case A Startup Reconciliation instead of a bogus `412`/`404` (**I3**/**I4**).
                    let retryable_status = if is_complete_multipart {
                        matches!(status, 408 | 429 | 500 | 503)
                    } else {
                        is_retryable_http_status(status)
                    };
                    if !disable_retry
                        && retryable_status
                        && !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let retry_after = resp
                            .headers()
                            .get(RETRY_AFTER)
                            .and_then(|v| v.to_str().ok())
                            .and_then(parse_retry_after_secs)
                            .map(Duration::from_secs);
                        let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                        // Refuse to sleep and replay stale SigV4 `x-amz-date` past the safe
                        // clock-skew budget; surface the raw 429/503 instead of triggering a
                        // non-retryable `403 RequestTimeTooSkewed`.
                        if signed_started.elapsed().saturating_add(delay) > MAX_SIGV4_REPLAY_BUDGET
                        {
                            break resp;
                        }
                        attempt = attempt.saturating_add(1);
                        drop(resp);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(opendal::Error::new(
                                opendal::ErrorKind::Unexpected,
                                "S3 HTTP request cancelled during retry backoff",
                            )
                            .set_temporary());
                        }
                        continue;
                    }
                    break resp;
                }
                Err(err) => {
                    // Never retry `CompleteMultipartUpload` after a transport error/drop: the
                    // object may already be committed with its `uploadId` consumed (**I3**/**I4**).
                    if !disable_retry
                        && !is_complete_multipart
                        && err.is_temporary()
                        && !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        if signed_started.elapsed().saturating_add(delay) > MAX_SIGV4_REPLAY_BUDGET
                        {
                            return Err(err);
                        }
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(opendal::Error::new(
                                opendal::ErrorKind::Unexpected,
                                "S3 HTTP request cancelled during retry backoff",
                            )
                            .set_temporary());
                        }
                        continue;
                    }
                    return Err(err);
                }
            }
        };

        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after_secs);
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

        let _ = S3_HTTP_CALL_STATE.try_with(|cell| {
            let mut st = cell.borrow_mut();
            st.captured.last_status = Some(status);
            st.captured.last_retry_after_secs = retry_after_secs;
            st.captured.last_etag = etag;
            st.captured.last_last_modified = last_modified;
        });

        // Guard S3 `ListObjectsV2` pagination against missing/empty or repeated continuation tokens.
        if is_list_v2 && status == 200 {
            let (parts, mut body) = resp.into_parts();
            let buf = body.read_all().await?;
            let bytes = buf.to_bytes();
            if bytes.len() > MAX_LIST_PAGE_XML_BYTES {
                return Err(opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    format!("S3 ListObjectsV2 page exceeded {MAX_LIST_PAGE_XML_BYTES} bytes"),
                )
                .set_temporary());
            }
            let validation = S3_HTTP_CALL_STATE.try_with(|cell| {
                let mut st = cell.borrow_mut();
                validate_list_v2_page(
                    &bytes,
                    requested_token.as_deref(),
                    &mut st.seen_continuation_tokens,
                )
            });
            if let Ok(Err(msg)) = validation {
                return Err(
                    opendal::Error::new(opendal::ErrorKind::Unexpected, msg).set_temporary()
                );
            }
            let len = bytes.len() as u64;
            let rebuilt = HttpBody::new(SingleBufferStream { item: Some(bytes) }, Some(len));
            return Ok(Response::from_parts(parts, rebuilt));
        }

        // Capture committed `<ETag>` from `CompleteMultipartUpload` XML body.
        if is_complete_multipart && status == 200 {
            let (parts, mut body) = resp.into_parts();
            let buf = body.read_all().await?;
            let bytes = buf.to_bytes();
            if bytes.len() <= MAX_COMPLETE_XML_BYTES
                && let Some(complete_etag) = extract_complete_multipart_etag(&bytes)
            {
                let _ = S3_HTTP_CALL_STATE.try_with(|cell| {
                    cell.borrow_mut().captured.last_complete_etag = Some(complete_etag);
                });
            }
            let len = bytes.len() as u64;
            let rebuilt = HttpBody::new(SingleBufferStream { item: Some(bytes) }, Some(len));
            return Ok(Response::from_parts(parts, rebuilt));
        }

        Ok(resp)
    }
}
