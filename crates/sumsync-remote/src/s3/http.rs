//! Task-local HTTP header injection and response metadata capture around `opendal`'s pure-Rust
//! `reqwest` + `rustls` (`ring`) transport for S3 (`docs/specs/remote.md` §8.3.5, §8.4.3).
//!
//! `opendal 0.57`'s `services-s3` backend:
//! - exposes `If-Match` / `If-None-Match: *` on `PutObject`, `CompleteMultipartUpload`, and
//!   destination `CopyObject` (signed by AWS `SigV4` inside `S3Core::send`),
//! - does NOT expose `If-Match` on `DeleteObject`, and
//! - discards `Retry-After` headers when turning HTTP responses into `opendal::Error`.
//!
//! Wrapping `opendal::raw::HttpClient::new()` in [`S3HttpFetch`] and attaching it via
//! [`opendal::layers::HttpClientLayer`] fills those gaps cleanly without bypassing `opendal`
//! signing or creating a second HTTP client. **Never** mutate `x-amz-*` headers here: `S3Core`
//! has already computed the AWS `SigV4` `Authorization` header, so any post-signing `x-amz-*`
//! header would be excluded from `SignedHeaders` and rejected with `403 SignatureDoesNotMatch`.

use std::cell::RefCell;

use http::header::{HeaderValue, IF_MATCH, RETRY_AFTER};
use http::{Request, Response};
use opendal::Buffer;
use opendal::raw::{HttpBody, HttpClient, HttpFetch};

use crate::webdav::{ensure_rustls_ring_provider, parse_retry_after_secs};

/// Per-call HTTP header overrides injected by [`S3HttpFetch`].
///
/// Only non-`x-amz-*` standard HTTP headers are allowed here because `opendal-service-s3`
/// computes AWS `SigV4` before invoking `HttpFetch`.
#[derive(Debug, Clone, Default)]
pub(crate) struct S3HttpRequestOverrides {
    /// Optional `If-Match` header value sent on `DELETE` object requests (never on
    /// `AbortMultipartUpload` which carries `?uploadId=`).
    pub delete_if_match: Option<String>,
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
    /// Last `Last-Modified` header returned by the server (verbatim).
    pub last_last_modified: Option<String>,
}

#[derive(Debug, Default)]
struct S3HttpCallState {
    overrides: S3HttpRequestOverrides,
    captured: CapturedS3HttpResponse,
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
    });
    S3_HTTP_CALL_STATE
        .scope(state, async move {
            let output = fut.into_future().await;
            let captured = S3_HTTP_CALL_STATE.with(|cell| cell.borrow().captured.clone());
            (output, captured)
        })
        .await
}

/// `opendal::raw::HttpFetch` adapter wrapping `opendal`'s default `reqwest` + `rustls` client.
#[derive(Clone)]
pub(crate) struct S3HttpFetch {
    inner: HttpClient,
}

impl S3HttpFetch {
    /// Creates a new adapter after ensuring the `rustls` `ring` provider is initialized.
    pub(crate) fn new() -> opendal::Result<Self> {
        ensure_rustls_ring_provider();
        Ok(Self {
            inner: HttpClient::new()?,
        })
    }
}

impl HttpFetch for S3HttpFetch {
    async fn fetch(&self, mut req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        // Clear any stale captured status/Retry-After from an earlier request in the same
        // task-local scope so transport errors never inherit a previous HTTP status.
        let _ = S3_HTTP_CALL_STATE.try_with(|cell| {
            cell.borrow_mut().captured = CapturedS3HttpResponse::default();
        });

        let overrides = S3_HTTP_CALL_STATE
            .try_with(|cell| cell.borrow().overrides.clone())
            .ok();
        if let Some(overrides) = overrides {
            let is_delete = req.method().as_str() == "DELETE";
            let has_upload_id = req
                .uri()
                .query()
                .is_some_and(|q| q.split('&').any(|kv| kv.starts_with("uploadId=")));

            if is_delete
                && !has_upload_id
                && let Some(ref etag) = overrides.delete_if_match
                && let Ok(val) = HeaderValue::from_str(etag)
            {
                req.headers_mut().insert(IF_MATCH, val);
            }
        }

        let resp = self.inner.fetch(req).await?;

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

        Ok(resp)
    }
}
