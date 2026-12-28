//! [`StorageEndpoint`] implementation for [`WebDavEndpoint`] (`docs/specs/remote.md` §8.3,
//! §8.4.2).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_core::Stream;
use opendal::Operator;
use secrecy::SecretString;
use sumsync_model::{
    ContentHash, DirectoryPruneDecision, EndpointSnapshot, EntryKind, ExpectedEntryState,
    FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, ResumeContext, ScanOptions,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt, is_matching_temp_file, temp_file_name,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::http::{HttpRequestOverrides, format_rfc4918_if_header, with_http_context};
use super::propfind::{
    HrefMatch, MAX_PROPFIND_XML_BYTES, ParsedDavEntry, classify_propfind_href, parse_http_date_ms,
    parse_multistatus,
};
use super::{
    WEBDAV_STREAM_BUFFER_BYTES, WebDavEndpoint, etags_match, insert_dir_with_ancestors,
    map_webdav_http_status, parse_content_range, parse_retry_after_secs, percent_encode_url_path,
    split_url_origin_and_path, strong_if_match_value, verify_expected_state,
};
use crate::common::{
    RetryPolicy, format_http_transport_error, is_cancel_active, is_retryable_http_status,
    is_retryable_storage_error, is_system_scan_entry, normalize_sibling_names,
    probe_case_sensitivity, sleep_backoff_cancellable,
};

/// Bounded streaming chunk size (`64 KiB`).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Bounded in-flight chunk channel capacity for `read_stream`.
const READER_CAPACITY: usize = 8;
/// Bounded in-flight chunk channel capacity for streaming `PUT` (`4 * 64 KiB = 256 KiB`).
const UPLOAD_QUEUE_CAPACITY: usize = 4;

/// Standard RFC 4918 `PROPFIND` `allprop` request body.
const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8" ?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;

/// Reserved probe marker payloads for the atomic `MOVE Overwrite: T` probe (§8.3.2).
const ATOMIC_PROBE_SRC_MARKER: &[u8] = b"sumsync-atomic-src";
const ATOMIC_PROBE_DST_MARKER: &[u8] = b"sumsync-atomic-dst";

// ============================================================================
// Bounded streaming reader & upload stream adapter
// ============================================================================

struct WebDavStreamReader {
    rx: mpsc::Receiver<Result<Bytes, StorageError>>,
    buf: Bytes,
    pos: usize,
    done: bool,
}

impl AsyncRead for WebDavStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pos < this.buf.len() {
                let avail = this.buf.len() - this.pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    this.buf = chunk;
                    this.pos = 0;
                }
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    this.buf = Bytes::new();
                    this.pos = 0;
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    this.buf = Bytes::new();
                    this.pos = 0;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

struct ChannelBodyStream {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    delivered_bytes: Arc<AtomicU64>,
    eof_delivered: Arc<AtomicBool>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = self.rx.poll_recv(cx);
        match &polled {
            Poll::Ready(Some(Ok(chunk))) => {
                self.delivered_bytes
                    .fetch_add(chunk.len() as u64, Ordering::AcqRel);
            }
            Poll::Ready(None) => {
                self.eof_delivered.store(true, Ordering::Release);
            }
            _ => {}
        }
        polled
    }
}

// ============================================================================
// Direct RFC 4918 HTTP helpers (PROPFIND, streaming PUT, conditional MOVE)
// ============================================================================

/// Returns `dir` with a trailing `/` (unless empty/root, which becomes `"/"`).
fn dir_wire_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("{trimmed}/")
    }
}

/// Returns the normalized parent directory wire path (e.g. `"a/b/"` for `"a/b/c.txt"`, or
/// `"/"` for root-level entries).
fn parent_dir_wire(wire_path: &str) -> String {
    let trimmed = wire_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("{parent}/"),
        _ => "/".to_owned(),
    }
}

/// Returns the ancestor directory chain shallowest-to-deepest (e.g. `["a/", "a/b/", "a/b/c/"]`).
fn dir_ancestors(dir_wire: &str) -> Vec<String> {
    let trimmed = dir_wire.trim_matches('/');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut acc = String::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        acc.push_str(seg);
        acc.push('/');
        out.push(acc.clone());
    }
    out
}

/// Metadata extracted directly from `PUT` or `MOVE` HTTP response headers.
#[derive(Debug, Clone, Default)]
struct DavResponseMeta {
    etag: Option<String>,
    last_modified_ms: Option<i64>,
}

impl DavResponseMeta {
    fn from_reqwest(resp: &reqwest::Response) -> Self {
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let last_modified_ms = resp
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date_ms);
        Self {
            etag,
            last_modified_ms,
        }
    }

    fn into_file_entry(self, path: &RelPath, size: u64) -> Option<FileEntry> {
        let (Some(etag), Some(mtime_ms)) = (self.etag, self.last_modified_ms) else {
            return None;
        };
        Some(FileEntry {
            path: path.clone(),
            kind: EntryKind::File,
            size,
            mtime_ms,
            file_id: None,
            etag: Some(etag),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        })
    }
}

/// Lightweight cloneable snapshot of `WebDavEndpoint` HTTP settings used by concurrent
/// `PROPFIND` scan tasks (resolves `SecretStore` auth header once per scan).
#[derive(Clone)]
struct PropfindSession {
    client: reqwest::Client,
    auth: Option<SecretString>,
    origin: String,
    normalized_root: String,
    connect_timeout: Duration,
    read_timeout: Duration,
    retry_policy: RetryPolicy,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl PropfindSession {
    async fn from_endpoint(endpoint: &WebDavEndpoint) -> Result<Self, StorageError> {
        let client = endpoint.stream_client().await?.clone();
        let auth = endpoint.basic_auth_header().await?;
        let (origin, _) = split_url_origin_and_path(&endpoint.config.endpoint_url);
        Ok(Self {
            client,
            auth,
            origin,
            normalized_root: endpoint.normalized_root.clone(),
            connect_timeout: endpoint.connect_timeout,
            read_timeout: endpoint.read_timeout,
            retry_policy: endpoint.retry_policy.clone(),
            cancel: endpoint.cancel.clone(),
        })
    }

    fn is_cancelled(&self) -> bool {
        !sumsync_storage::is_in_cleanup_scope()
            && self.cancel.as_ref().is_some_and(|rx| *rx.borrow())
    }

    async fn wait_for_cancel(&self) {
        if sumsync_storage::is_in_cleanup_scope() {
            std::future::pending::<()>().await;
            return;
        }
        crate::common::wait_for_cancel_watch(self.cancel.as_ref()).await;
    }

    fn full_url_for_wire(&self, rel_wire: &str) -> String {
        let root = self.normalized_root.trim_matches('/');
        let rel = rel_wire.trim_matches('/');
        let trailing_slash = rel_wire.ends_with('/');
        let abs = match (root.is_empty(), rel.is_empty()) {
            (true, true) => "/".to_owned(),
            (true, false) if trailing_slash => format!("/{rel}/"),
            (true, false) => format!("/{rel}"),
            (false, true) => format!("/{root}/"),
            (false, false) if trailing_slash => format!("/{root}/{rel}/"),
            (false, false) => format!("/{root}/{rel}"),
        };
        format!("{}{}", self.origin, percent_encode_url_path(&abs))
    }

    #[allow(clippy::too_many_lines)]
    async fn send_propfind(
        &self,
        wire_path: &str,
        depth: &str,
        is_root_op: bool,
    ) -> Result<RawPropfindResult, StorageError> {
        let url = self.full_url_for_wire(wire_path);
        let method = reqwest::Method::from_bytes(b"PROPFIND")
            .map_err(|e| StorageError::Permanent(format!("invalid PROPFIND method: {e}")))?;
        let op_label = format!("PROPFIND '{wire_path}'");
        let map_cancel = |msg: &str| {
            if is_root_op {
                StorageError::RootUnavailable(msg.to_owned())
            } else {
                StorageError::Transient(msg.to_owned())
            }
        };
        let mut attempt = 0_u32;

        loop {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .header(reqwest::header::CONTENT_TYPE, "application/xml")
                .header("Depth", depth)
                .body(PROPFIND_BODY);
            if let Some(ref auth_val) = self.auth {
                req = req.header(
                    reqwest::header::AUTHORIZATION,
                    WebDavEndpoint::sensitive_auth_header(auth_val)?,
                );
            }

            let effective_cancel = !sumsync_storage::is_in_cleanup_scope();
            if effective_cancel && self.is_cancelled() {
                return Err(map_cancel(&format!("WebDAV {op_label} cancelled")));
            }
            let send_res = if effective_cancel {
                tokio::select! {
                    biased;
                    () = self.wait_for_cancel() => {
                        return Err(map_cancel(&format!("WebDAV {op_label} cancelled in flight")));
                    }
                    res = req.send() => res,
                }
            } else {
                req.send().await
            };
            let resp = match send_res {
                Ok(resp) => resp,
                Err(err) => {
                    let msg = format_http_transport_error(
                        err,
                        &op_label,
                        self.connect_timeout,
                        self.read_timeout,
                    );
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(map_cancel(&format!(
                                "WebDAV {op_label} cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                    return Err(if is_root_op {
                        StorageError::RootUnavailable(msg)
                    } else {
                        StorageError::Transient(msg)
                    });
                }
            };

            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 307 | 308) {
                return Ok(RawPropfindResult::Redirect);
            }
            if status >= 400 {
                let retry_after_secs = retry_after_from_reqwest(&resp);
                if is_retryable_http_status(status)
                    && !is_cancel_active(self.cancel.as_ref())
                    && self.retry_policy.should_retry(attempt, true)
                {
                    let retry_after = retry_after_secs.map(Duration::from_secs);
                    let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                    attempt = attempt.saturating_add(1);
                    drop(resp);
                    if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                        return Err(map_cancel(&format!(
                            "WebDAV {op_label} cancelled during retry backoff"
                        )));
                    }
                    continue;
                }
                return Ok(RawPropfindResult::HttpError {
                    status,
                    retry_after_secs,
                    detail: format!("PROPFIND '{wire_path}' returned HTTP {status}"),
                });
            }

            if let Some(len) = resp.content_length()
                && len > MAX_PROPFIND_XML_BYTES as u64
            {
                return Err(StorageError::Transient(format!(
                    "PROPFIND '{wire_path}' response exceeds {MAX_PROPFIND_XML_BYTES} bytes"
                )));
            }
            let body_res = if sumsync_storage::is_in_cleanup_scope() {
                resp.bytes().await
            } else {
                tokio::select! {
                    biased;
                    () = self.wait_for_cancel() => {
                        let msg = format!("WebDAV PROPFIND '{wire_path}' cancelled while reading body");
                        return Err(if is_root_op {
                            StorageError::RootUnavailable(msg)
                        } else {
                            StorageError::Transient(msg)
                        });
                    }
                    res = resp.bytes() => res,
                }
            };
            let body = match body_res {
                Ok(body) => body,
                Err(err) => {
                    let msg = format_http_transport_error(
                        err,
                        &format!("reading PROPFIND '{wire_path}' body"),
                        self.connect_timeout,
                        self.read_timeout,
                    );
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(map_cancel(&format!(
                                "WebDAV {op_label} cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                    return Err(if is_root_op {
                        StorageError::RootUnavailable(msg)
                    } else {
                        StorageError::Transient(msg)
                    });
                }
            };
            let entries = parse_multistatus(&body).map_err(|err| {
                StorageError::Transient(format!(
                    "invalid PROPFIND XML for '{wire_path}' (fail closed): {err}"
                ))
            })?;
            return Ok(RawPropfindResult::Ok(entries));
        }
    }

    async fn propfind_entries(
        &self,
        wire_path: &str,
        depth: &str,
        is_root_op: bool,
        path_for_err: Option<&RelPath>,
    ) -> Result<Vec<ParsedDavEntry>, StorageError> {
        match self.send_propfind(wire_path, depth, is_root_op).await? {
            RawPropfindResult::Ok(entries) => Ok(entries),
            RawPropfindResult::Redirect => {
                if wire_path.ends_with('/') {
                    Err(StorageError::Transient(format!(
                        "unexpected redirect on WebDAV PROPFIND '{wire_path}'"
                    )))
                } else {
                    let dir_wire = dir_wire_path(wire_path);
                    match self.send_propfind(&dir_wire, depth, is_root_op).await? {
                        RawPropfindResult::Ok(entries) => Ok(entries),
                        RawPropfindResult::Redirect => Err(StorageError::Transient(format!(
                            "WebDAV PROPFIND redirect loop on '{wire_path}'"
                        ))),
                        RawPropfindResult::HttpError {
                            status,
                            retry_after_secs,
                            detail,
                        } => Err(map_webdav_http_status(
                            status,
                            &detail,
                            path_for_err,
                            retry_after_secs,
                            is_root_op,
                        )),
                    }
                }
            }
            RawPropfindResult::HttpError {
                status,
                retry_after_secs,
                detail,
            } => Err(map_webdav_http_status(
                status,
                &detail,
                path_for_err,
                retry_after_secs,
                is_root_op,
            )),
        }
    }
}

use crate::common::sort_scan_issues;

fn parsed_entry_to_file_entry(path: &RelPath, parsed: ParsedDavEntry) -> FileEntry {
    FileEntry {
        path: path.clone(),
        kind: parsed.kind,
        size: parsed.size,
        mtime_ms: parsed.mtime_ms,
        file_id: None,
        etag: parsed.etag,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    }
}

fn retry_after_from_reqwest(resp: &reqwest::Response) -> Option<u64> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_retry_after_secs)
}

enum RawPropfindResult {
    Ok(Vec<ParsedDavEntry>),
    Redirect,
    HttpError {
        status: u16,
        retry_after_secs: Option<u64>,
        detail: String,
    },
}

async fn send_dav_request(
    endpoint: &WebDavEndpoint,
    req: reqwest::RequestBuilder,
    op_label: &str,
    is_root_op: bool,
    cancellable: bool,
) -> Result<reqwest::Response, StorageError> {
    let map_cancel = |msg: &str| {
        if is_root_op {
            StorageError::RootUnavailable(msg.to_owned())
        } else {
            StorageError::Transient(msg.to_owned())
        }
    };
    let effective_cancel = cancellable && !sumsync_storage::is_in_cleanup_scope();
    if effective_cancel && endpoint.is_cancelled() {
        return Err(map_cancel(&format!("WebDAV {op_label} cancelled")));
    }
    let send_res = if effective_cancel {
        tokio::select! {
            biased;
            () = endpoint.wait_for_cancel() => {
                return Err(map_cancel(&format!("WebDAV {op_label} cancelled in flight")));
            }
            res = req.send() => res,
        }
    } else {
        req.send().await
    };
    send_res.map_err(|err| {
        let msg = format_http_transport_error(
            err,
            op_label,
            endpoint.connect_timeout,
            endpoint.read_timeout,
        );
        if is_root_op {
            StorageError::RootUnavailable(msg)
        } else {
            StorageError::Transient(msg)
        }
    })
}

async fn send_propfind_raw(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    depth: &str,
    is_root_op: bool,
) -> Result<RawPropfindResult, StorageError> {
    let session = PropfindSession::from_endpoint(endpoint).await?;
    session.send_propfind(wire_path, depth, is_root_op).await
}

async fn webdav_propfind_entries(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    depth: &str,
    is_root_op: bool,
    path_for_err: Option<&RelPath>,
) -> Result<Vec<ParsedDavEntry>, StorageError> {
    let session = PropfindSession::from_endpoint(endpoint).await?;
    session
        .propfind_entries(wire_path, depth, is_root_op, path_for_err)
        .await
}

/// Checks resource metadata using our panic-free RFC 4918 `PROPFIND Depth: 0` parser.
pub(super) async fn stat_wire(
    endpoint: &WebDavEndpoint,
    path: &RelPath,
    wire: &str,
    is_dir_hint: bool,
) -> Result<Option<FileEntry>, StorageError> {
    let first = send_propfind_raw(endpoint, wire, "0", false).await?;
    let parsed = match first {
        RawPropfindResult::Ok(entries) => entries,
        RawPropfindResult::Redirect | RawPropfindResult::HttpError { status: 404, .. }
            if !is_dir_hint && !wire.ends_with('/') =>
        {
            // Apache mod_dav redirects `PROPFIND /dir` -> `301 /dir/`; retry with trailing `/`.
            let dir_wire = dir_wire_path(wire);
            match send_propfind_raw(endpoint, &dir_wire, "0", false).await? {
                RawPropfindResult::Ok(entries) => entries,
                RawPropfindResult::HttpError { status: 404, .. } => return Ok(None),
                RawPropfindResult::Redirect => {
                    return Err(StorageError::Transient(format!(
                        "WebDAV PROPFIND redirect loop on '{wire}'"
                    )));
                }
                RawPropfindResult::HttpError {
                    status,
                    retry_after_secs,
                    detail,
                } => {
                    return Err(map_webdav_http_status(
                        status,
                        &detail,
                        Some(path),
                        retry_after_secs,
                        false,
                    ));
                }
            }
        }
        RawPropfindResult::HttpError { status: 404, .. } => return Ok(None),
        RawPropfindResult::Redirect => {
            return Err(StorageError::Transient(format!(
                "unexpected redirect on WebDAV PROPFIND '{wire}'"
            )));
        }
        RawPropfindResult::HttpError {
            status,
            retry_after_secs,
            detail,
        } => {
            return Err(map_webdav_http_status(
                status,
                &detail,
                Some(path),
                retry_after_secs,
                false,
            ));
        }
    };

    let Some(entry) = parsed.into_iter().next() else {
        return Err(StorageError::Transient(format!(
            "WebDAV PROPFIND for '{path}' returned empty multistatus"
        )));
    };
    Ok(Some(parsed_entry_to_file_entry(path, entry)))
}

struct MoveRawResponse {
    status: u16,
    retry_after_secs: Option<u64>,
    meta: DavResponseMeta,
}

async fn send_move_once(
    endpoint: &WebDavEndpoint,
    from_wire: &str,
    to_wire: &str,
    overwrite: &'static str,
    if_match: Option<&str>,
    dest_if_etag: Option<&str>,
) -> Result<MoveRawResponse, StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let src_url = endpoint.full_url_for_wire(from_wire);
    let dst_url = endpoint.full_url_for_wire(to_wire);
    let method = reqwest::Method::from_bytes(b"MOVE")
        .map_err(|e| StorageError::Permanent(format!("invalid MOVE method: {e}")))?;
    let if_hdr = dest_if_etag.map(|dst_etag| format_rfc4918_if_header(&dst_url, dst_etag));
    let op_label = format!("MOVE '{from_wire}' -> '{to_wire}'");

    let mut req = client
        .request(method, &src_url)
        .header("Destination", &dst_url)
        .header("Overwrite", overwrite);
    if let Some(ref auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    if let Some(ref if_val) = if_hdr {
        req = req.header("If", if_val);
    }

    let resp = send_dav_request(endpoint, req, &op_label, false, true).await?;
    let status = resp.status().as_u16();
    let retry_after_secs = retry_after_from_reqwest(&resp);
    let meta = DavResponseMeta::from_reqwest(&resp);
    Ok(MoveRawResponse {
        status,
        retry_after_secs,
        meta,
    })
}

async fn send_move_raw(
    endpoint: &WebDavEndpoint,
    from_wire: &str,
    to_wire: &str,
    overwrite: &'static str,
    if_match: Option<&str>,
    dest_if_etag: Option<&str>,
) -> Result<MoveRawResponse, StorageError> {
    let op_label = format!("MOVE '{from_wire}' -> '{to_wire}'");
    let mut attempt = 0_u32;

    loop {
        let resp = match send_move_once(
            endpoint,
            from_wire,
            to_wire,
            overwrite,
            if_match,
            dest_if_etag,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if !is_retryable_storage_error(&err, false)
                    || is_cancel_active(endpoint.cancel.as_ref())
                    || !endpoint.retry_policy.should_retry(attempt, true)
                {
                    return Err(err);
                }
                let delay = endpoint.retry_policy.jittered_delay(attempt, None);
                attempt = attempt.saturating_add(1);
                if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "WebDAV {op_label} cancelled during retry backoff"
                    )));
                }
                continue;
            }
        };
        if is_retryable_http_status(resp.status)
            && !is_cancel_active(endpoint.cancel.as_ref())
            && endpoint.retry_policy.should_retry(attempt, true)
        {
            let retry_after = resp.retry_after_secs.map(Duration::from_secs);
            let delay = endpoint.retry_policy.jittered_delay(attempt, retry_after);
            attempt = attempt.saturating_add(1);
            if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                return Err(StorageError::Transient(format!(
                    "WebDAV {op_label} cancelled during retry backoff"
                )));
            }
            continue;
        }
        return Ok(resp);
    }
}

/// Sends a `MOVE` with bounded `RetryPolicy` retries, re-verifying source/destination via
/// `stat_wire` + `verify_expected_state` whenever the corresponding strong server-side
/// precondition header (`If-Match` / RFC 4918 `If:`) is absent (**I2** / **I12**).
///
/// When `verify_before_first` is `true`, also verifies `reverify_src`/`reverify_dst` strictly
/// before the initial `MOVE` attempt (used by atomic `write_stream` after `before_commit` and
/// by missing-parent `404`/`409` replays after `ensure_parent_dirs`).
#[allow(clippy::too_many_arguments)]
async fn send_move_reverified(
    endpoint: &WebDavEndpoint,
    from_wire: &str,
    to_wire: &str,
    overwrite: &'static str,
    if_match: Option<&str>,
    dest_if_etag: Option<&str>,
    reverify_src: Option<(
        &RelPath,
        &ExpectedEntryState,
        &sumsync_model::EndpointCapabilities,
    )>,
    reverify_dst: Option<(
        &RelPath,
        &ExpectedEntryState,
        &sumsync_model::EndpointCapabilities,
    )>,
    verify_before_first: bool,
) -> Result<MoveRawResponse, StorageError> {
    if reverify_src.is_none() && reverify_dst.is_none() {
        return send_move_raw(
            endpoint,
            from_wire,
            to_wire,
            overwrite,
            if_match,
            dest_if_etag,
        )
        .await;
    }

    if verify_before_first {
        if let Some((src_path, expected_src, caps)) = reverify_src {
            let actual_src = stat_wire(endpoint, src_path, from_wire, false).await?;
            verify_expected_state(src_path, expected_src, actual_src.as_ref(), caps)?;
        }
        if let Some((dst_path, expected_dst, caps)) = reverify_dst {
            let actual_final = stat_wire(endpoint, dst_path, to_wire, false).await?;
            verify_expected_state(dst_path, expected_dst, actual_final.as_ref(), caps)?;
        }
    }

    let op_label = format!("MOVE '{from_wire}' -> '{to_wire}'");
    let mut attempt = 0_u32;

    loop {
        let resp = match send_move_once(
            endpoint,
            from_wire,
            to_wire,
            overwrite,
            if_match,
            dest_if_etag,
        )
        .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if !is_retryable_storage_error(&err, false)
                    || is_cancel_active(endpoint.cancel.as_ref())
                    || !endpoint.retry_policy.should_retry(attempt, true)
                {
                    return Err(err);
                }
                let delay = endpoint.retry_policy.jittered_delay(attempt, None);
                attempt = attempt.saturating_add(1);
                if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "WebDAV {op_label} cancelled during retry backoff"
                    )));
                }
                if let Some((src_path, expected_src, caps)) = reverify_src {
                    let actual_src = stat_wire(endpoint, src_path, from_wire, false).await?;
                    verify_expected_state(src_path, expected_src, actual_src.as_ref(), caps)?;
                }
                if let Some((dst_path, expected_dst, caps)) = reverify_dst {
                    let actual_dst = stat_wire(endpoint, dst_path, to_wire, false).await?;
                    verify_expected_state(dst_path, expected_dst, actual_dst.as_ref(), caps)?;
                }
                continue;
            }
        };
        if is_retryable_http_status(resp.status)
            && !is_cancel_active(endpoint.cancel.as_ref())
            && endpoint.retry_policy.should_retry(attempt, true)
        {
            let retry_after = resp.retry_after_secs.map(Duration::from_secs);
            let delay = endpoint.retry_policy.jittered_delay(attempt, retry_after);
            attempt = attempt.saturating_add(1);
            if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                return Err(StorageError::Transient(format!(
                    "WebDAV {op_label} cancelled during retry backoff"
                )));
            }
            if let Some((src_path, expected_src, caps)) = reverify_src {
                let actual_src = stat_wire(endpoint, src_path, from_wire, false).await?;
                verify_expected_state(src_path, expected_src, actual_src.as_ref(), caps)?;
            }
            if let Some((dst_path, expected_dst, caps)) = reverify_dst {
                let actual_dst = stat_wire(endpoint, dst_path, to_wire, false).await?;
                verify_expected_state(dst_path, expected_dst, actual_dst.as_ref(), caps)?;
            }
            continue;
        }
        return Ok(resp);
    }
}

/// Validates that a mutating WebDAV HTTP response (`PUT` / `MOVE` / `DELETE`) returned `2xx`.
/// Fails closed with `StorageError::Transient` on `3xx` redirects or unexpected `< 200` statuses.
fn check_dav_2xx_status(
    method: &str,
    status: u16,
    wire_path: &str,
    path: Option<&RelPath>,
    retry_after_secs: Option<u64>,
) -> Result<(), StorageError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    if status >= 400 {
        return Err(map_webdav_http_status(
            status,
            &format!("{method} '{wire_path}' returned HTTP {status}"),
            path,
            retry_after_secs,
            false,
        ));
    }
    Err(StorageError::Transient(format!(
        "{method} '{wire_path}' returned unexpected non-2xx HTTP {status}"
    )))
}

/// Streams a `PUT` request directly from `stream` using bounded `64 KiB` chunks (`<= 256 KiB`
/// in flight), computing streaming `Blake3`, enforcing `bytes_written > total_size` inside the
/// read loop (`docs/SPEC.md` §13), and withholding the final chunk until `before_commit` (when
/// provided) succeeds (**I12**).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn stream_put_with_hash(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    path_for_err: &RelPath,
    total_size: u64,
    mut stream: BoxAsyncRead,
    if_match: Option<&str>,
    if_none_match: Option<&'static str>,
    before_commit: Option<PreCommitHook>,
) -> Result<(u64, ContentHash, Option<ContentHash>, DavResponseMeta), StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(wire_path);

    let mut req = client
        .put(&url)
        .header(reqwest::header::CONTENT_LENGTH, total_size);
    if let Some(auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(&auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    if let Some(inm) = if_none_match {
        req = req.header(reqwest::header::IF_NONE_MATCH, inm);
    }

    if total_size == 0 {
        if endpoint.is_cancelled() {
            return Err(StorageError::Transient(format!(
                "WebDAV PUT '{wire_path}' cancelled"
            )));
        }
        let mut buf = [0u8; 1];
        let n = stream.read(&mut buf).await.map_err(|err| {
            StorageError::Transient(format!("error reading source stream: {err}"))
        })?;
        if n > 0 {
            return Err(StorageError::VerificationMismatch {
                path: path_for_err.clone(),
                expected: "0 bytes".to_owned(),
                actual: format!(">0 bytes (read {n} bytes)"),
            });
        }
        let has_hook = before_commit.is_some();
        let hook_hash = if let Some(hook) = before_commit {
            hook.run().await?
        } else {
            None
        };
        let op_label = format!("PUT '{wire_path}'");
        // When `before_commit` ran and returned `Ok`, let the commit request finish without
        // racing `cancel`; temp-file uploads (`before_commit == None`) stay cancellable.
        let resp = send_dav_request(
            endpoint,
            req.body(Bytes::new()),
            &op_label,
            false,
            !has_hook,
        )
        .await?;
        let status = resp.status().as_u16();
        check_dav_2xx_status(
            "PUT",
            status,
            wire_path,
            Some(path_for_err),
            retry_after_from_reqwest(&resp),
        )?;
        let meta = DavResponseMeta::from_reqwest(&resp);
        let hasher = ContentHasher::new(HashAlgorithm::Blake3);
        return Ok((0, hasher.finalize(), hook_hash, meta));
    }

    if endpoint.is_cancelled() {
        return Err(StorageError::Transient(format!(
            "WebDAV PUT '{wire_path}' cancelled"
        )));
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(UPLOAD_QUEUE_CAPACITY);
    let path_clone = path_for_err.clone();
    let cancel_watch = endpoint.cancel.clone();
    let commit_started = Arc::new(AtomicBool::new(false));
    let commit_started_pump = Arc::clone(&commit_started);
    let commit_notify = Arc::new(tokio::sync::Notify::new());
    let commit_notify_pump = Arc::clone(&commit_notify);
    let pump = tokio::spawn(async move {
        let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        let mut pending: Option<Bytes> = None;
        let mut bytes_written: u64 = 0;
        let mut sent_bytes: u64 = 0;

        loop {
            if cancel_watch.as_ref().is_some_and(|rx| *rx.borrow()) {
                let msg = format!("WebDAV PUT cancelled during stream read for '{path_clone}'");
                let _ = tx.send(Err(io::Error::other(msg.clone()))).await;
                return Err(StorageError::Transient(msg));
            }
            let n = match stream.read(&mut buf).await {
                Ok(n) => n,
                Err(err) => {
                    let msg = format!("error reading source stream: {err}");
                    let _ = tx.send(Err(io::Error::other(msg.clone()))).await;
                    return Err(StorageError::Transient(msg));
                }
            };
            if n == 0 {
                break;
            }
            let next_total = bytes_written.saturating_add(n as u64);
            if next_total > total_size {
                let err = StorageError::VerificationMismatch {
                    path: path_clone.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!(">{total_size} bytes"),
                };
                let _ = tx.send(Err(io::Error::other(err.to_string()))).await;
                return Err(err);
            }
            let chunk = Bytes::copy_from_slice(&buf[..n]);
            hasher.update(&chunk);
            bytes_written = next_total;

            // Withhold the newest chunk so the final byte(s) of `Content-Length` are NEVER sent
            // before `before_commit` runs at EOF (**I12**).
            if let Some(prev) = pending.replace(chunk) {
                let prev_len = prev.len() as u64;
                if tx.send(Ok(prev)).await.is_err() {
                    return Ok((bytes_written, sent_bytes, hasher.finalize(), None));
                }
                sent_bytes = sent_bytes.saturating_add(prev_len);
            }
        }

        if bytes_written != total_size {
            let err = StorageError::VerificationMismatch {
                path: path_clone,
                expected: format!("{total_size} bytes"),
                actual: format!("{bytes_written} bytes"),
            };
            let _ = tx.send(Err(io::Error::other(err.to_string()))).await;
            return Err(err);
        }

        let stream_hash = hasher.finalize();
        let hook_hash = if let Some(hook) = before_commit {
            match hook.run().await {
                Ok(h) => {
                    // Mark commit started BEFORE releasing the final chunk so cancellation stops
                    // aborting the in-flight commit once transmitted (I3/I4).
                    commit_started_pump.store(true, Ordering::Release);
                    commit_notify_pump.notify_waiters();
                    h
                }
                Err(err) => {
                    // Abort the incomplete `Content-Length` PUT body before committing (**I12**).
                    let _ = tx.send(Err(io::Error::other(err.to_string()))).await;
                    return Err(err);
                }
            }
        } else {
            None
        };

        if let Some(last) = pending {
            let last_len = last.len() as u64;
            if tx.send(Ok(last)).await.is_ok() {
                sent_bytes = sent_bytes.saturating_add(last_len);
            }
        }

        Ok((bytes_written, sent_bytes, stream_hash, hook_hash))
    });

    let delivered_bytes = Arc::new(AtomicU64::new(0));
    let eof_delivered = Arc::new(AtomicBool::new(false));
    let body = reqwest::Body::wrap_stream(ChannelBodyStream {
        rx,
        delivered_bytes: Arc::clone(&delivered_bytes),
        eof_delivered: Arc::clone(&eof_delivered),
    });
    let send_fut = req.body(body).send();
    tokio::pin!(send_fut);
    let send_res = loop {
        if commit_started.load(Ordering::Acquire) || sumsync_storage::is_in_cleanup_scope() {
            break send_fut.await;
        }
        tokio::select! {
            biased;
            res = &mut send_fut => break res,
            () = commit_notify.notified() => {}
            () = endpoint.wait_for_cancel() => {
                if commit_started.load(Ordering::Acquire) {
                    continue;
                }
                pump.abort();
                return Err(StorageError::Transient(format!(
                    "WebDAV PUT '{wire_path}' cancelled in flight"
                )));
            }
        }
    };

    // Wait for pump task to finish so stream errors / hook rejections / byte mismatches surface.
    let pump_res = pump.await.map_err(|err| {
        StorageError::Transient(format!("WebDAV upload stream task failed: {err}"))
    })?;
    let (bytes_written, sent_bytes, hash, hook_hash) = pump_res?;

    match send_res {
        Ok(resp) => {
            let status = resp.status().as_u16();
            check_dav_2xx_status(
                "PUT",
                status,
                wire_path,
                Some(path_for_err),
                retry_after_from_reqwest(&resp),
            )?;
            // Never accept an early `2xx` response before `ChannelBodyStream::poll_next`
            // actually yielded every byte of the upload (catches unread chunks dropped in `rx`).
            // Note: because `Content-Length: total_size` is set, `hyper` completes the request
            // immediately after the final byte is yielded and does NOT necessarily issue an
            // extra `poll_next` to observe `Poll::Ready(None)`.
            let yielded = delivered_bytes.load(Ordering::Acquire);
            let saw_eof = eof_delivered.load(Ordering::Acquire);
            if bytes_written != total_size || sent_bytes != total_size || yielded != total_size {
                return Err(StorageError::VerificationMismatch {
                    path: path_for_err.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!(
                        "{yielded} bytes yielded (eof={saw_eof}, {sent_bytes} queued, {bytes_written} read)"
                    ),
                });
            }
            let meta = DavResponseMeta::from_reqwest(&resp);
            Ok((bytes_written, hash, hook_hash, meta))
        }
        Err(err) => Err(StorageError::Transient(format_http_transport_error(
            err,
            &format!("PUT '{wire_path}'"),
            endpoint.connect_timeout,
            endpoint.read_timeout,
        ))),
    }
}

/// Reads a bounded payload (`<= WEBDAV_STREAM_BUFFER_BYTES`) with streaming `Blake3` and an
/// in-loop `bytes_written > total_size` guard (used ONLY for small non-atomic `PUT`s so
/// `before_commit` executes strictly before touching the target, **I12**).
async fn read_bounded_with_hash(
    endpoint: &WebDavEndpoint,
    mut stream: BoxAsyncRead,
    path: &RelPath,
    total_size: u64,
) -> Result<(Bytes, ContentHash), StorageError> {
    if total_size > WEBDAV_STREAM_BUFFER_BYTES as u64 {
        return Err(StorageError::Permanent(format!(
            "bounded read exceeds WEBDAV_STREAM_BUFFER_BYTES ({WEBDAV_STREAM_BUFFER_BYTES})"
        )));
    }
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let capacity = usize::try_from(total_size).unwrap_or(0);
    let mut collected = BytesMut::with_capacity(capacity);
    let mut bytes_written: u64 = 0;

    loop {
        if endpoint.is_cancelled() {
            return Err(StorageError::Transient(format!(
                "WebDAV upload cancelled while reading '{path}'"
            )));
        }
        let n = stream.read(&mut buf).await.map_err(|err| {
            StorageError::Transient(format!("error reading source stream: {err}"))
        })?;
        if n == 0 {
            break;
        }
        let next_total = bytes_written.saturating_add(n as u64);
        if next_total > total_size {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!(">{total_size} bytes"),
            });
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        collected.extend_from_slice(chunk);
        bytes_written = next_total;
    }

    if bytes_written != total_size {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: format!("{total_size} bytes"),
            actual: format!("{bytes_written} bytes"),
        });
    }

    Ok((collected.freeze(), hasher.finalize()))
}

struct PutRawResponse {
    status: u16,
    retry_after_secs: Option<u64>,
    meta: DavResponseMeta,
}

async fn send_put_raw(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    payload: Bytes,
    if_match: Option<&str>,
    if_none_match: Option<&'static str>,
) -> Result<PutRawResponse, StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(wire_path);
    let mut req = client
        .put(&url)
        .header(reqwest::header::CONTENT_LENGTH, payload.len());
    if let Some(auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(&auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    if let Some(inm) = if_none_match {
        req = req.header(reqwest::header::IF_NONE_MATCH, inm);
    }

    let op_label = format!("PUT '{wire_path}'");
    let resp = send_dav_request(endpoint, req.body(payload), &op_label, false, true).await?;
    let meta = DavResponseMeta::from_reqwest(&resp);
    Ok(PutRawResponse {
        status: resp.status().as_u16(),
        retry_after_secs: retry_after_from_reqwest(&resp),
        meta,
    })
}

/// Sends a buffered `PUT` (`<= 8 MiB`) with bounded `RetryPolicy` retries on transient HTTP
/// statuses (`408`/`429`/`500`/`502`/`503`/`504`) and transport errors (§8.3.5, §8.4.2).
///
/// **Precondition re-verification after backoff (I2 / I4 / I12):**
/// - For `If-None-Match: *` on servers where `!endpoint.supports_if_none_match()`, sleeps FIRST
///   and then re-runs `stat_wire` immediately before EVERY retry (including `429`/`503` retries),
///   failing closed with `PreconditionFailed` if the resource now exists.
/// - For unconditional overwrite `PUT`s (`if_match == None && if_none_match == None`) when
///   `expected_unconditional` is provided, sleeps FIRST and then re-verifies `stat_wire` +
///   `verify_expected_state` immediately before EVERY retry.
async fn send_put_with_retry(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    path_for_err: &RelPath,
    payload: Bytes,
    if_match: Option<&str>,
    if_none_match: Option<&'static str>,
    expected_unconditional: Option<(&ExpectedEntryState, &sumsync_model::EndpointCapabilities)>,
) -> Result<PutRawResponse, StorageError> {
    let op_label = format!("PUT '{wire_path}'");
    let mut attempt = 0_u32;

    loop {
        let res = send_put_raw(
            endpoint,
            wire_path,
            payload.clone(),
            if_match,
            if_none_match,
        )
        .await;

        let retry_after = match res {
            Ok(resp) => {
                if !is_retryable_http_status(resp.status) {
                    return Ok(resp);
                }
                if is_cancel_active(endpoint.cancel.as_ref())
                    || !endpoint.retry_policy.should_retry(attempt, true)
                {
                    return Ok(resp);
                }
                resp.retry_after_secs.map(Duration::from_secs)
            }
            Err(err) => {
                if !is_retryable_storage_error(&err, false)
                    || is_cancel_active(endpoint.cancel.as_ref())
                    || !endpoint.retry_policy.should_retry(attempt, true)
                {
                    return Err(err);
                }
                None
            }
        };

        // Sleep FIRST so re-verification reflects state immediately before the retry attempt.
        let delay = endpoint.retry_policy.jittered_delay(attempt, retry_after);
        attempt = attempt.saturating_add(1);
        if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
            return Err(StorageError::Transient(format!(
                "WebDAV {op_label} cancelled during retry backoff"
            )));
        }

        if if_none_match == Some("*") && !endpoint.supports_if_none_match() {
            match stat_wire(endpoint, path_for_err, wire_path, false).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(StorageError::PreconditionFailed {
                        path: path_for_err.clone(),
                        reason: format!(
                            "resource exists at '{wire_path}' before If-None-Match: * PUT retry on unverified server; refusing to clobber"
                        ),
                    });
                }
                Err(stat_err) => return Err(stat_err),
            }
        } else if if_match.is_none()
            && if_none_match.is_none()
            && let Some((expected, caps)) = expected_unconditional
        {
            let actual = stat_wire(endpoint, path_for_err, wire_path, false).await?;
            verify_expected_state(path_for_err, expected, actual.as_ref(), caps)?;
        }
    }
}

async fn send_put_bytes(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    path_for_err: &RelPath,
    payload: Bytes,
    if_match: Option<&str>,
    if_none_match: Option<&'static str>,
) -> Result<DavResponseMeta, StorageError> {
    let resp = send_put_with_retry(
        endpoint,
        wire_path,
        path_for_err,
        payload,
        if_match,
        if_none_match,
        None,
    )
    .await?;
    check_dav_2xx_status(
        "PUT",
        resp.status,
        wire_path,
        Some(path_for_err),
        resp.retry_after_secs,
    )?;
    Ok(resp.meta)
}

struct MkcolRawResponse {
    status: u16,
    retry_after_secs: Option<u64>,
}

async fn send_mkcol_raw(
    endpoint: &WebDavEndpoint,
    dir_wire: &str,
) -> Result<MkcolRawResponse, StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(dir_wire);
    let method = reqwest::Method::from_bytes(b"MKCOL")
        .map_err(|e| StorageError::Permanent(format!("invalid MKCOL method: {e}")))?;
    let op_label = format!("MKCOL '{dir_wire}'");
    let mut attempt = 0_u32;

    loop {
        let mut req = client.request(method.clone(), &url);
        if let Some(ref auth_val) = auth {
            req = req.header(
                reqwest::header::AUTHORIZATION,
                WebDavEndpoint::sensitive_auth_header(auth_val)?,
            );
        }

        let resp = match send_dav_request(endpoint, req, &op_label, false, true).await {
            Ok(resp) => resp,
            Err(err) => {
                if !is_cancel_active(endpoint.cancel.as_ref())
                    && endpoint.retry_policy.should_retry(attempt, true)
                {
                    let delay = endpoint.retry_policy.jittered_delay(attempt, None);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                        return Err(StorageError::Transient(format!(
                            "WebDAV {op_label} cancelled during retry backoff"
                        )));
                    }
                    continue;
                }
                return Err(err);
            }
        };
        let status = resp.status().as_u16();
        let retry_after_secs = retry_after_from_reqwest(&resp);
        if is_retryable_http_status(status)
            && !is_cancel_active(endpoint.cancel.as_ref())
            && endpoint.retry_policy.should_retry(attempt, true)
        {
            let retry_after = retry_after_secs.map(Duration::from_secs);
            let delay = endpoint.retry_policy.jittered_delay(attempt, retry_after);
            attempt = attempt.saturating_add(1);
            drop(resp);
            if sleep_backoff_cancellable(delay, endpoint.cancel.as_ref()).await {
                return Err(StorageError::Transient(format!(
                    "WebDAV {op_label} cancelled during retry backoff"
                )));
            }
            continue;
        }
        return Ok(MkcolRawResponse {
            status,
            retry_after_secs,
        });
    }
}

struct DeleteRawResponse {
    status: u16,
    retry_after_secs: Option<u64>,
}

async fn send_delete_once(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    if_match: Option<&str>,
    cancellable: bool,
) -> Result<DeleteRawResponse, StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(wire_path);
    let op_label = format!("DELETE '{wire_path}'");
    let mut req = client.delete(&url);
    if let Some(ref auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    let resp = send_dav_request(endpoint, req, &op_label, false, cancellable).await?;
    Ok(DeleteRawResponse {
        status: resp.status().as_u16(),
        retry_after_secs: retry_after_from_reqwest(&resp),
    })
}

async fn send_delete_raw(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    if_match: Option<&str>,
    cancellable: bool,
) -> Result<DeleteRawResponse, StorageError> {
    let op_label = format!("DELETE '{wire_path}'");
    let cancel_opt = if cancellable {
        endpoint.cancel.as_ref()
    } else {
        None
    };
    let mut attempt = 0_u32;

    loop {
        let resp = match send_delete_once(endpoint, wire_path, if_match, cancellable).await {
            Ok(resp) => resp,
            Err(err) => {
                if !is_retryable_storage_error(&err, false)
                    || is_cancel_active(cancel_opt)
                    || !endpoint.retry_policy.should_retry(attempt, true)
                {
                    return Err(err);
                }
                let delay = endpoint.retry_policy.jittered_delay(attempt, None);
                attempt = attempt.saturating_add(1);
                if sleep_backoff_cancellable(delay, cancel_opt).await {
                    return Err(StorageError::Transient(format!(
                        "WebDAV {op_label} cancelled during retry backoff"
                    )));
                }
                continue;
            }
        };
        if is_retryable_http_status(resp.status)
            && !is_cancel_active(cancel_opt)
            && endpoint.retry_policy.should_retry(attempt, true)
        {
            let retry_after = resp.retry_after_secs.map(Duration::from_secs);
            let delay = endpoint.retry_policy.jittered_delay(attempt, retry_after);
            attempt = attempt.saturating_add(1);
            if sleep_backoff_cancellable(delay, cancel_opt).await {
                return Err(StorageError::Transient(format!(
                    "WebDAV {op_label} cancelled during retry backoff"
                )));
            }
            continue;
        }
        return Ok(resp);
    }
}

/// Dynamically probes:
/// 1. `PUT If-None-Match: *` enforcement (`412 Precondition Failed` on an existing target),
/// 2. `MOVE Overwrite: F` no-clobber rejection (`412 Precondition Failed`), and
/// 3. atomic `PUT` temp + `MOVE Overwrite: T` + RFC 4918 §10.4 conditional `If:` enforcement
///    (§8.3.2),
///
/// reusing the single pair of CSPRNG nonce-scoped temp probe files with guaranteed cleanup.
///
/// Returns `(atomic_move_ok, supports_if_none_match)`.
async fn probe_atomic_and_inm(endpoint: &WebDavEndpoint, op: &Operator) -> (bool, bool) {
    let mut nonce_bytes = [0u8; 16];
    if getrandom::fill(&mut nonce_bytes).is_err() {
        return (false, false);
    }
    let mut nonce = String::with_capacity(32);
    for b in nonce_bytes {
        use std::fmt::Write as _;
        let _ = write!(nonce, "{b:02x}");
    }
    let (Ok(src), Ok(dst)) = (
        RelPath::new(temp_file_name(
            &endpoint.job8,
            &format!("atomprobe-{nonce}-src"),
        )),
        RelPath::new(temp_file_name(
            &endpoint.job8,
            &format!("atomprobe-{nonce}-dst"),
        )),
    ) else {
        return (false, false);
    };
    let bogus_etag = format!("\"sumsync-atomic-probe-bogus-{nonce}\"");

    let src_wire = src.as_str().to_owned();
    let dst_wire = dst.as_str().to_owned();

    let result =
        run_atomic_and_inm_probe(endpoint, op, &src, &dst, &src_wire, &dst_wire, &bogus_etag).await;

    // Guaranteed cleanup regardless of probe outcome.
    let _ = send_delete_raw(endpoint, &src_wire, None, false).await;
    let _ = send_delete_raw(endpoint, &dst_wire, None, false).await;
    result
}

async fn run_atomic_and_inm_probe(
    endpoint: &WebDavEndpoint,
    op: &Operator,
    src_rel: &RelPath,
    dst_rel: &RelPath,
    src_wire: &str,
    dst_wire: &str,
    bogus_etag: &str,
) -> (bool, bool) {
    // 1. Create `src_wire` exclusively.
    if send_put_bytes(
        endpoint,
        src_wire,
        src_rel,
        Bytes::from_static(ATOMIC_PROBE_SRC_MARKER),
        None,
        Some("*"),
    )
    .await
    .is_err()
    {
        return (false, false);
    }

    // 2. Verify whether `PUT If-None-Match: *` strictly rejects an existing target with 412.
    //    Reuses `src_wire` with the same marker bytes so even if the server ignores
    //    `If-None-Match: *`, `src_wire` remains intact for the atomic MOVE probe below.
    let supports_inm = send_put_raw(
        endpoint,
        src_wire,
        Bytes::from_static(ATOMIC_PROBE_SRC_MARKER),
        None,
        Some("*"),
    )
    .await
    .is_ok_and(|resp| resp.status == 412);

    // 3. Create `dst_wire` exclusively.
    let Ok(dst_put_meta) = send_put_bytes(
        endpoint,
        dst_wire,
        dst_rel,
        Bytes::from_static(ATOMIC_PROBE_DST_MARKER),
        None,
        Some("*"),
    )
    .await
    else {
        return (false, supports_inm);
    };

    // 4. Verify `MOVE Overwrite: F` refuses to clobber an existing destination (412).
    let Ok(no_clobber_mv) = send_move_raw(endpoint, src_wire, dst_wire, "F", None, None).await
    else {
        return (false, supports_inm);
    };
    if no_clobber_mv.status != 412 {
        return (false, supports_inm);
    }

    // Resolve strong ETag for destination if PUT omitted it.
    let dst_strong_etag = match strong_if_match_value(dst_put_meta.etag.as_deref()) {
        Some(etag) => Some(etag),
        None => stat_wire(endpoint, dst_rel, dst_wire, false)
            .await
            .ok()
            .flatten()
            .and_then(|e| strong_if_match_value(e.etag.as_deref())),
    };

    // If the server exposes a strong ETag, verify it enforces RFC 4918 §10.4 tagged-list `If:`
    // preconditions on `MOVE Overwrite: T` (bogus ETag MUST return 412).
    if dst_strong_etag.is_some() {
        let Ok(bogus_mv) =
            send_move_raw(endpoint, src_wire, dst_wire, "T", None, Some(bogus_etag)).await
        else {
            return (false, supports_inm);
        };
        if bogus_mv.status != 412 {
            return (false, supports_inm);
        }
    }

    // Issue MOVE with Overwrite: T (and matching RFC 4918 `If:` when strong ETag exists).
    let Ok(mv) = send_move_raw(
        endpoint,
        src_wire,
        dst_wire,
        "T",
        None,
        dst_strong_etag.as_deref(),
    )
    .await
    else {
        return (false, supports_inm);
    };
    if !matches!(mv.status, 201 | 204) {
        return (false, supports_inm);
    }

    // Destination MUST contain the source marker bytes.
    let (read_res, _) = with_http_context(HttpRequestOverrides::default(), op.read(dst_wire)).await;
    let Ok(buf) = read_res else {
        return (false, supports_inm);
    };
    if buf.to_bytes().as_ref() != ATOMIC_PROBE_SRC_MARKER {
        return (false, supports_inm);
    }

    // Source MUST no longer exist.
    let src_gone = matches!(
        stat_wire(endpoint, src_rel, src_wire, false).await,
        Ok(None)
    );
    (src_gone, supports_inm)
}

/// Ensures `dir_wire` (and all missing ancestor collections) exist, skipping cached entries
/// unless `bypass_cache` is `true`. Returns `true` if any `MKCOL` was elided via the cache.
async fn ensure_dir_cached(
    endpoint: &WebDavEndpoint,
    dir_wire: &str,
    rel: &RelPath,
    bypass_cache: bool,
) -> Result<bool, StorageError> {
    let target = dir_wire_path(dir_wire);
    if target == "/" {
        return Ok(false);
    }
    if !bypass_cache && endpoint.is_dir_ensured(&target) {
        return Ok(true);
    }

    let ancestors = dir_ancestors(&target);
    let mut skip_cache = bypass_cache;
    let mut skipped_any = false;
    let mut retried_after_409 = false;
    let mut idx = 0;

    while idx < ancestors.len() {
        let seg = &ancestors[idx];
        if !skip_cache && endpoint.is_dir_ensured(seg) {
            skipped_any = true;
            idx += 1;
            continue;
        }
        let resp = send_mkcol_raw(endpoint, seg).await?;
        if (200..300).contains(&resp.status) || resp.status == 405 {
            endpoint.mark_dir_ensured(seg);
            idx += 1;
            continue;
        }
        if resp.status == 409 && skipped_any && !retried_after_409 {
            // A cached ancestor collection was removed externally; invalidate and retry once.
            endpoint.invalidate_dir_cache(&ancestors[0]);
            retried_after_409 = true;
            skip_cache = true;
            idx = 0;
            continue;
        }
        return Err(map_webdav_http_status(
            resp.status,
            &format!("MKCOL '{seg}' returned HTTP {}", resp.status),
            Some(rel),
            resp.retry_after_secs,
            false,
        ));
    }

    Ok(skipped_any && !retried_after_409)
}

async fn ensure_parent_dirs(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    rel: &RelPath,
    bypass_cache: bool,
) -> Result<bool, StorageError> {
    let parent = parent_dir_wire(wire_path);
    if parent == "/" {
        return Ok(false);
    }
    ensure_dir_cached(endpoint, &parent, rel, bypass_cache).await
}

/// Non-recursive directory listing (`StorageEndpoint::list_dir` / `list_root_dir`) via RFC 4918
/// `PROPFIND Depth: 1`, enforcing NFC normalization and failing closed on NFC collisions and
/// permission errors (`docs/specs/storage.md` §4).
#[allow(clippy::too_many_lines)]
async fn list_dir_impl(
    endpoint: &WebDavEndpoint,
    path: Option<&RelPath>,
) -> Result<Option<Vec<FileEntry>>, StorageError> {
    let root_abs = endpoint.rooted_abs_path("/");
    let (parent_wire, is_root) = if let Some(p) = path {
        let wire = endpoint.wire_path(p);
        let Some(existing) = stat_wire(endpoint, p, &wire, false).await? else {
            return Ok(None);
        };
        if existing.kind != EntryKind::Directory {
            return Ok(None);
        }
        (dir_wire_path(&wire), false)
    } else {
        ("/".to_owned(), true)
    };

    let session = PropfindSession::from_endpoint(endpoint).await?;
    let raw_entries = match session.send_propfind(&parent_wire, "1", is_root).await? {
        RawPropfindResult::Ok(entries) => entries,
        RawPropfindResult::Redirect => {
            return Err(StorageError::Transient(format!(
                "unexpected redirect on WebDAV PROPFIND '{parent_wire}'"
            )));
        }
        RawPropfindResult::HttpError { status: 404, .. } if !is_root => return Ok(None),
        RawPropfindResult::HttpError {
            status,
            retry_after_secs,
            detail,
        } => {
            return Err(map_webdav_http_status(
                status,
                &detail,
                path,
                retry_after_secs,
                is_root,
            ));
        }
    };

    let parent_abs = endpoint.rooted_abs_path(&parent_wire);
    let mut by_raw_name: BTreeMap<String, ParsedDavEntry> = BTreeMap::new();
    for item in raw_entries {
        let classified =
            classify_propfind_href(&item.href_path, &root_abs, &parent_abs).map_err(|err| {
                StorageError::Transient(format!(
                    "WebDAV PROPFIND for '{parent_wire}' returned invalid/out-of-root entry (fail closed): {err}"
                ))
            })?;
        let HrefMatch::Child(raw_seg) = classified else {
            continue;
        };
        by_raw_name.insert(raw_seg, item);
    }

    let normalized = normalize_sibling_names(by_raw_name.keys());
    for issue in normalized.issues {
        match issue {
            ScanIssue::NormalizationCollision {
                normalized_path,
                raw_names,
            } => {
                let full_path = match path {
                    Some(p) => p.join_path(&normalized_path),
                    None => normalized_path,
                };
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{full_path}': {raw_names:?}"
                )));
            }
            ScanIssue::InvalidLocalPath { raw_path, reason } => {
                return Err(StorageError::Permanent(format!(
                    "invalid WebDAV child name '{raw_path}': {reason}"
                )));
            }
            ScanIssue::PermissionDenied { .. } => {}
        }
    }

    let mut children = Vec::with_capacity(normalized.unique.len());
    let mut new_raw_rels: Vec<(RelPath, String)> = Vec::new();
    for (nfc_seg, raw_seg) in normalized.unique {
        let Some(item) = by_raw_name.remove(&raw_seg) else {
            continue;
        };
        let child_rel = match path {
            Some(p) => p.join_path(&nfc_seg),
            None => nfc_seg,
        };
        let raw_rel_str = if parent_wire == "/" {
            raw_seg.clone()
        } else {
            format!("{}/{raw_seg}", parent_wire.trim_matches('/'))
        };
        if raw_rel_str != child_rel.as_str() {
            new_raw_rels.push((child_rel.clone(), raw_rel_str));
        }
        children.push(parsed_entry_to_file_entry(&child_rel, item));
    }

    if !new_raw_rels.is_empty() {
        let mut st = endpoint.write_state();
        for (rel_p, raw_p) in new_raw_rels {
            st.raw_rel.insert(rel_p, raw_p);
        }
    }

    Ok(Some(children))
}

// ============================================================================
// StorageEndpoint implementation
// ============================================================================

#[async_trait]
#[allow(clippy::too_many_lines)]
impl StorageEndpoint for WebDavEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.capabilities_snapshot()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let op = self.operator().await?;

        // 1. Verify root reachability via panic-free RFC 4918 PROPFIND Depth: 1 (**I8** / **I10**).
        let root_entries = webdav_propfind_entries(self, "/", "1", true, None).await?;
        let root_abs = self.rooted_abs_path("/");
        for item in &root_entries {
            classify_propfind_href(&item.href_path, &root_abs, &root_abs).map_err(|err| {
                StorageError::RootUnavailable(format!(
                    "WebDAV root '{}' returned invalid href in PROPFIND: {err}",
                    self.normalized_root
                ))
            })?;
        }

        // 2. Dynamic case-sensitivity probe (§8.3.1, Invariant I6).
        let case_mode = probe_case_sensitivity(self, &self.job_id).await;
        self.set_case_folding(case_mode);

        // 3. Dynamic atomic `PUT` temp + `MOVE Overwrite: F/T` + RFC 4918 `If:` + `PUT
        //    If-None-Match: *` probe (§8.3.2).
        let (atomic_ok, inm_ok) = probe_atomic_and_inm(self, op).await;
        self.set_atomic_rename(atomic_ok);
        self.set_supports_if_none_match(inm_ok);

        let fingerprint = format!(
            "webdav:{}:{}",
            self.config.endpoint_url.trim_end_matches('/'),
            self.normalized_root
        );
        self.set_root_fingerprint(fingerprint.clone());

        Ok(RootInfo {
            fingerprint,
            root_id: None,
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let mut entries: BTreeMap<RelPath, FileEntry> = BTreeMap::new();
        let mut issues: Vec<ScanIssue> = Vec::new();
        let mut pruned_excluded_dirs: BTreeSet<RelPath> = BTreeSet::new();
        let mut new_raw_rel = std::collections::HashMap::new();
        let mut discovered_dirs: Vec<String> = Vec::new();

        let root_abs = self.rooted_abs_path("/");
        let session = PropfindSession::from_endpoint(self).await?;
        let max_concurrency = self.max_concurrency.max(1);

        // Fetch root first so root 404 / 403 / RootUnavailable fail immediately without spawning.
        let root_entries = session.propfind_entries("/", "1", true, None).await?;

        let mut queue: VecDeque<(Option<RelPath>, String)> = VecDeque::new();
        let mut join_set: JoinSet<(
            Option<RelPath>,
            String,
            Result<Vec<ParsedDavEntry>, StorageError>,
        )> = JoinSet::new();

        let mut pending_results: VecDeque<(
            Option<RelPath>,
            String,
            Result<Vec<ParsedDavEntry>, StorageError>,
        )> = VecDeque::new();
        pending_results.push_back((None, "/".to_owned(), Ok(root_entries)));

        loop {
            while let Some((nfc_parent, raw_parent_wire, prop_res)) = pending_results.pop_front() {
                let raw_entries = match prop_res {
                    Ok(list) => list,
                    Err(StorageError::PermissionDenied(reason)) => {
                        if let Some(parent_rel) = nfc_parent {
                            // **I10**: unreadable subtree barrier — record and continue siblings.
                            issues.push(ScanIssue::PermissionDenied {
                                path: parent_rel,
                                is_directory: true,
                                message: reason,
                            });
                            continue;
                        }
                        join_set.abort_all();
                        return Err(StorageError::PermissionDenied(reason));
                    }
                    // Subdirectory 404 (Transient), XML parse errors, and all other errors fail closed!
                    Err(err) => {
                        join_set.abort_all();
                        return Err(err);
                    }
                };

                if raw_parent_wire != "/" {
                    discovered_dirs.push(raw_parent_wire.clone());
                }

                let parent_abs = self.rooted_abs_path(&raw_parent_wire);
                let mut by_raw_name: BTreeMap<String, ParsedDavEntry> = BTreeMap::new();
                for item in raw_entries {
                    let classified =
                        classify_propfind_href(&item.href_path, &root_abs, &parent_abs).map_err(
                            |err| {
                                join_set.abort_all();
                                StorageError::Transient(format!(
                                    "WebDAV PROPFIND for '{raw_parent_wire}' returned invalid/out-of-root entry (fail closed): {err}"
                                ))
                            },
                        )?;
                    let HrefMatch::Child(raw_seg) = classified else {
                        // Exact self-entry match only.
                        continue;
                    };
                    if is_system_scan_entry(&raw_seg, &self.version_folder) {
                        continue;
                    }
                    by_raw_name.insert(raw_seg, item);
                }
                options.record_discovered(by_raw_name.len());

                let normalized = normalize_sibling_names(by_raw_name.keys());
                for issue in normalized.issues {
                    let prefixed = match (&nfc_parent, issue) {
                        (
                            Some(parent),
                            ScanIssue::NormalizationCollision {
                                normalized_path,
                                raw_names,
                            },
                        ) => {
                            let full_norm =
                                parent.join(&normalized_path).unwrap_or(normalized_path);
                            ScanIssue::NormalizationCollision {
                                normalized_path: full_norm,
                                raw_names,
                            }
                        }
                        (Some(parent), ScanIssue::InvalidLocalPath { raw_path, reason }) => {
                            ScanIssue::InvalidLocalPath {
                                raw_path: format!("{}/{raw_path}", parent.as_str()),
                                reason,
                            }
                        }
                        (_, other) => other,
                    };
                    issues.push(prefixed);
                }

                for (nfc_seg, raw_seg) in normalized.unique {
                    let Some(item) = by_raw_name.remove(&raw_seg) else {
                        continue;
                    };
                    let rel_path = match &nfc_parent {
                        Some(parent) => match parent.join(&nfc_seg) {
                            Ok(p) => p,
                            Err(err) => {
                                issues.push(ScanIssue::InvalidLocalPath {
                                    raw_path: format!("{}/{raw_seg}", parent.as_str()),
                                    reason: err.to_string(),
                                });
                                continue;
                            }
                        },
                        None => nfc_seg.clone(),
                    };

                    let raw_rel_str = if raw_parent_wire == "/" {
                        raw_seg.clone()
                    } else {
                        format!("{}/{}", raw_parent_wire.trim_matches('/'), raw_seg)
                    };
                    if raw_rel_str != rel_path.as_str() {
                        new_raw_rel.insert(rel_path.clone(), raw_rel_str.clone());
                    }

                    let entry = parsed_entry_to_file_entry(&rel_path, item);
                    let is_dir = entry.kind == EntryKind::Directory;
                    entries.insert(rel_path.clone(), entry);

                    if is_dir {
                        if let Some(rules) = options.prune_rules.as_ref() {
                            match rules.classify_directory_prune(&rel_path) {
                                DirectoryPruneDecision::Traverse => {}
                                DirectoryPruneDecision::PruneSystemExcluded => continue,
                                DirectoryPruneDecision::PruneUserExcluded => {
                                    pruned_excluded_dirs.insert(rel_path);
                                    continue;
                                }
                            }
                        }
                        queue.push_back((Some(rel_path), dir_wire_path(&raw_rel_str)));
                    }
                }
            }

            // Fill in-flight PROPFIND fan-out up to `max_concurrency`.
            while join_set.len() < max_concurrency
                && let Some((nfc_parent, raw_parent_wire)) = queue.pop_front()
            {
                let sess = session.clone();
                join_set.spawn(async move {
                    let res = sess
                        .propfind_entries(&raw_parent_wire, "1", false, nfc_parent.as_ref())
                        .await;
                    (nfc_parent, raw_parent_wire, res)
                });
            }

            let Some(joined) = join_set.join_next().await else {
                break;
            };
            match joined {
                Ok(item) => pending_results.push_back(item),
                Err(err) => {
                    join_set.abort_all();
                    return Err(StorageError::Transient(format!(
                        "WebDAV concurrent PROPFIND task failed: {err}"
                    )));
                }
            }
        }

        sort_scan_issues(&mut issues);

        let mut new_ensured_dirs = std::collections::HashSet::new();
        for dir in discovered_dirs {
            insert_dir_with_ancestors(&mut new_ensured_dirs, &dir);
        }

        {
            let mut st = self.write_state();
            st.raw_rel = new_raw_rel;
            st.ensured_dirs = new_ensured_dirs;
        }

        Ok(ScanResult::Full {
            snapshot: EndpointSnapshot {
                entries,
                issues,
                pruned_excluded_dirs,
            },
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let wire = self.wire_path(path);
        stat_wire(self, path, &wire, false).await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        list_dir_impl(self, Some(path)).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        list_dir_impl(self, None).await?.ok_or_else(|| {
            StorageError::RootUnavailable(format!(
                "WebDAV root '{}' is unavailable",
                self.normalized_root
            ))
        })
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let wire = self.wire_path(path);

        // Fetch authoritative size & strong ETag before issuing the streaming GET.
        let entry = stat_wire(self, path, &wire, false).await?.ok_or_else(|| {
            StorageError::Transient(format!("WebDAV resource '{path}' not found"))
        })?;
        let total_size = entry.size;
        if offset > total_size {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("requested offset {offset} exceeds remote file size {total_size}"),
            });
        }
        if offset == total_size {
            return Ok(Box::pin(WebDavStreamReader {
                rx: mpsc::channel(1).1,
                buf: Bytes::new(),
                pos: 0,
                done: true,
            }));
        }

        let strong_etag = strong_if_match_value(entry.etag.as_deref());
        let expected_len = total_size - offset;

        let client = self.stream_client().await?;
        let auth = self.basic_auth_header().await?;
        let url = self.full_url_for_wire(&wire);

        let op_label = format!("GET '{wire}'");
        let mut attempt = 0_u32;
        let (mut resp, status, retry_after_secs) = loop {
            let mut req = client.get(&url);
            if let Some(ref auth_val) = auth {
                req = req.header(
                    reqwest::header::AUTHORIZATION,
                    WebDavEndpoint::sensitive_auth_header(auth_val)?,
                );
            }
            if let Some(ref etag) = strong_etag {
                req = req.header(reqwest::header::IF_MATCH, etag);
            }
            if offset > 0 {
                req = req.header(reqwest::header::RANGE, format!("bytes={offset}-"));
            }

            let resp = match send_dav_request(self, req, &op_label, false, true).await {
                Ok(resp) => resp,
                Err(err) => {
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "WebDAV {op_label} cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                    return Err(err);
                }
            };
            let status = resp.status().as_u16();
            let retry_after_secs = retry_after_from_reqwest(&resp);
            if is_retryable_http_status(status)
                && !is_cancel_active(self.cancel.as_ref())
                && self.retry_policy.should_retry(attempt, true)
            {
                let retry_after = retry_after_secs.map(Duration::from_secs);
                let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                attempt = attempt.saturating_add(1);
                drop(resp);
                if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "WebDAV {op_label} cancelled during retry backoff"
                    )));
                }
                continue;
            }
            break (resp, status, retry_after_secs);
        };

        if status == 416 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "HTTP 416 Range Not Satisfiable at offset {offset}/{total_size} (remote file shrank or mutated)"
                ),
            });
        }
        if status == 412 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("HTTP 412 Precondition Failed on GET '{path}' (ETag changed)"),
            });
        }
        if status >= 400 {
            return Err(map_webdav_http_status(
                status,
                &format!("GET '{wire}' returned HTTP {status}"),
                Some(path),
                retry_after_secs,
                false,
            ));
        }

        // Reject response ETag mismatch whenever a strong ETag was expected and echoed.
        if let Some(ref expected_etag) = strong_etag
            && let Some(actual_etag) = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
            && !etags_match(expected_etag, actual_etag)
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "ETag mismatch on GET (expected {expected_etag}, found {actual_etag})"
                ),
            });
        }

        // Strictly validate HTTP status & Content-Range for ranged (`offset > 0`) and `206` reads.
        if offset > 0 {
            if status != 206 {
                return Err(StorageError::Transient(format!(
                    "WebDAV GET '{path}' with Range bytes={offset}- returned HTTP {status} instead of 206"
                )));
            }
            let Some(cr_raw) = resp
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(StorageError::Transient(format!(
                    "WebDAV GET '{path}' returned 206 without valid Content-Range header"
                )));
            };
            let Some((start, end, cr_total)) = parse_content_range(cr_raw) else {
                return Err(StorageError::Transient(format!(
                    "WebDAV GET '{path}' returned invalid Content-Range '{cr_raw}'"
                )));
            };
            if cr_total != total_size {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "remote file size changed during GET (expected {total_size}, Content-Range total {cr_total})"
                    ),
                });
            }
            if start != offset || end != total_size - 1 {
                return Err(StorageError::Transient(format!(
                    "WebDAV GET '{path}' returned unexpected Content-Range '{cr_raw}' (expected bytes {offset}-{}/{total_size})",
                    total_size - 1
                )));
            }
        } else {
            if !matches!(status, 200 | 206) {
                return Err(StorageError::Transient(format!(
                    "WebDAV GET '{path}' returned unexpected HTTP {status}"
                )));
            }
            if status == 206 {
                let Some(cr_raw) = resp
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                else {
                    return Err(StorageError::Transient(format!(
                        "WebDAV GET '{path}' returned 206 without valid Content-Range header"
                    )));
                };
                let Some((start, end, cr_total)) = parse_content_range(cr_raw) else {
                    return Err(StorageError::Transient(format!(
                        "WebDAV GET '{path}' returned invalid Content-Range '{cr_raw}'"
                    )));
                };
                if start != 0 || cr_total != total_size || end != total_size - 1 {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "WebDAV GET '{path}' returned mismatched Content-Range '{cr_raw}' (expected bytes 0-{}/{total_size})",
                            total_size - 1
                        ),
                    });
                }
            }
            if let Some(len) = resp.content_length()
                && len != total_size
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "remote file size changed on GET (expected {total_size}, Content-Length {len})"
                    ),
                });
            }
        }

        let (tx, rx) = mpsc::channel::<Result<Bytes, StorageError>>(READER_CAPACITY);
        let path_owned = path.clone();
        let connect_timeout = self.connect_timeout;
        let read_timeout = self.read_timeout;
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let mut bytes_read: u64 = 0;
            loop {
                let chunk_res = if sumsync_storage::is_in_cleanup_scope() {
                    resp.chunk().await
                } else {
                    tokio::select! {
                        biased;
                        () = crate::common::wait_for_cancel_watch(cancel.as_ref()) => {
                            let _ = tx
                                .send(Err(StorageError::Transient(format!(
                                    "WebDAV GET '{path_owned}' cancelled in flight"
                                ))))
                                .await;
                            return;
                        }
                        res = resp.chunk() => res,
                    }
                };
                match chunk_res {
                    Ok(Some(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let next_total = bytes_read.saturating_add(chunk.len() as u64);
                        if next_total > expected_len {
                            let _ = tx
                                .send(Err(StorageError::PreconditionFailed {
                                    path: path_owned,
                                    reason: format!(
                                        "WebDAV GET exceeded expected length ({next_total} > {expected_len} bytes)"
                                    ),
                                }))
                                .await;
                            return;
                        }
                        bytes_read = next_total;

                        // Bound channel item sizes to `STREAM_CHUNK_SIZE` (zero-copy `Bytes::slice`)
                        // so buffered memory remains strictly <= 10 MiB per worker (`SPEC.md` §13).
                        let mut pos = 0;
                        while pos < chunk.len() {
                            let end = (pos + STREAM_CHUNK_SIZE).min(chunk.len());
                            if tx.send(Ok(chunk.slice(pos..end))).await.is_err() {
                                return;
                            }
                            pos = end;
                        }
                    }
                    Ok(None) => {
                        if bytes_read < expected_len {
                            let _ = tx
                                .send(Err(StorageError::Transient(format!(
                                    "premature EOF on WebDAV file '{path_owned}': read {bytes_read}/{expected_len} bytes"
                                ))))
                                .await;
                        }
                        break;
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(StorageError::Transient(format_http_transport_error(
                                err,
                                &format!("GET '{wire}'"),
                                connect_timeout,
                                read_timeout,
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(Box::pin(WebDavStreamReader {
            rx,
            buf: Bytes::new(),
            pos: 0,
            done: false,
        }))
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        _mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let caps = self.capabilities_snapshot();
        let target_wire = self.wire_path(path);
        let temp_rel = self.temp_rel_path(op_id)?;
        let temp_wire = temp_rel.as_str().to_owned();
        let parent_dir = parent_dir_wire(&target_wire);

        // 1. Pre-check expected_target if provided.
        //    When `expect_absent` and `probe_root()` verified atomic no-clobber enforcement
        //    (`MOVE Overwrite: F` on atomic servers, or `PUT If-None-Match: *` on non-atomic
        //    servers), skip the redundant pre-PUT `PROPFIND` while failing closed on `412`.
        let mut target_strong_etag: Option<String> = None;
        let expect_absent = expected_target.is_some_and(|e| !e.exists);
        let skip_pre_stat = expect_absent
            && if caps.supports_atomic_rename {
                true
            } else {
                self.supports_if_none_match()
            };
        if let Some(expected) = expected_target
            && !skip_pre_stat
        {
            let actual = stat_wire(self, path, &target_wire, false).await?;
            verify_expected_state(path, expected, actual.as_ref(), &caps)?;
            target_strong_etag = strong_if_match_value(
                expected
                    .etag
                    .as_deref()
                    .or_else(|| actual.as_ref().and_then(|e| e.etag.as_deref())),
            );
        }

        // 2. Ensure parent collection exists before staging / commit.
        //    Bypass the cache only for unreplayable large (`> 8 MiB`) non-atomic streaming PUTs
        //    so a stale cache entry can never waste a multi-MiB upload.
        let bypass_dir_cache =
            !caps.supports_atomic_rename && total_size > WEBDAV_STREAM_BUFFER_BYTES as u64;
        let used_dir_cache = ensure_parent_dirs(self, &target_wire, path, bypass_dir_cache).await?;

        let (bytes_written, stream_hash, readback_hash, commit_meta) = if caps
            .supports_atomic_rename
        {
            // --- Atomic path: exclusive temp PUT (buffered & retryable <= 8 MiB; streaming > 8 MiB) -> before_commit -> MOVE ---
            let (bytes_written, stream_hash) = if total_size <= WEBDAV_STREAM_BUFFER_BYTES as u64 {
                let (payload, stream_hash) =
                    read_bounded_with_hash(self, stream, path, total_size).await?;
                let bytes_written = payload.len() as u64;
                if let Err(err) =
                    send_put_bytes(self, &temp_wire, path, payload, None, Some("*")).await
                {
                    // Do not unlink a pre-existing temp file rejected by `If-None-Match: *` (412).
                    if !matches!(err, StorageError::PreconditionFailed { .. }) {
                        let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    }
                    return Err(err);
                }
                (bytes_written, stream_hash)
            } else {
                // Large streaming temp PUT (> 8 MiB): never retry already-consumed body mid-stream (**I4**).
                match stream_put_with_hash(
                    self,
                    &temp_wire,
                    path,
                    total_size,
                    stream,
                    None,
                    Some("*"),
                    None,
                )
                .await
                {
                    Ok((bytes_written, stream_hash, _hook_hash, _temp_meta)) => {
                        (bytes_written, stream_hash)
                    }
                    Err(err) => {
                        // Do not unlink a pre-existing temp file rejected by `If-None-Match: *` (412).
                        if !matches!(err, StorageError::PreconditionFailed { .. }) {
                            let _ = send_delete_raw(self, &temp_wire, None, false).await;
                        }
                        return Err(err);
                    }
                }
            };

            // Strictly after source EOF and BEFORE final MOVE commit (**I12**).
            let source_hash = match before_commit.run().await {
                Ok(h) => h.unwrap_or_else(|| stream_hash.clone()),
                Err(err) => {
                    let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    return Err(err);
                }
            };

            let readback_hash = if verify == VerifyPolicy::VerifyReadBack {
                let readback = self.compute_temp_hash(op_id, path, source_hash.alg).await;
                match readback {
                    Ok(actual_hash) if actual_hash == source_hash => Some(actual_hash),
                    Ok(actual_hash) => {
                        let _ = send_delete_raw(self, &temp_wire, None, false).await;
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: source_hash.value,
                            actual: actual_hash.value,
                        });
                    }
                    Err(err) => {
                        let _ = send_delete_raw(self, &temp_wire, None, false).await;
                        return Err(err);
                    }
                }
            } else {
                None
            };

            let overwrite = if expect_absent { "F" } else { "T" };
            let dest_if_etag = if overwrite == "T" {
                target_strong_etag.as_deref()
            } else {
                None
            };
            let needs_dest_reverify =
                overwrite == "T" && dest_if_etag.is_none() && expected_target.is_some();
            // When overwriting without a strong ETag (weak/absent ETag servers cannot enforce
            // RFC 4918 `If:` on `MOVE`), re-stat `target_wire` strictly after `before_commit`
            // and verification before committing (**I12**), and again after every backoff sleep.
            let mut mv = match send_move_reverified(
                self,
                &temp_wire,
                &target_wire,
                overwrite,
                None,
                dest_if_etag,
                None,
                if needs_dest_reverify {
                    expected_target.map(|exp| (path, exp, &caps))
                } else {
                    None
                },
                true,
            )
            .await
            {
                Ok(mv) => mv,
                Err(err) => {
                    let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    return Err(err);
                }
            };
            if used_dir_cache && matches!(mv.status, 404 | 409) && parent_dir != "/" {
                // Cached parent dir may have been removed externally; recreate and retry MOVE once.
                self.invalidate_dir_cache(&parent_dir);
                if let Err(err) = ensure_parent_dirs(self, &target_wire, path, true).await {
                    let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    return Err(err);
                }
                mv = match send_move_reverified(
                    self,
                    &temp_wire,
                    &target_wire,
                    overwrite,
                    None,
                    dest_if_etag,
                    None,
                    if needs_dest_reverify {
                        expected_target.map(|exp| (path, exp, &caps))
                    } else {
                        None
                    },
                    true,
                )
                .await
                {
                    Ok(mv) => mv,
                    Err(err) => {
                        let _ = send_delete_raw(self, &temp_wire, None, false).await;
                        return Err(err);
                    }
                };
            }
            if let Err(err) = check_dav_2xx_status(
                "MOVE",
                mv.status,
                &target_wire,
                Some(path),
                mv.retry_after_secs,
            ) {
                let _ = send_delete_raw(self, &temp_wire, None, false).await;
                return Err(err);
            }
            (bytes_written, stream_hash, readback_hash, mv.meta)
        } else {
            // --- Non-atomic path: conditional PUT (`If-None-Match: *` on create, `If-Match` on overwrite) ---
            let if_none_match = if expect_absent { Some("*") } else { None };
            let if_match = if expect_absent {
                None
            } else {
                target_strong_etag.as_deref()
            };

            let (bytes_written, stream_hash, source_hash, put_meta) = if total_size
                <= WEBDAV_STREAM_BUFFER_BYTES as u64
            {
                // Small non-atomic writes (`<= 8 MiB`): buffer bounded payload so
                // `before_commit` runs strictly BEFORE sending PUT (**I12**).
                let (payload, stream_hash) =
                    read_bounded_with_hash(self, stream, path, total_size).await?;
                let bytes_written = payload.len() as u64;
                let source_hash = before_commit
                    .run()
                    .await?
                    .unwrap_or_else(|| stream_hash.clone());
                // Keep retry backoff outside `with_uncancellable_cleanup` so cooperative cancel
                // aborts Retry-After/backoff sleeps promptly instead of blocking up to 3,600 s.
                let expected_unconditional = if !expect_absent && if_match.is_none() {
                    expected_target.map(|exp| (exp, &caps))
                } else {
                    None
                };
                let first = send_put_with_retry(
                    self,
                    &target_wire,
                    path,
                    payload.clone(),
                    if_match,
                    if_none_match,
                    expected_unconditional,
                )
                .await?;
                let put_resp =
                    if used_dir_cache && matches!(first.status, 404 | 409) && parent_dir != "/" {
                        // Cached parent dir was removed concurrently; invalidate, recreate,
                        // and replay the buffered PUT once without re-running `before_commit`.
                        self.invalidate_dir_cache(&parent_dir);
                        ensure_parent_dirs(self, &target_wire, path, true).await?;
                        send_put_with_retry(
                            self,
                            &target_wire,
                            path,
                            payload,
                            if_match,
                            if_none_match,
                            expected_unconditional,
                        )
                        .await?
                    } else {
                        first
                    };
                check_dav_2xx_status(
                    "PUT",
                    put_resp.status,
                    &target_wire,
                    Some(path),
                    put_resp.retry_after_secs,
                )?;
                (bytes_written, stream_hash, source_hash, put_resp.meta)
            } else {
                // Large non-atomic writes (`> 8 MiB`): stream directly in bounded `64 KiB`
                // chunks (`<= 256 KiB` in flight) while withholding the final chunk until
                // `before_commit` succeeds (**SPEC §13**, **I12**).
                let (bytes_written, stream_hash, hook_hash, put_meta) = stream_put_with_hash(
                    self,
                    &target_wire,
                    path,
                    total_size,
                    stream,
                    if_match,
                    if_none_match,
                    Some(before_commit),
                )
                .await?;
                let source_hash = hook_hash.unwrap_or_else(|| stream_hash.clone());
                (bytes_written, stream_hash, source_hash, put_meta)
            };

            let readback_hash = if verify == VerifyPolicy::VerifyReadBack {
                let actual_hash = self.compute_hash(path, source_hash.alg).await?;
                if actual_hash != source_hash {
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: source_hash.value,
                        actual: actual_hash.value,
                    });
                }
                Some(actual_hash)
            } else {
                None
            };
            (bytes_written, stream_hash, readback_hash, put_meta)
        };

        // Reuse `ETag` and `Last-Modified` from the commit response headers when BOTH are present
        // and valid; otherwise fall back to post-write `stat_wire` so `preserves_mtime = false`
        // converges with 0 actions on immediate re-plan (**I1**).
        let entry = match commit_meta.into_file_entry(path, bytes_written) {
            Some(entry) => entry,
            None => stat_wire(self, path, &target_wire, false)
                .await?
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "WebDAV file '{path}' vanished immediately after write"
                    ))
                })?,
        };

        let verified_hash = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => Some(stream_hash),
            VerifyPolicy::VerifyReadBack => readback_hash,
        };

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let dir_wire = dir_wire_path(&self.wire_path(path));
        ensure_dir_cached(self, &dir_wire, path, false).await?;
        Ok(())
    }

    async fn create_symlink(
        &self,
        _path: &RelPath,
        _target: &str,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "create_symlink".to_owned(),
        })
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let caps = self.capabilities_snapshot();
        let from_wire = self.wire_path(from);
        let to_wire = self.wire_path(to);
        let to_parent = parent_dir_wire(&to_wire);

        let src_actual = stat_wire(self, from, &from_wire, false).await?;
        verify_expected_state(from, expected_source, src_actual.as_ref(), &caps)?;

        let dst_actual = stat_wire(self, to, &to_wire, false).await?;
        verify_expected_state(to, expected_target, dst_actual.as_ref(), &caps)?;

        let is_dir = src_actual
            .as_ref()
            .is_some_and(|e| e.kind == EntryKind::Directory);
        let move_from = from_wire.trim_end_matches('/').to_owned();
        let move_to = to_wire.trim_end_matches('/').to_owned();

        let used_dir_cache = ensure_parent_dirs(self, &to_wire, to, false).await?;

        // Never send `If-Match` for collections: servers rotate directory ETags on child edits.
        let src_if_match = if is_dir {
            None
        } else {
            strong_if_match_value(
                expected_source
                    .etag
                    .as_deref()
                    .or_else(|| src_actual.as_ref().and_then(|e| e.etag.as_deref())),
            )
        };
        let overwrite = if expected_target.exists { "T" } else { "F" };
        let dst_if_etag = if expected_target.exists {
            strong_if_match_value(
                expected_target
                    .etag
                    .as_deref()
                    .or_else(|| dst_actual.as_ref().and_then(|e| e.etag.as_deref())),
            )
        } else {
            None
        };

        let reverify_src = if src_if_match.is_none() {
            Some((from, expected_source, &caps))
        } else {
            None
        };
        let reverify_dst =
            if !caps.supports_atomic_rename || (expected_target.exists && dst_if_etag.is_none()) {
                Some((to, expected_target, &caps))
            } else {
                None
            };
        let mut mv = send_move_reverified(
            self,
            &move_from,
            &move_to,
            overwrite,
            src_if_match.as_deref(),
            dst_if_etag.as_deref(),
            reverify_src,
            reverify_dst,
            false,
        )
        .await?;
        if used_dir_cache && matches!(mv.status, 404 | 409) && to_parent != "/" {
            self.invalidate_dir_cache(&to_parent);
            ensure_parent_dirs(self, &to_wire, to, true).await?;
            mv = send_move_reverified(
                self,
                &move_from,
                &move_to,
                overwrite,
                src_if_match.as_deref(),
                dst_if_etag.as_deref(),
                reverify_src,
                reverify_dst,
                reverify_src.is_some() || reverify_dst.is_some(),
            )
            .await?;
        }
        check_dav_2xx_status("MOVE", mv.status, &move_to, Some(to), mv.retry_after_secs)?;

        self.forget_raw_rel(from);
        if is_dir {
            self.invalidate_dir_cache(&from_wire);
            self.invalidate_dir_cache(&to_wire);
            self.mark_dir_ensured(&to_wire);
        }

        let stat_target = if is_dir {
            dir_wire_path(&to_wire)
        } else {
            to_wire
        };
        stat_wire(self, to, &stat_target, is_dir)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "WebDAV entry '{to}' vanished immediately after MOVE"
                ))
            })
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let caps = self.capabilities_snapshot();
        let wire = self.wire_path(path);

        let actual = stat_wire(self, path, &wire, false).await?;
        verify_expected_state(path, expected, actual.as_ref(), &caps)?;

        let Some(entry) = actual else {
            self.forget_raw_rel(path);
            self.invalidate_dir_cache(&wire);
            return Ok(());
        };

        let is_dir = entry.kind == EntryKind::Directory;
        let del = if is_dir {
            let dir_wire = dir_wire_path(&wire);
            let root_abs = self.rooted_abs_path("/");
            let parent_abs = self.rooted_abs_path(&dir_wire);
            let mut attempt = 0_u32;

            // RFC 4918 §9.6.1 collection DELETE is `Depth: infinity`: ALWAYS re-verify the
            // directory is empty via `PROPFIND Depth: 1` immediately before every attempt
            // (including retries after backoff) so files created concurrently during backoff
            // are never recursively deleted (**I2**/**I10**).
            loop {
                let children =
                    webdav_propfind_entries(self, &dir_wire, "1", false, Some(path)).await?;
                let mut has_child = false;
                for item in &children {
                    match classify_propfind_href(&item.href_path, &root_abs, &parent_abs) {
                        Ok(HrefMatch::SelfEntry) => {}
                        Ok(HrefMatch::Child(_)) => {
                            has_child = true;
                            break;
                        }
                        Err(err) => {
                            return Err(StorageError::Transient(format!(
                                "invalid PROPFIND href while verifying empty dir '{path}': {err}"
                            )));
                        }
                    }
                }
                if has_child {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: "refusing to delete non-empty WebDAV directory".to_owned(),
                    });
                }

                let resp = match send_delete_once(self, &dir_wire, None, true).await {
                    Ok(resp) => resp,
                    Err(err) => {
                        if !is_retryable_storage_error(&err, false)
                            || is_cancel_active(self.cancel.as_ref())
                            || !self.retry_policy.should_retry(attempt, true)
                        {
                            return Err(err);
                        }
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "WebDAV DELETE '{dir_wire}' cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                };
                if is_retryable_http_status(resp.status)
                    && !is_cancel_active(self.cancel.as_ref())
                    && self.retry_policy.should_retry(attempt, true)
                {
                    let retry_after = resp.retry_after_secs.map(Duration::from_secs);
                    let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                        return Err(StorageError::Transient(format!(
                            "WebDAV DELETE '{dir_wire}' cancelled during retry backoff"
                        )));
                    }
                    continue;
                }
                break resp;
            }
        } else {
            let if_match =
                strong_if_match_value(expected.etag.as_deref().or(entry.etag.as_deref()));
            if let Some(etag) = if_match {
                send_delete_raw(self, &wire, Some(&etag), true).await?
            } else {
                // Weak/absent-ETag server: re-verify entry state after every backoff sleep
                // before retrying DELETE so concurrent edits are never silently deleted (**I2**).
                let mut attempt = 0_u32;
                loop {
                    let resp = match send_delete_once(self, &wire, None, true).await {
                        Ok(resp) => resp,
                        Err(err) => {
                            if !is_retryable_storage_error(&err, false)
                                || is_cancel_active(self.cancel.as_ref())
                                || !self.retry_policy.should_retry(attempt, true)
                            {
                                return Err(err);
                            }
                            let delay = self.retry_policy.jittered_delay(attempt, None);
                            attempt = attempt.saturating_add(1);
                            if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                                return Err(StorageError::Transient(format!(
                                    "WebDAV DELETE '{wire}' cancelled during retry backoff"
                                )));
                            }
                            let refreshed = stat_wire(self, path, &wire, false).await?;
                            if refreshed.is_none() {
                                self.forget_raw_rel(path);
                                return Ok(());
                            }
                            verify_expected_state(path, expected, refreshed.as_ref(), &caps)?;
                            continue;
                        }
                    };
                    if is_retryable_http_status(resp.status)
                        && !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let retry_after = resp.retry_after_secs.map(Duration::from_secs);
                        let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "WebDAV DELETE '{wire}' cancelled during retry backoff"
                            )));
                        }
                        let refreshed = stat_wire(self, path, &wire, false).await?;
                        if refreshed.is_none() {
                            self.forget_raw_rel(path);
                            return Ok(());
                        }
                        verify_expected_state(path, expected, refreshed.as_ref(), &caps)?;
                        continue;
                    }
                    break resp;
                }
            }
        };
        let delete_wire = if is_dir {
            dir_wire_path(&wire)
        } else {
            wire.clone()
        };
        if del.status == 404 || (200..300).contains(&del.status) {
            self.forget_raw_rel(path);
            if is_dir {
                self.invalidate_dir_cache(&wire);
            }
            Ok(())
        } else {
            check_dav_2xx_status(
                "DELETE",
                del.status,
                &delete_wire,
                Some(path),
                del.retry_after_secs,
            )
        }
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let entries = webdav_propfind_entries(self, "/", "1", true, None).await?;
        let root_abs = self.rooted_abs_path("/");

        let mut removed = 0usize;
        for entry in entries {
            let Ok(HrefMatch::Child(name)) =
                classify_propfind_href(&entry.href_path, &root_abs, &root_abs)
            else {
                continue;
            };
            if is_matching_temp_file(&name, &self.job8, op_id_filter)
                && let Ok(del) = send_delete_raw(self, &name, None, false).await
                && (200..300).contains(&del.status)
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    async fn cleanup_temp_file(
        &self,
        _target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        // WebDAV stages temp files at root level (`/.sumsync.tmp.<job8>.<op_id>`).
        let temp_rel = self.temp_rel_path(op_id)?;
        let wire = temp_rel.as_str();
        let Some(entry) = stat_wire(self, &temp_rel, wire, false).await? else {
            return Ok(false);
        };
        if entry.kind != EntryKind::File {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to remove non-regular temp entry '{temp_rel}'"
            )));
        }
        let if_match = strong_if_match_value(entry.etag.as_deref());
        let del = send_delete_raw(self, wire, if_match.as_deref(), false).await?;
        if (200..300).contains(&del.status) {
            Ok(true)
        } else if del.status == 404 {
            Ok(false)
        } else {
            Err(map_webdav_http_status(
                del.status,
                &format!("DELETE '{wire}' returned HTTP {}", del.status),
                Some(&temp_rel),
                del.retry_after_secs,
                false,
            ))
        }
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let mut reader = self.read_stream(path, 0).await?;
        let mut hasher = ContentHasher::new(alg);
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            let n = reader.read(&mut buf).await.map_err(|err| {
                StorageError::Transient(format!("error hashing WebDAV file '{path}': {err}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize())
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        _path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let temp_rel = self.temp_rel_path(op_id)?;
        self.compute_hash(&temp_rel, alg).await
    }
}
