//! [`StorageEndpoint`] implementation for [`WebDavEndpoint`] (`docs/specs/remote.md` §8.3,
//! §8.4.2).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_core::Stream;
use opendal::Operator;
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

use super::http::{HttpRequestOverrides, format_rfc4918_if_header, with_http_context};
use super::propfind::{
    HrefMatch, MAX_PROPFIND_XML_BYTES, ParsedDavEntry, classify_propfind_href, parse_multistatus,
};
use super::{
    WEBDAV_STREAM_BUFFER_BYTES, WebDavEndpoint, map_webdav_error, map_webdav_http_status,
    parse_retry_after_secs, strong_if_match_value, verify_expected_state,
};
use crate::common::{
    format_http_transport_error, is_system_scan_entry, normalize_sibling_names,
    probe_case_sensitivity,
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
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(wire_path);
    let method = reqwest::Method::from_bytes(b"PROPFIND")
        .map_err(|e| StorageError::Permanent(format!("invalid PROPFIND method: {e}")))?;

    let mut req = client
        .request(method, &url)
        .header(reqwest::header::CONTENT_TYPE, "application/xml")
        .header("Depth", depth)
        .body(PROPFIND_BODY);
    if let Some(auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(&auth_val)?,
        );
    }

    let op_label = format!("PROPFIND '{wire_path}'");
    let resp = send_dav_request(endpoint, req, &op_label, is_root_op, true).await?;
    let status = resp.status().as_u16();
    if matches!(status, 301 | 302 | 307 | 308) {
        return Ok(RawPropfindResult::Redirect);
    }
    if status >= 400 {
        let retry_after_secs = retry_after_from_reqwest(&resp);
        return Ok(RawPropfindResult::HttpError {
            status,
            retry_after_secs,
            detail: format!("PROPFIND '{wire_path}' returned HTTP {status}"),
        });
    }

    // Enforce bounded PROPFIND XML response size before allocating the whole body.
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
            () = endpoint.wait_for_cancel() => {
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
    let body = body_res.map_err(|err| {
        let msg = format_http_transport_error(
            err,
            &format!("reading PROPFIND '{wire_path}' body"),
            endpoint.connect_timeout,
            endpoint.read_timeout,
        );
        if is_root_op {
            StorageError::RootUnavailable(msg)
        } else {
            StorageError::Transient(msg)
        }
    })?;
    let entries = parse_multistatus(&body).map_err(|err| {
        StorageError::Transient(format!(
            "invalid PROPFIND XML for '{wire_path}' (fail closed): {err}"
        ))
    })?;
    Ok(RawPropfindResult::Ok(entries))
}

async fn webdav_propfind_entries(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    depth: &str,
    is_root_op: bool,
    path_for_err: Option<&RelPath>,
) -> Result<Vec<ParsedDavEntry>, StorageError> {
    match send_propfind_raw(endpoint, wire_path, depth, is_root_op).await? {
        RawPropfindResult::Ok(entries) => Ok(entries),
        RawPropfindResult::Redirect => {
            if wire_path.ends_with('/') {
                Err(StorageError::Transient(format!(
                    "unexpected redirect on WebDAV PROPFIND '{wire_path}'"
                )))
            } else {
                let dir_wire = dir_wire_path(wire_path);
                match send_propfind_raw(endpoint, &dir_wire, depth, is_root_op).await? {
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
}

async fn send_move_raw(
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

    let mut req = client
        .request(method, &src_url)
        .header("Destination", &dst_url)
        .header("Overwrite", overwrite);
    if let Some(auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(&auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    if let Some(dst_etag) = dest_if_etag {
        let if_hdr = format_rfc4918_if_header(&dst_url, dst_etag);
        req = req.header("If", if_hdr);
    }

    let op_label = format!("MOVE '{from_wire}' -> '{to_wire}'");
    let resp = send_dav_request(endpoint, req, &op_label, false, true).await?;
    Ok(MoveRawResponse {
        status: resp.status().as_u16(),
        retry_after_secs: retry_after_from_reqwest(&resp),
    })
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
) -> Result<(u64, ContentHash, Option<ContentHash>, Option<String>), StorageError> {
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
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let hasher = ContentHasher::new(HashAlgorithm::Blake3);
        return Ok((0, hasher.finalize(), hook_hash, etag));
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
            let etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Ok((bytes_written, hash, hook_hash, etag))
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

async fn send_put_bytes(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    path_for_err: &RelPath,
    payload: Bytes,
    if_match: Option<&str>,
    if_none_match: Option<&'static str>,
) -> Result<Option<String>, StorageError> {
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
    let status = resp.status().as_u16();
    check_dav_2xx_status(
        "PUT",
        status,
        wire_path,
        Some(path_for_err),
        retry_after_from_reqwest(&resp),
    )?;
    Ok(resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned))
}

struct DeleteRawResponse {
    status: u16,
    retry_after_secs: Option<u64>,
}

async fn send_delete_raw(
    endpoint: &WebDavEndpoint,
    wire_path: &str,
    if_match: Option<&str>,
    cancellable: bool,
) -> Result<DeleteRawResponse, StorageError> {
    let client = endpoint.stream_client().await?;
    let auth = endpoint.basic_auth_header().await?;
    let url = endpoint.full_url_for_wire(wire_path);
    let mut req = client.delete(&url);
    if let Some(auth_val) = auth {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            WebDavEndpoint::sensitive_auth_header(&auth_val)?,
        );
    }
    if let Some(etag) = if_match {
        req = req.header(reqwest::header::IF_MATCH, etag);
    }
    let op_label = format!("DELETE '{wire_path}'");
    let resp = send_dav_request(endpoint, req, &op_label, false, cancellable).await?;
    Ok(DeleteRawResponse {
        status: resp.status().as_u16(),
        retry_after_secs: retry_after_from_reqwest(&resp),
    })
}

/// Dynamically probes atomic `PUT` temp + `MOVE Overwrite: T` + RFC 4918 §10.4 conditional `If:`
/// enforcement (§8.3.2) using a per-call 16-byte CSPRNG nonce and exclusive `If-None-Match: *`
/// creation so concurrent `probe_root()` calls never collide.
///
/// Always cleans up both probe files in a finally-style cleanup step before returning.
async fn probe_atomic_move_overwrite(endpoint: &WebDavEndpoint, op: &Operator) -> bool {
    let mut nonce_bytes = [0u8; 16];
    if getrandom::fill(&mut nonce_bytes).is_err() {
        return false;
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
        return false;
    };
    let bogus_etag = format!("\"sumsync-atomic-probe-bogus-{nonce}\"");

    let src_wire = src.as_str().to_owned();
    let dst_wire = dst.as_str().to_owned();

    let verified =
        run_atomic_move_probe(endpoint, op, &src, &dst, &src_wire, &dst_wire, &bogus_etag).await;

    // Guaranteed cleanup regardless of probe outcome.
    let _ = send_delete_raw(endpoint, &src_wire, None, false).await;
    let _ = send_delete_raw(endpoint, &dst_wire, None, false).await;
    verified
}

async fn run_atomic_move_probe(
    endpoint: &WebDavEndpoint,
    op: &Operator,
    src_rel: &RelPath,
    dst_rel: &RelPath,
    src_wire: &str,
    dst_wire: &str,
    bogus_etag: &str,
) -> bool {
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
        return false;
    }

    let Ok(dst_put_etag) = send_put_bytes(
        endpoint,
        dst_wire,
        dst_rel,
        Bytes::from_static(ATOMIC_PROBE_DST_MARKER),
        None,
        Some("*"),
    )
    .await
    else {
        return false;
    };

    // Resolve strong ETag for destination if PUT omitted it.
    let dst_strong_etag = match strong_if_match_value(dst_put_etag.as_deref()) {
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
            return false;
        };
        if bogus_mv.status != 412 {
            return false;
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
        return false;
    };
    if !matches!(mv.status, 201 | 204) {
        return false;
    }

    // Destination MUST contain the source marker bytes.
    let (read_res, _) = with_http_context(HttpRequestOverrides::default(), op.read(dst_wire)).await;
    let Ok(buf) = read_res else {
        return false;
    };
    if buf.to_bytes().as_ref() != ATOMIC_PROBE_SRC_MARKER {
        return false;
    }

    // Source MUST no longer exist.
    matches!(
        stat_wire(endpoint, src_rel, src_wire, false).await,
        Ok(None)
    )
}

async fn ensure_parent_dirs(
    op: &Operator,
    wire_path: &str,
    rel: &RelPath,
) -> Result<(), StorageError> {
    if let Some((parent, _)) = wire_path.rsplit_once('/') {
        let dir = dir_wire_path(parent);
        if dir != "/" {
            let (res, cap) =
                with_http_context(HttpRequestOverrides::default(), op.create_dir(&dir)).await;
            if let Err(err) = res {
                let mapped = map_webdav_error(&err, &cap, Some(rel), false);
                // Ignore already-exists / 405 Method Not Allowed on MKCOL for existing collections.
                if !matches!(cap.last_status, Some(405)) {
                    return Err(mapped);
                }
            }
        }
    }
    Ok(())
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

        // 3. Dynamic atomic `PUT` temp + `MOVE Overwrite: T` + RFC 4918 `If:` probe (§8.3.2).
        let atomic_ok = probe_atomic_move_overwrite(self, op).await;
        self.set_atomic_rename(atomic_ok);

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

        let root_abs = self.rooted_abs_path("/");

        // BFS stack of `(nfc_parent, raw_wire_parent)`.
        let mut stack: Vec<(Option<RelPath>, String)> = vec![(None, "/".to_owned())];

        while let Some((nfc_parent, raw_parent_wire)) = stack.pop() {
            let prop_res = webdav_propfind_entries(
                self,
                &raw_parent_wire,
                "1",
                nfc_parent.is_none(),
                nfc_parent.as_ref(),
            )
            .await;

            let raw_entries = match prop_res {
                Ok(list) => list,
                Err(StorageError::PermissionDenied(reason)) => {
                    if let Some(parent_rel) = nfc_parent.as_ref() {
                        // **I10**: unreadable subtree barrier — record and continue siblings.
                        issues.push(ScanIssue::PermissionDenied {
                            path: parent_rel.clone(),
                            is_directory: true,
                            message: reason,
                        });
                        continue;
                    }
                    return Err(StorageError::PermissionDenied(reason));
                }
                // Subdirectory 404 (Transient), XML parse errors, and all other errors fail closed!
                Err(err) => return Err(err),
            };

            let parent_abs = self.rooted_abs_path(&raw_parent_wire);
            let mut by_raw_name: BTreeMap<String, ParsedDavEntry> = BTreeMap::new();
            for item in raw_entries {
                let classified = classify_propfind_href(&item.href_path, &root_abs, &parent_abs)
                    .map_err(|err| {
                        StorageError::Transient(format!(
                            "WebDAV PROPFIND for '{raw_parent_wire}' returned invalid/out-of-root entry (fail closed): {err}"
                        ))
                    })?;
                let HrefMatch::Child(raw_seg) = classified else {
                    // Exact self-entry match only.
                    continue;
                };
                if is_system_scan_entry(&raw_seg, &self.version_folder) {
                    continue;
                }
                by_raw_name.insert(raw_seg, item);
            }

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
                        let full_norm = parent.join(&normalized_path).unwrap_or(normalized_path);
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
                    stack.push((Some(rel_path), dir_wire_path(&raw_rel_str)));
                }
            }
        }

        self.write_state().raw_rel = new_raw_rel;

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

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);

        // Fetch authoritative size & strong ETag before issuing ranged GETs.
        let entry = stat_wire(self, path, &wire, false).await?.ok_or_else(|| {
            StorageError::Transient(format!("WebDAV resource '{path}' not found"))
        })?;
        let total_size = entry.size;
        let strong_etag = strong_if_match_value(entry.etag.as_deref());

        let (reader_res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.reader(&wire)).await;
        let reader = reader_res.map_err(|err| map_webdav_error(&err, &cap, Some(path), false))?;

        let (tx, rx) = mpsc::channel::<Result<Bytes, StorageError>>(READER_CAPACITY);
        let path_owned = path.clone();

        tokio::spawn(async move {
            let mut pos = offset;
            while pos < total_size {
                let end = pos.saturating_add(STREAM_CHUNK_SIZE as u64).min(total_size);
                let overrides = HttpRequestOverrides {
                    if_match: strong_etag.clone(),
                    ..HttpRequestOverrides::default()
                };
                let (res, cap) = with_http_context(overrides, reader.read(pos..end)).await;
                match res {
                    Ok(buf) => {
                        let bytes = buf.to_bytes();
                        if bytes.is_empty() {
                            let _ = tx
                                .send(Err(StorageError::Transient(format!(
                                    "premature empty read on WebDAV file '{path_owned}' at offset {pos}/{total_size}"
                                ))))
                                .await;
                            break;
                        }
                        pos = pos.saturating_add(bytes.len() as u64);
                        if tx.send(Ok(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        // Never treat HTTP 416 mid-stream as clean EOF (concurrent truncation!).
                        if cap.last_status == Some(416) {
                            let _ = tx
                                .send(Err(StorageError::PreconditionFailed {
                                    path: path_owned,
                                    reason: format!(
                                        "HTTP 416 Range Not Satisfiable at offset {pos}/{total_size} (remote file shrank or mutated)"
                                    ),
                                }))
                                .await;
                            break;
                        }
                        let _ = tx
                            .send(Err(map_webdav_error(&err, &cap, Some(&path_owned), false)))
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
        let op = self.operator().await?;
        let caps = self.capabilities_snapshot();
        let target_wire = self.wire_path(path);
        let temp_rel = self.temp_rel_path(op_id)?;
        let temp_wire = temp_rel.as_str().to_owned();

        // 1. Pre-check expected_target if provided.
        let mut target_strong_etag: Option<String> = None;
        let expect_absent = expected_target.is_some_and(|e| !e.exists);
        if let Some(expected) = expected_target {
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
        ensure_parent_dirs(op, &target_wire, path).await?;

        let (bytes_written, stream_hash) = if caps.supports_atomic_rename {
            // --- Atomic path: exclusive stream PUT temp (<= 256 KiB in flight) -> before_commit -> MOVE ---
            let (bytes_written, stream_hash, _hook_hash, _temp_etag) = match stream_put_with_hash(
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
                Ok(v) => v,
                Err(err) => {
                    // Do not unlink a pre-existing temp file rejected by `If-None-Match: *` (412).
                    if !matches!(err, StorageError::PreconditionFailed { .. }) {
                        let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    }
                    return Err(err);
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

            if verify == VerifyPolicy::VerifyReadBack {
                let readback = self.compute_temp_hash(op_id, path, source_hash.alg).await;
                match readback {
                    Ok(actual_hash) if actual_hash == source_hash => {}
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
            }

            let overwrite = if expect_absent { "F" } else { "T" };
            let dest_if_etag = if overwrite == "T" {
                target_strong_etag.as_deref()
            } else {
                None
            };
            // When overwriting without a strong ETag (weak/absent ETag servers cannot enforce
            // RFC 4918 `If:` on `MOVE`), re-stat `target_wire` strictly after `before_commit`
            // and verification before committing (**I12**).
            if overwrite == "T"
                && dest_if_etag.is_none()
                && let Some(expected) = expected_target
            {
                let final_check: Result<(), StorageError> = async {
                    let actual_final = stat_wire(self, path, &target_wire, false).await?;
                    verify_expected_state(path, expected, actual_final.as_ref(), &caps)
                }
                .await;
                if let Err(err) = final_check {
                    let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    return Err(err);
                }
            }
            let mv = match send_move_raw(
                self,
                &temp_wire,
                &target_wire,
                overwrite,
                None,
                dest_if_etag,
            )
            .await
            {
                Ok(mv) => mv,
                Err(err) => {
                    let _ = send_delete_raw(self, &temp_wire, None, false).await;
                    return Err(err);
                }
            };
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
            (bytes_written, stream_hash)
        } else {
            // --- Non-atomic path: conditional PUT (`If-None-Match: *` on create, `If-Match` on overwrite) ---
            let if_none_match = if expect_absent { Some("*") } else { None };
            let if_match = if expect_absent {
                None
            } else {
                target_strong_etag.as_deref()
            };

            let (bytes_written, stream_hash, source_hash) =
                if total_size <= WEBDAV_STREAM_BUFFER_BYTES as u64 {
                    // Small non-atomic writes (`<= 8 MiB`): buffer bounded payload so
                    // `before_commit` runs strictly BEFORE sending PUT (**I12**).
                    let (payload, stream_hash) =
                        read_bounded_with_hash(self, stream, path, total_size).await?;
                    let bytes_written = payload.len() as u64;
                    let source_hash = before_commit
                        .run()
                        .await?
                        .unwrap_or_else(|| stream_hash.clone());
                    sumsync_storage::with_uncancellable_cleanup(send_put_bytes(
                        self,
                        &target_wire,
                        path,
                        payload,
                        if_match,
                        if_none_match,
                    ))
                    .await?;
                    (bytes_written, stream_hash, source_hash)
                } else {
                    // Large non-atomic writes (`> 8 MiB`): stream directly in bounded `64 KiB`
                    // chunks (`<= 256 KiB` in flight) while withholding the final chunk until
                    // `before_commit` succeeds (**SPEC §13**, **I12**).
                    let (bytes_written, stream_hash, hook_hash, _etag) = stream_put_with_hash(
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
                    (bytes_written, stream_hash, source_hash)
                };

            if verify == VerifyPolicy::VerifyReadBack {
                let actual_hash = self.compute_hash(path, source_hash.alg).await?;
                if actual_hash != source_hash {
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: source_hash.value,
                        actual: actual_hash.value,
                    });
                }
            }
            (bytes_written, stream_hash)
        };

        // Capture fresh post-write server Last-Modified and ETag so preserves_mtime = false
        // converges with 0 actions on immediate re-plan (**I1**).
        let entry = stat_wire(self, path, &target_wire, false)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "WebDAV file '{path}' vanished immediately after write"
                ))
            })?;

        let verified_hash = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => Some(stream_hash),
        };

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let dir_wire = dir_wire_path(&self.wire_path(path));
        let (res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.create_dir(&dir_wire)).await;
        if let Err(err) = res {
            if matches!(cap.last_status, Some(405)) {
                return Ok(());
            }
            return Err(map_webdav_error(&err, &cap, Some(path), false));
        }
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
        let op = self.operator().await?;
        let caps = self.capabilities_snapshot();
        let from_wire = self.wire_path(from);
        let to_wire = self.wire_path(to);

        let src_actual = stat_wire(self, from, &from_wire, false).await?;
        verify_expected_state(from, expected_source, src_actual.as_ref(), &caps)?;

        let dst_actual = stat_wire(self, to, &to_wire, false).await?;
        verify_expected_state(to, expected_target, dst_actual.as_ref(), &caps)?;

        let is_dir = src_actual
            .as_ref()
            .is_some_and(|e| e.kind == EntryKind::Directory);
        let move_from = from_wire.trim_end_matches('/').to_owned();
        let move_to = to_wire.trim_end_matches('/').to_owned();

        ensure_parent_dirs(op, &to_wire, to).await?;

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

        let mv = send_move_raw(
            self,
            &move_from,
            &move_to,
            overwrite,
            src_if_match.as_deref(),
            dst_if_etag.as_deref(),
        )
        .await?;
        check_dav_2xx_status("MOVE", mv.status, &move_to, Some(to), mv.retry_after_secs)?;

        self.forget_raw_rel(from);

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
            return Ok(());
        };

        let delete_wire = if entry.kind == EntryKind::Directory {
            let dir_wire = dir_wire_path(&wire);
            // RFC 4918 §9.6.1 collection DELETE is `Depth: infinity`: verify the directory is
            // empty first using our panic-free PROPFIND parser so we never delete descendants.
            let children = webdav_propfind_entries(self, &dir_wire, "1", false, Some(path)).await?;
            let root_abs = self.rooted_abs_path("/");
            let parent_abs = self.rooted_abs_path(&dir_wire);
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
            dir_wire
        } else {
            wire
        };
        let if_match = if entry.kind == EntryKind::Directory {
            None
        } else {
            strong_if_match_value(expected.etag.as_deref().or(entry.etag.as_deref()))
        };

        let del = send_delete_raw(self, &delete_wire, if_match.as_deref(), true).await?;
        if del.status == 404 || (200..300).contains(&del.status) {
            self.forget_raw_rel(path);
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
