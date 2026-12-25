//! In-process pure-Rust S3-compatible HTTP server for SumSync integration tests
//! (`docs/specs/remote.md` §8.5).
//!
//! Runs entirely over `tokio::net::TcpListener` with zero external services required, so
//! `sumsync-remote`, `sumsync-runner`, and `sumsync-cli` tests exercise the real `opendal 0.57`
//! `services-s3` protocol stack across Linux, Windows, and macOS:
//! - path-style and virtual-host style bucket routing,
//! - `ListObjectsV2` pagination & virtual directory prefix handling,
//! - `PutObject`, `CopyObject` (`x-amz-copy-source-if-match`), `DeleteObject` (`If-Match`),
//! - `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`,
//! - conditional `If-Match` / `If-None-Match: *` (`412 Precondition Failed`),
//! - fault injection for `403`, `429`/`503` + `Retry-After`, missing bucket (`NoSuchBucket`),
//!   and mid-multipart failure/abort verification (**I4**, **I12**).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};

/// Configuration knobs for [`TestS3Server`].
#[derive(Debug, Clone)]
pub struct MockS3Config {
    /// Expected bucket name (default `"test-bucket"`).
    pub bucket: String,
    /// When `true`, all requests return `404 NoSuchBucket`.
    pub missing_bucket: bool,
    /// Optional expected AWS access key ID verified in the `Authorization` header.
    pub expected_access_key_id: Option<String>,
    /// Whether to enforce `If-Match` and `If-None-Match: *` headers with `412`.
    pub enforce_conditionals: bool,
}

impl Default for MockS3Config {
    fn default() -> Self {
        Self {
            bucket: "test-bucket".to_owned(),
            missing_bucket: false,
            expected_access_key_id: None,
            enforce_conditionals: true,
        }
    }
}

/// Recorded S3 HTTP operation for test assertions (e.g. `before_commit` ordering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedS3Request {
    /// HTTP method (`GET`, `PUT`, `POST`, `HEAD`, `DELETE`).
    pub method: String,
    /// Object key relative to bucket root (empty string for bucket-level calls).
    pub key: String,
    /// Raw query string (without leading `?`).
    pub query: String,
    /// Optional `If-Match` header value.
    pub if_match: Option<String>,
    /// Optional `Range` header value.
    pub range: Option<String>,
    /// Optional `If-None-Match` header value.
    pub if_none_match: Option<String>,
    /// Optional `x-amz-copy-source-if-match` header value.
    pub copy_source_if_match: Option<String>,
}

#[derive(Debug, Clone)]
struct StoredObject {
    data: Vec<u8>,
    etag: String,
    mtime_secs: u64,
    /// Optional fractional milliseconds (`0..=999`) emitted in `ListObjectsV2` ISO-8601
    /// `<LastModified>` XML (simulating Cloudflare R2 / S3-compatible providers while `HeadObject`
    /// and `GetObject` emit RFC 7231 HTTP-date with 1-second resolution).
    mtime_subsec_ms: u16,
}

#[derive(Debug, Clone)]
struct MultipartSession {
    key: String,
    parts: BTreeMap<usize, (Vec<u8>, String)>,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct ServerState {
    config: MockS3Config,
    objects: BTreeMap<String, StoredObject>,
    multiparts: BTreeMap<String, MultipartSession>,
    etag_seq: u64,
    upload_seq: u64,
    abort_count: u64,
    complete_count: u64,
    put_count: u64,
    forbidden_prefixes: BTreeSet<String>,
    throttle_queue: VecDeque<(u16, Option<u64>)>,
    fail_next_put: Option<u16>,
    fail_next_get: Option<u16>,
    fail_next_head: Option<u16>,
    fail_next_upload_part: Option<u16>,
    fail_next_complete: Option<u16>,
    fail_next_abort: Option<u16>,
    fail_next_delete: Option<u16>,
    fail_next_delete_key: Option<(String, u16)>,
    requests: Vec<RecordedS3Request>,
    /// Optional override for `max-keys` page size on `ListObjectsV2`.
    list_page_size_override: Option<usize>,
    /// Number of `ListObjectsV2` pages served so far.
    list_page_count: u64,
    /// When set to `(page_num, status)`, fails that 1-based `ListObjectsV2` page with `status`.
    fail_list_page: Option<(u64, u16)>,
    /// When `true`, omits `<NextContinuationToken>` even while `<IsTruncated>true</IsTruncated>`.
    omit_next_continuation_token: bool,
    /// When `true`, repeats the same `<NextContinuationToken>` on every truncated page.
    repeat_continuation_token: bool,
    /// When set, forces the next `HEAD` response to return this `ETag`.
    override_next_head_etag: Option<String>,
    /// When set, forces the next `GET` response to return this `ETag`.
    override_next_get_etag: Option<String>,
    /// When `true`, forces the next `GET` to ignore any `Range` header and return `200 OK`.
    ignore_next_get_range: bool,
    /// When set, overrides the `Content-Range` header on the next `206` `GET` response.
    override_next_get_content_range: Option<String>,
    /// When set, truncates the next `GET` response body to at most this many bytes while still
    /// advertising the full `Content-Length` (simulates premature EOF).
    truncate_next_get_bytes: Option<usize>,
    /// When `true`, forces the next ranged `GET` to return HTTP `416 Range Not Satisfiable`.
    force_next_range_416: bool,
    /// Forces the next `CompleteMultipartUpload` to commit the object and then drop the TCP
    /// connection before returning HTTP `200 OK` (simulating lost-response CRASH-01).
    drop_after_complete: bool,
    /// When `true`, `ListObjectsV2` repeats the `continuation-token` key at the start of page 2+
    /// to test duplicate-key deduplication / error handling across multi-page listings.
    duplicate_list_boundary_key: bool,
    /// Forces the next `CopyObject` request to return HTTP `200 OK` with an in-body `<Error>` XML.
    copy_returns_200_error: bool,
    /// Optional forced HTTP status for the next `CopyObject` request (e.g. `307`).
    fail_next_copy_status: Option<u16>,
    /// Optional deterministic clock offset for `Last-Modified` timestamps (seconds).
    clock_offset_secs: u64,
    /// When `true`, `PutObject` ignores `If-Match` while still enforcing `If-None-Match: *`
    /// and `DeleteObject If-Match` (used to verify conditional probe downgrade).
    ignore_put_if_match: bool,
}

impl ServerState {
    fn new(config: MockS3Config) -> Self {
        Self {
            config,
            objects: BTreeMap::new(),
            multiparts: BTreeMap::new(),
            etag_seq: 1,
            upload_seq: 1,
            abort_count: 0,
            complete_count: 0,
            put_count: 0,
            forbidden_prefixes: BTreeSet::new(),
            throttle_queue: VecDeque::new(),
            fail_next_put: None,
            fail_next_get: None,
            fail_next_head: None,
            fail_next_upload_part: None,
            fail_next_complete: None,
            fail_next_abort: None,
            fail_next_delete: None,
            fail_next_delete_key: None,
            requests: Vec::new(),
            list_page_size_override: None,
            list_page_count: 0,
            fail_list_page: None,
            omit_next_continuation_token: false,
            repeat_continuation_token: false,
            override_next_head_etag: None,
            override_next_get_etag: None,
            ignore_next_get_range: false,
            override_next_get_content_range: None,
            truncate_next_get_bytes: None,
            force_next_range_416: false,
            drop_after_complete: false,
            duplicate_list_boundary_key: false,
            copy_returns_200_error: false,
            fail_next_copy_status: None,
            clock_offset_secs: 0,
            ignore_put_if_match: false,
        }
    }

    fn next_etag(&mut self, len: usize, parts: Option<usize>) -> String {
        let seq = self.etag_seq;
        self.etag_seq += 1;
        match parts {
            Some(n) => format!("\"{seq:032x}-{n}\""),
            None => format!("\"{seq:016x}{len:016x}\""),
        }
    }

    fn next_upload_id(&mut self) -> String {
        let id = self.upload_seq;
        self.upload_seq += 1;
        format!("upload-{id}")
    }

    fn now_secs(&self) -> u64 {
        now_secs() + self.clock_offset_secs
    }

    fn is_forbidden(&self, key: &str) -> bool {
        self.forbidden_prefixes
            .iter()
            .any(|p| key == p.trim_matches('/') || key.starts_with(p))
    }
}

/// Running in-process S3-compatible test server.
#[derive(Debug)]
pub struct TestS3Server {
    addr: SocketAddr,
    bucket: String,
    state: Arc<Mutex<ServerState>>,
    shutdown: Option<oneshot::Sender<()>>,
    _task_id: u64,
}

static NEXT_S3_SERVER_ID: AtomicU64 = AtomicU64::new(1);

impl TestS3Server {
    /// Starts a new loopback [`TestS3Server`] bound to an ephemeral port.
    pub async fn start(config: MockS3Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock S3 TCP listener");
        let addr = listener.local_addr().expect("local addr");
        let bucket = config.bucket.clone();
        let state = Arc::new(Mutex::new(ServerState::new(config)));
        let (tx, mut rx) = oneshot::channel::<()>();

        let srv_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break };
                        let st = Arc::clone(&srv_state);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, st).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            bucket,
            state,
            shutdown: Some(tx),
            _task_id: NEXT_S3_SERVER_ID.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Returns the loopback endpoint URL (e.g. `http://127.0.0.1:54321`).
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns the configured bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Seeds an object directly into the server without issuing HTTP requests.
    pub async fn seed_object(&self, key: &str, data: &[u8]) -> String {
        let mut st = self.state.lock().await;
        let etag = st.next_etag(data.len(), None);
        let mtime_secs = st.now_secs();
        st.objects.insert(
            key.trim_start_matches('/').to_owned(),
            StoredObject {
                data: data.to_vec(),
                etag: etag.clone(),
                mtime_secs,
                mtime_subsec_ms: 0,
            },
        );
        etag
    }

    /// Seeds an object with an explicit `LastModified` whole second and fractional milliseconds
    /// (`0..=999`). `ListObjectsV2` emits `<LastModified>` with `.{mtime_subsec_ms:03}Z`, while
    /// `HeadObject` and `GetObject` emit RFC 7231 HTTP-date with 1-second precision.
    pub async fn seed_object_with_mtime(
        &self,
        key: &str,
        data: &[u8],
        mtime_secs: u64,
        mtime_subsec_ms: u16,
    ) -> String {
        let mut st = self.state.lock().await;
        let etag = st.next_etag(data.len(), None);
        st.objects.insert(
            key.trim_start_matches('/').to_owned(),
            StoredObject {
                data: data.to_vec(),
                etag: etag.clone(),
                mtime_secs,
                mtime_subsec_ms: mtime_subsec_ms.min(999),
            },
        );
        etag
    }

    /// Reads an object directly from the server, returning `None` if absent.
    pub async fn read_object(&self, key: &str) -> Option<Vec<u8>> {
        let st = self.state.lock().await;
        st.objects
            .get(key.trim_start_matches('/'))
            .map(|o| o.data.clone())
    }

    /// Lists all stored object keys (sorted).
    pub async fn list_keys(&self) -> Vec<String> {
        let st = self.state.lock().await;
        st.objects.keys().cloned().collect()
    }

    /// Returns the number of currently active (incomplete, unaborted) multipart uploads.
    pub async fn active_multipart_uploads(&self) -> usize {
        self.state.lock().await.multiparts.len()
    }

    /// Returns the total number of `AbortMultipartUpload` requests handled.
    pub async fn abort_count(&self) -> u64 {
        self.state.lock().await.abort_count
    }

    /// Returns the total number of `CompleteMultipartUpload` requests handled.
    pub async fn complete_count(&self) -> u64 {
        self.state.lock().await.complete_count
    }

    /// Returns the total number of single-part `PutObject` requests handled.
    pub async fn put_count(&self) -> u64 {
        self.state.lock().await.put_count
    }

    /// Returns a snapshot of recorded HTTP requests and clears the log.
    pub async fn take_requests(&self) -> Vec<RecordedS3Request> {
        std::mem::take(&mut self.state.lock().await.requests)
    }

    /// Advances the server's clock offset by `secs` seconds.
    pub async fn advance_clock_secs(&self, secs: u64) {
        self.state.lock().await.clock_offset_secs += secs;
    }

    /// Configures a key prefix to fail with `403 AccessDenied`.
    pub async fn forbid_prefix(&self, prefix: &str) {
        self.state
            .lock()
            .await
            .forbidden_prefixes
            .insert(prefix.trim_start_matches('/').to_owned());
    }

    /// Enqueues a throttling response (`status` + optional `Retry-After` seconds).
    pub async fn enqueue_throttle(&self, status: u16, retry_after_secs: Option<u64>) {
        self.state
            .lock()
            .await
            .throttle_queue
            .push_back((status, retry_after_secs));
    }

    /// Injects a failure HTTP status on the next `PutObject`.
    pub async fn fail_next_put(&self, status: u16) {
        self.state.lock().await.fail_next_put = Some(status);
    }

    /// Injects a failure HTTP status on the next `GetObject`.
    pub async fn fail_next_get(&self, status: u16) {
        self.state.lock().await.fail_next_get = Some(status);
    }

    /// Injects a failure HTTP status on the next `HeadObject`.
    pub async fn fail_next_head(&self, status: u16) {
        self.state.lock().await.fail_next_head = Some(status);
    }

    /// Injects a failure HTTP status on the next `AbortMultipartUpload`.
    pub async fn fail_next_abort(&self, status: u16) {
        self.state.lock().await.fail_next_abort = Some(status);
    }

    /// Injects a failure HTTP status on the next `UploadPart`.
    pub async fn fail_next_upload_part(&self, status: u16) {
        self.state.lock().await.fail_next_upload_part = Some(status);
    }

    /// Injects a failure HTTP status on the next `CompleteMultipartUpload`.
    pub async fn fail_next_complete(&self, status: u16) {
        self.state.lock().await.fail_next_complete = Some(status);
    }

    /// Injects a failure HTTP status on the next `DeleteObject`.
    pub async fn fail_next_delete(&self, status: u16) {
        self.state.lock().await.fail_next_delete = Some(status);
    }

    /// Injects a failure HTTP status on the next `DeleteObject` targeting `key` specifically
    /// (ignoring `probe_root()`'s `.condprobe-*` cleanup deletes).
    pub async fn fail_next_delete_key(&self, key: &str, status: u16) {
        self.state.lock().await.fail_next_delete_key =
            Some((key.trim_start_matches('/').to_owned(), status));
    }

    /// Forces `ListObjectsV2` to cap each page at `page_size` keys.
    pub async fn set_list_page_size(&self, page_size: Option<usize>) {
        self.state.lock().await.list_page_size_override = page_size;
    }

    /// Forces 1-based `ListObjectsV2` page `page_num` to fail with HTTP `status`.
    pub async fn fail_list_page(&self, page_num: u64, status: u16) {
        self.state.lock().await.fail_list_page = Some((page_num, status));
    }

    /// Configures `ListObjectsV2` to emit `<IsTruncated>true</IsTruncated>` with no token.
    pub async fn set_omit_next_continuation_token(&self, omit: bool) {
        self.state.lock().await.omit_next_continuation_token = omit;
    }

    /// Configures `ListObjectsV2` to repeat the same `<NextContinuationToken>` forever.
    pub async fn set_repeat_continuation_token(&self, repeat: bool) {
        self.state.lock().await.repeat_continuation_token = repeat;
    }

    /// Forces the next `HEAD` response to report a mismatched `ETag`.
    pub async fn override_next_head_etag(&self, etag: String) {
        self.state.lock().await.override_next_head_etag = Some(etag);
    }

    /// Forces the next `GET` response to report a mismatched `ETag`.
    pub async fn override_next_get_etag(&self, etag: String) {
        self.state.lock().await.override_next_get_etag = Some(etag);
    }

    /// Configures the next `GET` to ignore `Range` headers and return `200 OK`.
    pub async fn set_ignore_next_get_range(&self, ignore: bool) {
        self.state.lock().await.ignore_next_get_range = ignore;
    }

    /// Overrides the `Content-Range` header on the next `206` `GET` response.
    pub async fn override_next_get_content_range(&self, content_range: String) {
        self.state.lock().await.override_next_get_content_range = Some(content_range);
    }

    /// Truncates the next `GET` response body to `max_bytes` while advertising full
    /// `Content-Length` (simulates premature EOF / mid-stream TCP drop).
    pub async fn truncate_next_get_bytes(&self, max_bytes: usize) {
        self.state.lock().await.truncate_next_get_bytes = Some(max_bytes);
    }

    /// Forces the next ranged `GET` to return HTTP `416 Range Not Satisfiable`.
    pub async fn force_next_range_416(&self) {
        self.state.lock().await.force_next_range_416 = true;
    }

    /// Arms a one-shot lost-response fault after `CompleteMultipartUpload` commits the object.
    pub async fn arm_drop_after_complete(&self) {
        self.state.lock().await.drop_after_complete = true;
    }

    /// Toggles repeating the boundary key across multi-page `ListObjectsV2` responses.
    pub async fn set_duplicate_list_boundary_key(&self, enabled: bool) {
        self.state.lock().await.duplicate_list_boundary_key = enabled;
    }

    /// Forces the next `CopyObject` request to return `200 OK` with an S3 in-body `<Error>`.
    pub async fn set_copy_returns_200_error(&self, enabled: bool) {
        self.state.lock().await.copy_returns_200_error = enabled;
    }

    /// Forces the next `CopyObject` request to return `status` (e.g. `307`).
    pub async fn fail_next_copy_status(&self, status: u16) {
        self.state.lock().await.fail_next_copy_status = Some(status);
    }

    /// Configures `PutObject` to ignore `If-Match` (leaving `If-None-Match: *` and
    /// `DeleteObject If-Match` enforced) to test `probe_s3_conditionals`.
    pub async fn set_ignore_put_if_match(&self, ignore: bool) {
        self.state.lock().await.ignore_put_if_match = ignore;
    }

    /// Returns the number of `ListObjectsV2` pages served.
    pub async fn list_page_count(&self) -> u64 {
        self.state.lock().await.list_page_count
    }
}

impl Drop for TestS3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

// ============================================================================
// HTTP connection handling
// ============================================================================

struct HttpReq {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<ServerState>>,
) -> std::io::Result<()> {
    let mut pending = Vec::new();
    loop {
        let Some(req) = read_http_request(&mut stream, &mut pending).await? else {
            return Ok(());
        };
        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        let keep_alive = req
            .headers
            .get("connection")
            .is_none_or(|v| !v.eq_ignore_ascii_case("close"));
        let mut resp = dispatch_request(&req, &state).await;
        let force_close = resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close"));
        if force_close {
            resp.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("connection"));
        }
        let keep_alive = keep_alive && !force_close;
        write_http_response(&mut stream, resp, keep_alive, is_head).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
) -> std::io::Result<Option<HttpReq>> {
    let mut header_buf = std::mem::take(pending);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if header_buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers completed",
            ));
        }
        header_buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &header_buf[..header_end];
    let mut body = header_buf[header_end + 4..].to_vec();
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(None);
    };
    let target = parts.next().unwrap_or("/");
    let (raw_path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        stream.flush().await?;
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        let (decoded, leftover) = read_chunked_body(stream, body).await?;
        body = decoded;
        *pending = leftover;
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if body.len() < len {
            let missing = len - body.len();
            let mut rest = vec![0u8; missing];
            stream.read_exact(&mut rest).await?;
            body.extend_from_slice(&rest);
        }
        *pending = body.split_off(len);
    } else {
        // Requests without `Content-Length` or `Transfer-Encoding: chunked` have no body;
        // preserve any already-buffered bytes from a pipelined subsequent request.
        *pending = std::mem::take(&mut body);
    }

    Ok(Some(HttpReq {
        method: method.to_owned(),
        path: raw_path.to_owned(),
        query: query.to_owned(),
        headers,
        body,
    }))
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok((out, buf));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(0);
        let size_str = String::from_utf8_lossy(&buf[..line_end]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        buf.drain(..line_end + 2);
        if size == 0 {
            // Drain optional trailer header lines and the final `\r\n` terminator (RFC 9112 §7.1)
            // so the next request on the same keep-alive connection stays cleanly aligned.
            loop {
                while !buf.windows(2).any(|w| w == b"\r\n") {
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        return Ok((out, buf));
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let trailer_end = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(0);
                buf.drain(..trailer_end + 2);
                if trailer_end == 0 {
                    return Ok((out, buf));
                }
            }
        }
        while buf.len() < size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                out.extend_from_slice(&buf[..buf.len().min(size)]);
                return Ok((out, Vec::new()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct HttpResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn xml(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_owned(), "application/xml".to_owned())],
            body: body.into_bytes(),
        }
    }

    fn s3_error(status: u16, reason: &'static str, code: &str, msg: &str) -> Self {
        Self::xml(
            status,
            reason,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <Error><Code>{code}</Code><Message>{msg}</Message></Error>"
            ),
        )
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    resp: HttpResp,
    keep_alive: bool,
    is_head: bool,
) -> std::io::Result<()> {
    if resp.status == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "simulated dropped response after server commit",
        ));
    }
    let has_content_length = resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    let mut head = if has_content_length {
        format!(
            "HTTP/1.1 {} {}\r\nConnection: {}\r\n",
            resp.status,
            resp.reason,
            if keep_alive { "keep-alive" } else { "close" }
        )
    } else {
        // Error/empty responses to HEAD carry Content-Length: 0 and zero wire body bytes.
        let body_len = if is_head { 0 } else { resp.body.len() };
        format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
            resp.status,
            resp.reason,
            body_len,
            if keep_alive { "keep-alive" } else { "close" }
        )
    };
    for (k, v) in &resp.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    // Per RFC 9110 §9.3.2, responses to HEAD MUST NEVER transmit a message body on the wire.
    if !is_head && !resp.body.is_empty() {
        stream.write_all(&resp.body).await?;
    }
    stream.flush().await
}

fn query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_bucket_and_key(
    path: &str,
    host: Option<&str>,
    expected_bucket: &str,
) -> (String, String) {
    let trimmed = path.trim_start_matches('/');
    // Virtual-host style check: Host starts with `{bucket}.`.
    if let Some(host) = host
        && host.starts_with(&format!("{expected_bucket}."))
    {
        return (expected_bucket.to_owned(), percent_decode(trimmed));
    }
    // Path-style: `/{bucket}` or `/{bucket}/{key}`.
    if let Some((bucket, key)) = trimmed.split_once('/') {
        (percent_decode(bucket), percent_decode(key))
    } else {
        (percent_decode(trimmed), String::new())
    }
}

fn check_conditional_write(
    st: &ServerState,
    key: &str,
    headers: &BTreeMap<String, String>,
) -> Option<HttpResp> {
    if !st.config.enforce_conditionals {
        return None;
    }
    let existing = st.objects.get(key);
    if headers
        .get("if-none-match")
        .is_some_and(|v| v.trim() == "*")
        && existing.is_some()
    {
        return Some(HttpResp::s3_error(
            412,
            "Precondition Failed",
            "PreconditionFailed",
            "object already exists",
        ));
    }
    if let Some(if_match) = headers.get("if-match") {
        let want = if_match.trim();
        let ok = existing.is_some_and(|o| o.etag == want);
        if !ok {
            return Some(HttpResp::s3_error(
                412,
                "Precondition Failed",
                "PreconditionFailed",
                "ETag mismatch",
            ));
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
async fn dispatch_request(req: &HttpReq, state: &Arc<Mutex<ServerState>>) -> HttpResp {
    let mut st = state.lock().await;
    let params = query_params(&req.query);
    let (bucket, key) = extract_bucket_and_key(
        &req.path,
        req.headers.get("host").map(String::as_str),
        &st.config.bucket,
    );

    st.requests.push(RecordedS3Request {
        method: req.method.clone(),
        key: key.clone(),
        query: req.query.clone(),
        if_match: req.headers.get("if-match").cloned(),
        range: req.headers.get("range").cloned(),
        if_none_match: req.headers.get("if-none-match").cloned(),
        copy_source_if_match: req.headers.get("x-amz-copy-source-if-match").cloned(),
    });

    // Optional credential check.
    if let Some(ref expected_ak) = st.config.expected_access_key_id {
        let ok = req
            .headers
            .get("authorization")
            .is_some_and(|auth| auth.contains(&format!("Credential={expected_ak}/")));
        if !ok {
            return HttpResp::s3_error(403, "Forbidden", "AccessDenied", "invalid access key");
        }
    }

    // Strict AWS SigV4 hygiene: every `x-amz-*` header present on a signed request MUST appear
    // in `SignedHeaders=...`, matching AWS S3 / MinIO / R2 / Garage behavior.
    if let Some(auth) = req.headers.get("authorization")
        && auth.starts_with("AWS4-HMAC-SHA256")
        && let Some(signed_part) = auth.split("SignedHeaders=").nth(1)
    {
        let signed_raw = signed_part.split(',').next().unwrap_or("");
        let signed: BTreeSet<String> = signed_raw
            .split(';')
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        for header_name in req.headers.keys() {
            if header_name.starts_with("x-amz-") && !signed.contains(header_name) {
                return HttpResp::s3_error(
                    403,
                    "Forbidden",
                    "SignatureDoesNotMatch",
                    &format!("unsigned x-amz-* header '{header_name}'"),
                );
            }
        }
    }

    // Throttle injection queue.
    if let Some((status, retry_after)) = st.throttle_queue.pop_front() {
        let mut resp = HttpResp::s3_error(
            status,
            if status == 429 {
                "Too Many Requests"
            } else {
                "Service Unavailable"
            },
            if status == 429 {
                "TooManyRequests"
            } else {
                "ServiceUnavailable"
            },
            "throttled",
        );
        if let Some(secs) = retry_after {
            resp.headers
                .push(("Retry-After".to_owned(), secs.to_string()));
        }
        return resp;
    }

    if st.config.missing_bucket || bucket != st.config.bucket {
        return HttpResp::s3_error(404, "Not Found", "NoSuchBucket", "bucket does not exist");
    }

    if !key.is_empty() && st.is_forbidden(&key) {
        return HttpResp::s3_error(403, "Forbidden", "AccessDenied", "forbidden prefix");
    }

    match (req.method.as_str(), key.is_empty()) {
        // --- Bucket-level operations ---
        ("HEAD", true) => HttpResp::empty(200, "OK"),
        ("GET", true) if params.contains_key("uploads") => {
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <ListMultipartUploadsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            let _ = write!(xml, "<Bucket>{}</Bucket>", xml_escape(&bucket));
            for (id, sess) in &st.multiparts {
                let _ = write!(
                    xml,
                    "<Upload><Key>{}</Key><UploadId>{}</UploadId></Upload>",
                    xml_escape(&sess.key),
                    xml_escape(id)
                );
            }
            xml.push_str("</ListMultipartUploadsResult>");
            HttpResp::xml(200, "OK", xml)
        }
        ("GET", true) => {
            st.list_page_count += 1;
            if let Some((page_num, status)) = st.fail_list_page
                && st.list_page_count == page_num
            {
                st.fail_list_page = None;
                return HttpResp::s3_error(
                    status,
                    "Internal Server Error",
                    "InternalError",
                    "injected ListObjectsV2 page failure",
                );
            }
            handle_list_objects_v2(&st, &bucket, &params)
        }
        ("POST", true) if params.contains_key("delete") => {
            let body = String::from_utf8_lossy(&req.body);
            let mut deleted = String::new();
            let mut rest = body.as_ref();
            while let Some(start) = rest.find("<Key>") {
                rest = &rest[start + 5..];
                if let Some(end) = rest.find("</Key>") {
                    let k = unescape_xml(&rest[..end]);
                    st.objects.remove(&k);
                    let _ = write!(deleted, "<Deleted><Key>{}</Key></Deleted>", xml_escape(&k));
                    rest = &rest[end + 6..];
                } else {
                    break;
                }
            }
            HttpResp::xml(
                200,
                "OK",
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                     <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{deleted}</DeleteResult>"
                ),
            )
        }

        // --- Object-level operations ---
        ("HEAD", false) => {
            if let Some(status) = st.fail_next_head.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected head failure",
                );
            }
            match st.objects.get(&key).cloned() {
                Some(obj) => {
                    let etag = st.override_next_head_etag.take().unwrap_or(obj.etag);
                    HttpResp {
                        status: 200,
                        reason: "OK",
                        headers: vec![
                            ("Content-Length".to_owned(), obj.data.len().to_string()),
                            ("ETag".to_owned(), etag),
                            ("Last-Modified".to_owned(), format_http_date(obj.mtime_secs)),
                        ],
                        body: Vec::new(),
                    }
                }
                None => HttpResp::s3_error(404, "Not Found", "NoSuchKey", "key not found"),
            }
        }
        ("GET", false) => {
            if let Some(status) = st.fail_next_get.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected get failure",
                );
            }
            let override_etag = st.override_next_get_etag.take();
            let ignore_range = std::mem::take(&mut st.ignore_next_get_range);
            let override_cr = st.override_next_get_content_range.take();
            let truncate_bytes = st.truncate_next_get_bytes.take();
            match st.objects.get(&key) {
                Some(obj) => {
                    if st.config.enforce_conditionals
                        && let Some(im) = req.headers.get("if-match")
                        && obj.etag != im.trim()
                    {
                        return HttpResp::s3_error(
                            412,
                            "Precondition Failed",
                            "PreconditionFailed",
                            "ETag mismatch on GET",
                        );
                    }
                    let resp_etag = override_etag.unwrap_or_else(|| obj.etag.clone());
                    if !ignore_range
                        && let Some(range) = req.headers.get("range")
                        && let Some(spec) = range.strip_prefix("bytes=")
                        && let Some((start_s, end_s)) = spec.split_once('-')
                        && let Ok(start) = start_s.parse::<usize>()
                    {
                        if st.force_next_range_416 {
                            st.force_next_range_416 = false;
                            return HttpResp::s3_error(
                                416,
                                "Range Not Satisfiable",
                                "InvalidRange",
                                "injected mid-stream truncation 416",
                            );
                        }
                        let total = obj.data.len();
                        if start >= total && total > 0 {
                            return HttpResp::s3_error(
                                416,
                                "Range Not Satisfiable",
                                "InvalidRange",
                                "range out of bounds",
                            );
                        }
                        let end = if end_s.is_empty() {
                            total.saturating_sub(1)
                        } else {
                            end_s
                                .parse::<usize>()
                                .unwrap_or(total.saturating_sub(1))
                                .min(total.saturating_sub(1))
                        };
                        let full_len = if total == 0 { 0 } else { end - start + 1 };
                        let mut slice = if total == 0 {
                            Vec::new()
                        } else {
                            obj.data[start..=end].to_vec()
                        };
                        let mut headers = vec![
                            (
                                "Content-Range".to_owned(),
                                override_cr
                                    .unwrap_or_else(|| format!("bytes {start}-{end}/{total}")),
                            ),
                            ("ETag".to_owned(), resp_etag),
                            ("Last-Modified".to_owned(), format_http_date(obj.mtime_secs)),
                        ];
                        if let Some(max_bytes) = truncate_bytes {
                            slice.truncate(max_bytes);
                            headers.push(("Content-Length".to_owned(), full_len.to_string()));
                            headers.push(("Connection".to_owned(), "close".to_owned()));
                        }
                        return HttpResp {
                            status: 206,
                            reason: "Partial Content",
                            headers,
                            body: slice,
                        };
                    }
                    let full_len = obj.data.len();
                    let mut body = obj.data.clone();
                    let mut headers = vec![
                        ("ETag".to_owned(), resp_etag),
                        ("Last-Modified".to_owned(), format_http_date(obj.mtime_secs)),
                    ];
                    if let Some(max_bytes) = truncate_bytes {
                        body.truncate(max_bytes);
                        headers.push(("Content-Length".to_owned(), full_len.to_string()));
                        headers.push(("Connection".to_owned(), "close".to_owned()));
                    }
                    HttpResp {
                        status: 200,
                        reason: "OK",
                        headers,
                        body,
                    }
                }
                None => HttpResp::s3_error(404, "Not Found", "NoSuchKey", "key not found"),
            }
        }
        ("POST", false) if params.contains_key("uploads") => {
            let upload_id = st.next_upload_id();
            st.multiparts.insert(
                upload_id.clone(),
                MultipartSession {
                    key: key.clone(),
                    parts: BTreeMap::new(),
                },
            );
            HttpResp::xml(
                200,
                "OK",
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                     <InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                     <Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId>\
                     </InitiateMultipartUploadResult>",
                    xml_escape(&bucket),
                    xml_escape(&key),
                    xml_escape(&upload_id)
                ),
            )
        }
        ("PUT", false) if params.contains_key("uploadId") && params.contains_key("partNumber") => {
            if let Some(status) = st.fail_next_upload_part.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected part failure",
                );
            }
            let upload_id = &params["uploadId"];
            let part_num: usize = params["partNumber"].parse().unwrap_or(0);
            if !st.multiparts.contains_key(upload_id) {
                return HttpResp::s3_error(404, "Not Found", "NoSuchUpload", "upload not found");
            }
            let etag = st.next_etag(req.body.len(), None);
            if let Some(sess) = st.multiparts.get_mut(upload_id) {
                sess.parts
                    .insert(part_num, (req.body.clone(), etag.clone()));
            }
            HttpResp {
                status: 200,
                reason: "OK",
                headers: vec![("ETag".to_owned(), etag)],
                body: Vec::new(),
            }
        }
        ("POST", false) if params.contains_key("uploadId") => {
            st.complete_count += 1;
            if let Some(status) = st.fail_next_complete.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected complete failure",
                );
            }
            if let Some(resp) = check_conditional_write(&st, &key, &req.headers) {
                return resp;
            }
            let upload_id = &params["uploadId"];
            let Some(sess) = st.multiparts.remove(upload_id) else {
                return HttpResp::s3_error(404, "Not Found", "NoSuchUpload", "upload not found");
            };
            let mut combined = Vec::new();
            let part_count = sess.parts.len();
            for (data, _) in sess.parts.values() {
                combined.extend_from_slice(data);
            }
            let etag = st.next_etag(combined.len(), Some(part_count));
            let mtime_secs = st.now_secs();
            st.objects.insert(
                key.clone(),
                StoredObject {
                    data: combined,
                    etag: etag.clone(),
                    mtime_secs,
                    mtime_subsec_ms: 0,
                },
            );
            if st.drop_after_complete {
                st.drop_after_complete = false;
                return HttpResp::empty(0, "DROP");
            }
            HttpResp::xml(
                200,
                "OK",
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                     <CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                     <Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag>\
                     </CompleteMultipartUploadResult>",
                    xml_escape(&bucket),
                    xml_escape(&key),
                    xml_escape(&etag)
                ),
            )
        }
        ("DELETE", false) if params.contains_key("uploadId") => {
            st.abort_count += 1;
            if let Some(status) = st.fail_next_abort.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected abort failure",
                );
            }
            let upload_id = &params["uploadId"];
            if st.multiparts.remove(upload_id).is_none() {
                return HttpResp::s3_error(404, "Not Found", "NoSuchUpload", "upload not found");
            }
            HttpResp::empty(204, "No Content")
        }
        ("PUT", false) if req.headers.contains_key("x-amz-copy-source") => {
            if let Some(status) = st.fail_next_copy_status.take() {
                return HttpResp::empty(status, "Redirect");
            }
            if st.copy_returns_200_error {
                st.copy_returns_200_error = false;
                return HttpResp::s3_error(
                    200,
                    "OK",
                    "InternalError",
                    "simulated 200 OK copy error",
                );
            }
            let raw_src = req.headers["x-amz-copy-source"].trim_start_matches('/');
            let (_, src_key) =
                extract_bucket_and_key(&format!("/{raw_src}"), None, &st.config.bucket);
            let Some(src_obj) = st.objects.get(&src_key).cloned() else {
                return HttpResp::s3_error(404, "Not Found", "NoSuchKey", "copy source not found");
            };
            if st.config.enforce_conditionals
                && let Some(src_if_match) = req.headers.get("x-amz-copy-source-if-match")
                && src_obj.etag != src_if_match.trim()
            {
                return HttpResp::s3_error(
                    412,
                    "Precondition Failed",
                    "PreconditionFailed",
                    "copy source ETag mismatch",
                );
            }
            if let Some(resp) = check_conditional_write(&st, &key, &req.headers) {
                return resp;
            }
            let etag = st.next_etag(src_obj.data.len(), None);
            let mtime_secs = st.now_secs();
            st.objects.insert(
                key.clone(),
                StoredObject {
                    data: src_obj.data,
                    etag: etag.clone(),
                    mtime_secs,
                    mtime_subsec_ms: 0,
                },
            );
            HttpResp::xml(
                200,
                "OK",
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                     <CopyObjectResult><LastModified>{}</LastModified><ETag>{}</ETag></CopyObjectResult>",
                    format_rfc3339_ms(mtime_secs, 0),
                    xml_escape(&etag)
                ),
            )
        }
        ("PUT", false) => {
            st.put_count += 1;
            if let Some(status) = st.fail_next_put.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected put failure",
                );
            }
            if st.ignore_put_if_match {
                let mut filtered = req.headers.clone();
                filtered.remove("if-match");
                if let Some(resp) = check_conditional_write(&st, &key, &filtered) {
                    return resp;
                }
            } else if let Some(resp) = check_conditional_write(&st, &key, &req.headers) {
                return resp;
            }
            let etag = st.next_etag(req.body.len(), None);
            let mtime_secs = st.now_secs();
            st.objects.insert(
                key.clone(),
                StoredObject {
                    data: req.body.clone(),
                    etag: etag.clone(),
                    mtime_secs,
                    mtime_subsec_ms: 0,
                },
            );
            HttpResp {
                status: 200,
                reason: "OK",
                headers: vec![
                    ("ETag".to_owned(), etag),
                    ("Last-Modified".to_owned(), format_http_date(mtime_secs)),
                ],
                body: Vec::new(),
            }
        }
        ("DELETE", false) => {
            if let Some((ref target_key, status)) = st.fail_next_delete_key
                && target_key == &key
            {
                st.fail_next_delete_key = None;
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected delete failure",
                );
            }
            if let Some(status) = st.fail_next_delete.take() {
                return HttpResp::s3_error(
                    status,
                    "Error",
                    "InternalError",
                    "injected delete failure",
                );
            }
            if let Some(resp) = check_conditional_write(&st, &key, &req.headers) {
                return resp;
            }
            st.objects.remove(&key);
            HttpResp::empty(204, "No Content")
        }
        _ => HttpResp::s3_error(405, "Method Not Allowed", "MethodNotAllowed", "unsupported"),
    }
}

fn handle_list_objects_v2(
    st: &ServerState,
    bucket: &str,
    params: &BTreeMap<String, String>,
) -> HttpResp {
    let prefix = params.get("prefix").map_or("", String::as_str);
    let delimiter = params.get("delimiter").map_or("", String::as_str);
    let mut max_keys: usize = params
        .get("max-keys")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000);
    if let Some(cap) = st.list_page_size_override {
        max_keys = max_keys.min(cap);
    }
    let continuation = params.get("continuation-token").map_or("", String::as_str);

    let mut contents = Vec::new();
    let mut common_prefixes = BTreeSet::new();

    for (k, obj) in &st.objects {
        if !k.starts_with(prefix) {
            continue;
        }
        if !continuation.is_empty()
            && !st.repeat_continuation_token
            && (k.as_str() < continuation
                || (k.as_str() == continuation && !st.duplicate_list_boundary_key))
        {
            continue;
        }
        if !delimiter.is_empty() {
            let rest = &k[prefix.len()..];
            if let Some(pos) = rest.find(delimiter) {
                let cp = format!("{}{}", prefix, &rest[..pos + delimiter.len()]);
                common_prefixes.insert(cp);
                continue;
            }
        }
        contents.push((k, obj));
    }

    let is_truncated = contents.len() > max_keys;
    let next_token = if is_truncated {
        contents.truncate(max_keys);
        if st.omit_next_continuation_token {
            None
        } else if st.repeat_continuation_token {
            Some("stuck-token".to_owned())
        } else {
            contents.last().map(|(k, _)| (*k).clone())
        }
    } else {
        None
    };

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{max_keys}</MaxKeys>\
         <IsTruncated>{is_truncated}</IsTruncated>",
        xml_escape(bucket),
        xml_escape(prefix),
        contents.len() + common_prefixes.len()
    );
    if let Some(ref tok) = next_token {
        let _ = write!(
            xml,
            "<NextContinuationToken>{}</NextContinuationToken>",
            xml_escape(tok)
        );
    }
    for (k, obj) in &contents {
        let _ = write!(
            xml,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
            xml_escape(k),
            format_rfc3339_ms(obj.mtime_secs, obj.mtime_subsec_ms),
            xml_escape(&obj.etag),
            obj.data.len()
        );
    }
    for cp in &common_prefixes {
        let _ = write!(
            xml,
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            xml_escape(cp)
        );
    }
    xml.push_str("</ListBucketResult>");
    HttpResp::xml(200, "OK", xml)
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

fn format_rfc3339_ms(secs: u64, subsec_ms: u16) -> String {
    let days = (secs / 86_400).cast_signed();
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec_ms:03}Z")
}

fn format_http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let dow = DAYS[(days % 7) as usize];
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days.cast_signed());
    let mon = MONTHS[(month - 1) as usize];
    format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_one_raw_response(
        stream: &mut TcpStream,
        buf: &mut Vec<u8>,
        is_head: bool,
    ) -> (String, Vec<u8>) {
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = find_header_end(buf) {
                break pos;
            }
            let n = stream.read(&mut tmp).await.expect("read response header");
            assert!(n > 0, "unexpected EOF waiting for HTTP response headers");
            buf.extend_from_slice(&tmp[..n]);
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        buf.drain(..header_end + 4);
        if is_head {
            return (header_text, Vec::new());
        }
        let content_len = header_text
            .split("\r\n")
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < content_len {
            let n = stream.read(&mut tmp).await.expect("read response body");
            assert!(n > 0, "unexpected EOF waiting for HTTP response body");
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf.drain(..content_len).collect();
        (header_text, body)
    }

    #[tokio::test]
    async fn head_404_and_chunked_put_preserve_keep_alive_framing() {
        let srv = TestS3Server::start(MockS3Config::default()).await;
        let mut stream = TcpStream::connect(srv.addr).await.expect("connect");
        let mut buf = Vec::new();

        // 1. HEAD missing key (404) followed immediately by GET ListObjectsV2 on the SAME socket.
        stream
            .write_all(
                b"HEAD /test-bucket/does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n\
                  GET /test-bucket?list-type=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("send HEAD + GET");
        stream.flush().await.expect("flush");

        let (head_headers, _) = read_one_raw_response(&mut stream, &mut buf, true).await;
        assert!(
            head_headers.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "unexpected HEAD headers: {head_headers:?}"
        );
        assert!(
            head_headers.contains("Content-Length: 0\r\n"),
            "HEAD 404 must report Content-Length: 0: {head_headers:?}"
        );

        let (get_headers, get_body) = read_one_raw_response(&mut stream, &mut buf, false).await;
        assert!(
            get_headers.starts_with("HTTP/1.1 200 OK\r\n"),
            "keep-alive GET after HEAD 404 was corrupted: {get_headers:?}"
        );
        assert!(String::from_utf8_lossy(&get_body).contains("<ListBucketResult"));

        // 2. Chunked PUT with trailer + terminating CRLF followed by GET on the SAME socket.
        let mut stream2 = TcpStream::connect(srv.addr).await.expect("connect2");
        let mut buf2 = Vec::new();
        stream2
            .write_all(
                b"PUT /test-bucket/chunked.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n\
                  GET /test-bucket/chunked.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("send chunked PUT + GET");
        stream2.flush().await.expect("flush2");

        let (put_headers, _) = read_one_raw_response(&mut stream2, &mut buf2, false).await;
        assert!(
            put_headers.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected PUT headers: {put_headers:?}"
        );
        let (get2_headers, get2_body) = read_one_raw_response(&mut stream2, &mut buf2, false).await;
        assert!(
            get2_headers.starts_with("HTTP/1.1 200 OK\r\n"),
            "keep-alive GET after chunked PUT was corrupted: {get2_headers:?}"
        );
        assert_eq!(get2_body, b"hello world");
    }
}
