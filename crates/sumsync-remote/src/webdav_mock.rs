//! In-process pure-Rust HTTP WebDAV server for SumSync integration tests
//! (`docs/specs/remote.md` §8.5).
//!
//! Runs entirely over `tokio::net::TcpListener` with zero external services required, so
//! `sumsync-remote`, `sumsync-runner`, and `sumsync-cli` tests exercise the real `opendal 0.57`
//! WebDAV protocol stack across Linux, Windows, and macOS:
//! - atomic `MOVE Overwrite: T` vs. non-atomic rejection (`supports_atomic_rename = false`),
//! - case-sensitive vs. case-insensitive root (**I6**),
//! - strong vs. weak vs. absent `ETag`s and `If-Match` (`412 Precondition Failed`),
//! - `423 Locked`, `429`/`503` with `Retry-After`, `401`/`403` (**I10** directory barriers),
//! - fault injection for mid-stream drops and Case C crash recovery (**I3**, **I4**).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};

/// How the mock WebDAV server generates `ETag` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockEtagMode {
    /// Strong quoted `ETag` (`"v<seq>-<len>"`).
    Strong,
    /// Weak quoted `ETag` (`W/"v<seq>-<len>"`).
    Weak,
    /// Omit `ETag` headers and `<D:getetag>` properties entirely.
    None,
}

/// Configuration knobs for [`TestWebDavServer`].
#[derive(Debug, Clone)]
pub struct MockWebDavConfig {
    /// If `true`, `MOVE Overwrite: T` atomically replaces an existing destination (`204`).
    /// If `false`, `MOVE Overwrite: T` onto an existing destination fails with `412`.
    pub atomic_move_overwrite: bool,
    /// If `true`, path lookups are strictly case-sensitive.
    /// If `false`, path lookups fold ASCII/Unicode lowercase (case-insensitive root).
    pub case_sensitive: bool,
    /// `ETag` emission mode (`Strong`, `Weak`, or `None`).
    pub etag_mode: MockEtagMode,
    /// Optional Basic Auth `(username, password)`.
    pub basic_auth: Option<(String, String)>,
    /// Root path prefix served by the server (default `"/dav"`).
    pub root_prefix: String,
    /// Whether to enforce strong `If-Match` headers with `412 Precondition Failed`.
    pub enforce_if_match: bool,
}

impl Default for MockWebDavConfig {
    fn default() -> Self {
        Self {
            atomic_move_overwrite: true,
            case_sensitive: true,
            etag_mode: MockEtagMode::Strong,
            basic_auth: None,
            root_prefix: "/dav".to_owned(),
            enforce_if_match: true,
        }
    }
}

#[derive(Debug, Clone)]
struct Node {
    is_dir: bool,
    data: Vec<u8>,
    reported_len: Option<usize>,
    etag: Option<String>,
    mtime_secs: u64,
    /// Preserved original casing of the entry path.
    canonical_path: String,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct ServerState {
    config: MockWebDavConfig,
    nodes: BTreeMap<String, Node>,
    etag_seq: u64,
    locked_paths: BTreeSet<String>,
    forbidden_paths: BTreeSet<String>,
    throttle_queue: VecDeque<(u16, Option<u64>)>,
    fail_next_move: bool,
    fail_next_put: Option<u16>,
    /// Count of `PUT` requests received by the server.
    put_count: u64,
    /// If set, drops the TCP connection during `PUT` when writing to a matching path suffix.
    drop_put_matching: Option<String>,
    /// Records every `If-Match` header seen by the server for assertions.
    seen_if_match: Vec<(String, String)>,
    /// Records every `If-None-Match` header seen by the server for assertions.
    seen_if_none_match: Vec<(String, String)>,
    /// Records every RFC 4918 `If` header seen by the server for assertions.
    seen_if_headers: Vec<(String, String)>,
    /// Records every HTTP `Range` header seen by the server for assertions.
    seen_range_headers: Vec<(String, String)>,
    /// Per-path raw `PROPFIND` XML override (`rel -> body bytes`).
    raw_propfind_body: BTreeMap<String, Vec<u8>>,
    /// Per-path forced `PROPFIND` HTTP status override (`rel -> status`).
    propfind_status_override: BTreeMap<String, u16>,
    /// When set, forces the next ranged `GET` to return HTTP `416 Range Not Satisfiable`.
    force_next_range_416: bool,
    /// When `true`, `PUT` reads the full request body from the socket but only retains length
    /// metadata (keeps the 33 MiB `stream_budget` test lightweight in RAM).
    discard_large_put_bodies: bool,
    /// When `true`, `MOVE` ignores RFC 4918 `If:` headers (testing atomic probe downgrade).
    ignore_move_if_header: bool,
}

impl ServerState {
    fn new(config: MockWebDavConfig) -> Self {
        let mut nodes = BTreeMap::new();
        let root_key = key_for_path("/", config.case_sensitive);
        nodes.insert(
            root_key,
            Node {
                is_dir: true,
                data: Vec::new(),
                reported_len: None,
                etag: None,
                mtime_secs: now_secs(),
                canonical_path: "/".to_owned(),
            },
        );
        Self {
            config,
            nodes,
            etag_seq: 1,
            locked_paths: BTreeSet::new(),
            forbidden_paths: BTreeSet::new(),
            throttle_queue: VecDeque::new(),
            fail_next_move: false,
            fail_next_put: None,
            put_count: 0,
            drop_put_matching: None,
            seen_if_match: Vec::new(),
            seen_if_none_match: Vec::new(),
            seen_if_headers: Vec::new(),
            seen_range_headers: Vec::new(),
            raw_propfind_body: BTreeMap::new(),
            propfind_status_override: BTreeMap::new(),
            force_next_range_416: false,
            discard_large_put_bodies: false,
            ignore_move_if_header: false,
        }
    }

    fn next_etag(&mut self, len: usize) -> Option<String> {
        let seq = self.etag_seq;
        self.etag_seq += 1;
        match self.config.etag_mode {
            MockEtagMode::Strong => Some(format!("\"v{seq}-{len}\"")),
            MockEtagMode::Weak => Some(format!("W/\"v{seq}-{len}\"")),
            MockEtagMode::None => None,
        }
    }

    fn key(&self, rel: &str) -> String {
        key_for_path(rel, self.config.case_sensitive)
    }

    fn normalize_request_path(&self, raw_uri_path: &str) -> Option<String> {
        let decoded = percent_decode(raw_uri_path);
        let prefix = self.config.root_prefix.trim_end_matches('/');
        let rest = if prefix.is_empty() {
            decoded.as_str()
        } else if decoded == prefix {
            "/"
        } else {
            let after = decoded.strip_prefix(prefix)?;
            if after.is_empty() {
                "/"
            } else if after.starts_with('/') {
                after
            } else {
                return None;
            }
        };
        let trimmed = rest.trim_matches('/');
        if trimmed.is_empty() {
            Some("/".to_owned())
        } else {
            Some(format!("/{trimmed}"))
        }
    }

    fn is_forbidden(&self, rel: &str) -> bool {
        let k = self.key(rel);
        self.forbidden_paths.contains(&k)
    }

    fn is_locked(&self, rel: &str) -> bool {
        let k = self.key(rel);
        self.locked_paths.contains(&k)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000, |d| d.as_secs())
}

fn key_for_path(rel: &str, case_sensitive: bool) -> String {
    let trimmed = rel.trim_matches('/');
    let norm = if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    };
    if case_sensitive {
        norm
    } else {
        norm.to_lowercase()
    }
}

fn percent_decode(input: &str) -> String {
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
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_href(path: &str) -> String {
    let mut out = String::new();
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

fn format_http_date(secs: u64) -> String {
    // Simple deterministic RFC 7231 IMF-fixdate formatter (no external chrono/time crate needed).
    let days_since_epoch = secs / 86_400;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let dow = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days_since_epoch % 7) as usize];
    let (year, month, day) = civil_from_days(i64::try_from(days_since_epoch).unwrap_or(0));
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Handle to a running in-process mock WebDAV server.
#[derive(Debug)]
pub struct TestWebDavServer {
    addr: SocketAddr,
    root_prefix: String,
    state: Arc<Mutex<ServerState>>,
    request_count: Arc<AtomicU64>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl TestWebDavServer {
    /// Starts a new mock WebDAV server bound to `127.0.0.1:0`.
    pub async fn start(config: MockWebDavConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock WebDAV listener");
        let addr = listener.local_addr().expect("mock WebDAV local_addr");
        let root_prefix = config.root_prefix.trim_end_matches('/').to_owned();
        let state = Arc::new(Mutex::new(ServerState::new(config)));
        let request_count = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let srv_state = Arc::clone(&state);
        let srv_count = Arc::clone(&request_count);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let st = Arc::clone(&srv_state);
                        let cnt = Arc::clone(&srv_count);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, st, cnt).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            root_prefix,
            state,
            request_count,
            shutdown_tx: Some(shutdown_tx),
        }
    }

    /// Returns the base WebDAV endpoint URL (e.g. `http://127.0.0.1:<port>/dav`).
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        if self.root_prefix.is_empty() {
            format!("http://{}", self.addr)
        } else {
            format!("http://{}{}", self.addr, self.root_prefix)
        }
    }

    /// Returns the origin URL without root prefix (e.g. `http://127.0.0.1:<port>`).
    #[must_use]
    pub fn origin_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Total number of HTTP requests handled.
    #[must_use]
    pub fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::SeqCst)
    }

    /// Total number of HTTP `PUT` requests received.
    pub async fn put_count(&self) -> u64 {
        self.state.lock().await.put_count
    }

    /// Marks a relative path (e.g. `"/secret.txt"` or `"secret.txt"`) as `423 Locked`.
    pub async fn lock_path(&self, rel: &str) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.locked_paths.insert(k);
    }

    /// Removes a `423 Locked` mark from a relative path.
    pub async fn unlock_path(&self, rel: &str) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.locked_paths.remove(&k);
    }

    /// Marks a relative directory/file path as `403 Forbidden` (**I10** barrier tests).
    pub async fn forbid_path(&self, rel: &str) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.forbidden_paths.insert(k);
    }

    /// Queues a `429` or `503` throttling response with optional `Retry-After` seconds.
    pub async fn queue_throttle(&self, status: u16, retry_after_secs: Option<u64>) {
        self.state
            .lock()
            .await
            .throttle_queue
            .push_back((status, retry_after_secs));
    }

    /// Forces the next `MOVE` request to fail with `500 Internal Server Error`.
    pub async fn fail_next_move(&self) {
        self.state.lock().await.fail_next_move = true;
    }

    /// Forces the next `PUT` request to fail with the given HTTP status code.
    pub async fn fail_next_put(&self, status: u16) {
        self.state.lock().await.fail_next_put = Some(status);
    }

    /// Drops the TCP connection when handling a `PUT` whose path contains `substr`.
    pub async fn drop_put_matching(&self, substr: Option<String>) {
        self.state.lock().await.drop_put_matching = substr;
    }

    /// Returns all `(method, if_match_value)` pairs observed by the server.
    pub async fn seen_if_match(&self) -> Vec<(String, String)> {
        self.state.lock().await.seen_if_match.clone()
    }

    /// Returns all `(method, if_none_match_value)` pairs observed by the server.
    pub async fn seen_if_none_match(&self) -> Vec<(String, String)> {
        self.state.lock().await.seen_if_none_match.clone()
    }

    /// Returns all `(method, if_header_value)` pairs observed by the server.
    pub async fn seen_if_headers(&self) -> Vec<(String, String)> {
        self.state.lock().await.seen_if_headers.clone()
    }

    /// Returns all `(path, range_header_value)` pairs observed on `GET` requests.
    pub async fn seen_range_headers(&self) -> Vec<(String, String)> {
        self.state.lock().await.seen_range_headers.clone()
    }

    /// Configures `MOVE` to ignore RFC 4918 `If:` headers (testing atomic probe downgrade).
    pub async fn set_ignore_move_if_header(&self, ignore: bool) {
        self.state.lock().await.ignore_move_if_header = ignore;
    }

    /// Overrides the raw XML body returned for `PROPFIND` requests targeting `rel`.
    pub async fn set_raw_propfind_body(&self, rel: &str, body: impl Into<Vec<u8>>) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.raw_propfind_body.insert(k, body.into());
    }

    /// Clears a raw `PROPFIND` XML override for `rel`.
    pub async fn clear_raw_propfind_body(&self, rel: &str) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.raw_propfind_body.remove(&k);
    }

    /// Forces `PROPFIND` on `rel` to return `status` (e.g. `404` on a subdirectory).
    pub async fn set_propfind_status(&self, rel: &str, status: u16) {
        let mut st = self.state.lock().await;
        let k = st.key(rel);
        st.propfind_status_override.insert(k, status);
    }

    /// Forces the next ranged `GET` request to return HTTP `416 Range Not Satisfiable`.
    pub async fn force_next_range_416(&self) {
        self.state.lock().await.force_next_range_416 = true;
    }

    /// When enabled, `PUT` bodies larger than 1 MiB are streamed & discarded server-side after
    /// counting bytes (keeps streaming budget tests lightweight).
    pub async fn set_discard_large_put_bodies(&self, discard: bool) {
        self.state.lock().await.discard_large_put_bodies = discard;
    }

    /// Seeds a directory directly inside the mock server state.
    pub async fn seed_dir(&self, rel: &str) {
        let mut st = self.state.lock().await;
        let trimmed = rel.trim_matches('/');
        let canon = format!("/{trimmed}");
        let k = st.key(&canon);
        st.nodes.insert(
            k,
            Node {
                is_dir: true,
                data: Vec::new(),
                reported_len: None,
                etag: None,
                mtime_secs: now_secs(),
                canonical_path: canon,
            },
        );
    }

    /// Seeds a regular file directly inside the mock server state and returns its `ETag`.
    pub async fn seed_file(&self, rel: &str, data: &[u8]) -> Option<String> {
        let mut st = self.state.lock().await;
        let trimmed = rel.trim_matches('/');
        let canon = format!("/{trimmed}");
        let etag = st.next_etag(data.len());
        let k = st.key(&canon);
        st.nodes.insert(
            k,
            Node {
                is_dir: false,
                data: data.to_vec(),
                reported_len: None,
                etag: etag.clone(),
                mtime_secs: now_secs(),
                canonical_path: canon,
            },
        );
        etag
    }

    /// Returns the current `ETag` of a file stored in the mock server (or `None` if absent).
    pub async fn etag_of(&self, rel: &str) -> Option<String> {
        let st = self.state.lock().await;
        let k = st.key(rel);
        st.nodes.get(&k).and_then(|n| n.etag.clone())
    }

    /// Reads the raw bytes of a file stored in the mock server (or `None` if absent).
    pub async fn read_file(&self, rel: &str) -> Option<Vec<u8>> {
        let st = self.state.lock().await;
        let k = st.key(rel);
        st.nodes
            .get(&k)
            .filter(|n| !n.is_dir)
            .map(|n| n.data.clone())
    }

    /// Lists all canonical paths currently present in the mock server.
    pub async fn list_all_paths(&self) -> Vec<String> {
        let st = self.state.lock().await;
        st.nodes
            .values()
            .map(|n| n.canonical_path.clone())
            .collect()
    }
}

impl Drop for TestWebDavServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ============================================================================
// HTTP/1.1 connection handler
// ============================================================================

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    body_len: usize,
}

#[allow(clippy::too_many_lines)]
async fn read_http_request(
    stream: &mut TcpStream,
    state: &Arc<Mutex<ServerState>>,
) -> std::io::Result<Option<HttpRequest>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or("/").to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let discard_large = state.lock().await.discard_large_put_bodies && method == "PUT";
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let initial = buf[header_end + 4..].to_vec();

    let (body, body_len) = if is_chunked {
        let mut out = Vec::new();
        let mut acc = initial;
        let mut total_len = 0usize;
        loop {
            while !acc.windows(2).any(|w| w == b"\r\n") {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&tmp[..n]);
            }
            let Some(line_end) = acc.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_str = String::from_utf8_lossy(&acc[..line_end]);
            let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("0").trim(), 16)
                .unwrap_or(0);
            acc.drain(..line_end + 2);
            if size == 0 {
                break;
            }
            while acc.len() < size + 2 {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&tmp[..n]);
            }
            let take = size.min(acc.len());
            if !discard_large {
                out.extend_from_slice(&acc[..take]);
            }
            total_len += take;
            let drain = (size + 2).min(acc.len());
            acc.drain(..drain);
        }
        (out, total_len)
    } else {
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        if discard_large && content_len > 1024 * 1024 {
            let mut got = initial.len().min(content_len);
            while got < content_len {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "client aborted streaming request body before Content-Length",
                    ));
                }
                got = got.saturating_add(n).min(content_len);
            }
            (Vec::new(), got)
        } else {
            let mut body = initial;
            while body.len() < content_len {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "client aborted request body before Content-Length",
                    ));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_len);
            let len = body.len();
            (body, len)
        }
    };

    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
        body_len,
    }))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        use std::fmt::Write as _;
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[allow(clippy::too_many_lines)]
async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<ServerState>>,
    counter: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let Some(req) = read_http_request(&mut stream, &state).await? else {
        return Ok(());
    };
    counter.fetch_add(1, Ordering::SeqCst);

    let uri_path = req
        .target
        .split_once('?')
        .map_or(req.target.as_str(), |(p, _)| p);

    let mut st = state.lock().await;

    // 1. Basic Auth check.
    if let Some((ref user, ref pass)) = st.config.basic_auth {
        let expected = format!("Basic {}", BASE64.encode(format!("{user}:{pass}")));
        if req.headers.get("authorization").map(String::as_str) != Some(expected.as_str()) {
            drop(st);
            return write_response(
                &mut stream,
                401,
                "Unauthorized",
                &[(
                    "WWW-Authenticate",
                    "Basic realm=\"sumsync-test\"".to_owned(),
                )],
                b"unauthorized",
            )
            .await;
        }
    }

    // 2. Queued throttling response.
    if let Some((status, retry_after)) = st.throttle_queue.pop_front() {
        drop(st);
        let mut hdrs = Vec::new();
        if let Some(secs) = retry_after {
            hdrs.push(("Retry-After", secs.to_string()));
        }
        let reason = if status == 429 {
            "Too Many Requests"
        } else {
            "Service Unavailable"
        };
        return write_response(&mut stream, status, reason, &hdrs, b"throttled").await;
    }

    let Some(rel) = st.normalize_request_path(uri_path) else {
        drop(st);
        return write_response(&mut stream, 404, "Not Found", &[], b"outside root").await;
    };

    if let Some(im) = req.headers.get("if-match") {
        st.seen_if_match.push((req.method.clone(), im.clone()));
    }
    if let Some(inm) = req.headers.get("if-none-match") {
        st.seen_if_none_match
            .push((req.method.clone(), inm.clone()));
    }
    if let Some(if_hdr) = req.headers.get("if") {
        st.seen_if_headers
            .push((req.method.clone(), if_hdr.clone()));
    }

    // 3. Forbidden / Locked checks.
    if st.is_forbidden(&rel) {
        drop(st);
        return write_response(&mut stream, 403, "Forbidden", &[], b"forbidden").await;
    }
    if st.is_locked(&rel) && !matches!(req.method.as_str(), "GET" | "HEAD" | "PROPFIND") {
        drop(st);
        return write_response(&mut stream, 423, "Locked", &[], b"locked").await;
    }

    match req.method.as_str() {
        "PROPFIND" => {
            let depth = req.headers.get("depth").map_or("0", String::as_str);
            let k = st.key(&rel);
            if let Some(forced_status) = st.propfind_status_override.get(&k).copied() {
                drop(st);
                return write_response(&mut stream, forced_status, "Forced Error", &[], b"err")
                    .await;
            }
            if let Some(raw_xml) = st.raw_propfind_body.get(&k).cloned() {
                drop(st);
                return write_response(
                    &mut stream,
                    207,
                    "Multi-Status",
                    &[("Content-Type", "application/xml; charset=utf-8".to_owned())],
                    &raw_xml,
                )
                .await;
            }
            let Some(node) = st.nodes.get(&k).cloned() else {
                drop(st);
                return write_response(&mut stream, 404, "Not Found", &[], b"not found").await;
            };
            let prefix = st.config.root_prefix.trim_end_matches('/').to_owned();
            let mut responses = vec![build_propfind_response(&prefix, &node)];

            if depth != "0" && node.is_dir {
                let parent_norm = node.canonical_path.trim_end_matches('/');
                let parent_key_prefix = if k == "/" {
                    "/".to_owned()
                } else {
                    format!("{k}/")
                };
                for (child_key, child) in &st.nodes {
                    if child_key == &k {
                        continue;
                    }
                    if let Some(rest) = child_key.strip_prefix(&parent_key_prefix)
                        && !rest.is_empty()
                        && !rest.contains('/')
                    {
                        responses.push(build_propfind_response(&prefix, child));
                    }
                }
                let _ = parent_norm;
            }
            drop(st);
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">{}</D:multistatus>"#,
                responses.join("")
            );
            write_response(
                &mut stream,
                207,
                "Multi-Status",
                &[("Content-Type", "application/xml; charset=utf-8".to_owned())],
                xml.as_bytes(),
            )
            .await
        }
        "GET" | "HEAD" => {
            let k = st.key(&rel);
            let Some(node) = st.nodes.get(&k).cloned() else {
                drop(st);
                return write_response(&mut stream, 404, "Not Found", &[], b"not found").await;
            };
            if node.is_dir {
                drop(st);
                return write_response(&mut stream, 405, "Method Not Allowed", &[], b"").await;
            }
            if st.config.enforce_if_match
                && let Some(im) = req.headers.get("if-match")
                && node.etag.as_deref() != Some(im.as_str())
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"etag mismatch on GET",
                )
                .await;
            }
            let mut hdrs = vec![("Last-Modified", format_http_date(node.mtime_secs))];
            if let Some(ref etag) = node.etag {
                hdrs.push(("ETag", etag.clone()));
            }
            let (status, reason, slice) = if let Some(range) = req.headers.get("range") {
                st.seen_range_headers.push((rel.clone(), range.clone()));
                if st.force_next_range_416 {
                    st.force_next_range_416 = false;
                    drop(st);
                    return write_response(
                        &mut stream,
                        416,
                        "Range Not Satisfiable",
                        &[("Content-Range", format!("bytes */{}", node.data.len()))],
                        b"",
                    )
                    .await;
                }
                if let Some((start, end)) = parse_byte_range(range, node.data.len()) {
                    hdrs.push((
                        "Content-Range",
                        format!("bytes {start}-{end}/{}", node.data.len()),
                    ));
                    (206, "Partial Content", &node.data[start..=end])
                } else {
                    drop(st);
                    return write_response(
                        &mut stream,
                        416,
                        "Range Not Satisfiable",
                        &[("Content-Range", format!("bytes */{}", node.data.len()))],
                        b"",
                    )
                    .await;
                }
            } else {
                (200, "OK", node.data.as_slice())
            };
            drop(st);
            let body = if req.method == "HEAD" { &[][..] } else { slice };
            write_response(&mut stream, status, reason, &hdrs, body).await
        }
        "PUT" => {
            st.put_count = st.put_count.saturating_add(1);
            if let Some(ref substr) = st.drop_put_matching
                && rel.contains(substr.as_str())
            {
                st.drop_put_matching = None;
                drop(st);
                // Abrupt TCP close to simulate mid-stream drop (**I4**).
                let _ = stream.shutdown().await;
                return Ok(());
            }
            if let Some(status) = st.fail_next_put.take() {
                drop(st);
                return write_response(&mut stream, status, "Injected Failure", &[], b"fail").await;
            }

            let k = st.key(&rel);
            let existing = st.nodes.get(&k).cloned();
            if req
                .headers
                .get("if-none-match")
                .is_some_and(|v| v.trim() == "*")
                && existing.is_some()
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"resource already exists",
                )
                .await;
            }
            if st.config.enforce_if_match
                && let Some(im) = req.headers.get("if-match")
                && let Some(ref node) = existing
                && node.etag.as_deref() != Some(im.as_str())
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"etag mismatch",
                )
                .await;
            }

            let reported_len = if req.body.is_empty() && req.body_len > 0 {
                Some(req.body_len)
            } else {
                None
            };
            let etag = st.next_etag(req.body_len);
            let mtime = now_secs();
            let existed = existing.is_some();
            st.nodes.insert(
                k,
                Node {
                    is_dir: false,
                    data: req.body,
                    reported_len,
                    etag: etag.clone(),
                    mtime_secs: mtime,
                    canonical_path: rel,
                },
            );
            drop(st);
            let mut hdrs = vec![("Last-Modified", format_http_date(mtime))];
            if let Some(etag) = etag {
                hdrs.push(("ETag", etag));
            }
            let (code, reason) = if existed {
                (204, "No Content")
            } else {
                (201, "Created")
            };
            write_response(&mut stream, code, reason, &hdrs, b"").await
        }
        "MKCOL" => {
            let k = st.key(&rel);
            if st.nodes.contains_key(&k) {
                drop(st);
                return write_response(&mut stream, 405, "Method Not Allowed", &[], b"exists")
                    .await;
            }
            st.nodes.insert(
                k,
                Node {
                    is_dir: true,
                    data: Vec::new(),
                    reported_len: None,
                    etag: None,
                    mtime_secs: now_secs(),
                    canonical_path: rel,
                },
            );
            drop(st);
            write_response(&mut stream, 201, "Created", &[], b"").await
        }
        "MOVE" => {
            if st.fail_next_move {
                st.fail_next_move = false;
                drop(st);
                return write_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    &[],
                    b"move fail",
                )
                .await;
            }
            let Some(dest_hdr) = req.headers.get("destination").cloned() else {
                drop(st);
                return write_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"missing Destination",
                )
                .await;
            };
            let dest_path = extract_url_path(&dest_hdr);
            let Some(dst_rel) = st.normalize_request_path(dest_path) else {
                drop(st);
                return write_response(&mut stream, 400, "Bad Request", &[], b"bad Destination")
                    .await;
            };
            if st.is_locked(&dst_rel) {
                drop(st);
                return write_response(&mut stream, 423, "Locked", &[], b"destination locked")
                    .await;
            }
            let src_k = st.key(&rel);
            let dst_k = st.key(&dst_rel);
            let Some(src_node) = st.nodes.get(&src_k).cloned() else {
                drop(st);
                return write_response(&mut stream, 404, "Not Found", &[], b"source missing").await;
            };
            if st.config.enforce_if_match
                && let Some(im) = req.headers.get("if-match")
                && src_node.etag.as_deref() != Some(im.as_str())
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"source etag mismatch",
                )
                .await;
            }

            let overwrite = req.headers.get("overwrite").map_or("T", String::as_str);
            let dst_node = st.nodes.get(&dst_k).cloned();
            let dst_exists = dst_node.is_some();
            if dst_exists
                && (overwrite.eq_ignore_ascii_case("F") || !st.config.atomic_move_overwrite)
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"destination exists / overwrite refused",
                )
                .await;
            }
            if st.config.enforce_if_match
                && !st.ignore_move_if_header
                && let Some(if_hdr) = req.headers.get("if")
                && let Some(expected_dst_etag) = extract_if_header_etag(if_hdr)
                && dst_node.as_ref().and_then(|n| n.etag.as_deref()) != Some(expected_dst_etag)
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"destination etag mismatch in If header",
                )
                .await;
            }

            if src_node.is_dir {
                let src_prefix = format!("{}/", src_k.trim_end_matches('/'));
                let to_move: Vec<(String, Node)> = st
                    .nodes
                    .iter()
                    .filter(|(k, _)| *k == &src_k || k.starts_with(&src_prefix))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (old_k, _) in &to_move {
                    st.nodes.remove(old_k);
                }
                for (old_k, mut node) in to_move {
                    let suffix = old_k.strip_prefix(&src_k).unwrap_or("").to_owned();
                    let new_canon = format!("{}{suffix}", dst_rel.trim_end_matches('/'));
                    let new_k = st.key(&new_canon);
                    node.canonical_path = new_canon;
                    st.nodes.insert(new_k, node);
                }
            } else {
                st.nodes.remove(&src_k);
                let mut moved = src_node;
                moved.canonical_path = dst_rel;
                moved.mtime_secs = now_secs();
                st.nodes.insert(dst_k, moved);
            }
            drop(st);
            let (code, reason) = if dst_exists {
                (204, "No Content")
            } else {
                (201, "Created")
            };
            write_response(&mut stream, code, reason, &[], b"").await
        }
        "DELETE" => {
            let k = st.key(&rel);
            let Some(node) = st.nodes.get(&k).cloned() else {
                drop(st);
                return write_response(&mut stream, 404, "Not Found", &[], b"not found").await;
            };
            if st.config.enforce_if_match
                && let Some(im) = req.headers.get("if-match")
                && node.etag.as_deref() != Some(im.as_str())
            {
                drop(st);
                return write_response(
                    &mut stream,
                    412,
                    "Precondition Failed",
                    &[],
                    b"etag mismatch",
                )
                .await;
            }
            if node.is_dir {
                let prefix = format!("{}/", k.trim_end_matches('/'));
                st.nodes
                    .retain(|existing_k, _| existing_k != &k && !existing_k.starts_with(&prefix));
            } else {
                st.nodes.remove(&k);
            }
            drop(st);
            write_response(&mut stream, 204, "No Content", &[], b"").await
        }
        _ => {
            drop(st);
            write_response(&mut stream, 405, "Method Not Allowed", &[], b"").await
        }
    }
}

fn extract_if_header_etag(header: &str) -> Option<&str> {
    // Parse RFC 4918 §10.4.2 tagged-list `If: <uri> (["etag"])`.
    let start = header.find('[')?;
    let end = header[start + 1..].find(']')?;
    Some(header[start + 1..start + 1 + end].trim())
}

fn extract_url_path(url: &str) -> &str {
    if let Some((_, rest)) = url.split_once("://") {
        rest.find('/').map_or("/", |idx| &rest[idx..])
    } else {
        url
    }
}

fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if total == 0 {
        return None;
    }
    let start = start_s.parse::<usize>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<usize>().ok()?.min(total - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

fn build_propfind_response(root_prefix: &str, node: &Node) -> String {
    let raw_href = if node.canonical_path == "/" {
        if root_prefix.is_empty() {
            "/".to_owned()
        } else {
            format!("{root_prefix}/")
        }
    } else if node.is_dir {
        format!("{root_prefix}{}/", node.canonical_path)
    } else {
        format!("{root_prefix}{}", node.canonical_path)
    };
    let href = xml_escape(&percent_encode_href(&raw_href));
    let last_mod = format_http_date(node.mtime_secs);
    let etag_xml = node
        .etag
        .as_deref()
        .map(|e| format!("<D:getetag>{}</D:getetag>", xml_escape(e)))
        .unwrap_or_default();
    if node.is_dir {
        format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype><D:getlastmodified>{last_mod}</D:getlastmodified>{etag_xml}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        )
    } else {
        format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getlastmodified>{last_mod}</D:getlastmodified>{etag_xml}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            node.reported_len.unwrap_or(node.data.len())
        )
    }
}
