//! Reusable mocked Microsoft Graph HTTP test harness for `sumsync-onedrive` milestones 6a–#66.
//!
//! Runs a lightweight, pure-`tokio` HTTP/1.1 loopback server (`127.0.0.1:0`) with:
//! - Scripted FIFO response queues and/or dynamic per-request handlers
//! - Request recording (method, path, query, lowercase headers, body bytes)
//! - Artificial per-response latency and atomic peak-concurrency tracking
//! - [`RecordingSleeper`] for deterministic, zero-wait verification of `Retry-After` + jitter

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub use crate::stateful_mock::{
    FaultRule, MockDriveItemSnapshot, MockUploadEvent, StatefulMockGraphServer,
};

use crate::retry::Sleeper;

/// Captured HTTP request observed by [`MockGraphServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    /// Looks up a header by ASCII case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Returns the request body decoded as lossy UTF-8.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Scripted HTTP response served by [`MockGraphServer`].
#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay: Duration,
}

impl MockResponse {
    /// Constructs an empty response with the given status code.
    pub fn empty(status: StatusCode) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            delay: Duration::ZERO,
        }
    }

    /// Constructs a JSON response with the given status code and payload.
    pub fn json(status: StatusCode, value: &serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(value).expect("serde_json::Value serialization is infallible"),
            delay: Duration::ZERO,
        }
    }

    /// Constructs an `HTTP 200 OK` JSON response.
    pub fn ok_json(value: &serde_json::Value) -> Self {
        Self::json(StatusCode::OK, value)
    }

    /// Constructs a plain-text response.
    pub fn text(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            body: body.into().into_bytes(),
            delay: Duration::ZERO,
        }
    }

    /// Constructs a realistic Microsoft Graph v1.0 JSON error envelope response.
    pub fn graph_error(status: StatusCode, code: &str, message: &str) -> Self {
        Self::json(
            status,
            &json!({
                "error": {
                    "code": code,
                    "message": message,
                    "innerError": {
                        "date": "2026-01-01T00:00:00",
                        "request-id": "req-mock-0001",
                        "client-request-id": "client-mock-0001"
                    }
                }
            }),
        )
    }

    /// Constructs a Microsoft Graph error envelope with a nested `innerError.code`.
    pub fn graph_error_with_inner(
        status: StatusCode,
        code: &str,
        inner_code: &str,
        message: &str,
    ) -> Self {
        Self::json(
            status,
            &json!({
                "error": {
                    "code": code,
                    "message": message,
                    "innerError": {
                        "code": inner_code,
                        "request-id": "req-mock-inner"
                    }
                }
            }),
        )
    }

    /// Constructs a throttled (`429` or `503`) Graph response with an optional `Retry-After` header.
    pub fn throttled(status: StatusCode, retry_after: Option<&str>) -> Self {
        let mut resp = Self::graph_error(
            status,
            "activityLimitReached",
            "Throttled by mock Microsoft Graph server",
        );
        if let Some(value) = retry_after {
            resp = resp.with_header("Retry-After", value);
        }
        resp
    }

    /// Appends a response header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Delays sending the response by `delay` while keeping the request counted as in-flight.
    #[must_use]
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

type DynamicHandler = Arc<dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync>;

struct ServerState {
    queue: Mutex<VecDeque<MockResponse>>,
    handler: Option<DynamicHandler>,
    recorded: Mutex<Vec<RecordedRequest>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

/// Pure-`tokio` loopback HTTP/1.1 mock server for Microsoft Graph API tests.
pub struct MockGraphServer {
    base_url: String,
    state: Arc<ServerState>,
    accept_task: JoinHandle<()>,
}

impl fmt::Debug for MockGraphServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockGraphServer")
            .field("base_url", &self.base_url)
            .field("request_count", &self.request_count())
            .field("max_concurrent_observed", &self.max_concurrent_observed())
            .finish_non_exhaustive()
    }
}

impl MockGraphServer {
    /// Starts a mock server with an empty FIFO response queue on `127.0.0.1:0`.
    pub async fn start() -> Self {
        Self::start_inner(None).await
    }

    /// Starts a mock server with a dynamic request handler (queued responses still take priority).
    pub async fn start_with_handler<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    {
        Self::start_inner(Some(Arc::new(handler))).await
    }

    async fn start_inner(handler: Option<DynamicHandler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock Graph server");
        let addr = listener.local_addr().expect("mock server local_addr");
        let base_url = format!("http://{addr}/v1.0");

        let state = Arc::new(ServerState {
            queue: Mutex::new(VecDeque::new()),
            handler,
            recorded: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });

        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let conn_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, conn_state).await;
                });
            }
        });

        Self {
            base_url,
            state,
            accept_task,
        }
    }

    /// Returns the mock server's base URL (e.g. `http://127.0.0.1:<port>/v1.0`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Enqueues a scripted response to be returned by the next incoming request (FIFO).
    pub fn enqueue(&self, response: MockResponse) {
        self.state
            .queue
            .lock()
            .expect("mock queue lock")
            .push_back(response);
    }

    /// Returns a snapshot of all requests recorded so far.
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state
            .recorded
            .lock()
            .expect("mock recorded lock")
            .clone()
    }

    /// Returns the total number of requests received so far.
    pub fn request_count(&self) -> usize {
        self.state
            .recorded
            .lock()
            .expect("mock recorded lock")
            .len()
    }

    /// Returns the peak number of simultaneous in-flight requests observed by the server.
    pub fn max_concurrent_observed(&self) -> usize {
        self.state.max_in_flight.load(Ordering::SeqCst)
    }

    /// Clears all recorded requests.
    pub fn reset_recorded(&self) {
        self.state
            .recorded
            .lock()
            .expect("mock recorded lock")
            .clear();
    }
}

impl Drop for MockGraphServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Test [`Sleeper`] that records requested sleep durations without wall-clock waiting.
#[derive(Debug, Default)]
pub struct RecordingSleeper {
    delays: Mutex<Vec<Duration>>,
}

impl RecordingSleeper {
    /// Creates an empty recording sleeper.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all recorded sleep durations in chronological order.
    pub fn delays(&self) -> Vec<Duration> {
        self.delays.lock().expect("recording sleeper lock").clone()
    }
}

#[async_trait]
impl Sleeper for RecordingSleeper {
    async fn sleep(&self, duration: Duration) {
        self.delays
            .lock()
            .expect("recording sleeper lock")
            .push(duration);
    }
}

struct InFlightGuard {
    state: Arc<ServerState>,
}

impl InFlightGuard {
    fn enter(state: Arc<ServerState>) -> Self {
        let current = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        state.max_in_flight.fetch_max(current, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.state.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) -> std::io::Result<()> {
    let Some(req) = read_http_request(&mut stream).await? else {
        return Ok(());
    };

    let _guard = InFlightGuard::enter(Arc::clone(&state));

    state
        .recorded
        .lock()
        .expect("mock recorded lock")
        .push(req.clone());

    let queued = state.queue.lock().expect("mock queue lock").pop_front();
    let response = match queued {
        Some(resp) => resp,
        None => match &state.handler {
            Some(handler) => handler(&req),
            None => MockResponse::graph_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "mockUnexpectedRequest",
                &format!("no mock response queued for {} {}", req.method, req.path),
            ),
        },
    };

    if !response.delay.is_zero() {
        tokio::time::sleep(response.delay).await;
    }

    write_http_response(&mut stream, &response).await
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<RecordedRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before end of HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or_default().to_owned();
    let raw_target = req_parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    if headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }

    let mut body_buf = buf[header_end + 4..].to_vec();
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(stream, body_buf).await?
    } else if let Some(cl_str) = headers.get("content-length") {
        let content_len: usize = cl_str.parse().unwrap_or(0);
        while body_buf.len() < content_len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(content_len);
        body_buf
    } else {
        Vec::new()
    };

    Ok(Some(RecordedRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

async fn read_chunked_body(stream: &mut TcpStream, mut buf: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(out);
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }

        let needed = chunk_size + 2;
        while buf.len() < needed {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        let take = chunk_size.min(buf.len());
        out.extend_from_slice(&buf[..take]);
        let drain_len = needed.min(buf.len());
        buf.drain(..drain_len);
    }

    Ok(out)
}

async fn write_http_response(
    stream: &mut TcpStream,
    response: &MockResponse,
) -> std::io::Result<()> {
    let reason = response.status.canonical_reason().unwrap_or("Unknown");
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", response.status.as_u16());
    let mut has_content_length = false;
    let mut has_connection = false;

    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }

    if !has_content_length {
        let _ = write!(head, "Content-Length: {}\r\n", response.body.len());
    }
    if !has_connection {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).await?;
    if !response.body.is_empty() {
        stream.write_all(&response.body).await?;
    }
    stream.flush().await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
