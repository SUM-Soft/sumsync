//! Deterministic timeout, secret-hygiene, redirect-policy, and **I4** cleanup tests for
//! WebDAV and S3 HTTP clients (`docs/specs/remote.md` §8.3.5, §8.4.2, §8.4.3; issue #154).

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use secrecy::SecretString;
use sumsync_model::{ExpectedEntryState, RelPath, VerifyPolicy};
use sumsync_remote::common::{
    DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS, RemoteProtocol, RemoteSecretField,
    remote_secret_key,
};
use sumsync_remote::s3::{S3_MULTIPART_PART_SIZE, S3Endpoint, S3EndpointConfig};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, SecretStore,
    StorageEndpoint, StorageError, job_prefix, temp_file_name,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const TEST_TIMEOUT: Duration = Duration::from_millis(250);
const TEST_UPPER_BOUND: Duration = Duration::from_secs(5);
const WEBDAV_SECRET: &str = "super-secret-dav-password-xyz";
const S3_ACCESS_KEY: &str = "AKIATESTTIMEOUTKEY";
const S3_SECRET_KEY: &str = "super-secret-s3-access-key-xyz";

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn reader_of(bytes: Vec<u8>) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

fn assert_no_secrets(msg: &str, secrets: &[&str]) {
    let lower = msg.to_ascii_lowercase();
    for secret in secrets {
        assert!(
            !msg.contains(secret),
            "error message leaked secret '{secret}': {msg}"
        );
    }
    assert!(
        !lower.contains("authorization"),
        "error message mentioned Authorization header: {msg}"
    );
    let dav_b64 = base64::engine::general_purpose::STANDARD
        .encode(format!("alice:{WEBDAV_SECRET}").as_bytes());
    assert!(
        !msg.contains(&dav_b64),
        "error message leaked base64 Basic auth token: {msg}"
    );
}

fn assert_actionable_timeout(msg: &str) {
    let lower = msg.to_ascii_lowercase();
    assert!(
        lower.contains("timed out") || lower.contains("timeout"),
        "expected actionable timeout message, got: {msg}"
    );
}

async fn make_webdav_endpoint(
    url: String,
    profile: &str,
    username: Option<&str>,
) -> WebDavEndpoint {
    let store = Arc::new(MemorySecretStore::new());
    if username.is_some() {
        let key = remote_secret_key(RemoteProtocol::WebDav, RemoteSecretField::Password, profile)
            .expect("secret key");
        store
            .set_secret(&key, SecretString::from(WEBDAV_SECRET.to_owned()))
            .await
            .expect("store webdav secret");
    }
    WebDavEndpoint::new(
        profile,
        WebDavEndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: url,
            username: username.map(str::to_owned),
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .expect("construct WebDavEndpoint")
    .with_job_id("job-timeout")
    .with_connect_timeout(TEST_TIMEOUT)
    .with_read_timeout(TEST_TIMEOUT)
}

async fn make_s3_endpoint(url: String, profile: &str) -> S3Endpoint {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::S3,
        RemoteSecretField::SecretAccessKey,
        profile,
    )
    .expect("secret key");
    store
        .set_secret(&key, SecretString::from(S3_SECRET_KEY.to_owned()))
        .await
        .expect("store s3 secret");
    S3Endpoint::new(
        profile,
        S3EndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: Some(url),
            region: "us-east-1".to_owned(),
            bucket: "timeout-bucket".to_owned(),
            base_prefix: None,
            root_path: None,
            access_key_id: S3_ACCESS_KEY.to_owned(),
            path_style: true,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .expect("construct S3Endpoint")
    .with_job_id("job-timeout")
    .with_connect_timeout(TEST_TIMEOUT)
    .with_read_timeout(TEST_TIMEOUT)
}

/// Spawns a local TCP listener that accepts connections, reads the incoming request head, and
/// stalls forever without writing response bytes.
async fn spawn_stalling_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf)).await;
            held.push(stream);
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), task)
}

/// Reads an HTTP/1.1 request head + body (Content-Length or chunked) from `stream`.
/// Returns `None` on clean EOF.
async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_owned();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut body = buf[header_end..].to_vec();
    if let Some(len) = content_length {
        while body.len() < len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    } else if is_chunked {
        // Minimal chunked body drain so large streaming PUT/multipart uploads don't stall on socket.
        let mut decoded = Vec::new();
        let mut cursor = 0usize;
        loop {
            while !body[cursor..].windows(2).any(|w| w == b"\r\n") {
                let n = stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return Some((request_line, head, decoded));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            let rel_end = body[cursor..].windows(2).position(|w| w == b"\r\n")?;
            let size_str = String::from_utf8_lossy(&body[cursor..cursor + rel_end]);
            let size_hex = size_str.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
            cursor += rel_end + 2;
            if chunk_len == 0 {
                break;
            }
            while body.len() < cursor + chunk_len + 2 {
                let n = stream.read(&mut tmp).await.ok()?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            let end = (cursor + chunk_len).min(body.len());
            decoded.extend_from_slice(&body[cursor..end]);
            cursor = (cursor + chunk_len + 2).min(body.len());
        }
        body = decoded;
    }

    Some((request_line, head, body))
}

#[test]
fn default_http_timeout_constants_match_spec() {
    assert_eq!(DEFAULT_CONNECT_TIMEOUT_MS, 30_000);
    assert_eq!(DEFAULT_HTTP_READ_TIMEOUT_MS, 60_000);

    let store = Arc::new(MemorySecretStore::new());
    let dav = WebDavEndpoint::new(
        "dav-default",
        WebDavEndpointConfig {
            profile_name: "dav-default".to_owned(),
            endpoint_url: "https://dav.example.com".to_owned(),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: Arc::clone(&store) as Arc<dyn SecretStore>,
        },
    )
    .expect("construct default WebDavEndpoint");
    assert_eq!(dav.connect_timeout(), Duration::from_secs(30));
    assert_eq!(dav.read_timeout(), Duration::from_secs(60));
    let dav_custom = dav.with_read_timeout(Duration::from_secs(120));
    assert_eq!(dav_custom.read_timeout(), Duration::from_secs(120));

    let s3 = S3Endpoint::new(
        "s3-default",
        S3EndpointConfig {
            profile_name: "s3-default".to_owned(),
            endpoint_url: None,
            region: "us-east-1".to_owned(),
            bucket: "default-bucket".to_owned(),
            base_prefix: None,
            root_path: None,
            access_key_id: S3_ACCESS_KEY.to_owned(),
            path_style: false,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .expect("construct default S3Endpoint");
    assert_eq!(s3.connect_timeout(), Duration::from_secs(30));
    assert_eq!(s3.read_timeout(), Duration::from_secs(60));
    let s3_custom = s3.with_read_timeout(Duration::from_secs(180));
    assert_eq!(s3_custom.read_timeout(), Duration::from_secs(180));
}

#[tokio::test]
async fn webdav_probe_root_stalled_server_maps_to_root_unavailable_without_secret_leak() {
    let (url, server_task) = spawn_stalling_server().await;
    let ep = make_webdav_endpoint(url, "dav-stall-probe", Some("alice")).await;

    let started = Instant::now();
    let err = ep
        .probe_root()
        .await
        .expect_err("probe_root must time out on stalled server");
    let elapsed = started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(180) && elapsed < TEST_UPPER_BOUND,
        "unexpected timeout duration: {elapsed:?}"
    );
    match err {
        StorageError::RootUnavailable(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[WEBDAV_SECRET, "alice"]);
        }
        other => panic!("expected RootUnavailable on probe_root timeout, got: {other:?}"),
    }

    server_task.abort();
}

#[tokio::test]
async fn webdav_stat_stalled_server_maps_to_transient_without_secret_leak() {
    let (url, server_task) = spawn_stalling_server().await;
    let ep = make_webdav_endpoint(url, "dav-stall-stat", Some("alice")).await;

    let started = Instant::now();
    let err = ep
        .stat(&rel("notes.txt"))
        .await
        .expect_err("stat must time out on stalled server");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "stat took too long: {elapsed:?}"
    );
    match err {
        StorageError::Transient(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[WEBDAV_SECRET, "alice"]);
        }
        other => panic!("expected Transient on stat timeout, got: {other:?}"),
    }

    server_task.abort();
}

#[tokio::test]
async fn webdav_read_stream_stalled_mid_body_times_out_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            if req_line.starts_with("PROPFIND ") {
                let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/file.bin</D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>1024</D:getcontentlength>
        <D:getetag>"etag-1"</D:getetag>
        <D:resourcetype/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
                let resp = format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            } else if req_line.starts_with("GET ") {
                // Send 206 headers + partial body, then stall forever.
                let resp_head = "HTTP/1.1 206 Partial Content\r\nContent-Length: 1024\r\nContent-Range: bytes 0-1023/1024\r\nETag: \"etag-1\"\r\n\r\npartial-bytes";
                let _ = stream.write_all(resp_head.as_bytes()).await;
                let _ = stream.flush().await;
                held.push(stream);
            }
        }
    });

    let ep = make_webdav_endpoint(
        format!("http://127.0.0.1:{}", addr.port()),
        "dav-mid-body",
        Some("alice"),
    )
    .await;

    let started = Instant::now();
    let mut reader = ep
        .read_stream(&rel("file.bin"), 0)
        .await
        .expect("open reader");
    let mut out = Vec::new();
    let read_err = reader
        .read_to_end(&mut out)
        .await
        .expect_err("mid-body stall must fail");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "mid-body read took too long: {elapsed:?}"
    );
    let msg = read_err.to_string();
    assert_actionable_timeout(&msg);
    assert_no_secrets(&msg, &[WEBDAV_SECRET, "alice"]);

    server_task.abort();
}

#[tokio::test]
async fn webdav_read_stream_trickle_slower_than_read_timeout_in_total_succeeds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let payload: Vec<u8> = b"0123456789abcdef".repeat(5); // 5 x 16 = 80 bytes
    let payload_len = payload.len();

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            if req_line.starts_with("PROPFIND ") {
                let xml = format!(
                    r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/trickle.bin</D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>{payload_len}</D:getcontentlength>
        <D:getetag>"etag-t"</D:getetag>
        <D:resourcetype/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#
                );
                let resp = format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if req_line.starts_with("GET ") {
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {payload_len}\r\nContent-Range: bytes 0-{}/{payload_len}\r\nETag: \"etag-t\"\r\nConnection: close\r\n\r\n",
                    payload_len - 1
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.flush().await;
                // 5 chunks spaced 90ms apart => ~450ms total > 250ms read_timeout.
                for chunk in payload.chunks(16) {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    if stream.write_all(chunk).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            }
        }
    });

    let ep = make_webdav_endpoint(
        format!("http://127.0.0.1:{}", addr.port()),
        "dav-trickle",
        None,
    )
    .await;

    let started = Instant::now();
    let mut reader = ep
        .read_stream(&rel("trickle.bin"), 0)
        .await
        .expect("open trickle reader");
    let mut got = Vec::new();
    reader
        .read_to_end(&mut got)
        .await
        .expect("trickle transfer slower than read_timeout overall must succeed");
    let elapsed = started.elapsed();

    assert!(
        elapsed > TEST_TIMEOUT,
        "expected total transfer ({elapsed:?}) to exceed read_timeout ({TEST_TIMEOUT:?})"
    );
    assert_eq!(got, b"0123456789abcdef".repeat(5));

    server_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webdav_atomic_write_stream_move_timeout_cleans_up_staged_temp_i4() {
    use std::collections::HashMap;
    type FileMap = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let expected_temp = format!(
        "/{}",
        temp_file_name(&job_prefix("job-timeout"), "op-move-stall")
    );
    let files: FileMap = Arc::new(Mutex::new(HashMap::new()));
    let deleted_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let stall_move = Arc::new(AtomicBool::new(false));
    let next_etag = Arc::new(AtomicUsize::new(1));

    let files_srv = Arc::clone(&files);
    let deleted_paths_srv = Arc::clone(&deleted_paths);
    let stall_move_srv = Arc::clone(&stall_move);
    let next_etag_srv = Arc::clone(&next_etag);

    let server_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, req_headers, body)) = read_http_request(&mut stream).await else {
                continue;
            };
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let (method, path) = (
                parts.first().copied().unwrap_or(""),
                parts.get(1).copied().unwrap_or(""),
            );
            let header = |name: &str| -> Option<String> {
                req_headers.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
                })
            };

            match method {
                "PROPFIND" => {
                    if path == "/" {
                        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
                        let resp = format!(
                            "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if let Some((data, etag)) = files_srv.lock().await.get(path).cloned() {
                        let xml = format!(
                            r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>{path}</D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>{}</D:getcontentlength>
        <D:getetag>{etag}</D:getetag>
        <D:resourcetype/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
                            data.len()
                        );
                        let resp = format!(
                            "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
                "PUT" => {
                    let mut map = files_srv.lock().await;
                    if header("if-none-match").as_deref() == Some("*") && map.contains_key(path) {
                        let _ = stream
                            .write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let etag =
                            format!("\"e-{}\"", next_etag_srv.fetch_add(1, Ordering::SeqCst));
                        map.insert(path.to_owned(), (body, etag.clone()));
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
                "MOVE" => {
                    if stall_move_srv.load(Ordering::SeqCst) {
                        held.push(stream);
                        continue;
                    }
                    let Some(dest_url) = header("destination") else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        continue;
                    };
                    let dest_path = dest_url
                        .split_once("://")
                        .and_then(|(_, r)| r.split_once('/'))
                        .map(|(_, p)| format!("/{p}"))
                        .unwrap_or(dest_url);
                    let mut map = files_srv.lock().await;
                    if header("overwrite")
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case("F"))
                        && map.contains_key(&dest_path)
                    {
                        let _ = stream
                            .write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        continue;
                    }
                    if let Some(if_hdr) = header("if")
                        && let Some((_, dst_etag)) = map.get(&dest_path)
                        && !if_hdr.contains(dst_etag)
                    {
                        let _ = stream
                            .write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        continue;
                    }
                    if let Some(entry) = map.remove(path) {
                        let existed = map.insert(dest_path, entry).is_some();
                        let status = if existed {
                            "204 No Content"
                        } else {
                            "201 Created"
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
                "GET" => {
                    if let Some((data, etag)) = files_srv.lock().await.get(path).cloned() {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&data).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
                "DELETE" => {
                    deleted_paths_srv.lock().await.push(path.to_owned());
                    files_srv.lock().await.remove(path);
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                _ => {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        }
    });

    let ep = make_webdav_endpoint(
        format!("http://127.0.0.1:{}", addr.port()),
        "dav-move-stall",
        Some("alice"),
    )
    .await;

    ep.probe_root().await.expect("probe_root succeeds");
    assert!(
        ep.capabilities().supports_atomic_rename,
        "mock server must pass atomic MOVE probe"
    );

    stall_move.store(true, Ordering::SeqCst);
    deleted_paths.lock().await.clear();

    let payload = b"hello atomic timeout".to_vec();
    let started = Instant::now();
    let err = ep
        .write_stream(
            "op-move-stall",
            &rel("target.txt"),
            payload.len() as u64,
            0,
            reader_of(payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("stalled MOVE must time out");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "MOVE timeout took too long: {elapsed:?}"
    );
    match err {
        StorageError::Transient(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[WEBDAV_SECRET, "alice"]);
        }
        other => panic!("expected Transient on MOVE timeout, got: {other:?}"),
    }
    let deleted = deleted_paths.lock().await.clone();
    assert!(
        deleted.contains(&expected_temp),
        "WebDAV MOVE timeout must clean up staged temp '{expected_temp}' (I4), deleted: {deleted:?}"
    );

    server_task.abort();
}

#[tokio::test]
async fn webdav_stream_client_enforces_no_redirect_and_blocks_credential_forwarding() {
    // Target server that must NEVER receive a redirected request or Authorization header.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_srv = Arc::clone(&target_hit);
    let target_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = target_listener.accept().await {
            target_hit_srv.store(true, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    });

    // Primary WebDAV server issuing 307 redirect to target server.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary");
    let addr = listener.local_addr().expect("primary addr");
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((_, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                target_addr.port()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let ep = make_webdav_endpoint(
        format!("http://127.0.0.1:{}", addr.port()),
        "dav-redirect",
        Some("alice"),
    )
    .await;

    let err = ep
        .probe_root()
        .await
        .expect_err("redirect on WebDAV PROPFIND must fail closed");
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on redirect, got: {err:?}"
    );
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "WebDavEndpoint::stream_client() followed a redirect and could forward credentials"
    );

    server_task.abort();
    target_task.abort();
}

#[tokio::test]
async fn s3_probe_root_stalled_server_maps_to_root_unavailable_without_secret_leak() {
    let (url, server_task) = spawn_stalling_server().await;
    let ep = make_s3_endpoint(url, "s3-stall-probe").await;

    let started = Instant::now();
    let err = ep
        .probe_root()
        .await
        .expect_err("S3 probe_root must time out on stalled server");
    let elapsed = started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(180) && elapsed < TEST_UPPER_BOUND,
        "unexpected timeout duration: {elapsed:?}"
    );
    match err {
        StorageError::RootUnavailable(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[S3_SECRET_KEY, S3_ACCESS_KEY]);
        }
        other => panic!("expected RootUnavailable on S3 probe_root timeout, got: {other:?}"),
    }

    server_task.abort();
}

#[tokio::test]
async fn s3_stat_and_read_stream_mid_body_timeout_without_secret_leak() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            if req_line.starts_with("HEAD ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nETag: \"s3-etag-1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if req_line.starts_with("GET ") {
                let resp_head = "HTTP/1.1 206 Partial Content\r\nContent-Length: 1024\r\nContent-Range: bytes 0-1023/1024\r\nETag: \"s3-etag-1\"\r\n\r\npartial";
                let _ = stream.write_all(resp_head.as_bytes()).await;
                let _ = stream.flush().await;
                held.push(stream);
            }
        }
    });

    let ep = make_s3_endpoint(format!("http://127.0.0.1:{}", addr.port()), "s3-mid-body").await;

    let started = Instant::now();
    let mut reader = ep
        .read_stream(&rel("blob.bin"), 0)
        .await
        .expect("open S3 reader");
    let mut out = Vec::new();
    let err = reader
        .read_to_end(&mut out)
        .await
        .expect_err("mid-body S3 stall must time out");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "S3 mid-body read took too long: {elapsed:?}"
    );
    let msg = err.to_string();
    assert_actionable_timeout(&msg);
    assert_no_secrets(&msg, &[S3_SECRET_KEY, S3_ACCESS_KEY]);

    server_task.abort();
}

#[tokio::test]
async fn s3_read_stream_trickle_slower_than_read_timeout_in_total_succeeds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let payload: Vec<u8> = b"s3-trickle-chunk".repeat(5); // 5 x 16 = 80 bytes
    let payload_len = payload.len();

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            if req_line.starts_with("HEAD ") {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nETag: \"s3-t\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if req_line.starts_with("GET ") {
                let head = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {payload_len}\r\nContent-Range: bytes 0-{}/{payload_len}\r\nETag: \"s3-t\"\r\nConnection: close\r\n\r\n",
                    payload_len - 1
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.flush().await;
                for chunk in payload.chunks(16) {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    if stream.write_all(chunk).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            }
        }
    });

    let ep = make_s3_endpoint(format!("http://127.0.0.1:{}", addr.port()), "s3-trickle").await;

    let started = Instant::now();
    let mut reader = ep
        .read_stream(&rel("trickle.bin"), 0)
        .await
        .expect("open S3 trickle reader");
    let mut got = Vec::new();
    reader
        .read_to_end(&mut got)
        .await
        .expect("S3 trickle transfer slower than read_timeout overall must succeed");
    let elapsed = started.elapsed();

    assert!(
        elapsed > TEST_TIMEOUT,
        "expected total transfer ({elapsed:?}) to exceed read_timeout ({TEST_TIMEOUT:?})"
    );
    assert_eq!(got, b"s3-trickle-chunk".repeat(5));

    server_task.abort();
}

#[tokio::test]
async fn s3_multipart_write_timeout_aborts_upload_i4() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let aborted = Arc::new(AtomicBool::new(false));
    let aborted_srv = Arc::clone(&aborted);

    let server_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some((req_line, _, _)) = read_http_request(&mut stream).await else {
                continue;
            };
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let (method, target) = (
                parts.first().copied().unwrap_or(""),
                parts.get(1).copied().unwrap_or(""),
            );
            if method == "POST" && target.contains("uploads") {
                let xml = "<InitiateMultipartUploadResult><Bucket>timeout-bucket</Bucket><Key>big.bin</Key><UploadId>up-123</UploadId></InitiateMultipartUploadResult>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if method == "PUT" && target.contains("partNumber=1") {
                // Stall on part 1 upload so read_timeout fires mid-multipart!
                held.push(stream);
            } else if method == "DELETE" && target.contains("uploadId=up-123") {
                aborted_srv.store(true, Ordering::SeqCst);
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            } else {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
    });

    let ep = make_s3_endpoint(format!("http://127.0.0.1:{}", addr.port()), "s3-mp-timeout").await;

    let payload_len = S3_MULTIPART_PART_SIZE + 1024;
    let size = payload_len as u64;
    let payload = vec![b'x'; payload_len];
    let started = Instant::now();
    let err = ep
        .write_stream(
            "op-mp",
            &rel("big.bin"),
            size,
            0,
            reader_of(payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("stalled multipart part must time out");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "multipart timeout took too long: {elapsed:?}"
    );
    match err {
        StorageError::Transient(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[S3_SECRET_KEY, S3_ACCESS_KEY]);
        }
        other => panic!("expected Transient on multipart timeout, got: {other:?}"),
    }
    assert!(
        aborted.load(Ordering::SeqCst),
        "S3 multipart timeout must invoke AbortMultipartUpload (I4)"
    );

    server_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn s3_move_copy_object_times_out_keeps_source_and_reuses_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let delete_called = Arc::new(AtomicBool::new(false));
    let copy_conn_count = Arc::new(AtomicUsize::new(0));
    let stall_copy = Arc::new(AtomicBool::new(true));

    let delete_called_srv = Arc::clone(&delete_called);
    let copy_conn_count_srv = Arc::clone(&copy_conn_count);
    let stall_copy_srv = Arc::clone(&stall_copy);

    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let delete_called_srv = Arc::clone(&delete_called_srv);
            let copy_conn_count_srv = Arc::clone(&copy_conn_count_srv);
            let stall_copy_srv = Arc::clone(&stall_copy_srv);
            tokio::spawn(async move {
                let mut counted_copy_conn = false;
                loop {
                    let Some((req_line, head, _)) = read_http_request(&mut stream).await else {
                        break;
                    };
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    let (method, target) = (
                        parts.first().copied().unwrap_or(""),
                        parts.get(1).copied().unwrap_or(""),
                    );
                    if method == "HEAD" && target.ends_with("/src.txt") {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"src-etag\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "PUT"
                        && head.to_ascii_lowercase().contains("x-amz-copy-source:")
                    {
                        if !counted_copy_conn {
                            counted_copy_conn = true;
                            copy_conn_count_srv.fetch_add(1, Ordering::SeqCst);
                        }
                        if stall_copy_srv.load(Ordering::SeqCst) {
                            // Keep socket open and silent until client read_timeout fires.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            break;
                        }
                        let xml = "<CopyObjectResult><ETag>\"dst-etag\"</ETag><LastModified>2015-10-21T07:28:00.000Z</LastModified></CopyObjectResult>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if method == "DELETE" {
                        delete_called_srv.store(true, Ordering::SeqCst);
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let ep = make_s3_endpoint(
        format!("http://127.0.0.1:{}", addr.port()),
        "s3-copy-timeout",
    )
    .await
    .with_retry_policy(sumsync_remote::common::RetryPolicy {
        max_retries: 0,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
        ..sumsync_remote::common::RetryPolicy::bounded_defaults()
    });

    let expected_src = ExpectedEntryState {
        exists: true,
        kind: None,
        size: Some(5),
        mtime_ms: None,
        file_id: None,
        etag: Some("\"src-etag\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    let expected_dst_absent = ExpectedEntryState::absent();

    // 1. Stalled CopyObject must time out and NEVER delete source (**I2**).
    let started = Instant::now();
    let err = ep
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel("dst.txt"),
            &expected_src,
            &expected_dst_absent,
        )
        .await
        .expect_err("stalled CopyObject must time out");
    let elapsed = started.elapsed();

    assert!(
        elapsed < TEST_UPPER_BOUND,
        "CopyObject timeout took too long: {elapsed:?}"
    );
    match err {
        StorageError::Transient(msg) => {
            assert_actionable_timeout(&msg);
            assert_no_secrets(&msg, &[S3_SECRET_KEY, S3_ACCESS_KEY]);
        }
        other => panic!("expected Transient on CopyObject timeout, got: {other:?}"),
    }
    assert!(
        !delete_called.load(Ordering::SeqCst),
        "DeleteObject must NEVER run when CopyObject times out (I2)"
    );

    // 2. Subsequent healthy CopyObject calls reuse the cached `copy_client` connection pool.
    stall_copy.store(false, Ordering::SeqCst);
    let _ = ep
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel("dst2.txt"),
            &expected_src,
            &expected_dst_absent,
        )
        .await;
    let _ = ep
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel("dst2.txt"),
            &expected_src,
            &expected_dst_absent,
        )
        .await;
    // 1 stalled conn (dropped on timeout) + 1 reused keep-alive conn for the next 2 CopyObjects.
    assert_eq!(
        copy_conn_count.load(Ordering::SeqCst),
        2,
        "expected reused HTTP client pool across CopyObject calls"
    );

    server_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webdav_and_s3_with_max_retries_preserves_timeouts_enforces_zero_and_never_retries_403() {
    use sumsync_remote::DEFAULT_MAX_RETRIES;

    async fn spawn_status_server(
        status_line: &'static str,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_bg = Arc::clone(&counter);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counter_conn = Arc::clone(&counter_bg);
                tokio::spawn(async move {
                    if read_http_request(&mut stream).await.is_some() {
                        counter_conn.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), counter, task)
    }

    // 1. Default max_retries == 3 and `with_max_retries` preserves connect/read timeouts.
    let dav_default = make_webdav_endpoint("http://127.0.0.1:9".to_owned(), "dav-r", None).await;
    assert_eq!(dav_default.max_retries(), DEFAULT_MAX_RETRIES);
    let dav_updated = dav_default.with_max_retries(7);
    assert_eq!(dav_updated.max_retries(), 7);
    assert_eq!(dav_updated.connect_timeout(), TEST_TIMEOUT);
    assert_eq!(dav_updated.read_timeout(), TEST_TIMEOUT);

    let s3_default = make_s3_endpoint("http://127.0.0.1:9".to_owned(), "s3-r").await;
    assert_eq!(s3_default.max_retries(), DEFAULT_MAX_RETRIES);
    let s3_updated = s3_default.with_max_retries(7);
    assert_eq!(s3_updated.max_retries(), 7);
    assert_eq!(s3_updated.connect_timeout(), TEST_TIMEOUT);
    assert_eq!(s3_updated.read_timeout(), TEST_TIMEOUT);

    // 2. Local HTTP server returning configurable status code and counting requests.

    // 2a. WebDAV: `max_retries = 0` sends strictly 1 request on HTTP 503; `max_retries = 10`
    //     still sends strictly 1 request on non-retryable HTTP 403.
    let (dav_503_url, dav_503_hits, dav_503_task) =
        spawn_status_server("503 Service Unavailable").await;
    let dav_zero = make_webdav_endpoint(dav_503_url, "dav-zero", None)
        .await
        .with_max_retries(0);
    let err = dav_zero
        .stat(&rel("file.txt"))
        .await
        .expect_err("503 must fail");
    assert!(matches!(err, StorageError::Throttled { .. }));
    assert_eq!(
        dav_503_hits.load(Ordering::SeqCst),
        1,
        "WebDAV with_max_retries(0) must execute strictly 1 attempt on 503"
    );
    dav_503_task.abort();

    let (dav_403_url, dav_403_hits, dav_403_task) = spawn_status_server("403 Forbidden").await;
    let dav_high = make_webdav_endpoint(dav_403_url, "dav-403", None)
        .await
        .with_max_retries(10);
    let err = dav_high
        .stat(&rel("file.txt"))
        .await
        .expect_err("403 must fail");
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert_eq!(
        dav_403_hits.load(Ordering::SeqCst),
        1,
        "WebDAV must NEVER retry HTTP 403 even with max_retries = 10"
    );
    dav_403_task.abort();

    // 2b. S3: `max_retries = 0` sends strictly 1 request on HTTP 503; `max_retries = 10`
    //     still sends strictly 1 request on non-retryable HTTP 403.
    let (s3_503_url, s3_503_hits, s3_503_task) =
        spawn_status_server("503 Service Unavailable").await;
    let s3_zero = make_s3_endpoint(s3_503_url, "s3-zero")
        .await
        .with_max_retries(0);
    let err = s3_zero
        .stat(&rel("file.txt"))
        .await
        .expect_err("503 must fail");
    assert!(matches!(
        err,
        StorageError::Throttled { .. } | StorageError::Transient(_)
    ));
    assert_eq!(
        s3_503_hits.load(Ordering::SeqCst),
        1,
        "S3 with_max_retries(0) must execute strictly 1 attempt on 503"
    );
    s3_503_task.abort();

    let (s3_403_url, s3_403_hits, s3_403_task) = spawn_status_server("403 Forbidden").await;
    let s3_high = make_s3_endpoint(s3_403_url, "s3-403")
        .await
        .with_max_retries(10);
    let err = s3_high
        .stat(&rel("file.txt"))
        .await
        .expect_err("403 must fail");
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert_eq!(
        s3_403_hits.load(Ordering::SeqCst),
        1,
        "S3 must NEVER retry HTTP 403 even with max_retries = 10"
    );
    s3_403_task.abort();
}
