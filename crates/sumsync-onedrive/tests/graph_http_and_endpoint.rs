//! Mocked Microsoft Graph HTTP foundation, throttling, error mapping, secret hygiene,
//! concurrency limiting, and `OneDriveEndpoint` skeleton tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::json;
use sumsync_model::{CaseFoldingMode, ExpectedEntryState, HashAlgorithm, RelPath};
use sumsync_onedrive::mock::{MockGraphServer, MockResponse, RecordingSleeper};
use sumsync_onedrive::{
    AccessTokenProvider, DEFAULT_GRAPH_BASE_URL, DEFAULT_MAX_CONCURRENT_REQUESTS, GraphClient,
    GraphClientConfig, GraphRequest, OneDriveEndpoint, OneDriveEndpointConfig, StaticTokenProvider,
    default_user_agent, map_graph_error, parse_graph_error_body, parse_retry_after,
    redact_secret_url_for_log, redact_url_for_log, utf16_len,
};
use sumsync_storage::{StorageEndpoint, StorageError};

const SECRET_TOKEN: &str = "super-secret-oauth-bearer-token-987654321";

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid test RelPath")
}

#[test]
fn default_config_and_secret_redaction_guarantees() {
    let cfg = GraphClientConfig::default();
    assert_eq!(cfg.base_url, DEFAULT_GRAPH_BASE_URL);
    assert_eq!(cfg.base_url, "https://graph.microsoft.com/v1.0");
    assert_eq!(cfg.max_concurrent_requests, 4);
    assert_eq!(DEFAULT_MAX_CONCURRENT_REQUESTS, 4);
    assert!(
        cfg.user_agent.starts_with("ISV|SUMsoft|SumSync/"),
        "unexpected User-Agent: {}",
        cfg.user_agent
    );
    assert_eq!(cfg.user_agent, default_user_agent());

    // Token provider, GraphClient, and OneDriveEndpoint Debug outputs MUST redact secrets.
    let provider = Arc::new(StaticTokenProvider::new(SECRET_TOKEN));
    assert!(!format!("{provider:?}").contains(SECRET_TOKEN));

    let client = GraphClient::new(cfg.clone(), provider.clone()).expect("build GraphClient");
    assert!(!format!("{client:?}").contains(SECRET_TOKEN));

    let endpoint = OneDriveEndpoint::new(OneDriveEndpointConfig::personal_root("od-1"), provider)
        .expect("build OneDriveEndpoint");
    assert!(!format!("{endpoint:?}").contains(SECRET_TOKEN));

    // URL redaction strips query params (upload session tempauth/sig) and userinfo.
    let upload_url = "https://user:pass@my.microsoftpersonalcontent.com/upload/session?tempauth=SECRET_SIG&foo=bar#frag";
    let redacted = redact_url_for_log(upload_url);
    assert!(!redacted.contains("SECRET_SIG"));
    assert!(!redacted.contains("pass"));
    assert_eq!(
        redacted,
        "https://my.microsoftpersonalcontent.com/upload/session?<redacted>"
    );

    let req = GraphRequest::put(upload_url).without_auth();
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("SECRET_SIG"));
    assert!(!req_dbg.contains("pass"));
    assert!(!req_dbg.contains("/upload/session"));
    assert!(req_dbg.contains("https://my.microsoftpersonalcontent.com/<redacted>"));

    // OneDrive Personal pre-authenticated upload URLs embed the capability secret in the PATH
    // with NO query string (`https://sn3302.up.1drv.com/up/<token>`). Path MUST be redacted!
    let path_secret = "CAPABILITY_PATH_SECRET_TOKEN_XYZ987";
    let personal_upload_url = format!("https://sn3302.up.1drv.com/up/{path_secret}");
    assert_eq!(
        redact_secret_url_for_log(&personal_upload_url),
        "https://sn3302.up.1drv.com/<redacted>"
    );
    let preauth_put =
        GraphRequest::put_preauthenticated(SecretString::from(personal_upload_url.clone()));
    assert!(!preauth_put.includes_auth());
    let preauth_dbg = format!("{preauth_put:?}");
    assert!(!preauth_dbg.contains(path_secret));
    assert!(preauth_dbg.contains("https://sn3302.up.1drv.com/<redacted>"));

    let preauth_del =
        GraphRequest::delete_preauthenticated(SecretString::from(personal_upload_url));
    assert!(!format!("{preauth_del:?}").contains(path_secret));
}

#[tokio::test]
async fn preauthenticated_upload_url_path_secret_never_leaks_in_transport_errors() {
    // Bind an ephemeral loopback port and drop the listener immediately to force connect-refused.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let closed_addr = listener.local_addr().expect("local_addr");
    drop(listener);

    let path_secret = "PATH_EMBEDDED_UPLOAD_SECRET_424242";
    let upload_url = format!("http://{closed_addr}/up/{path_secret}");

    let cfg = GraphClientConfig {
        max_retries: 0,
        connect_timeout: Duration::from_secs(2),
        ..GraphClientConfig::default()
    };
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build client");

    let req = GraphRequest::put_preauthenticated(SecretString::from(upload_url))
        .with_body("application/octet-stream", b"chunk".as_slice());
    let err = client
        .send(req)
        .await
        .expect_err("closed port must fail with transport error");

    match err {
        StorageError::Transient(msg) => {
            assert!(
                !msg.contains(path_secret),
                "transport error leaked path-embedded upload URL secret: {msg}"
            );
            assert!(
                !msg.contains(SECRET_TOKEN),
                "transport error leaked bearer token: {msg}"
            );
            assert!(
                msg.contains(&format!("http://{closed_addr}/<redacted>")),
                "expected redacted host URL in transport error, got: {msg}"
            );
        }
        other => panic!("expected StorageError::Transient, got {other:?}"),
    }
}

#[tokio::test]
async fn graph_client_blocks_bearer_token_on_cross_origin_or_downgraded_urls_and_allows_same_origin()
 {
    let primary = MockGraphServer::start().await;
    let other_origin = MockGraphServer::start().await;

    // 1. Same-origin absolute URL (e.g. @odata.nextLink) succeeds and sends bearer token.
    primary.enqueue(MockResponse::ok_json(&json!({ "page": 2 })));
    let cfg = GraphClientConfig::with_base_url(primary.base_url());
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build client");

    let next_link = format!(
        "{}/me/drive/root/delta?$skiptoken=page2",
        primary.base_url()
    );
    let resp = client
        .send(GraphRequest::get(next_link))
        .await
        .expect("same-origin @odata.nextLink must succeed");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(
        primary.recorded_requests()[0].header("authorization"),
        Some(format!("Bearer {SECRET_TOKEN}").as_str())
    );

    // 2. Different port on same host MUST fail closed with Permanent and send 0 requests.
    let diff_port_url = format!("{}/me/drive/root", other_origin.base_url());
    let err = client
        .send(GraphRequest::get(diff_port_url))
        .await
        .expect_err("different-port absolute URL must be rejected");
    assert!(matches!(err, StorageError::Permanent(_)));
    assert_eq!(
        other_origin.request_count(),
        0,
        "must not leak bearer token to different port"
    );

    // 3. Different host (e.g. upload URL mistakenly missing without_auth / preauthenticated)
    //    MUST fail closed AND redact the path-embedded capability token from the error.
    let leaked_candidate = "CROSS_ORIGIN_UPLOAD_SECRET_777";
    let cross_host = format!("https://sn3302.up.1drv.com/up/{leaked_candidate}");
    let err = client
        .send(GraphRequest::put(cross_host))
        .await
        .expect_err("cross-host authenticated request must be rejected");
    match err {
        StorageError::Permanent(msg) => {
            assert!(
                !msg.contains(leaked_candidate),
                "cross-origin error leaked path-embedded secret: {msg}"
            );
            assert!(
                msg.contains("https://sn3302.up.1drv.com/<redacted>"),
                "expected redacted host URL in cross-origin error, got: {msg}"
            );
        }
        other => panic!("expected StorageError::Permanent, got {other:?}"),
    }

    // 4. Scheme downgrade (http:// when base_url is https://) MUST fail closed.
    let https_client = GraphClient::new(
        GraphClientConfig::default(),
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
    )
    .expect("build default https client");
    let err = https_client
        .send(GraphRequest::get(
            "http://graph.microsoft.com/v1.0/me/drive/root",
        ))
        .await
        .expect_err("http downgrade must be rejected");
    assert!(matches!(err, StorageError::Permanent(_)));

    // 5. Cross-origin pre-authenticated upload URL (without_auth / preauthenticated) IS allowed
    //    and sends ZERO Authorization header.
    other_origin.enqueue(MockResponse::ok_json(&json!({ "uploaded": true })));
    let upload_url = format!("{}/up/CAPABILITY_SECRET_999", other_origin.base_url());
    let resp = client
        .send(
            GraphRequest::put_preauthenticated(SecretString::from(upload_url))
                .with_body("application/octet-stream", b"data".as_slice()),
        )
        .await
        .expect("preauthenticated cross-origin upload must succeed");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(other_origin.request_count(), 1);
    assert_eq!(
        other_origin.recorded_requests()[0].header("authorization"),
        None
    );
}

#[tokio::test]
async fn redirect_to_off_origin_download_url_redacts_secret_path_and_blocks_bad_schemes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = MockGraphServer::start().await;

    // Spin up an off-origin loopback server that sends a truncated HTTP 200 body so
    // `resp.bytes().await` fails with `reqwest::Error::url() == Some(redirected_url)`.
    let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind off-origin mock CDN");
    let cdn_addr = cdn_listener.local_addr().expect("cdn local_addr");
    let cdn_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = cdn_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\npartial",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let download_secret = "y4mDOWNLOAD_CAPABILITY_SECRET_888";
    let redirect_target = format!("http://{cdn_addr}/download/{download_secret}");

    server.enqueue(MockResponse::empty(StatusCode::FOUND).with_header("Location", redirect_target));

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.max_retries = 0;
    cfg.connect_timeout = Duration::from_secs(2);
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build client");

    let err = client
        .send(GraphRequest::get("/me/drive/items/file-1/content"))
        .await
        .expect_err("truncated redirected download must fail");
    let _ = cdn_task.await;

    match err {
        StorageError::Transient(msg) => {
            assert!(
                !msg.contains(download_secret),
                "redirect transport error leaked off-origin capability path: {msg}"
            );
            assert!(
                !msg.contains(SECRET_TOKEN),
                "redirect transport error leaked bearer token: {msg}"
            );
            assert!(
                msg.contains(&format!("http://{cdn_addr}/<redacted>")),
                "expected redacted off-origin redirect host URL in Transient error, got: {msg}"
            );
        }
        other => panic!("expected StorageError::Transient, got {other:?}"),
    }

    // Off-origin redirect loop hits the 10-hop redirect limit with `err.url()` set to the
    // off-origin capability URL; verify `format_transport_error` redacts its path.
    let loop_secret = "y4mOFF_ORIGIN_REDIRECT_LOOP_SECRET";
    let loop_server = MockGraphServer::start_with_handler(move |req| {
        let host = req.header("host").unwrap_or("127.0.0.1");
        MockResponse::empty(StatusCode::FOUND)
            .with_header("Location", format!("http://{host}/dl/{loop_secret}"))
    })
    .await;
    let loop_origin = loop_server.base_url().trim_end_matches("/v1.0").to_owned();
    server.enqueue(
        MockResponse::empty(StatusCode::FOUND)
            .with_header("Location", format!("{loop_origin}/dl/{loop_secret}")),
    );
    let err = client
        .send(GraphRequest::get("/me/drive/items/file-loop/content"))
        .await
        .expect_err("redirect loop must fail");
    match err {
        StorageError::Permanent(msg) => {
            assert!(
                !msg.contains(loop_secret),
                "redirect loop error leaked off-origin capability path: {msg}"
            );
            assert!(
                msg.contains(&format!("{loop_origin}/<redacted>")),
                "expected redacted off-origin redirect URL, got: {msg}"
            );
        }
        other => panic!("expected StorageError::Permanent for redirect loop, got {other:?}"),
    }

    // Unsupported redirect scheme must fail closed immediately as Permanent (zero retries)
    // and redact the off-origin redirect target path.
    let bad_scheme_secret = "BAD_SCHEME_REDIRECT_SECRET_999";
    server.enqueue(MockResponse::empty(StatusCode::FOUND).with_header(
        "Location",
        format!("ftp://evil.example/{bad_scheme_secret}"),
    ));
    let err = client
        .send(GraphRequest::get("/me/drive/items/file-2/content"))
        .await
        .expect_err("unsupported redirect scheme must fail");
    match err {
        StorageError::Permanent(msg) => {
            assert!(
                !msg.contains(bad_scheme_secret),
                "redirect policy error leaked off-origin secret: {msg}"
            );
        }
        other => panic!("expected StorageError::Permanent for blocked redirect, got {other:?}"),
    }
}

#[test]
fn retry_after_header_parsing_handles_seconds_and_http_dates() {
    let base_now = UNIX_EPOCH + Duration::from_secs(1_700_000_000); // 2023-11-14 22:13:20 GMT

    // Integer seconds
    assert_eq!(
        parse_retry_after("15", base_now),
        Some(Duration::from_secs(15))
    );
    assert_eq!(parse_retry_after(" 0 ", base_now), Some(Duration::ZERO));

    // IMF-fixdate in the future (+40s -> 2023-11-14 22:14:00 GMT)
    assert_eq!(
        parse_retry_after("Tue, 14 Nov 2023 22:14:00 GMT", base_now),
        Some(Duration::from_secs(40))
    );

    // IMF-fixdate in the past clamps to zero
    assert_eq!(
        parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", base_now),
        Some(Duration::ZERO)
    );

    // Obsolete RFC 850 format (+40s)
    assert_eq!(
        parse_retry_after("Tuesday, 14-Nov-23 22:14:00 GMT", base_now),
        Some(Duration::from_secs(40))
    );

    // ANSI C asctime() format (+40s)
    assert_eq!(
        parse_retry_after("Tue Nov 14 22:14:00 2023", base_now),
        Some(Duration::from_secs(40))
    );

    // Invalid inputs
    assert_eq!(parse_retry_after("", base_now), None);
    assert_eq!(parse_retry_after("-5", base_now), None);
    assert_eq!(parse_retry_after("not-a-date", base_now), None);
}

#[test]
fn graph_error_body_parsing_and_storage_error_mapping() {
    let body_412 = json!({
        "error": {
            "code": "preconditionFailed",
            "message": "ETag does not match current item state",
            "innerError": {
                "code": "eTagMismatch",
                "request-id": "req-412-abc"
            }
        }
    })
    .to_string();

    let parsed = parse_graph_error_body(&body_412).expect("parse Graph error");
    assert_eq!(parsed.code, "preconditionFailed");
    assert!(parsed.has_code("eTagMismatch"));
    assert_eq!(parsed.request_id(), Some("req-412-abc"));

    let path = rel("Docs/report.docx");
    match map_graph_error(
        StatusCode::PRECONDITION_FAILED,
        &body_412,
        None,
        Some(&path),
    ) {
        StorageError::PreconditionFailed { path: p, reason } => {
            assert_eq!(p, path);
            assert!(reason.contains("preconditionFailed"));
            assert!(reason.contains("req-412-abc"));
        }
        other => panic!("expected PreconditionFailed, got {other:?}"),
    }

    // 410 Gone -> CursorExpired
    let body_410 = json!({
        "error": {
            "code": "syncStateNotFound",
            "message": "Delta token expired",
            "innerError": { "code": "resyncRequired" }
        }
    })
    .to_string();
    assert!(matches!(
        map_graph_error(StatusCode::GONE, &body_410, None, None),
        StorageError::CursorExpired
    ));
    assert!(matches!(
        map_graph_error(StatusCode::GONE, "", None, None),
        StorageError::CursorExpired
    ));
}

#[test]
fn graph_error_mapping_covers_conflict_locked_auth_throttled_and_fallback() {
    let path = rel("Docs/report.docx");

    // 409 Conflict -> PreconditionFailed
    assert!(matches!(
        map_graph_error(
            StatusCode::CONFLICT,
            &json!({"error":{"code":"nameAlreadyExists","message":"exists"}}).to_string(),
            None,
            Some(&path),
        ),
        StorageError::PreconditionFailed { .. }
    ));

    // 423 Locked -> TargetLocked
    assert!(matches!(
        map_graph_error(
            StatusCode::LOCKED,
            &json!({"error":{"code":"resourceLocked","message":"locked"}}).to_string(),
            None,
            Some(&path),
        ),
        StorageError::TargetLocked(p) if p == path
    ));

    // 401 & 403 -> PermissionDenied
    assert!(matches!(
        map_graph_error(StatusCode::UNAUTHORIZED, "", None, None),
        StorageError::PermissionDenied(_)
    ));
    assert!(matches!(
        map_graph_error(StatusCode::FORBIDDEN, "", None, None),
        StorageError::PermissionDenied(_)
    ));

    // 429 & 503 -> Throttled
    assert!(matches!(
        map_graph_error(StatusCode::TOO_MANY_REQUESTS, "", Some(42), None),
        StorageError::Throttled {
            retry_after_secs: 42
        }
    ));
    assert!(matches!(
        map_graph_error(StatusCode::SERVICE_UNAVAILABLE, "", Some(10), None),
        StorageError::Throttled {
            retry_after_secs: 10
        }
    ));

    // 500 / 502 / 504 with non-JSON body -> Transient
    assert!(matches!(
        map_graph_error(
            StatusCode::BAD_GATEWAY,
            "<html>502 Bad Gateway</html>",
            None,
            None,
        ),
        StorageError::Transient(_)
    ));

    // 400 -> Permanent
    assert!(matches!(
        map_graph_error(
            StatusCode::BAD_REQUEST,
            &json!({"error":{"code":"invalidRequest","message":"bad"}}).to_string(),
            None,
            None,
        ),
        StorageError::Permanent(_)
    ));
}

#[tokio::test]
async fn graph_client_injects_user_agent_bearer_token_and_if_match() {
    let server = MockGraphServer::start().await;
    server.enqueue(MockResponse::ok_json(&json!({ "ok": true })));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": true })));

    let cfg = GraphClientConfig::with_base_url(server.base_url());
    let provider = Arc::new(StaticTokenProvider::new(SECRET_TOKEN));
    let client = GraphClient::new(cfg, provider).expect("build client");

    let req = GraphRequest::patch("/me/drive/items/abc")
        .with_if_match("\"etag-123\"")
        .with_json(&json!({"name": "renamed.txt"}))
        .expect("json body");
    let resp = client.send(req).await.expect("PATCH ok");
    assert_eq!(resp.status, StatusCode::OK);

    // Pre-authenticated upload URL request must omit Authorization header.
    let no_auth_req = GraphRequest::put(format!("{}/upload/session", server.base_url()))
        .without_auth()
        .with_body("application/octet-stream", b"hello".as_slice());
    client.send(no_auth_req).await.expect("PUT ok");

    let recorded = server.recorded_requests();
    assert_eq!(recorded.len(), 2);

    assert_eq!(recorded[0].method, "PATCH");
    assert_eq!(recorded[0].path, "/v1.0/me/drive/items/abc");
    assert_eq!(
        recorded[0].header("user-agent"),
        Some(default_user_agent().as_str())
    );
    assert_eq!(
        recorded[0].header("authorization"),
        Some(format!("Bearer {SECRET_TOKEN}").as_str())
    );
    assert_eq!(recorded[0].header("if-match"), Some("\"etag-123\""));
    assert_eq!(recorded[0].header("content-type"), Some("application/json"));

    assert_eq!(recorded[1].method, "PUT");
    assert_eq!(recorded[1].header("authorization"), None);
    assert_eq!(recorded[1].body, b"hello");
}

#[tokio::test]
async fn graph_client_honors_429_and_503_retry_after_plus_jitter_and_bounds_retries() {
    let server = MockGraphServer::start().await;
    let sleeper = Arc::new(RecordingSleeper::new());

    // 1) 429 with integer Retry-After: 7 -> 2) 503 with Retry-After: 3 -> 3) 200 OK
    server.enqueue(MockResponse::throttled(
        StatusCode::TOO_MANY_REQUESTS,
        Some("7"),
    ));
    server.enqueue(MockResponse::throttled(
        StatusCode::SERVICE_UNAVAILABLE,
        Some("3"),
    ));
    server.enqueue(MockResponse::ok_json(&json!({ "recovered": true })));

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.max_retries = 3;
    cfg.max_jitter = Duration::from_millis(500);

    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    let body: serde_json::Value = client
        .get_json("/me/drive/root", None)
        .await
        .expect("recovers after throttling");
    assert_eq!(body["recovered"], json!(true));
    assert_eq!(server.request_count(), 3);

    let delays = sleeper.delays();
    assert_eq!(delays.len(), 2);
    assert!(
        delays[0] >= Duration::from_secs(7) && delays[0] <= Duration::from_millis(7_500),
        "expected 7s..=7.5s, got {:?}",
        delays[0]
    );
    assert!(
        delays[1] >= Duration::from_secs(3) && delays[1] <= Duration::from_millis(3_500),
        "expected 3s..=3.5s, got {:?}",
        delays[1]
    );

    // Bounded retries exhausted: max_retries = 2 => 1 initial + 2 retries = 3 requests total.
    let server2 = MockGraphServer::start().await;
    let sleeper2 = Arc::new(RecordingSleeper::new());
    for _ in 0..5 {
        server2.enqueue(MockResponse::throttled(
            StatusCode::TOO_MANY_REQUESTS,
            Some("12"),
        ));
    }

    let mut cfg2 = GraphClientConfig::with_base_url(server2.base_url());
    cfg2.max_retries = 2;
    cfg2.max_jitter = Duration::from_millis(250);
    let client2 = GraphClient::with_sleeper(
        cfg2,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper2.clone(),
    )
    .expect("build client2");

    let err = client2
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect_err("must stop after max_retries");
    assert!(matches!(
        err,
        StorageError::Throttled {
            retry_after_secs: 12
        }
    ));
    assert_eq!(server2.request_count(), 3);
    assert_eq!(sleeper2.delays().len(), 2);
}

#[tokio::test]
async fn graph_client_falls_back_to_exponential_backoff_when_retry_after_missing() {
    let server = MockGraphServer::start().await;
    let sleeper = Arc::new(RecordingSleeper::new());

    server.enqueue(MockResponse::throttled(StatusCode::TOO_MANY_REQUESTS, None));
    server.enqueue(MockResponse::throttled(
        StatusCode::SERVICE_UNAVAILABLE,
        None,
    ));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": true })));

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.base_backoff = Duration::from_secs(2);
    cfg.max_backoff = Duration::from_secs(10);
    cfg.max_jitter = Duration::ZERO;
    cfg.max_retries = 3;

    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    client
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect("recovers via exponential backoff");

    assert_eq!(
        sleeper.delays(),
        vec![Duration::from_secs(2), Duration::from_secs(4)]
    );
}

#[tokio::test]
async fn graph_client_maps_410_and_412_over_mock_http() {
    let server = MockGraphServer::start().await;
    server.enqueue(MockResponse::graph_error_with_inner(
        StatusCode::GONE,
        "syncStateNotFound",
        "resyncRequired",
        "Delta cursor expired",
    ));
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "ETag mismatch",
    ));

    let cfg = GraphClientConfig::with_base_url(server.base_url());
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build client");

    let err_410 = client
        .send(GraphRequest::get("/me/drive/root/delta?token=expired"))
        .await
        .expect_err("410 must error");
    assert!(matches!(err_410, StorageError::CursorExpired));

    let target = rel("Notes/todo.md");
    let err_412 = client
        .send(
            GraphRequest::delete("/me/drive/items/item-1")
                .with_if_match("\"stale-etag\"")
                .with_context_path(target.clone()),
        )
        .await
        .expect_err("412 must error");
    assert!(matches!(
        err_412,
        StorageError::PreconditionFailed { path, .. } if path == target
    ));
}

#[derive(Debug)]
struct RefreshingTokenProvider {
    calls: AtomicUsize,
    refreshes: AtomicUsize,
}

#[async_trait]
impl AccessTokenProvider for RefreshingTokenProvider {
    async fn access_token(&self) -> Result<SecretString, StorageError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            Ok(SecretString::from("expired-token-1"))
        } else {
            Ok(SecretString::from("refreshed-token-2"))
        }
    }

    async fn on_unauthorized(&self) -> Result<bool, StorageError> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
}

#[tokio::test]
async fn graph_client_refreshes_token_once_on_401_and_does_not_loop() {
    let server = MockGraphServer::start().await;
    server.enqueue(MockResponse::graph_error(
        StatusCode::UNAUTHORIZED,
        "invalidAuthenticationToken",
        "Access token has expired",
    ));
    server.enqueue(MockResponse::ok_json(&json!({ "status": "ok" })));

    let provider = Arc::new(RefreshingTokenProvider {
        calls: AtomicUsize::new(0),
        refreshes: AtomicUsize::new(0),
    });
    let cfg = GraphClientConfig::with_base_url(server.base_url());
    let client = GraphClient::new(cfg, provider.clone()).expect("build client");

    let resp = client
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect("succeeds after refresh");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 1);

    let recorded = server.recorded_requests();
    assert_eq!(
        recorded[0].header("authorization"),
        Some("Bearer expired-token-1")
    );
    assert_eq!(
        recorded[1].header("authorization"),
        Some("Bearer refreshed-token-2")
    );

    // If the refreshed token ALSO gets 401, do NOT retry infinitely.
    server.enqueue(MockResponse::graph_error(
        StatusCode::UNAUTHORIZED,
        "invalidAuthenticationToken",
        "Still invalid",
    ));
    server.enqueue(MockResponse::graph_error(
        StatusCode::UNAUTHORIZED,
        "invalidAuthenticationToken",
        "Still invalid after refresh",
    ));
    let err = client
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect_err("must fail with PermissionDenied");
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert!(!err.to_string().contains("refreshed-token-2"));
    assert_eq!(provider.refreshes.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn graph_client_enforces_default_max_4_concurrent_requests() {
    let server = MockGraphServer::start_with_handler(|_req| {
        MockResponse::ok_json(&json!({ "ok": true })).with_delay(Duration::from_millis(60))
    })
    .await;

    let cfg = GraphClientConfig::with_base_url(server.base_url());
    assert_eq!(cfg.max_concurrent_requests, 4);
    let client = Arc::new(
        GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
            .expect("build client"),
    );

    let mut handles = Vec::new();
    for i in 0..12 {
        let c = Arc::clone(&client);
        handles.push(tokio::spawn(async move {
            c.send(GraphRequest::get(format!("/me/drive/items/item-{i}")))
                .await
        }));
    }

    for h in handles {
        h.await.expect("join").expect("request ok");
    }

    assert_eq!(server.request_count(), 12);
    let peak = server.max_concurrent_observed();
    assert!(
        peak <= 4,
        "peak concurrent Graph requests ({peak}) exceeded default limit of 4"
    );
    assert!(
        peak >= 2,
        "expected real concurrent execution (observed peak: {peak})"
    );
}

#[tokio::test]
async fn onedrive_endpoint_capabilities_and_probe_root() {
    let server = MockGraphServer::start().await;

    // 1. Personal drive root probe
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "ROOT_ITEM_001",
        "name": "root",
        "folder": { "childCount": 3 },
        "parentReference": {
            "driveId": "DRIVE_PERSONAL_ABC",
            "driveType": "personal"
        }
    })));

    let cfg = OneDriveEndpointConfig::personal_root("onedrive-personal")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint");

    assert_eq!(endpoint.id(), "onedrive-personal");
    let caps = endpoint.capabilities();
    assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeSimple);
    assert!(caps.supports_delta_scan);
    assert!(!caps.supports_symlinks);
    assert_eq!(caps.preferred_hash, Some(HashAlgorithm::QuickXor));
    assert_eq!(caps.supported_hashes, vec![HashAlgorithm::QuickXor]);
    assert_eq!(caps.max_path_len, Some(400));
    assert_eq!(caps.root_prefix_len, 0);
    assert!(caps.forbids_onedrive_reserved_names);

    let root = endpoint.probe_root().await.expect("probe_root ok");
    assert_eq!(
        root.fingerprint,
        "onedrive:DRIVE_PERSONAL_ABC:ROOT_ITEM_001"
    );
    assert_eq!(root.root_id.as_deref(), Some("ROOT_ITEM_001"));

    let reqs = server.recorded_requests();
    assert_eq!(reqs[0].path, "/v1.0/me/drive/root");
    assert_eq!(
        reqs[0].query.as_deref(),
        Some("$select=id,name,folder,deleted,parentReference")
    );

    // 2. Subfolder root probe with spaces & non-ASCII Unicode + fallback drive lookup
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "SUBFOLDER_ITEM_002",
        "name": "Café Photos",
        "folder": { "childCount": 12 }
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "DRIVE_FALLBACK_XYZ"
    })));

    let sub_root = rel("Documents/Café Photos");
    let sub_cfg = OneDriveEndpointConfig::personal_root("onedrive-sub")
        .with_root_path(sub_root)
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let sub_ep = OneDriveEndpoint::new(sub_cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build subfolder endpoint");

    assert_eq!(
        sub_ep.capabilities().root_prefix_len,
        utf16_len("Documents/Café Photos")
    );
    let sub_info = sub_ep.probe_root().await.expect("subfolder probe ok");
    assert_eq!(
        sub_info.fingerprint,
        "onedrive:DRIVE_FALLBACK_XYZ:SUBFOLDER_ITEM_002"
    );
    assert_eq!(sub_info.root_id.as_deref(), Some("SUBFOLDER_ITEM_002"));

    let reqs = server.recorded_requests();
    assert_eq!(
        reqs[1].path,
        "/v1.0/me/drive/root:/Documents/Caf%C3%A9%20Photos:"
    );
    assert_eq!(reqs[2].path, "/v1.0/me/drive");

    // 3. Explicit drive_id routes to /drives/{drive_id}/root
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "BIZ_ROOT_999",
        "name": "root",
        "folder": { "childCount": 0 }
    })));
    let explicit_cfg = OneDriveEndpointConfig::personal_root("od-explicit")
        .with_drive_id("b!drive-123")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let explicit_ep = OneDriveEndpoint::new(
        explicit_cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
    )
    .expect("build explicit drive endpoint");
    let explicit_info = explicit_ep.probe_root().await.expect("explicit probe ok");
    assert_eq!(
        explicit_info.fingerprint,
        "onedrive:b!drive-123:BIZ_ROOT_999"
    );
    assert_eq!(explicit_info.root_id.as_deref(), Some("BIZ_ROOT_999"));
    assert_eq!(
        server.recorded_requests().last().expect("recorded").path,
        "/v1.0/drives/b%21drive-123/root"
    );
}

#[tokio::test]
async fn onedrive_endpoint_probe_root_errors_and_invalid_root_path() {
    let server = MockGraphServer::start().await;
    let cfg = OneDriveEndpointConfig::personal_root("onedrive-personal")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint");

    // 1. 404 Not Found -> RootUnavailable
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "The resource could not be found.",
    ));
    assert!(matches!(
        endpoint.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));

    // 2. Non-folder file item -> RootUnavailable
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "FILE_ITEM_003",
        "name": "not-a-folder.txt",
        "file": { "mimeType": "text/plain" },
        "parentReference": { "driveId": "DRIVE_PERSONAL_ABC" }
    })));
    assert!(matches!(
        endpoint.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));

    // 3. Soft-deleted root item -> RootUnavailable
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "DELETED_ITEM_004",
        "folder": { "childCount": 0 },
        "deleted": { "state": "deleted" },
        "parentReference": { "driveId": "DRIVE_PERSONAL_ABC" }
    })));
    assert!(matches!(
        endpoint.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));

    // 4. Invalid OneDrive root_path rejected at endpoint construction.
    let bad_cfg = OneDriveEndpointConfig::personal_root("od-bad")
        .with_root_path(rel("Documents/CON.txt"))
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    assert!(matches!(
        OneDriveEndpoint::new(bad_cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN))),
        Err(StorageError::Permanent(_))
    ));
}

#[tokio::test]
async fn graph_client_retries_transient_5xx_and_returns_transient_when_exhausted() {
    let server = MockGraphServer::start().await;
    let sleeper = Arc::new(RecordingSleeper::new());

    server.enqueue(MockResponse::text(
        StatusCode::BAD_GATEWAY,
        "502 Bad Gateway",
    ));
    server.enqueue(MockResponse::text(
        StatusCode::GATEWAY_TIMEOUT,
        "504 Timeout",
    ));
    server.enqueue(MockResponse::text(
        StatusCode::INTERNAL_SERVER_ERROR,
        "500 Error",
    ));

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.max_retries = 2;
    cfg.base_backoff = Duration::from_secs(1);
    cfg.max_jitter = Duration::ZERO;

    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    let err = client
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect_err("must exhaust retries on 5xx");
    assert!(matches!(err, StorageError::Transient(_)));
    assert_eq!(server.request_count(), 3);
    assert_eq!(
        sleeper.delays(),
        vec![Duration::from_secs(1), Duration::from_secs(2)]
    );
}

#[tokio::test]
async fn onedrive_endpoint_remaining_operations_are_stubbed() {
    let server = MockGraphServer::start().await;
    let cfg = OneDriveEndpointConfig::personal_root("onedrive-personal")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint");

    let sample = rel("file.txt");
    let absent = ExpectedEntryState::absent();
    // Symlinks and local temp-file operations are explicitly unsupported per OneDrive capabilities.
    assert!(matches!(
        endpoint.create_symlink(&sample, "target", &absent).await,
        Err(StorageError::Unsupported { op, .. }) if op == "create_symlink"
    ));
    assert!(matches!(
        endpoint.cleanup_temp_files(None).await,
        Err(StorageError::Unsupported { op, .. }) if op == "cleanup_temp_files"
    ));
    assert!(matches!(
        endpoint
            .compute_temp_hash("op-1", &sample, HashAlgorithm::QuickXor)
            .await,
        Err(StorageError::Unsupported { op, .. }) if op == "compute_temp_hash"
    ));
}

#[tokio::test]
async fn graph_client_honors_http_date_retry_after_header() {
    let server = MockGraphServer::start().await;
    let sleeper = Arc::new(RecordingSleeper::new());

    // Build an IMF-fixdate ~60 seconds in the future.
    let future = SystemTime::now() + Duration::from_secs(60);
    let secs = future
        .duration_since(UNIX_EPOCH)
        .expect("after epoch")
        .as_secs();
    let http_date = format_imf_fixdate(secs);

    server.enqueue(MockResponse::throttled(
        StatusCode::SERVICE_UNAVAILABLE,
        Some(&http_date),
    ));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": true })));

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.max_jitter = Duration::from_millis(200);
    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    client
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect("recovers after HTTP-date Retry-After");

    let delays = sleeper.delays();
    assert_eq!(delays.len(), 1);
    assert!(
        delays[0] >= Duration::from_secs(55) && delays[0] <= Duration::from_secs(62),
        "expected ~60s delay from HTTP-date Retry-After, got {:?}",
        delays[0]
    );
}

#[tokio::test]
async fn redirect_does_not_send_referer_header() {
    let origin_server = MockGraphServer::start().await;
    let target_server = MockGraphServer::start().await;

    let target_url = format!("{}/final/resource", target_server.base_url());
    origin_server
        .enqueue(MockResponse::empty(StatusCode::FOUND).with_header("Location", target_url));
    target_server.enqueue(MockResponse::ok_json(&json!({ "ok": true })));

    let cfg = GraphClientConfig::with_base_url(origin_server.base_url());
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build client");

    let secret_url = format!(
        "{}/up/PATH_SECRET_DO_NOT_REFER?tempauth=QUERY_SECRET",
        origin_server.base_url()
    );
    let resp = client
        .send(GraphRequest::preauthenticated(
            reqwest::Method::GET,
            SecretString::from(secret_url),
        ))
        .await
        .expect("redirect must succeed");
    assert_eq!(resp.status, StatusCode::OK);

    let recorded = target_server.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].header("referer"),
        None,
        "redirect must never send a Referer header"
    );
}

#[tokio::test]
async fn graph_client_retries_truncated_response_body_and_recovers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind flaky server");
    let addr = listener.local_addr().expect("flaky server addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);

    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let n = attempts_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Attempt 1: declare 4096 bytes and close after 7 bytes -> mid-body drop.
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\npartial",
                        )
                        .await;
                } else {
                    // Attempt 2: complete JSON body.
                    let body = br#"{"recovered":true}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                }
                let _ = stream.shutdown().await;
            }
        }
    });

    let sleeper = Arc::new(RecordingSleeper::new());
    let mut cfg = GraphClientConfig::with_base_url(format!("http://{addr}/v1.0"));
    cfg.max_retries = 2;
    cfg.base_backoff = Duration::from_millis(50);
    cfg.max_jitter = Duration::ZERO;

    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    let val: serde_json::Value = client
        .get_json("/me/drive/root", None)
        .await
        .expect("must retry truncated body and recover");
    let _ = server_task.await;

    assert_eq!(val["recovered"], json!(true));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(sleeper.delays(), vec![Duration::from_millis(50)]);
}

#[tokio::test]
async fn graph_client_shared_throttle_coordinator_pauses_sibling_workers_on_429() {
    use tokio::sync::Notify;

    #[derive(Debug)]
    struct GatedSleeper {
        entered: Notify,
        release: Notify,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl sumsync_onedrive::Sleeper for GatedSleeper {
        async fn sleep(&self, _duration: Duration) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_waiters();
            self.release.notified().await;
        }
    }

    let server = MockGraphServer::start().await;
    // Request 1 hits 429; retry + 2 sibling requests all return 200 OK.
    server.enqueue(MockResponse::throttled(
        StatusCode::TOO_MANY_REQUESTS,
        Some("5"),
    ));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": 1 })));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": 2 })));
    server.enqueue(MockResponse::ok_json(&json!({ "ok": 3 })));

    let sleeper = Arc::new(GatedSleeper {
        entered: Notify::new(),
        release: Notify::new(),
        calls: AtomicUsize::new(0),
    });

    let mut cfg = GraphClientConfig::with_base_url(server.base_url());
    cfg.max_concurrent_requests = 4;
    cfg.max_retries = 2;
    cfg.max_jitter = Duration::ZERO;

    let client = GraphClient::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build client");

    // Start worker 1 and wait until it receives 429 and enters the shared throttle sleep.
    let c1 = client.clone();
    let entered_wait = sleeper.entered.notified();
    let h1 = tokio::spawn(async move {
        let _: serde_json::Value = c1.get_json("/me/drive/root", None).await?;
        Ok::<_, StorageError>(())
    });
    entered_wait.await;
    assert_eq!(server.request_count(), 1);
    assert_eq!(sleeper.calls.load(Ordering::SeqCst), 1);

    // Spawn two sibling workers while the throttle window is active: they MUST pause before
    // hitting Graph instead of amplifying 429 pressure.
    let c2 = client.clone();
    let c3 = client.clone();
    let h2 = tokio::spawn(async move {
        let _: serde_json::Value = c2.get_json("/me/drive/items/a", None).await?;
        Ok::<_, StorageError>(())
    });
    let h3 = tokio::spawn(async move {
        let _: serde_json::Value = c3.get_json("/me/drive/items/b", None).await?;
        Ok::<_, StorageError>(())
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        server.request_count(),
        1,
        "sibling workers MUST pause while 429 throttle window is active"
    );

    // Release the throttle sleep -> worker 1 retries and sibling workers 2 & 3 proceed cleanly.
    sleeper.release.notify_waiters();
    h1.await.expect("join 1").expect("worker 1 ok");
    h2.await.expect("join 2").expect("worker 2 ok");
    h3.await.expect("join 3").expect("worker 3 ok");
    assert_eq!(server.request_count(), 4);
    assert_eq!(
        sleeper.calls.load(Ordering::SeqCst),
        1,
        "siblings should resume from coordinator notify without issuing duplicate sleeps"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn graph_request_timeout_defaults_validation_and_streaming_idle_read_semantics() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Default request_timeout is 60s and zero is rejected fail-closed.
    assert_eq!(
        GraphClientConfig::default().request_timeout,
        Duration::from_secs(60)
    );
    let zero_cfg = GraphClientConfig::with_base_url("http://127.0.0.1:1/v1.0")
        .with_request_timeout(Duration::ZERO);
    let err = GraphClient::new(zero_cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect_err("zero request_timeout must be rejected");
    assert!(
        matches!(err, StorageError::Permanent(ref msg) if msg.contains("request_timeout")),
        "expected Permanent error mentioning request_timeout, got: {err:?}"
    );

    // 2. Streaming client uses per-read idle `read_timeout` (NOT whole-request `.timeout()`),
    //    so a trickling download whose total duration exceeds `request_timeout` succeeds as long
    //    as individual reads arrive faster than `request_timeout`.
    let trickle_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trickle server");
    let trickle_addr = trickle_listener.local_addr().expect("trickle local_addr");
    let trickle_task = tokio::spawn(async move {
        // Serve 2 connections: first for `send_stream` (succeeds), second for `send` (times out).
        for _ in 0..2 {
            if let Ok((mut stream, _)) = trickle_listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let chunks = [b"chunk0-", b"chunk1-", b"chunk2-", b"chunk3-", b"chunk4!"];
                let total_len: usize = chunks.iter().map(|c| c.len()).sum();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(header.as_bytes()).await.is_err() {
                    continue;
                }
                for chunk in chunks {
                    // 120ms between chunks x 5 = 600ms total (> 350ms request_timeout),
                    // while each inter-chunk gap (120ms) stays well below 350ms.
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    if stream.write_all(chunk).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
                let _ = stream.shutdown().await;
            }
        }
    });

    let mut cfg = GraphClientConfig::with_base_url(format!("http://{trickle_addr}/v1.0"))
        .with_request_timeout(Duration::from_millis(350));
    cfg.max_retries = 0;
    cfg.connect_timeout = Duration::from_secs(2);
    let client = GraphClient::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build trickle client");

    // (a) `send_stream` succeeds despite 600ms total transfer > 350ms request_timeout!
    let mut streamed = client
        .send_stream(GraphRequest::get("/me/drive/items/slow/content"))
        .await
        .expect("streaming download must succeed while chunks trickle faster than read_timeout");
    let mut downloaded = Vec::new();
    streamed
        .reader
        .read_to_end(&mut downloaded)
        .await
        .expect("read full trickling stream");
    assert_eq!(downloaded, b"chunk0-chunk1-chunk2-chunk3-chunk4!");

    // (b) `send` (JSON metadata client) enforces whole-request `.timeout(request_timeout)` and
    //     aborts when total duration exceeds 350ms.
    let err = client
        .send(GraphRequest::get("/me/drive/items/slow"))
        .await
        .expect_err("buffered JSON metadata call must enforce whole-request timeout");
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient timeout on buffered JSON call, got: {err:?}"
    );
    let _ = trickle_task.await;

    // 3. Streaming download DOES abort when the server goes idle longer than `read_timeout`.
    let idle_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind idle server");
    let idle_addr = idle_listener.local_addr().expect("idle local_addr");
    let idle_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = idle_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\npartial",
                )
                .await;
            let _ = stream.flush().await;
            // Hold open without sending more bytes so read_timeout fires.
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let mut idle_cfg = GraphClientConfig::with_base_url(format!("http://{idle_addr}/v1.0"))
        .with_request_timeout(Duration::from_millis(250));
    idle_cfg.max_retries = 0;
    idle_cfg.connect_timeout = Duration::from_secs(2);
    let idle_client = GraphClient::new(idle_cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build idle client");

    let mut idle_stream = idle_client
        .send_stream(GraphRequest::get("/me/drive/items/stalled/content"))
        .await
        .expect("initial headers arrive promptly");
    let mut buf = Vec::new();
    let read_err = idle_stream
        .reader
        .read_to_end(&mut buf)
        .await
        .expect_err("stalled streaming read must time out");
    assert_eq!(read_err.kind(), std::io::ErrorKind::Other);
    idle_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn graph_client_max_retries_default_zero_fast_fail_and_non_retryable_classification() {
    use sumsync_onedrive::{DEFAULT_MAX_RETRIES, OneDriveEndpointConfig};

    // 1. Default is 5 and `with_max_retries` preserves all other config fields.
    let base_cfg = GraphClientConfig::with_base_url("https://graph.microsoft.com/v1.0")
        .with_request_timeout(Duration::from_secs(90));
    assert_eq!(base_cfg.max_retries, DEFAULT_MAX_RETRIES);
    assert_eq!(base_cfg.max_retries, 5);
    let updated_cfg = base_cfg.clone().with_max_retries(0);
    assert_eq!(updated_cfg.max_retries, 0);
    assert_eq!(updated_cfg.request_timeout, base_cfg.request_timeout);
    assert_eq!(updated_cfg.connect_timeout, base_cfg.connect_timeout);
    assert_eq!(updated_cfg.base_backoff, base_cfg.base_backoff);
    assert_eq!(updated_cfg.max_backoff, base_cfg.max_backoff);
    assert_eq!(updated_cfg.max_jitter, base_cfg.max_jitter);
    assert_eq!(
        updated_cfg.max_concurrent_requests,
        base_cfg.max_concurrent_requests
    );

    let od_cfg = OneDriveEndpointConfig::personal_root("od-test")
        .with_request_timeout(Duration::from_secs(75))
        .with_max_retries(12);
    assert_eq!(od_cfg.graph.max_retries, 12);
    assert_eq!(od_cfg.graph.request_timeout, Duration::from_secs(75));
    assert_eq!(
        od_cfg.graph.connect_timeout,
        GraphClientConfig::default().connect_timeout
    );

    // 2. `max_retries = 0`: executes strictly 1 attempt (zero retries, zero sleeps) on
    //    429, 503, and 500 across both `send` and `send_stream`.
    for (status, expected_throttled) in [
        (StatusCode::TOO_MANY_REQUESTS, true),
        (StatusCode::SERVICE_UNAVAILABLE, true),
        (StatusCode::INTERNAL_SERVER_ERROR, false),
    ] {
        let server = MockGraphServer::start_with_handler(move |_req| {
            MockResponse::json(
                status,
                &json!({"error":{"code":"serviceNotAvailable","message":"transient"}}),
            )
            .with_header("Retry-After", "5")
        })
        .await;
        let sleeper = Arc::new(RecordingSleeper::default());
        let cfg = GraphClientConfig::with_base_url(server.base_url()).with_max_retries(0);
        let client = GraphClient::with_sleeper(
            cfg,
            Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
            sleeper.clone(),
        )
        .expect("build client");

        let err = client
            .send(GraphRequest::get("/me/drive/root"))
            .await
            .expect_err("must fail after 1 attempt");
        if expected_throttled {
            assert!(matches!(err, StorageError::Throttled { .. }), "{err:?}");
        } else {
            assert!(matches!(err, StorageError::Transient(_)), "{err:?}");
        }
        assert_eq!(
            server.recorded_requests().len(),
            1,
            "send with max_retries=0 must issue strictly 1 attempt for HTTP {status}"
        );
        assert!(
            sleeper.delays().is_empty(),
            "max_retries=0 must never sleep for backoff"
        );

        let stream_sleeper = Arc::new(RecordingSleeper::new());
        let stream_client = GraphClient::with_sleeper(
            GraphClientConfig::with_base_url(server.base_url()).with_max_retries(0),
            Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
            stream_sleeper.clone(),
        )
        .expect("build stream client");
        let stream_err = stream_client
            .send_stream(GraphRequest::get("/me/drive/items/abc/content"))
            .await
            .expect_err("send_stream must fail after 1 attempt");
        if expected_throttled {
            assert!(
                matches!(stream_err, StorageError::Throttled { .. }),
                "{stream_err:?}"
            );
        } else {
            assert!(
                matches!(stream_err, StorageError::Transient(_)),
                "{stream_err:?}"
            );
        }
        assert_eq!(
            server.recorded_requests().len(),
            2,
            "send_stream with max_retries=0 must issue strictly 1 attempt for HTTP {status}"
        );
        assert_eq!(stream_sleeper.delays(), Vec::<Duration>::new());
    }

    // 3. High `max_retries = 20`: non-retryable Graph responses (403, 412, 400, 410) MUST
    //    still execute strictly 1 attempt with zero retries.
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::PRECONDITION_FAILED,
        StatusCode::BAD_REQUEST,
        StatusCode::GONE,
    ] {
        let server = MockGraphServer::start_with_handler(move |_req| {
            MockResponse::json(
                status,
                &json!({"error":{"code":"nonRetryable","message":"fail fast"}}),
            )
        })
        .await;
        let sleeper = Arc::new(RecordingSleeper::default());
        let cfg = GraphClientConfig::with_base_url(server.base_url()).with_max_retries(20);
        let client = GraphClient::with_sleeper(
            cfg,
            Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
            sleeper.clone(),
        )
        .expect("build client");

        let _ = client
            .send(GraphRequest::get("/me/drive/root").with_context_path(rel("doc.txt")))
            .await
            .expect_err("non-retryable must fail");
        assert_eq!(
            server.recorded_requests().len(),
            1,
            "HTTP {status} must NEVER be retried even with max_retries = 20"
        );
        assert_eq!(sleeper.delays(), Vec::<Duration>::new());
    }
}

fn format_imf_fixdate(unix_secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(unix_secs / 86_400).expect("days fit i64");
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).expect("non-negative");
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).expect("fits") + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let month_name = MONTHS[usize::try_from(m - 1).expect("month index")];
    format!("Thu, {d:02} {month_name} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}
