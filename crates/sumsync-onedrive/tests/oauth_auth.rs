//! Mocked Microsoft identity endpoint tests for OAuth 2.0 Authorization Code + PKCE,
//! Device Code Flow, least-privilege scopes, token lifecycle (proactive refresh, atomic
//! refresh-token rotation, single-flight concurrency, `GraphClient` 401 retry), actionable
//! Entra ID diagnostics (`AADSTS65001` / `consent_required`, `AADSTS50105`, `invalid_grant`),
//! and strict `Debug` + `tracing` log secret redaction.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use sumsync_onedrive::mock::{MockGraphServer, MockResponse, RecordedRequest, RecordingSleeper};
use sumsync_onedrive::{
    AccessTokenProvider, GraphClient, GraphClientConfig, GraphRequest, ManualClock, OAuthClient,
    OAuthConfig, OAuthTokenProvider, OAuthTokenSet, OneDriveAuthError, SCOPE_FILES_READWRITE,
    SCOPE_OFFLINE_ACCESS, TENANT_COMMON, TENANT_CONSUMERS, compute_s256_challenge,
    refresh_token_secret_key,
};
use sumsync_storage::{MemorySecretStore, SecretStore, StorageError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Derives the server root (`http://127.0.0.1:<port>`) from `MockGraphServer::base_url()`.
fn mock_origin(server: &MockGraphServer) -> String {
    server
        .base_url()
        .strip_suffix("/v1.0")
        .expect("MockGraphServer base_url ends with /v1.0")
        .to_owned()
}

fn parse_form_body(req: &RecordedRequest) -> BTreeMap<String, String> {
    let text = req.body_text();
    let mut map = BTreeMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn parse_url_query(url: &str) -> BTreeMap<String, String> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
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
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn send_raw_http_get(port: u16, path_and_query: &str) -> String {
    send_raw_http_request(port, "GET", path_and_query).await
}

async fn send_raw_http_request(port: u16, method: &str, path_and_query: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to loopback PKCE callback listener");
    let raw = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(raw.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read response");
    String::from_utf8_lossy(&resp).into_owned()
}

/// Process-global `tracing::Subscriber` for this integration test binary that captures all
/// formatted event messages and field values without racing with `tracing`'s global callsite
/// interest cache.
#[derive(Clone, Default)]
struct LogCaptureSubscriber {
    logs: Arc<Mutex<Vec<String>>>,
}

impl LogCaptureSubscriber {
    fn len(&self) -> usize {
        self.logs.lock().expect("log lock").len()
    }

    fn snapshot_since(&self, start_idx: usize) -> String {
        let guard = self.logs.lock().expect("log lock");
        guard[start_idx.min(guard.len())..].join("\n")
    }
}

fn global_log_capture() -> LogCaptureSubscriber {
    static GLOBAL: OnceLock<LogCaptureSubscriber> = OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            let sub = LogCaptureSubscriber::default();
            let _ = tracing::subscriber::set_global_default(sub.clone());
            sub
        })
        .clone()
}

struct FieldCollector(String);

impl tracing::field::Visit for FieldCollector {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={}", field.name(), value);
    }
}

impl tracing::Subscriber for LogCaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut collector = FieldCollector(format!("[{}]", event.metadata().target()));
        event.record(&mut collector);
        self.logs.lock().expect("log lock").push(collector.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pkce_flow_succeeds_with_s256_verification_ignores_favicon_and_is_single_shot() {
    let identity = MockGraphServer::start().await;
    identity.enqueue(MockResponse::ok_json(&json!({
        "token_type": "Bearer",
        "scope": "offline_access Files.ReadWrite",
        "expires_in": 3600,
        "access_token": "pkce-access-token-secret-001",
        "refresh_token": "pkce-refresh-token-secret-001"
    })));

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let sleeper = Arc::new(RecordingSleeper::new());
    let cfg = OAuthConfig::personal().with_authority_base_url(mock_origin(&identity));
    let client = OAuthClient::with_sleeper_and_clock(cfg, sleeper, clock).expect("build client");

    let session = client.start_pkce_session().await.expect("start PKCE");
    let port = session.port();
    let expected_state = session.expected_state().to_owned();
    let expected_challenge = session.code_challenge().to_owned();

    // Verify authorize URL contains required PKCE S256 & least-privilege parameters.
    let auth_url = session.authorization_url().to_owned();
    assert!(auth_url.starts_with(&format!(
        "{}/{}/oauth2/v2.0/authorize?",
        mock_origin(&identity),
        TENANT_CONSUMERS
    )));
    let params = parse_url_query(&auth_url);
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("code_challenge").map(String::as_str),
        Some(expected_challenge.as_str())
    );
    assert_eq!(
        params.get("state").map(String::as_str),
        Some(expected_state.as_str())
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some(format!("http://127.0.0.1:{port}/callback").as_str())
    );
    let scopes: Vec<&str> = params
        .get("scope")
        .expect("scope query param")
        .split_whitespace()
        .collect();
    assert_eq!(scopes, vec![SCOPE_OFFLINE_ACCESS, SCOPE_FILES_READWRITE]);
    assert!(!scopes.iter().any(|s| s.ends_with(".All")));

    // Spawn browser simulation: send stray /favicon.ico + POST /callback before valid GET /callback.
    let browser_task = tokio::spawn(async move {
        let fav = send_raw_http_get(port, "/favicon.ico").await;
        assert!(fav.starts_with("HTTP/1.1 404"));

        let bad_method = send_raw_http_request(port, "POST", "/callback?code=x&state=y").await;
        assert!(bad_method.starts_with("HTTP/1.1 405"));

        let ok = send_raw_http_get(
            port,
            &format!("/callback?code=AUTH_CODE_SECRET_42&state={expected_state}"),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("SumSync authentication succeeded"));
    });

    let callback = session
        .wait_for_callback(Duration::from_secs(5), CancellationToken::new())
        .await
        .expect("callback succeeds");
    browser_task.await.expect("browser task finished");

    // Single-shot guarantee: loopback listener MUST be closed after callback completes.
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "loopback listener must be closed after single-shot callback"
    );

    // Exchange authorization code and verify S256 verifier matches the advertised challenge.
    let tokens = client
        .exchange_authorization_code(&callback)
        .await
        .expect("exchange code");
    assert_eq!(
        tokens.access_token.expose_secret(),
        "pkce-access-token-secret-001"
    );
    assert_eq!(
        tokens
            .refresh_token
            .as_ref()
            .expect("refresh token")
            .expose_secret(),
        "pkce-refresh-token-secret-001"
    );
    assert_eq!(tokens.expires_at_ms, 1_700_000_000_000 + 3_600_000);

    let recorded = identity.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(recorded[0].path, "/consumers/oauth2/v2.0/token");

    let form = parse_form_body(&recorded[0]);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert_eq!(
        form.get("code").map(String::as_str),
        Some("AUTH_CODE_SECRET_42")
    );
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some(format!("http://127.0.0.1:{port}/callback").as_str())
    );
    let sent_verifier = form.get("code_verifier").expect("code_verifier in form");
    assert_eq!(compute_s256_challenge(sent_verifier), expected_challenge);
}

#[tokio::test]
async fn pkce_rejects_state_mismatch_missing_code_callback_errors_timeout_and_cancel() {
    let identity = MockGraphServer::start().await;
    let cfg = OAuthConfig::personal().with_authority_base_url(mock_origin(&identity));
    let client = OAuthClient::new(cfg).expect("build client");

    // 1. State mismatch -> CallbackStateMismatch (CSRF protection).
    let session = client.start_pkce_session().await.expect("start PKCE");
    let port = session.port();
    let t = tokio::spawn(async move {
        let resp = send_raw_http_get(port, "/callback?code=evil&state=WRONG_STATE").await;
        assert!(resp.starts_with("HTTP/1.1 400"));
    });
    let err = session
        .wait_for_callback(Duration::from_secs(5), CancellationToken::new())
        .await
        .expect_err("wrong state must fail");
    t.await.unwrap();
    assert!(matches!(err, OneDriveAuthError::CallbackStateMismatch));
    assert_eq!(identity.request_count(), 0);

    // 2. Callback OAuth error (AADSTS65001 consent_required) with valid state.
    let session = client.start_pkce_session().await.expect("start PKCE");
    let port = session.port();
    let state = session.expected_state().to_owned();
    let t = tokio::spawn(async move {
        let resp = send_raw_http_get(
            port,
            &format!(
                "/callback?error=consent_required&error_description=AADSTS65001%3A+Admin+consent+required&state={state}"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"));
    });
    let err = session
        .wait_for_callback(Duration::from_secs(5), CancellationToken::new())
        .await
        .expect_err("consent_required must fail");
    t.await.unwrap();
    assert!(matches!(err, OneDriveAuthError::ConsentRequired { .. }));

    // 3. Callback missing `code` with valid state.
    let session = client.start_pkce_session().await.expect("start PKCE");
    let port = session.port();
    let state = session.expected_state().to_owned();
    let t = tokio::spawn(async move {
        let resp = send_raw_http_get(port, &format!("/callback?state={state}")).await;
        assert!(resp.starts_with("HTTP/1.1 400"));
    });
    let err = session
        .wait_for_callback(Duration::from_secs(5), CancellationToken::new())
        .await
        .expect_err("missing code must fail");
    t.await.unwrap();
    assert!(matches!(err, OneDriveAuthError::CallbackProtocolError(_)));

    // 4. Timeout enforcement.
    let session = client.start_pkce_session().await.expect("start PKCE");
    let err = session
        .wait_for_callback(Duration::from_millis(60), CancellationToken::new())
        .await
        .expect_err("timeout must fire");
    assert!(matches!(err, OneDriveAuthError::CallbackTimeout { .. }));

    // 5. Cooperative cancellation.
    let session = client.start_pkce_session().await.expect("start PKCE");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = session
        .wait_for_callback(Duration::from_secs(30), cancel)
        .await
        .expect_err("cancel must fire");
    assert!(matches!(err, OneDriveAuthError::Cancelled));
}

#[tokio::test]
async fn device_code_flow_honors_interval_pending_slow_down_and_succeeds() {
    let identity = MockGraphServer::start().await;
    // 1. POST /devicecode
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DEVICE_CODE_SECRET_777",
        "user_code": "ABCD-EFGH",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 900,
        "interval": 5,
        "message": "To sign in, open https://microsoft.com/devicelogin and enter ABCD-EFGH."
    })));
    // 2. Poll #1: authorization_pending
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "authorization_pending",
            "error_description": "AADSTS70016: Authorization is pending."
        }),
    ));
    // 3. Poll #2: slow_down (must increase interval from 5s -> 10s)
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "slow_down",
            "error_description": "Polling too frequently."
        }),
    ));
    // 4. Poll #3: success!
    identity.enqueue(MockResponse::ok_json(&json!({
        "token_type": "Bearer",
        "scope": "offline_access Files.ReadWrite",
        "expires_in": 3600,
        "access_token": "device-access-token-secret-111",
        "refresh_token": "device-refresh-token-secret-222"
    })));

    let sleeper = Arc::new(RecordingSleeper::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = OAuthConfig::common()
        .with_client_id("byo-client-id-123")
        .with_authority_base_url(mock_origin(&identity));
    let client =
        OAuthClient::with_sleeper_and_clock(cfg, sleeper.clone(), clock).expect("build client");

    let displayed_user_code = Arc::new(Mutex::new(String::new()));
    let displayed_clone = Arc::clone(&displayed_user_code);
    let tokens = client
        .login_device_code(CancellationToken::new(), move |prompt| {
            assert_eq!(prompt.user_code, "ABCD-EFGH");
            assert_eq!(prompt.verification_uri, "https://microsoft.com/devicelogin");
            assert!(prompt.display_instructions().contains("ABCD-EFGH"));
            *displayed_clone.lock().unwrap() = prompt.user_code.clone();
        })
        .await
        .expect("device code login succeeds");

    assert_eq!(*displayed_user_code.lock().unwrap(), "ABCD-EFGH");
    assert_eq!(
        tokens.access_token.expose_secret(),
        "device-access-token-secret-111"
    );
    assert_eq!(
        tokens
            .refresh_token
            .as_ref()
            .expect("refresh token")
            .expose_secret(),
        "device-refresh-token-secret-222"
    );

    // Exact polling sleeps: 5s before poll #1, 5s before poll #2 (after pending), 10s before poll #3 (after slow_down).
    assert_eq!(
        sleeper.delays(),
        vec![
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(10),
        ]
    );

    let reqs = identity.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(
        reqs[0].path,
        format!("/{TENANT_COMMON}/oauth2/v2.0/devicecode")
    );
    let dc_form = parse_form_body(&reqs[0]);
    assert_eq!(
        dc_form.get("client_id").map(String::as_str),
        Some("byo-client-id-123")
    );
    assert_eq!(
        dc_form.get("scope").map(String::as_str),
        Some("offline_access Files.ReadWrite")
    );

    for poll_req in &reqs[1..] {
        assert_eq!(poll_req.path, format!("/{TENANT_COMMON}/oauth2/v2.0/token"));
        let form = parse_form_body(poll_req);
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("urn:ietf:params:oauth:grant-type:device_code")
        );
        assert_eq!(
            form.get("device_code").map(String::as_str),
            Some("DEVICE_CODE_SECRET_777")
        );
    }
}

#[tokio::test]
async fn device_code_handles_expired_token_deadline_and_enterprise_errors() {
    let identity = MockGraphServer::start().await;
    let sleeper = Arc::new(RecordingSleeper::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = OAuthConfig::personal().with_authority_base_url(mock_origin(&identity));
    let client = OAuthClient::with_sleeper_and_clock(cfg, sleeper, clock).expect("build client");

    // 1. Server returns expired_token.
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DC_EXPIRED",
        "user_code": "EXP1-2345",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 60,
        "interval": 5
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "expired_token", "error_description": "The device code has expired." }),
    ));
    let err = client
        .login_device_code(CancellationToken::new(), |_| {})
        .await
        .expect_err("expired_token must fail");
    assert!(matches!(err, OneDriveAuthError::DeviceCodeExpired));

    // 2. Client-side expires_in deadline stops infinite authorization_pending loop.
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DC_DEADLINE",
        "user_code": "DEAD-9999",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 10,
        "interval": 5
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "authorization_pending" }),
    ));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "authorization_pending" }),
    ));
    let err = client
        .login_device_code(CancellationToken::new(), |_| {})
        .await
        .expect_err("client deadline must stop polling");
    assert!(matches!(err, OneDriveAuthError::DeviceCodeExpired));

    // 3. AADSTS50105 (user not assigned) stops polling immediately with actionable guidance.
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": "DC_50105",
        "user_code": "ASGN-5010",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 600,
        "interval": 5
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "invalid_grant",
            "error_description": "AADSTS50105: Your administrator has configured the application to block users unless assigned.",
            "error_codes": [50105],
            "trace_id": "trace-50105",
            "correlation_id": "corr-50105"
        }),
    ));
    let err = client
        .login_device_code(CancellationToken::new(), |_| {})
        .await
        .expect_err("AADSTS50105 must fail");
    assert!(matches!(err, OneDriveAuthError::UserNotAssigned { .. }));
    let msg = err.to_string();
    assert!(msg.contains("AADSTS50105"));
    assert!(msg.contains("assign"));
}

#[tokio::test]
async fn token_provider_proactive_refresh_atomic_rotation_and_single_flight_concurrency() {
    let identity = MockGraphServer::start().await;
    let store = Arc::new(MemorySecretStore::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let sleeper = Arc::new(RecordingSleeper::new());

    let cfg = OAuthConfig::personal()
        .with_authority_base_url(mock_origin(&identity))
        .with_refresh_skew(Duration::from_secs(300));
    let oauth = OAuthClient::with_sleeper_and_clock(cfg, sleeper, clock.clone()).expect("client");
    let provider =
        Arc::new(OAuthTokenProvider::new("home", oauth, store.clone()).expect("provider"));

    // Store initial tokens expiring in 3600s.
    provider
        .store_initial_tokens(OAuthTokenSet {
            access_token: SecretString::from("access-v1-secret"),
            refresh_token: Some(SecretString::from("refresh-v1-secret")),
            expires_at_ms: 1_700_000_000_000 + 3_600_000,
            scope: Some("offline_access Files.ReadWrite".to_owned()),
            token_type: "Bearer".to_owned(),
        })
        .await
        .expect("store initial tokens");

    let secret_key = refresh_token_secret_key("home").unwrap();
    assert_eq!(
        store
            .get_secret(&secret_key)
            .await
            .unwrap()
            .expect("persisted refresh token")
            .expose_secret(),
        "refresh-v1-secret"
    );

    // 1. Well before expiry (30 min elapsed): cached access token returned with 0 network calls.
    clock.advance(Duration::from_secs(1800));
    let tok1 = provider.access_token().await.expect("cached token");
    assert_eq!(tok1.expose_secret(), "access-v1-secret");
    assert_eq!(identity.request_count(), 0);

    // 2. Advance into proactive refresh skew window (56 min elapsed -> 4 min left < 5 min skew).
    //    Launch 8 concurrent callers -> single-flight serialization must issue ONLY 1 refresh call!
    clock.advance(Duration::from_secs(1560));
    identity.enqueue(
        MockResponse::ok_json(&json!({
            "token_type": "Bearer",
            "expires_in": 3600,
            "access_token": "access-v2-rotated-secret",
            "refresh_token": "refresh-v2-rotated-secret"
        }))
        .with_delay(Duration::from_millis(40)),
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = Arc::clone(&provider);
        handles.push(tokio::spawn(async move { p.access_token().await }));
    }
    for handle in handles {
        let tok = handle.await.unwrap().expect("concurrent refresh succeeded");
        assert_eq!(tok.expose_secret(), "access-v2-rotated-secret");
    }

    assert_eq!(
        identity.request_count(),
        1,
        "single-flight mutex must coalesce concurrent proactive refreshes into 1 token call"
    );
    let form = parse_form_body(&identity.recorded_requests()[0]);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        form.get("refresh_token").map(String::as_str),
        Some("refresh-v1-secret")
    );

    // Rotated refresh token MUST be persisted atomically in SecretStore!
    assert_eq!(
        store
            .get_secret(&secret_key)
            .await
            .unwrap()
            .expect("rotated refresh token")
            .expose_secret(),
        "refresh-v2-rotated-secret"
    );
}

struct FailingWriteSecretStore {
    inner: MemorySecretStore,
    fail_writes: AtomicBool,
}

#[async_trait]
impl SecretStore for FailingWriteSecretStore {
    async fn get_secret(&self, key: &str) -> Result<Option<SecretString>, StorageError> {
        self.inner.get_secret(key).await
    }

    async fn set_secret(&self, key: &str, value: SecretString) -> Result<(), StorageError> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(StorageError::Permanent(
                "simulated vault write failure".to_owned(),
            ));
        }
        self.inner.set_secret(key, value).await
    }

    async fn delete_secret(&self, key: &str) -> Result<(), StorageError> {
        self.inner.delete_secret(key).await
    }
}

#[tokio::test]
async fn failed_rotation_persistence_does_not_silently_drop_refresh_token() {
    let identity = MockGraphServer::start().await;
    let store = Arc::new(FailingWriteSecretStore {
        inner: MemorySecretStore::new(),
        fail_writes: AtomicBool::new(false),
    });
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let oauth = OAuthClient::with_sleeper_and_clock(
        OAuthConfig::personal().with_authority_base_url(mock_origin(&identity)),
        Arc::new(RecordingSleeper::new()),
        clock.clone(),
    )
    .expect("client");
    let provider = OAuthTokenProvider::new("home", oauth, store.clone()).expect("provider");

    provider
        .store_initial_tokens(OAuthTokenSet {
            access_token: SecretString::from("acc-1"),
            refresh_token: Some(SecretString::from("rt-1")),
            expires_at_ms: 1_700_000_000_000 + 60_000,
            scope: None,
            token_type: "Bearer".to_owned(),
        })
        .await
        .unwrap();

    // Force vault write failure during refresh-token rotation.
    store.fail_writes.store(true, Ordering::SeqCst);
    identity.enqueue(MockResponse::ok_json(&json!({
        "access_token": "acc-2",
        "refresh_token": "rt-2",
        "expires_in": 3600
    })));

    let err = provider
        .get_access_token()
        .await
        .expect_err("rotation persistence failure must fail closed");
    assert!(matches!(err, OneDriveAuthError::SecretStore(_)));

    // Store still contains rt-1 atomically untouched.
    let key = refresh_token_secret_key("home").unwrap();
    assert_eq!(
        store
            .get_secret(&key)
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "rt-1"
    );
}

#[tokio::test]
async fn graph_client_401_triggers_oauth_refresh_and_invalid_grant_gives_relogin_guidance() {
    let identity = MockGraphServer::start().await;
    let graph_srv = MockGraphServer::start().await;
    let store = Arc::new(MemorySecretStore::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let oauth = OAuthClient::with_sleeper_and_clock(
        OAuthConfig::personal().with_authority_base_url(mock_origin(&identity)),
        Arc::new(RecordingSleeper::new()),
        clock,
    )
    .expect("oauth client");
    let provider =
        Arc::new(OAuthTokenProvider::new("home", oauth, store.clone()).expect("provider"));
    provider
        .store_initial_tokens(OAuthTokenSet {
            access_token: SecretString::from("stale-access-token-secret"),
            refresh_token: Some(SecretString::from("valid-refresh-token-secret")),
            expires_at_ms: 1_700_000_000_000 + 3_600_000,
            scope: None,
            token_type: "Bearer".to_owned(),
        })
        .await
        .unwrap();

    // Graph rejects first call with 401; identity issues fresh token + rotated refresh token; Graph accepts retry.
    graph_srv.enqueue(MockResponse::graph_error(
        StatusCode::UNAUTHORIZED,
        "InvalidAuthenticationToken",
        "Access token has expired",
    ));
    identity.enqueue(MockResponse::ok_json(&json!({
        "access_token": "fresh-access-token-secret",
        "refresh_token": "rotated-refresh-token-secret",
        "expires_in": 3600
    })));
    graph_srv.enqueue(MockResponse::ok_json(&json!({ "id": "drive-root-1" })));

    let graph = GraphClient::new(
        GraphClientConfig::with_base_url(graph_srv.base_url()),
        provider.clone(),
    )
    .expect("graph client");

    let resp = graph
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect("401 refresh + single retry succeeds");
    assert_eq!(resp.status, StatusCode::OK);
    let graph_reqs = graph_srv.recorded_requests();
    assert_eq!(graph_reqs.len(), 2);
    assert_eq!(
        graph_reqs[0].header("authorization"),
        Some("Bearer stale-access-token-secret")
    );
    assert_eq!(
        graph_reqs[1].header("authorization"),
        Some("Bearer fresh-access-token-secret")
    );

    // Now simulate revoked refresh token (invalid_grant) on a subsequent 401 -> actionable re-login guidance.
    graph_srv.enqueue(MockResponse::graph_error(
        StatusCode::UNAUTHORIZED,
        "InvalidAuthenticationToken",
        "Token revoked",
    ));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": "invalid_grant",
            "error_description": "AADSTS70000: The refresh token was revoked.",
            "error_codes": [70000]
        }),
    ));

    let err = graph
        .send(GraphRequest::get("/me/drive/root"))
        .await
        .expect_err("revoked refresh token must fail");
    match err {
        StorageError::PermissionDenied(msg) => {
            assert!(msg.contains("invalid_grant"));
            assert!(msg.contains("sumsync auth login onedrive"));
            assert!(!msg.contains("rotated-refresh-token-secret"));
            assert!(!msg.contains("fresh-access-token-secret"));
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn debug_and_captured_tracing_logs_never_leak_any_token_or_code_material() {
    let access_1 = "SECRET_ACCESS_TOKEN_ALPHA_998877";
    let refresh_1 = "SECRET_REFRESH_TOKEN_BETA_665544";
    let access_2 = "SECRET_ACCESS_TOKEN_GAMMA_332211";
    let refresh_2 = "SECRET_REFRESH_TOKEN_DELTA_110099";
    let auth_code = "SECRET_AUTH_CODE_EPSILON_445566";
    let device_code = "SECRET_DEVICE_CODE_ZETA_778899";

    let subscriber = global_log_capture();
    let start_idx = subscriber.len();

    let identity = MockGraphServer::start().await;
    let store = Arc::new(MemorySecretStore::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let sleeper = Arc::new(RecordingSleeper::new());
    let cfg = OAuthConfig::personal().with_authority_base_url(mock_origin(&identity));
    let client =
        OAuthClient::with_sleeper_and_clock(cfg, sleeper, clock.clone()).expect("build client");

    // 1. PKCE flow + Debug redaction checks.
    identity.enqueue(MockResponse::ok_json(&json!({
        "access_token": access_1,
        "refresh_token": refresh_1,
        "expires_in": 600
    })));
    let session = client.start_pkce_session().await.expect("pkce session");
    let port = session.port();
    let state = session.expected_state().to_owned();
    let session_dbg = format!("{session:?}");
    assert!(!session_dbg.contains(&state));

    let bt = tokio::spawn(async move {
        let _ = send_raw_http_get(port, &format!("/callback?code={auth_code}&state={state}")).await;
    });
    let callback = session
        .wait_for_callback(Duration::from_secs(5), CancellationToken::new())
        .await
        .expect("callback");
    bt.await.unwrap();

    let verifier_secret = callback.code_verifier.expose_secret().to_owned();
    let callback_dbg = format!("{callback:?}");
    assert!(!callback_dbg.contains(auth_code));
    assert!(!callback_dbg.contains(&verifier_secret));

    let tokens = client
        .exchange_authorization_code(&callback)
        .await
        .expect("exchange");
    let tokens_dbg = format!("{tokens:?}");
    assert!(!tokens_dbg.contains(access_1));
    assert!(!tokens_dbg.contains(refresh_1));

    // 2. Token provider proactive refresh + rotation.
    let provider = OAuthTokenProvider::new("redact-test", client.clone(), store).expect("provider");
    provider.store_initial_tokens(tokens).await.unwrap();
    clock.advance(Duration::from_secs(400));
    identity.enqueue(MockResponse::ok_json(&json!({
        "access_token": access_2,
        "refresh_token": refresh_2,
        "expires_in": 3600
    })));
    let refreshed = provider.get_access_token().await.expect("refresh");
    assert_eq!(refreshed.expose_secret(), access_2);
    let provider_dbg = format!("{provider:?}");
    assert!(!provider_dbg.contains(access_1));
    assert!(!provider_dbg.contains(refresh_1));
    assert!(!provider_dbg.contains(access_2));
    assert!(!provider_dbg.contains(refresh_2));

    // 3. Device code flow.
    identity.enqueue(MockResponse::ok_json(&json!({
        "device_code": device_code,
        "user_code": "SAFE-CODE",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 300,
        "interval": 5
    })));
    identity.enqueue(MockResponse::json(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "authorization_pending" }),
    ));
    identity.enqueue(MockResponse::ok_json(&json!({
        "access_token": access_2,
        "refresh_token": refresh_2,
        "expires_in": 3600
    })));
    let challenge = client.request_device_code().await.expect("device code");
    let challenge_dbg = format!("{challenge:?}");
    assert!(!challenge_dbg.contains(device_code));
    let _ = client
        .poll_device_code(&challenge, CancellationToken::new())
        .await
        .expect("poll");

    // Verify captured tracing logs contain ZERO secret values.
    let captured = subscriber.snapshot_since(start_idx);
    assert!(
        !captured.is_empty(),
        "expected tracing events to be captured"
    );
    for secret in [
        access_1,
        refresh_1,
        access_2,
        refresh_2,
        auth_code,
        device_code,
        verifier_secret.as_str(),
    ] {
        assert!(
            !captured.contains(secret),
            "captured tracing logs leaked secret material: {secret}\nlogs:\n{captured}"
        );
    }
}

#[tokio::test]
async fn fresh_token_provider_loads_persisted_refresh_token_from_secret_store() {
    let identity = MockGraphServer::start().await;
    let store = Arc::new(MemorySecretStore::new());
    let key = refresh_token_secret_key("work").unwrap();
    store
        .set_secret(&key, SecretString::from("persisted-rt-from-previous-run"))
        .await
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let dynamic_identity = MockGraphServer::start_with_handler(move |req| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        let form = parse_form_body(req);
        assert_eq!(
            form.get("refresh_token").map(String::as_str),
            Some("persisted-rt-from-previous-run")
        );
        // Response intentionally omits refresh_token -> existing persisted token must be retained!
        MockResponse::ok_json(&json!({
            "access_token": "minted-access-token",
            "expires_in": 3600
        }))
    })
    .await;
    drop(identity);

    let oauth = OAuthClient::new(
        OAuthConfig::common()
            .with_authority_base_url(mock_origin(&dynamic_identity))
            .with_tenant("contoso.onmicrosoft.com"),
    )
    .expect("oauth");
    let provider = OAuthTokenProvider::new("work", oauth, store.clone()).expect("provider");
    assert!(provider.has_stored_refresh_token().await.unwrap());

    let tok = provider.access_token().await.expect("mint access token");
    assert_eq!(tok.expose_secret(), "minted-access-token");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Existing refresh token remains intact when server did not rotate it.
    assert_eq!(
        store
            .get_secret(&key)
            .await
            .unwrap()
            .unwrap()
            .expose_secret(),
        "persisted-rt-from-previous-run"
    );

    // Clearing tokens removes it from SecretStore.
    provider.clear_stored_tokens().await.unwrap();
    assert!(!provider.has_stored_refresh_token().await.unwrap());
    assert!(matches!(
        provider.get_access_token().await,
        Err(OneDriveAuthError::NotAuthenticated { .. })
    ));
}
