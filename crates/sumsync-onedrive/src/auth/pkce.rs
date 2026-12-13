//! OAuth 2.0 Authorization Code + PKCE (`S256`) loopback listener (`docs/specs/onedrive.md` §5.1).
//!
//! Binds an ephemeral loopback listener (`http://127.0.0.1:<ephemeral_port>/callback`), generates
//! a CSPRNG RFC 7636 `S256` challenge and CSRF `state`, validates `state` strictly on callback,
//! and enforces single-shot completion with timeout and cooperative cancellation.

use std::fmt;
use std::fmt::Write as _;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::auth::error::{OneDriveAuthError, classify_oauth_error};
use crate::error::redact_url_for_log;

/// Default maximum wait duration for the single-shot loopback OAuth callback (5 minutes).
pub const DEFAULT_PKCE_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const PER_CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);
const VERIFIER_ENTROPY_BYTES: usize = 64;
const STATE_ENTROPY_BYTES: usize = 32;

/// Computes the RFC 7636 `S256` PKCE code challenge:
/// `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))` without padding.
pub fn compute_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generated PKCE `S256` verifier/challenge pair and CSRF `state` token.
///
/// Its [`fmt::Debug`] implementation redacts both `code_verifier` and `state`.
pub struct PkceChallenge {
    code_verifier: SecretString,
    code_challenge: String,
    state: String,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("code_verifier", &"<redacted>")
            .field("code_challenge", &self.code_challenge)
            .field("state", &"<redacted>")
            .finish()
    }
}

impl PkceChallenge {
    /// Generates a fresh PKCE `S256` verifier/challenge pair and CSPRNG `state` via OS entropy.
    pub fn generate() -> Result<Self, OneDriveAuthError> {
        let mut verifier_entropy = Zeroizing::new([0u8; VERIFIER_ENTROPY_BYTES]);
        getrandom::fill(&mut *verifier_entropy)
            .map_err(|err| OneDriveAuthError::RngFailed(err.to_string()))?;
        let verifier_encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(*verifier_entropy));
        let code_challenge = compute_s256_challenge(&verifier_encoded);
        let code_verifier = SecretString::from(verifier_encoded.as_str());

        let mut state_entropy = Zeroizing::new([0u8; STATE_ENTROPY_BYTES]);
        getrandom::fill(&mut *state_entropy)
            .map_err(|err| OneDriveAuthError::RngFailed(err.to_string()))?;
        let state = URL_SAFE_NO_PAD.encode(*state_entropy);

        Ok(Self {
            code_verifier,
            code_challenge,
            state,
        })
    }

    /// Returns the public `S256` `code_challenge` sent in the `/authorize` query string.
    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    /// Returns the CSRF `state` parameter sent in the `/authorize` query string.
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Returns the secret PKCE `code_verifier` sent during code-for-token exchange.
    pub fn code_verifier(&self) -> &SecretString {
        &self.code_verifier
    }
}

/// Active loopback OAuth 2.0 Authorization Code + PKCE session bound to `127.0.0.1:<port>`.
///
/// Call [`Self::authorization_url`] to direct the user's browser to Microsoft sign-in, then
/// await [`Self::wait_for_callback`] to capture the single-shot authorization code.
///
/// Its [`fmt::Debug`] implementation redacts all query parameters, state, and PKCE verifier.
pub struct PkceAuthSession {
    listener: TcpListener,
    port: u16,
    redirect_uri: String,
    authorization_url: String,
    pkce: PkceChallenge,
}

impl fmt::Debug for PkceAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceAuthSession")
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "authorization_url",
                &redact_url_for_log(&self.authorization_url),
            )
            .field("pkce", &self.pkce)
            .finish_non_exhaustive()
    }
}

/// Captured authorization code and PKCE verifier ready for `/oauth2/v2.0/token` exchange.
///
/// Both `code` and `code_verifier` are wrapped in [`SecretString`] and redacted in [`fmt::Debug`].
pub struct PkceCallbackResult {
    /// OAuth 2.0 authorization code returned on the loopback callback.
    pub code: SecretString,
    /// Exact `redirect_uri` (`http://127.0.0.1:<port>/callback`) bound for this session.
    pub redirect_uri: String,
    /// Secret PKCE `code_verifier` corresponding to the session's `S256` challenge.
    pub code_verifier: SecretString,
}

impl fmt::Debug for PkceCallbackResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceCallbackResult")
            .field("code", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"<redacted>")
            .finish()
    }
}

impl PkceAuthSession {
    /// Binds an ephemeral loopback listener on `127.0.0.1:0` and constructs the Microsoft
    /// `/oauth2/v2.0/authorize` URL with `S256` PKCE challenge and CSPRNG `state`.
    pub async fn bind(
        authorize_endpoint: &str,
        client_id: &str,
        scopes: &[String],
    ) -> Result<Self, OneDriveAuthError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            OneDriveAuthError::CallbackProtocolError(format!(
                "failed to bind OAuth loopback listener on 127.0.0.1:0: {err}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|err| {
                OneDriveAuthError::CallbackProtocolError(format!(
                    "failed to query OAuth loopback listener address: {err}"
                ))
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let pkce = PkceChallenge::generate()?;
        let scope_str = scopes.join(" ");

        let query = encode_form_params(&[
            ("client_id", client_id),
            ("response_type", "code"),
            ("redirect_uri", &redirect_uri),
            ("response_mode", "query"),
            ("scope", &scope_str),
            ("state", pkce.state()),
            ("code_challenge", pkce.code_challenge()),
            ("code_challenge_method", "S256"),
        ]);
        let authorization_url = format!("{authorize_endpoint}?{query}");

        Ok(Self {
            listener,
            port,
            redirect_uri,
            authorization_url,
            pkce,
        })
    }

    /// Returns the ephemeral TCP port bound on `127.0.0.1`.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the loopback redirect URI (`http://127.0.0.1:<port>/callback`).
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Returns the full Microsoft `/oauth2/v2.0/authorize` URL to open in a browser.
    pub fn authorization_url(&self) -> &str {
        &self.authorization_url
    }

    /// Returns the public `S256` `code_challenge` included in the authorization URL.
    pub fn code_challenge(&self) -> &str {
        self.pkce.code_challenge()
    }

    /// Returns the CSRF `state` value expected on the callback request.
    pub fn expected_state(&self) -> &str {
        self.pkce.state()
    }

    /// Waits for a single valid OAuth callback on `GET /callback`, ignoring unrelated browser
    /// requests (such as `/favicon.ico`), enforcing `timeout` and cooperative `cancel`, and
    /// closing the loopback listener as soon as the callback completes or fails.
    pub async fn wait_for_callback(
        self,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<PkceCallbackResult, OneDriveAuthError> {
        let deadline = Instant::now() + timeout;
        let timeout_secs = timeout.as_secs();

        loop {
            if Instant::now() >= deadline {
                return Err(OneDriveAuthError::CallbackTimeout { timeout_secs });
            }

            let accept_res = tokio::select! {
                () = cancel.cancelled() => {
                    return Err(OneDriveAuthError::Cancelled);
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(OneDriveAuthError::CallbackTimeout { timeout_secs });
                }
                res = self.listener.accept() => res,
            };

            let (mut stream, _peer) = accept_res.map_err(|err| {
                OneDriveAuthError::CallbackProtocolError(format!(
                    "OAuth loopback listener accept failed: {err}"
                ))
            })?;

            let read_budget = deadline
                .saturating_duration_since(Instant::now())
                .min(PER_CONN_READ_TIMEOUT);
            let req_line = match read_request_line(&mut stream, read_budget).await {
                Ok(Some(line)) => line,
                Ok(None) => continue,
                Err(_) => {
                    let _ = write_html_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "Invalid OAuth callback request.",
                    )
                    .await;
                    continue;
                }
            };

            if let Some(outcome) =
                handle_callback_request(&mut stream, &req_line, self.pkce.state()).await
            {
                let code = outcome?;
                // Listener drops immediately upon returning, enforcing single-shot semantics.
                return Ok(PkceCallbackResult {
                    code,
                    redirect_uri: self.redirect_uri,
                    code_verifier: self.pkce.code_verifier,
                });
            }
        }
    }
}

/// Evaluates a single loopback HTTP request line.
///
/// Returns `None` for unrelated probes (e.g., `/favicon.ico` or non-`GET` methods) so the
/// listener keeps waiting, or `Some(Result)` once `/callback` has been handled.
async fn handle_callback_request(
    stream: &mut TcpStream,
    req_line: &str,
    expected_state: &str,
) -> Option<Result<SecretString, OneDriveAuthError>> {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw_target = parts.next().unwrap_or_default();
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    if path != "/callback" {
        let _ = write_html_response(stream, 404, "Not Found", "Not found.").await;
        return None;
    }

    if !method.eq_ignore_ascii_case("GET") {
        let _ = write_html_response(
            stream,
            405,
            "Method Not Allowed",
            "Only GET callbacks are accepted.",
        )
        .await;
        return None;
    }

    let params = query.map(parse_query_params).unwrap_or_default();
    let state_valid = find_param(&params, "state")
        .is_some_and(|got| constant_time_eq(got.as_bytes(), expected_state.as_bytes()));
    if !state_valid {
        let _ = write_html_response(
            stream,
            400,
            "Bad Request",
            "Authentication failed: invalid OAuth state parameter. You may close this window.",
        )
        .await;
        return Some(Err(OneDriveAuthError::CallbackStateMismatch));
    }

    if let Some(error_code) = find_param(&params, "error") {
        let error_description = find_param(&params, "error_description");
        let suberror =
            find_param(&params, "error_subcode").or_else(|| find_param(&params, "suberror"));
        let auth_err =
            classify_oauth_error(error_code, error_description, &[], suberror, None, None);
        let safe_body = format!(
            "SumSync sign-in did not complete ({}). You may close this window and check your terminal for details.",
            html_escape(error_code)
        );
        let _ = write_html_response(stream, 400, "Bad Request", &safe_body).await;
        return Some(Err(auth_err));
    }

    let Some(code_raw) = find_param(&params, "code").filter(|c| !c.is_empty()) else {
        let _ = write_html_response(
            stream,
            400,
            "Bad Request",
            "Authentication failed: authorization code was missing from callback. You may close this window.",
        )
        .await;
        return Some(Err(OneDriveAuthError::CallbackProtocolError(
            "OAuth callback omitted the 'code' query parameter".to_owned(),
        )));
    };

    let code = SecretString::from(code_raw);
    let _ = write_html_response(
        stream,
        200,
        "OK",
        "SumSync authentication succeeded. You may close this browser tab and return to your terminal.",
    )
    .await;
    Some(Ok(code))
}

/// Encodes `(key, value)` pairs as `application/x-www-form-urlencoded` (RFC 3986 / WHATWG).
pub(crate) fn encode_form_params(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        encode_form_component(k, &mut out);
        out.push('=');
        encode_form_component(v, &mut out);
    }
    out
}

fn encode_form_component(input: &str, out: &mut String) {
    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

fn parse_query_params(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((
            percent_decode_form_component(raw_k),
            percent_decode_form_component(raw_v),
        ));
    }
    out
}

fn find_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn percent_decode_form_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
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

const fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn read_request_line(
    stream: &mut TcpStream,
    timeout: Duration,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let read_fut = async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&buf[..pos]);
                let first_line = header.split("\r\n").next().unwrap_or_default().to_owned();
                return Ok(Some(first_line));
            }
            if buf.len() >= MAX_CALLBACK_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "callback HTTP request exceeded maximum header size",
                ));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                if buf.is_empty() {
                    return Ok(None);
                }
                if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                    let first_line = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    return Ok(Some(first_line));
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before end of OAuth callback request headers",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    };

    tokio::time::timeout(timeout, read_fut).await.map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out reading loopback OAuth callback request",
        )
    })?
}

async fn write_html_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>SumSync Authentication</title></head><body><h1>SumSync</h1><p>{message}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nPragma: no-cache\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Ensures `PkceChallenge` exposes no secrets via `Debug` and complies with RFC 7636 Appendix B.
#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn rfc7636_appendix_b_s256_vector() {
        // RFC 7636 Appendix B official test vector:
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_s256_challenge(verifier), expected_challenge);
    }

    #[test]
    fn generated_pkce_challenge_meets_rfc7636_and_redacts_debug() {
        let pkce = PkceChallenge::generate().expect("generate PKCE");
        let verifier = pkce.code_verifier().expose_secret();
        assert!((43..=128).contains(&verifier.len()));
        assert!(
            verifier
                .bytes()
                .all(|b| { b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') })
        );
        assert_eq!(pkce.code_challenge(), compute_s256_challenge(verifier));

        let dbg = format!("{pkce:?}");
        assert!(!dbg.contains(verifier));
        assert!(!dbg.contains(pkce.state()));
        assert!(dbg.contains("<redacted>"));
    }
}
