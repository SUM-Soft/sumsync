//! Microsoft OneDrive OAuth 2.0 authentication (Authorization Code + PKCE and Device Code Flow),
//! least-privilege scopes, refresh-token persistence via [`SecretStore`], proactive token refresh,
//! atomic refresh-token rotation, and actionable Entra ID diagnostics (`docs/specs/onedrive.md` §5.1).

pub mod device_code;
pub mod error;
pub mod pkce;

use std::ffi::OsString;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sumsync_storage::{SecretStore, StorageError};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{format_transport_error, redact_url_for_log};
use crate::http::{
    AccessTokenProvider, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, default_user_agent,
};
use crate::retry::{Sleeper, TokioSleeper};

pub use device_code::{DEFAULT_DEVICE_POLL_INTERVAL, DeviceCodeChallenge, SLOW_DOWN_INCREMENT};
pub use error::{
    OAuthErrorResponse, OneDriveAuthError, classify_oauth_error, classify_oauth_error_response,
};
pub use pkce::{
    DEFAULT_PKCE_CALLBACK_TIMEOUT, PkceAuthSession, PkceCallbackResult, PkceChallenge,
    compute_s256_challenge,
};

/// Default Microsoft identity platform authority base URL.
pub const DEFAULT_AUTHORITY_BASE_URL: &str = "https://login.microsoftonline.com";

/// Personal Microsoft Account (`consumers`) tenant segment (default for Personal OneDrive).
pub const TENANT_CONSUMERS: &str = "consumers";

/// Multi-tenant + Personal Microsoft Account (`common`) tenant segment.
pub const TENANT_COMMON: &str = "common";

/// Work / School Entra ID (`organizations`) tenant segment.
pub const TENANT_ORGANIZATIONS: &str = "organizations";

/// Default `SUMsoft` Solutions multi-tenant public client Application (client) ID.
///
/// Users and organizations may override this at any time via `--client-id` /
/// `SUMSYNC_ONEDRIVE_CLIENT_ID` (bring-your-own Entra ID app registration).
pub const DEFAULT_SUMSOFT_CLIENT_ID: &str = "7f8b6d5e-4c3a-4b21-9e10-5a2d8c7f1b4e";

/// OAuth 2.0 scope granting a long-lived refresh token.
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";

/// Least-privilege Microsoft Graph delegated scope for single-user OneDrive access.
///
/// SumSync MUST NOT request `.All` scopes (`Files.ReadWrite.All`, `Sites.ReadWrite.All`) for
/// Personal OneDrive (`docs/specs/onedrive.md` §5.1).
pub const SCOPE_FILES_READWRITE: &str = "Files.ReadWrite";

/// Default least-privilege scopes for Personal (and single-user Work/School) OneDrive.
pub const DEFAULT_ONEDRIVE_SCOPES: &[&str] = &[SCOPE_OFFLINE_ACCESS, SCOPE_FILES_READWRITE];

/// Default proactive refresh skew window before access-token expiration (5 minutes).
pub const DEFAULT_REFRESH_SKEW: Duration = Duration::from_secs(300);

/// Namespaced [`SecretStore`] key prefix for persisted OneDrive refresh tokens.
pub const ONEDRIVE_REFRESH_TOKEN_KEY_PREFIX: &str = "sumsync:onedrive:refresh_token:v1:";

const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Pluggable wall-clock abstraction for deterministic token-expiry and device-code tests.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Returns the current Unix epoch timestamp in milliseconds.
    fn now_ms(&self) -> i64;
}

/// Production [`Clock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        i64::try_from(millis).unwrap_or(i64::MAX)
    }
}

/// Deterministic test [`Clock`] backed by an atomic millisecond timestamp.
#[derive(Debug)]
pub struct ManualClock {
    now_ms: AtomicI64,
}

impl ManualClock {
    /// Creates a [`ManualClock`] initialized to `initial_ms` (Unix epoch milliseconds).
    pub const fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_ms),
        }
    }

    /// Advances the clock forward by `delta`.
    pub fn advance(&self, delta: Duration) {
        let delta_ms = i64::try_from(delta.as_millis()).unwrap_or(i64::MAX);
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Sets the clock directly to `unix_ms`.
    pub fn set(&self, unix_ms: i64) {
        self.now_ms.store(unix_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

/// Validates a logical SumSync account identifier (`--name`), ensuring it is non-empty, bounded,
/// and safe for use as a [`SecretStore`] key suffix and non-secret registry identifier.
pub fn validate_account_name(name: &str) -> Result<(), OneDriveAuthError> {
    if name.is_empty() || name.len() > 64 {
        return Err(OneDriveAuthError::InvalidConfig(
            "account name must be between 1 and 64 characters".to_owned(),
        ));
    }
    if name == "." || name == ".." {
        return Err(OneDriveAuthError::InvalidConfig(format!(
            "account name '{name}' is reserved"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(OneDriveAuthError::InvalidConfig(format!(
            "account name '{name}' may contain only ASCII letters, digits, '.', '-', and '_'"
        )));
    }
    Ok(())
}

/// Computes the canonical [`SecretStore`] key for a OneDrive account's refresh token.
pub fn refresh_token_secret_key(account_name: &str) -> Result<String, OneDriveAuthError> {
    validate_account_name(account_name)?;
    Ok(format!("{ONEDRIVE_REFRESH_TOKEN_KEY_PREFIX}{account_name}"))
}

/// Returns `true` if the current process appears to be running in a headless environment
/// (SSH session on any OS, or Linux/Unix without `DISPLAY` or `WAYLAND_DISPLAY`), where Device
/// Code Flow should be auto-selected instead of a local browser PKCE redirect.
pub fn is_headless_environment() -> bool {
    is_headless_environment_with_env(|key| std::env::var_os(key))
}

/// Deterministic environment-injectable helper for [`is_headless_environment`].
pub fn is_headless_environment_with_env<F>(mut env_lookup: F) -> bool
where
    F: FnMut(&str) -> Option<OsString>,
{
    let is_ssh = env_lookup("SSH_CONNECTION").is_some_and(|v| !v.is_empty())
        || env_lookup("SSH_CLIENT").is_some_and(|v| !v.is_empty())
        || env_lookup("SSH_TTY").is_some_and(|v| !v.is_empty());

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let has_x11 = env_lookup("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = env_lookup("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        is_ssh || (!has_x11 && !has_wayland)
    }

    #[cfg(any(windows, target_os = "macos"))]
    {
        is_ssh
    }
}

/// OAuth 2.0 configuration for Microsoft OneDrive (`docs/specs/onedrive.md` §5.1).
///
/// Defaults to Personal OneDrive (`consumers` authority, `SUMsoft` multi-tenant App ID, and
/// least-privilege `offline_access` + `Files.ReadWrite` scopes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthConfig {
    /// Microsoft Entra ID Application (client) ID (defaults to [`DEFAULT_SUMSOFT_CLIENT_ID`]).
    pub client_id: String,
    /// Authority tenant segment (`consumers`, `common`, `organizations`, or Entra tenant ID/domain).
    pub tenant: String,
    /// Identity authority base URL (defaults to `https://login.microsoftonline.com`).
    pub authority_base_url: String,
    /// Delegated OAuth 2.0 scopes (defaults to `["offline_access", "Files.ReadWrite"]`).
    pub scopes: Vec<String>,
    /// Microsoft ISV `User-Agent` header value (`ISV|SUMsoft|SumSync/<version>`).
    pub user_agent: String,
    /// HTTP connect timeout for identity requests.
    pub connect_timeout: Duration,
    /// Per-request HTTP timeout for identity requests.
    pub request_timeout: Duration,
    /// Wait timeout for the PKCE loopback callback listener.
    pub callback_timeout: Duration,
    /// Proactive refresh lead time before access-token expiration.
    pub refresh_skew: Duration,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self::personal()
    }
}

impl OAuthConfig {
    /// Creates the default Personal OneDrive configuration (`consumers` tenant, least-privilege
    /// `offline_access` + `Files.ReadWrite` scopes).
    pub fn personal() -> Self {
        Self {
            client_id: DEFAULT_SUMSOFT_CLIENT_ID.to_owned(),
            tenant: TENANT_CONSUMERS.to_owned(),
            authority_base_url: DEFAULT_AUTHORITY_BASE_URL.to_owned(),
            scopes: DEFAULT_ONEDRIVE_SCOPES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            user_agent: default_user_agent(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            callback_timeout: DEFAULT_PKCE_CALLBACK_TIMEOUT,
            refresh_skew: DEFAULT_REFRESH_SKEW,
        }
    }

    /// Creates a multi-tenant configuration targeting the `common` authority with least-privilege
    /// `offline_access` + `Files.ReadWrite` scopes.
    pub fn common() -> Self {
        Self {
            tenant: TENANT_COMMON.to_owned(),
            ..Self::personal()
        }
    }

    /// Overrides the client ID (BYO Entra ID app registration).
    #[must_use]
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = client_id.into();
        self
    }

    /// Overrides the tenant segment (`consumers`, `common`, `organizations`, or tenant ID).
    #[must_use]
    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = tenant.into();
        self
    }

    /// Overrides the authority base URL (e.g., loopback mock server in tests or sovereign cloud).
    #[must_use]
    pub fn with_authority_base_url(mut self, authority_base_url: impl Into<String>) -> Self {
        self.authority_base_url = authority_base_url.into();
        self
    }

    /// Overrides the OAuth scopes (validated by [`Self::validate`]).
    #[must_use]
    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = scopes;
        self
    }

    /// Overrides the PKCE callback wait timeout.
    #[must_use]
    pub fn with_callback_timeout(mut self, timeout: Duration) -> Self {
        self.callback_timeout = timeout;
        self
    }

    /// Overrides the proactive refresh skew window.
    #[must_use]
    pub fn with_refresh_skew(mut self, refresh_skew: Duration) -> Self {
        self.refresh_skew = refresh_skew;
        self
    }

    /// Validates client ID, tenant, authority URL transport security, and least-privilege scopes.
    pub fn validate(&self) -> Result<(), OneDriveAuthError> {
        if self.client_id.trim().is_empty()
            || self
                .client_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(OneDriveAuthError::InvalidConfig(
                "client_id must be non-empty and contain no whitespace or control characters"
                    .to_owned(),
            ));
        }

        if self.tenant.trim().is_empty()
            || self.tenant == "."
            || self.tenant == ".."
            || self.tenant.contains("..")
            || self
                .tenant
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#'))
        {
            return Err(OneDriveAuthError::InvalidConfig(format!(
                "invalid tenant segment '{}'",
                self.tenant
            )));
        }

        if self.user_agent.trim().is_empty() {
            return Err(OneDriveAuthError::InvalidConfig(
                "user_agent must not be empty".to_owned(),
            ));
        }

        let trimmed_base = self.authority_base_url.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed_base).map_err(|_| {
            OneDriveAuthError::InvalidConfig(format!(
                "authority_base_url is not a valid URL: {}",
                redact_url_for_log(&self.authority_base_url)
            ))
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(OneDriveAuthError::InvalidConfig(
                "authority_base_url must not contain embedded credentials".to_owned(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(OneDriveAuthError::InvalidConfig(
                "authority_base_url must not contain query parameters or fragments".to_owned(),
            ));
        }
        let host = parsed.host_str().ok_or_else(|| {
            OneDriveAuthError::InvalidConfig("authority_base_url is missing a host".to_owned())
        })?;
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback_host(host) => {}
            "http" => {
                return Err(OneDriveAuthError::InvalidConfig(
                    "authority_base_url must use https:// for non-loopback hosts".to_owned(),
                ));
            }
            scheme => {
                return Err(OneDriveAuthError::InvalidConfig(format!(
                    "unsupported authority_base_url scheme '{scheme}' (expected https)"
                )));
            }
        }

        if self.scopes.is_empty() {
            return Err(OneDriveAuthError::InvalidConfig(
                "scopes must not be empty".to_owned(),
            ));
        }
        for scope in &self.scopes {
            if scope.trim().is_empty() || scope.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(OneDriveAuthError::InvalidConfig(format!(
                    "invalid OAuth scope '{scope}'"
                )));
            }
            // Enforce least-privilege scope rule for Personal OneDrive (`consumers`):
            // NEVER allow `.All` scopes (`Files.ReadWrite.All`, `Files.Read.All`, etc.).
            if self.tenant.eq_ignore_ascii_case(TENANT_CONSUMERS)
                && scope.to_ascii_lowercase().ends_with(".all")
            {
                return Err(OneDriveAuthError::InvalidConfig(format!(
                    "over-privileged scope '{scope}' is forbidden for Personal OneDrive ('consumers'); use least-privilege 'Files.ReadWrite' + 'offline_access'"
                )));
            }
        }

        Ok(())
    }

    /// Returns the normalized authority base URL without trailing slashes.
    pub fn normalized_authority_base(&self) -> &str {
        self.authority_base_url.trim().trim_end_matches('/')
    }

    /// Returns `{authority_base}/{tenant}/oauth2/v2.0/authorize`.
    pub fn authorize_endpoint(&self) -> String {
        format!(
            "{}/{}/oauth2/v2.0/authorize",
            self.normalized_authority_base(),
            self.tenant
        )
    }

    /// Returns `{authority_base}/{tenant}/oauth2/v2.0/token`.
    pub fn token_endpoint(&self) -> String {
        format!(
            "{}/{}/oauth2/v2.0/token",
            self.normalized_authority_base(),
            self.tenant
        )
    }

    /// Returns `{authority_base}/{tenant}/oauth2/v2.0/devicecode`.
    pub fn device_code_endpoint(&self) -> String {
        format!(
            "{}/{}/oauth2/v2.0/devicecode",
            self.normalized_authority_base(),
            self.tenant
        )
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

/// OAuth 2.0 token bundle returned by `/oauth2/v2.0/token`.
///
/// Both `access_token` and `refresh_token` are wrapped in [`SecretString`] and redacted in
/// [`fmt::Debug`].
#[derive(Clone)]
pub struct OAuthTokenSet {
    /// Bearer access token for Microsoft Graph API calls.
    pub access_token: SecretString,
    /// Optional long-lived refresh token (present when `offline_access` is granted or rotated).
    pub refresh_token: Option<SecretString>,
    /// Unix epoch timestamp (milliseconds) at which `access_token` expires.
    pub expires_at_ms: i64,
    /// Granted scope list reported by the token endpoint, if present.
    pub scope: Option<String>,
    /// Token type (typically `"Bearer"`).
    pub token_type: String,
}

impl fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field("scope", &self.scope)
            .field("token_type", &self.token_type)
            .finish()
    }
}

impl OAuthTokenSet {
    /// Returns `true` if `now_ms + refresh_skew >= expires_at_ms` (meaning a proactive refresh
    /// should occur before the access token expires).
    pub fn needs_refresh_at(&self, now_ms: i64, refresh_skew: Duration) -> bool {
        let skew_ms = i64::try_from(refresh_skew.as_millis()).unwrap_or(i64::MAX);
        now_ms.saturating_add(skew_ms) >= self.expires_at_ms
    }
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default = "default_token_type")]
    token_type: String,
}

const fn default_expires_in() -> u64 {
    3600
}

fn default_token_type() -> String {
    "Bearer".to_owned()
}

impl Drop for RawTokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(rt) = &mut self.refresh_token {
            rt.zeroize();
        }
    }
}

/// Pure-Rust TLS Microsoft Identity Platform OAuth 2.0 client supporting:
/// - Authorization Code + PKCE (`S256`) with single-shot `127.0.0.1` loopback listener
/// - Device Code Flow (`POST /oauth2/v2.0/devicecode` + RFC 8628 polling)
/// - Refresh-token exchange (`grant_type=refresh_token`)
///
/// Disables automatic HTTP redirects (`redirect::Policy::none()`) so form-encoded secrets
/// (`code`, `code_verifier`, `device_code`, `refresh_token`) can never be forwarded off-origin.
#[derive(Clone)]
pub struct OAuthClient {
    config: OAuthConfig,
    http: reqwest::Client,
    sleeper: Arc<dyn Sleeper>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OAuthClient {
    /// Builds a new [`OAuthClient`] using production [`TokioSleeper`] and [`SystemClock`].
    pub fn new(config: OAuthConfig) -> Result<Self, OneDriveAuthError> {
        Self::with_sleeper_and_clock(config, Arc::new(TokioSleeper), Arc::new(SystemClock))
    }

    /// Builds a new [`OAuthClient`] with injected [`Sleeper`] and [`Clock`] for deterministic tests.
    pub fn with_sleeper_and_clock(
        config: OAuthConfig,
        sleeper: Arc<dyn Sleeper>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, OneDriveAuthError> {
        config.validate()?;

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .user_agent(&config.user_agent)
            .referer(false)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| {
                OneDriveAuthError::InvalidConfig(format!(
                    "failed to build rustls OAuth HTTP client: {}",
                    format_transport_error(err, None, false, |_| true)
                ))
            })?;

        Ok(Self {
            config,
            http,
            sleeper,
            clock,
        })
    }

    /// Returns the validated [`OAuthConfig`].
    pub fn config(&self) -> &OAuthConfig {
        &self.config
    }

    /// Returns the configured [`Clock`].
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Starts an Authorization Code + PKCE (`S256`) loopback listener session on `127.0.0.1:0`.
    pub async fn start_pkce_session(&self) -> Result<PkceAuthSession, OneDriveAuthError> {
        PkceAuthSession::bind(
            &self.config.authorize_endpoint(),
            &self.config.client_id,
            &self.config.scopes,
        )
        .await
    }

    /// Exchanges a captured PKCE authorization code and `code_verifier` at `/oauth2/v2.0/token`.
    pub async fn exchange_authorization_code(
        &self,
        callback: &PkceCallbackResult,
    ) -> Result<OAuthTokenSet, OneDriveAuthError> {
        let scope_str = self.config.scopes.join(" ");
        let form = pkce::encode_form_params(&[
            ("grant_type", "authorization_code"),
            ("client_id", &self.config.client_id),
            ("code", callback.code.expose_secret()),
            ("redirect_uri", &callback.redirect_uri),
            ("code_verifier", callback.code_verifier.expose_secret()),
            ("scope", &scope_str),
        ]);
        self.post_token_form(form).await
    }

    /// Runs the complete Authorization Code + PKCE flow: binds loopback listener, calls
    /// `on_authorize_url` (e.g., open browser / print URL), awaits the single-shot callback,
    /// and exchanges the authorization code for tokens.
    pub async fn login_pkce<F>(
        &self,
        cancel: CancellationToken,
        on_authorize_url: F,
    ) -> Result<OAuthTokenSet, OneDriveAuthError>
    where
        F: FnOnce(&str),
    {
        let session = self.start_pkce_session().await?;
        on_authorize_url(session.authorization_url());
        let callback = session
            .wait_for_callback(self.config.callback_timeout, cancel)
            .await?;
        self.exchange_authorization_code(&callback).await
    }

    /// Initiates Device Code Flow via `POST /{tenant}/oauth2/v2.0/devicecode`.
    pub async fn request_device_code(&self) -> Result<DeviceCodeChallenge, OneDriveAuthError> {
        let url_str = self.config.device_code_endpoint();
        let scope_str = self.config.scopes.join(" ");
        let form = pkce::encode_form_params(&[
            ("client_id", &self.config.client_id),
            ("scope", &scope_str),
        ]);

        let (status, body) = self.post_form_raw(&url_str, form).await?;
        if !status.is_success() {
            return Err(parse_oauth_error_body(status, &body));
        }

        let raw: device_code::RawDeviceCodeResponse =
            serde_json::from_slice(&body).map_err(|_| OneDriveAuthError::OAuthError {
                error: "invalid_response".to_owned(),
                error_codes: Vec::new(),
                trace_id: None,
                correlation_id: None,
                detail: format!(
                    "failed to deserialize OAuth devicecode response (HTTP {})",
                    status.as_u16()
                ),
            })?;
        raw.into_challenge()
            .map_err(|reason| OneDriveAuthError::OAuthError {
                error: "invalid_response".to_owned(),
                error_codes: Vec::new(),
                trace_id: None,
                correlation_id: None,
                detail: reason.to_owned(),
            })
    }

    /// Polls `POST /{tenant}/oauth2/v2.0/token` for a [`DeviceCodeChallenge`], strictly honoring
    /// `interval`, `authorization_pending`, `slow_down` (`+5s`), `expired_token`, expiry deadline,
    /// and cooperative cancellation.
    pub async fn poll_device_code(
        &self,
        challenge: &DeviceCodeChallenge,
        cancel: CancellationToken,
    ) -> Result<OAuthTokenSet, OneDriveAuthError> {
        let token_url = self.config.token_endpoint();
        let started_ms = self.clock.now_ms();
        let expires_ms = i64::try_from(challenge.expires_in.as_millis()).unwrap_or(i64::MAX);
        let deadline_ms = started_ms.saturating_add(expires_ms);

        let mut interval = challenge.interval;
        let mut slept_total = Duration::ZERO;

        loop {
            if cancel.is_cancelled() {
                return Err(OneDriveAuthError::Cancelled);
            }
            if slept_total >= challenge.expires_in || self.clock.now_ms() >= deadline_ms {
                return Err(OneDriveAuthError::DeviceCodeExpired);
            }

            // Sleep `interval` before each poll, cancelling promptly on SIGINT/SIGTERM.
            tokio::select! {
                () = cancel.cancelled() => {
                    return Err(OneDriveAuthError::Cancelled);
                }
                () = self.sleeper.sleep(interval) => {}
            }
            slept_total = slept_total.saturating_add(interval);

            if cancel.is_cancelled() {
                return Err(OneDriveAuthError::Cancelled);
            }

            let form = pkce::encode_form_params(&[
                ("grant_type", DEVICE_CODE_GRANT_TYPE),
                ("client_id", &self.config.client_id),
                ("device_code", challenge.device_code().expose_secret()),
            ]);
            let (status, body) = self.post_form_raw(&token_url, form).await?;

            if status.is_success() {
                return self.parse_token_response(status, &body);
            }

            if let Ok(err_payload) = serde_json::from_slice::<OAuthErrorResponse>(&body) {
                if err_payload
                    .error
                    .eq_ignore_ascii_case("authorization_pending")
                {
                    tracing::debug!(
                        interval_secs = interval.as_secs(),
                        "device code authorization pending; continuing poll"
                    );
                    continue;
                }
                if err_payload.error.eq_ignore_ascii_case("slow_down") {
                    interval = interval.saturating_add(SLOW_DOWN_INCREMENT);
                    tracing::debug!(
                        new_interval_secs = interval.as_secs(),
                        "device code endpoint requested slow_down; increasing poll interval"
                    );
                    continue;
                }
                return Err(classify_oauth_error_response(&err_payload));
            }

            return Err(parse_oauth_error_body(status, &body));
        }
    }

    /// Runs the complete Device Code Flow: requests a device code, invokes `on_prompt` to display
    /// `user_code` and `verification_uri` to the user, and polls until completion or expiration.
    pub async fn login_device_code<F>(
        &self,
        cancel: CancellationToken,
        on_prompt: F,
    ) -> Result<OAuthTokenSet, OneDriveAuthError>
    where
        F: FnOnce(&DeviceCodeChallenge),
    {
        let challenge = self.request_device_code().await?;
        on_prompt(&challenge);
        self.poll_device_code(&challenge, cancel).await
    }

    /// Exchanges a persisted `refresh_token` for a fresh access token (and optional rotated
    /// refresh token) at `POST /{tenant}/oauth2/v2.0/token`.
    pub async fn refresh_access_token(
        &self,
        refresh_token: &SecretString,
    ) -> Result<OAuthTokenSet, OneDriveAuthError> {
        let scope_str = self.config.scopes.join(" ");
        let form = pkce::encode_form_params(&[
            ("grant_type", "refresh_token"),
            ("client_id", &self.config.client_id),
            ("refresh_token", refresh_token.expose_secret()),
            ("scope", &scope_str),
        ]);
        self.post_token_form(form).await
    }

    async fn post_token_form(&self, form: String) -> Result<OAuthTokenSet, OneDriveAuthError> {
        let url_str = self.config.token_endpoint();
        let (status, body) = self.post_form_raw(&url_str, form).await?;
        if !status.is_success() {
            return Err(parse_oauth_error_body(status, &body));
        }
        self.parse_token_response(status, &body)
    }

    async fn post_form_raw(
        &self,
        url_str: &str,
        form: String,
    ) -> Result<(StatusCode, Zeroizing<Vec<u8>>), OneDriveAuthError> {
        let form_secret = Zeroizing::new(form);
        let parsed_url = Url::parse(url_str).map_err(|_| {
            OneDriveAuthError::InvalidConfig(format!(
                "invalid OAuth endpoint URL: {}",
                redact_url_for_log(url_str)
            ))
        })?;

        tracing::debug!(
            url = %redact_url_for_log(url_str),
            "sending OAuth form POST request"
        );

        let resp = self
            .http
            .post(parsed_url.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form_secret.as_bytes().to_vec())
            .send()
            .await
            .map_err(|err| {
                OneDriveAuthError::Transport(format_transport_error(
                    err,
                    Some(&parsed_url),
                    false,
                    |_| false,
                ))
            })?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| {
            OneDriveAuthError::Transport(format_transport_error(
                err,
                Some(&parsed_url),
                false,
                |_| false,
            ))
        })?;

        Ok((status, Zeroizing::new(bytes.to_vec())))
    }

    fn parse_token_response(
        &self,
        status: StatusCode,
        body: &[u8],
    ) -> Result<OAuthTokenSet, OneDriveAuthError> {
        let raw: RawTokenResponse = serde_json::from_slice(body).map_err(|_| {
            // Never echo raw token response body into errors (it may contain partial token data).
            OneDriveAuthError::OAuthError {
                error: "invalid_response".to_owned(),
                error_codes: Vec::new(),
                trace_id: None,
                correlation_id: None,
                detail: format!(
                    "failed to deserialize OAuth token response (HTTP {})",
                    status.as_u16()
                ),
            }
        })?;

        if raw.access_token.trim().is_empty() {
            return Err(OneDriveAuthError::OAuthError {
                error: "invalid_response".to_owned(),
                error_codes: Vec::new(),
                trace_id: None,
                correlation_id: None,
                detail: "OAuth token response omitted access_token".to_owned(),
            });
        }

        let now_ms = self.clock.now_ms();
        let lifetime_ms = i64::try_from(u128::from(raw.expires_in) * 1000).unwrap_or(i64::MAX);
        let expires_at_ms = now_ms.saturating_add(lifetime_ms);

        let access_token = SecretString::from(raw.access_token.as_str());
        let refresh_token = raw
            .refresh_token
            .as_deref()
            .filter(|rt| !rt.trim().is_empty())
            .map(SecretString::from);

        Ok(OAuthTokenSet {
            access_token,
            refresh_token,
            expires_at_ms,
            scope: raw.scope.clone(),
            token_type: raw.token_type.clone(),
        })
    }
}

fn parse_oauth_error_body(status: StatusCode, body: &[u8]) -> OneDriveAuthError {
    if let Ok(payload) = serde_json::from_slice::<OAuthErrorResponse>(body) {
        return classify_oauth_error_response(&payload);
    }
    OneDriveAuthError::OAuthError {
        error: format!("http_{}", status.as_u16()),
        error_codes: Vec::new(),
        trace_id: None,
        correlation_id: None,
        detail: format!(
            "HTTP {} {} from OAuth identity endpoint",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Unknown")
        ),
    }
}

#[derive(Default)]
struct TokenCacheState {
    access_token: Option<SecretString>,
    expires_at_ms: i64,
    refresh_token: Option<SecretString>,
}

/// [`AccessTokenProvider`] managing OneDrive OAuth 2.0 token lifecycle:
/// - Persists refresh tokens exclusively in the shared [`SecretStore`] (OS keyring or headless vault)
/// - Keeps access & refresh tokens wrapped in [`SecretString`] (zero plaintext configs/logs)
/// - Proactively refreshes access tokens before expiry (`refresh_skew`, default 5 minutes)
/// - Serializes concurrent refreshes (single-flight) and persists rotated refresh tokens
///   atomically into [`SecretStore`] before exposing the new access token
/// - Supports [`AccessTokenProvider::on_unauthorized`] single-retry forced refresh on `HTTP 401`
pub struct OAuthTokenProvider {
    account_name: String,
    secret_key: String,
    oauth: OAuthClient,
    secret_store: Arc<dyn SecretStore>,
    state: Mutex<TokenCacheState>,
}

impl fmt::Debug for OAuthTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenProvider")
            .field("account_name", &self.account_name)
            .field("secret_key", &self.secret_key)
            .field("tenant", &self.oauth.config().tenant)
            .field("refresh_skew", &self.oauth.config().refresh_skew)
            .finish_non_exhaustive()
    }
}

impl OAuthTokenProvider {
    /// Creates an [`OAuthTokenProvider`] bound to `account_name` and `secret_store`.
    pub fn new(
        account_name: impl Into<String>,
        oauth: OAuthClient,
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<Self, OneDriveAuthError> {
        let account_name = account_name.into();
        let secret_key = refresh_token_secret_key(&account_name)?;
        Ok(Self {
            account_name,
            secret_key,
            oauth,
            secret_store,
            state: Mutex::new(TokenCacheState::default()),
        })
    }

    /// Returns the account name managed by this provider.
    pub fn account_name(&self) -> &str {
        &self.account_name
    }

    /// Returns the namespaced [`SecretStore`] key used for this account's refresh token.
    pub fn secret_key(&self) -> &str {
        &self.secret_key
    }

    /// Returns a reference to the underlying [`OAuthClient`].
    pub fn oauth_client(&self) -> &OAuthClient {
        &self.oauth
    }

    /// Persists the initial refresh token from a completed login atomically into [`SecretStore`]
    /// and caches the fresh access token in memory.
    pub async fn store_initial_tokens(
        &self,
        tokens: OAuthTokenSet,
    ) -> Result<(), OneDriveAuthError> {
        let refresh_token = tokens
            .refresh_token
            .ok_or(OneDriveAuthError::MissingRefreshToken)?;

        let mut guard = self.state.lock().await;
        // Persist to SecretStore BEFORE mutating in-memory state.
        self.secret_store
            .set_secret(&self.secret_key, refresh_token.clone())
            .await
            .map_err(OneDriveAuthError::SecretStore)?;

        guard.access_token = Some(tokens.access_token);
        guard.expires_at_ms = tokens.expires_at_ms;
        guard.refresh_token = Some(refresh_token);
        Ok(())
    }

    /// Removes any persisted refresh token from [`SecretStore`] and clears the in-memory cache.
    pub async fn clear_stored_tokens(&self) -> Result<(), OneDriveAuthError> {
        let mut guard = self.state.lock().await;
        self.secret_store
            .delete_secret(&self.secret_key)
            .await
            .map_err(OneDriveAuthError::SecretStore)?;
        guard.access_token = None;
        guard.expires_at_ms = 0;
        guard.refresh_token = None;
        Ok(())
    }

    /// Returns `true` if a persisted refresh token currently exists in [`SecretStore`].
    pub async fn has_stored_refresh_token(&self) -> Result<bool, OneDriveAuthError> {
        let stored = self
            .secret_store
            .get_secret(&self.secret_key)
            .await
            .map_err(OneDriveAuthError::SecretStore)?;
        Ok(stored.is_some())
    }

    /// Returns a valid bearer access token, proactively refreshing before expiry and atomically
    /// persisting any rotated refresh token to [`SecretStore`].
    pub async fn get_access_token(&self) -> Result<SecretString, OneDriveAuthError> {
        let mut guard = self.state.lock().await;
        self.ensure_fresh_locked(&mut guard, false).await
    }

    /// Forces an immediate refresh using the persisted refresh token (used on `HTTP 401`).
    pub async fn force_refresh(&self) -> Result<SecretString, OneDriveAuthError> {
        let mut guard = self.state.lock().await;
        self.ensure_fresh_locked(&mut guard, true).await
    }

    async fn ensure_fresh_locked(
        &self,
        guard: &mut TokenCacheState,
        force: bool,
    ) -> Result<SecretString, OneDriveAuthError> {
        let now_ms = self.oauth.clock().now_ms();
        let skew_ms =
            i64::try_from(self.oauth.config().refresh_skew.as_millis()).unwrap_or(i64::MAX);

        if !force {
            if let Some(cached) = &guard.access_token {
                if now_ms.saturating_add(skew_ms) < guard.expires_at_ms {
                    return Ok(cached.clone());
                }
            }
        }

        let current_refresh = if let Some(rt) = &guard.refresh_token {
            rt.clone()
        } else {
            let loaded = self
                .secret_store
                .get_secret(&self.secret_key)
                .await
                .map_err(OneDriveAuthError::SecretStore)?;
            let Some(rt) = loaded else {
                return Err(OneDriveAuthError::NotAuthenticated {
                    account: self.account_name.clone(),
                });
            };
            guard.refresh_token = Some(rt.clone());
            rt
        };

        tracing::debug!(
            account = %self.account_name,
            forced = force,
            "refreshing OneDrive OAuth access token"
        );

        let refreshed = self.oauth.refresh_access_token(&current_refresh).await?;

        // Refresh-token rotation: persist the rotated refresh token atomically BEFORE updating
        // in-memory state or returning the new access token so a crash or store failure never
        // drops the new refresh token silently.
        let effective_refresh = if let Some(rotated) = refreshed.refresh_token {
            if rotated.expose_secret() != current_refresh.expose_secret() {
                self.secret_store
                    .set_secret(&self.secret_key, rotated.clone())
                    .await
                    .map_err(OneDriveAuthError::SecretStore)?;
                tracing::debug!(
                    account = %self.account_name,
                    "persisted rotated OneDrive refresh token to secret store"
                );
            }
            rotated
        } else {
            current_refresh
        };

        guard.access_token = Some(refreshed.access_token.clone());
        guard.expires_at_ms = refreshed.expires_at_ms;
        guard.refresh_token = Some(effective_refresh);

        Ok(refreshed.access_token)
    }
}

#[async_trait]
impl AccessTokenProvider for OAuthTokenProvider {
    async fn access_token(&self) -> Result<SecretString, StorageError> {
        self.get_access_token().await.map_err(StorageError::from)
    }

    async fn on_unauthorized(&self) -> Result<bool, StorageError> {
        let mut guard = self.state.lock().await;
        let has_rt = if guard.refresh_token.is_some() {
            true
        } else {
            let loaded = self.secret_store.get_secret(&self.secret_key).await?;
            if let Some(rt) = loaded {
                guard.refresh_token = Some(rt);
                true
            } else {
                false
            }
        };

        if !has_rt {
            return Ok(false);
        }

        // Force a refresh immediately so actionable diagnostics (e.g. invalid_grant) surface cleanly.
        self.ensure_fresh_locked(&mut guard, true)
            .await
            .map_err(StorageError::from)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_least_privilege_personal_scopes_and_rejects_dot_all() {
        let cfg = OAuthConfig::personal();
        assert_eq!(cfg.tenant, TENANT_CONSUMERS);
        assert_eq!(
            cfg.scopes,
            vec![
                SCOPE_OFFLINE_ACCESS.to_owned(),
                SCOPE_FILES_READWRITE.to_owned()
            ]
        );
        assert!(cfg.validate().is_ok());

        // `.All` scopes MUST be rejected for Personal OneDrive (`consumers`).
        let overprivileged = OAuthConfig::personal().with_scopes(vec![
            SCOPE_OFFLINE_ACCESS.to_owned(),
            "Files.ReadWrite.All".to_owned(),
        ]);
        assert!(matches!(
            overprivileged.validate(),
            Err(OneDriveAuthError::InvalidConfig(_))
        ));

        // Non-loopback plaintext HTTP authority MUST be rejected.
        let insecure =
            OAuthConfig::personal().with_authority_base_url("http://login.microsoftonline.com");
        assert!(matches!(
            insecure.validate(),
            Err(OneDriveAuthError::InvalidConfig(_))
        ));

        // Loopback HTTP authority is permitted for local mocked tests.
        let mock = OAuthConfig::personal().with_authority_base_url("http://127.0.0.1:18080");
        assert!(mock.validate().is_ok());

        // Path-injection tenant MUST be rejected.
        let bad_tenant = OAuthConfig::personal().with_tenant("../evil");
        assert!(matches!(
            bad_tenant.validate(),
            Err(OneDriveAuthError::InvalidConfig(_))
        ));
    }

    #[test]
    fn headless_environment_detection_respects_ssh_and_display_vars() {
        // SSH session is always headless on every OS.
        assert!(is_headless_environment_with_env(|k| {
            (k == "SSH_CONNECTION").then(|| OsString::from("10.0.0.1 12345 10.0.0.2 22"))
        }));
        assert!(is_headless_environment_with_env(|k| {
            (k == "SSH_TTY").then(|| OsString::from("/dev/pts/0"))
        }));

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            assert!(is_headless_environment_with_env(|_| None));
            assert!(!is_headless_environment_with_env(|k| {
                (k == "DISPLAY").then(|| OsString::from(":0"))
            }));
            assert!(!is_headless_environment_with_env(|k| {
                (k == "WAYLAND_DISPLAY").then(|| OsString::from("wayland-0"))
            }));
        }

        #[cfg(any(windows, target_os = "macos"))]
        {
            assert!(!is_headless_environment_with_env(|_| None));
        }
    }

    #[test]
    fn account_name_validation_rejects_traversal_and_delimiters() {
        assert!(validate_account_name("default").is_ok());
        assert!(validate_account_name("home-personal_1.0").is_ok());
        assert!(validate_account_name("").is_err());
        assert!(validate_account_name(".").is_err());
        assert!(validate_account_name("..").is_err());
        assert!(validate_account_name("home/work").is_err());
        assert!(validate_account_name("home:work").is_err());
        assert!(validate_account_name("home work").is_err());
    }
}
