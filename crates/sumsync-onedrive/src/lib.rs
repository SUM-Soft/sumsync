#![deny(unsafe_code)]
//! Microsoft OneDrive Graph API backend (`sumsync-onedrive`) for **SumSync**.
//!
//! # Strict Dependency DAG
//! `sumsync-onedrive` depends ONLY on `sumsync-model` and `sumsync-storage` (and pure-Rust
//! HTTP/TLS dependencies) and **MUST NEVER** depend on `sumsync-state`.
//!
//! # Provider Checksum Warning (`QuickXorHash`, Invariant I9)
//! [`QuickXorHash`] implements Microsoft's 160-bit **non-cryptographic** provider checksum
//! (`HashStrength::ProviderChecksum`). It must never be presented or relied upon as a
//! cryptographic integrity proof.

pub mod auth;
pub mod delta;
pub mod endpoint;
pub mod error;
mod folder_cache;
pub mod http;
pub mod mock;
pub mod mutations;
pub mod quickxor;
pub mod retry;
pub mod stateful_mock;
pub mod upload;
pub mod validate;

pub use auth::{
    Clock, DEFAULT_AUTHORITY_BASE_URL, DEFAULT_DEVICE_POLL_INTERVAL, DEFAULT_ONEDRIVE_SCOPES,
    DEFAULT_PKCE_CALLBACK_TIMEOUT, DEFAULT_REFRESH_SKEW, DEFAULT_SUMSOFT_CLIENT_ID,
    DeviceCodeChallenge, ManualClock, OAuthClient, OAuthConfig, OAuthErrorResponse,
    OAuthTokenProvider, OAuthTokenSet, ONEDRIVE_REFRESH_TOKEN_KEY_PREFIX, OneDriveAuthError,
    PkceAuthSession, PkceCallbackResult, PkceChallenge, SCOPE_FILES_READWRITE,
    SCOPE_OFFLINE_ACCESS, SLOW_DOWN_INCREMENT, SystemClock, TENANT_COMMON, TENANT_CONSUMERS,
    TENANT_ORGANIZATIONS, classify_oauth_error, classify_oauth_error_response,
    compute_s256_challenge, is_headless_environment, is_headless_environment_with_env,
    refresh_token_secret_key, validate_account_name,
};
pub use delta::{format_unix_ms_to_rfc3339, parse_rfc3339_to_unix_ms};
pub use endpoint::{OneDriveEndpoint, OneDriveEndpointConfig, onedrive_personal_capabilities};
pub use error::{
    GraphErrorBody, GraphErrorEnvelope, GraphInnerError, map_graph_error, parse_graph_error_body,
    redact_secret_url_for_log, redact_url_for_log,
};
pub use http::{
    AccessTokenProvider, DEFAULT_BASE_BACKOFF, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GRAPH_BASE_URL,
    DEFAULT_MAX_BACKOFF, DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_MAX_JITTER, DEFAULT_MAX_RETRIES,
    DEFAULT_REQUEST_TIMEOUT, GraphClient, GraphClientConfig, GraphRequest, GraphResponse,
    GraphStreamResponse, StaticTokenProvider, default_user_agent,
};
pub use mutations::{UploadSession, ctags_confirm_unchanged};
pub use quickxor::{EMPTY_QUICK_XOR_HASH, QuickXorHash};
pub use retry::{
    Sleeper, TokioSleeper, compute_backoff_delay, compute_jitter, duration_to_retry_after_secs,
    parse_retry_after,
};
pub use upload::{
    AdaptiveChunkSizer, DEFAULT_UPLOAD_CHUNK_SIZE, DEFAULT_UPLOAD_CHUNK_UNITS,
    MAX_UPLOAD_CHUNK_UNITS, MIN_ADAPTIVE_CHUNK_SIZE, MIN_ADAPTIVE_CHUNK_UNITS,
    UPLOAD_CHUNK_ALIGNMENT, parse_next_expected_offset, validate_upload_chunk_size,
};
pub use validate::{
    ONEDRIVE_FORBIDDEN_CHARS, ONEDRIVE_MAX_COMPONENT_UTF16, ONEDRIVE_MAX_PATH_UTF16,
    OneDrivePathError, full_onedrive_utf16_len, utf16_len, validate_onedrive_component,
    validate_onedrive_path, validate_onedrive_path_with_caps,
};
