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

pub mod endpoint;
pub mod error;
pub mod http;
pub mod mock;
pub mod quickxor;
pub mod retry;
pub mod validate;

pub use endpoint::{OneDriveEndpoint, OneDriveEndpointConfig, onedrive_personal_capabilities};
pub use error::{
    GraphErrorBody, GraphErrorEnvelope, GraphInnerError, map_graph_error, parse_graph_error_body,
    redact_secret_url_for_log, redact_url_for_log,
};
pub use http::{
    AccessTokenProvider, DEFAULT_BASE_BACKOFF, DEFAULT_CONNECT_TIMEOUT, DEFAULT_GRAPH_BASE_URL,
    DEFAULT_MAX_BACKOFF, DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_MAX_JITTER, DEFAULT_MAX_RETRIES,
    DEFAULT_REQUEST_TIMEOUT, GraphClient, GraphClientConfig, GraphRequest, GraphResponse,
    StaticTokenProvider, default_user_agent,
};
pub use quickxor::{EMPTY_QUICK_XOR_HASH, QuickXorHash};
pub use retry::{
    Sleeper, TokioSleeper, compute_backoff_delay, compute_jitter, duration_to_retry_after_secs,
    parse_retry_after,
};
pub use validate::{
    ONEDRIVE_FORBIDDEN_CHARS, ONEDRIVE_MAX_COMPONENT_UTF16, ONEDRIVE_MAX_PATH_UTF16,
    OneDrivePathError, full_onedrive_utf16_len, utf16_len, validate_onedrive_component,
    validate_onedrive_path, validate_onedrive_path_with_caps,
};
