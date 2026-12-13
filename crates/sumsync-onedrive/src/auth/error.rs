//! Typed OAuth 2.0 authentication errors and actionable Microsoft Entra ID / MSA diagnostics
//! (`docs/specs/onedrive.md` §5.1).

use serde::Deserialize;
use sumsync_storage::StorageError;
use thiserror::Error;

/// Structured OAuth 2.0 JSON error payload returned by Microsoft identity platform endpoints
/// (`/oauth2/v2.0/token` and `/oauth2/v2.0/devicecode`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthErrorResponse {
    /// Standard OAuth 2.0 error identifier (e.g., `invalid_grant`, `authorization_pending`,
    /// `slow_down`, `expired_token`, `consent_required`, `access_denied`).
    #[serde(default)]
    pub error: String,
    /// Optional human-readable error description (often prefixed with `AADSTS<code:5+>:`).
    #[serde(default)]
    pub error_description: Option<String>,
    /// Optional Microsoft Entra ID numeric error codes (e.g., `[65001]`, `[50105]`).
    #[serde(default)]
    pub error_codes: Vec<u32>,
    /// Optional Microsoft identity suberror (e.g., `consent_required`, `basic_action`).
    #[serde(default)]
    pub suberror: Option<String>,
    /// Optional Microsoft trace identifier for IT support correlation.
    #[serde(default)]
    pub trace_id: Option<String>,
    /// Optional Microsoft correlation identifier for IT support correlation.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

/// Typed errors returned by `sumsync-onedrive` OAuth 2.0 flows and token lifecycle management.
///
/// Error messages and `Debug` representations never include access tokens, refresh tokens,
/// authorization codes, PKCE verifiers, or device codes.
#[derive(Debug, Error)]
pub enum OneDriveAuthError {
    /// Invalid OAuth client, tenant, authority URL, scope, or account-name configuration.
    #[error("invalid OneDrive OAuth configuration: {0}")]
    InvalidConfig(String),

    /// Missing user or tenant administrator consent (`AADSTS65001` / `consent_required`).
    #[error(
        "Microsoft identity consent required (AADSTS65001 / consent_required): {detail}. Request tenant administrator approval for this application, or authenticate using a bring-your-own Entra ID app with --client-id and --tenant."
    )]
    ConsentRequired {
        /// Microsoft Entra ID numeric error codes, if reported.
        error_codes: Vec<u32>,
        /// Optional Microsoft trace ID.
        trace_id: Option<String>,
        /// Optional Microsoft correlation ID.
        correlation_id: Option<String>,
        /// Bounded, secret-free diagnostic detail.
        detail: String,
    },

    /// User is not assigned to the enterprise application (`AADSTS50105`).
    #[error(
        "user is not assigned to the enterprise application (AADSTS50105): {detail}. Ask your IT administrator to assign your user or group to the application in Microsoft Entra ID (when 'Assignment required' is enabled)."
    )]
    UserNotAssigned {
        /// Microsoft Entra ID numeric error codes, if reported.
        error_codes: Vec<u32>,
        /// Optional Microsoft trace ID.
        trace_id: Option<String>,
        /// Optional Microsoft correlation ID.
        correlation_id: Option<String>,
        /// Bounded, secret-free diagnostic detail.
        detail: String,
    },

    /// Refresh token or authorization grant is invalid, expired, or revoked (`invalid_grant`).
    #[error(
        "OneDrive authentication grant or refresh token is invalid, expired, or revoked (invalid_grant): {detail}. Re-authenticate by running `sumsync auth login onedrive`."
    )]
    InvalidGrant {
        /// Microsoft Entra ID numeric error codes, if reported.
        error_codes: Vec<u32>,
        /// Optional Microsoft trace ID.
        trace_id: Option<String>,
        /// Optional Microsoft correlation ID.
        correlation_id: Option<String>,
        /// Bounded, secret-free diagnostic detail.
        detail: String,
    },

    /// User cancelled or denied the sign-in / consent prompt.
    #[error("OneDrive sign-in was cancelled or denied by the user: {detail}")]
    AccessDenied {
        /// Bounded, secret-free diagnostic detail.
        detail: String,
    },

    /// Device Code Flow timed out before the user completed authentication (`expired_token`).
    #[error("OneDrive device code expired before sign-in completed; please run login again")]
    DeviceCodeExpired,

    /// Loopback PKCE callback listener timed out waiting for the browser redirect.
    #[error(
        "timed out after {timeout_secs}s waiting for the OAuth loopback callback; retry login or pass --device-code for headless environments"
    )]
    CallbackTimeout {
        /// Configured callback wait timeout in seconds.
        timeout_secs: u64,
    },

    /// OAuth callback returned a missing or mismatched `state` parameter (possible CSRF).
    #[error("OAuth callback state validation failed (missing or mismatched state parameter)")]
    CallbackStateMismatch,

    /// Malformed or unexpected loopback callback HTTP request / OAuth redirect parameters.
    #[error("invalid OAuth callback response: {0}")]
    CallbackProtocolError(String),

    /// Authentication flow was cooperatively cancelled (e.g., via `SIGINT`/`SIGTERM`).
    #[error("OneDrive authentication cancelled")]
    Cancelled,

    /// Token endpoint succeeded without returning a refresh token (e.g., missing `offline_access`).
    #[error(
        "Microsoft identity endpoint did not return a refresh token (ensure the 'offline_access' scope is granted)"
    )]
    MissingRefreshToken,

    /// No persisted OneDrive refresh token exists in the configured [`sumsync_storage::SecretStore`].
    #[error(
        "OneDrive account '{account}' is not authenticated (no refresh token in secret store). Run `sumsync auth login onedrive --name {account}`."
    )]
    NotAuthenticated {
        /// Account name whose credentials were not found.
        account: String,
    },

    /// Other OAuth 2.0 error returned by the identity endpoint.
    #[error("Microsoft identity error '{error}': {detail}")]
    OAuthError {
        /// Raw OAuth 2.0 `error` identifier.
        error: String,
        /// Microsoft Entra ID numeric error codes, if reported.
        error_codes: Vec<u32>,
        /// Optional Microsoft trace ID.
        trace_id: Option<String>,
        /// Optional Microsoft correlation ID.
        correlation_id: Option<String>,
        /// Bounded, secret-free diagnostic detail.
        detail: String,
    },

    /// Underlying HTTP transport failure talking to the identity endpoint (URL redacted).
    #[error("OAuth HTTP transport error: {0}")]
    Transport(String),

    /// Underlying [`sumsync_storage::SecretStore`] failure.
    #[error("secret store error: {0}")]
    SecretStore(#[source] StorageError),

    /// Operating system CSPRNG failure when generating PKCE verifier or OAuth state.
    #[error("OS CSPRNG failure: {0}")]
    RngFailed(String),
}

impl From<OneDriveAuthError> for StorageError {
    fn from(err: OneDriveAuthError) -> Self {
        match err {
            OneDriveAuthError::ConsentRequired { .. }
            | OneDriveAuthError::UserNotAssigned { .. }
            | OneDriveAuthError::InvalidGrant { .. }
            | OneDriveAuthError::AccessDenied { .. }
            | OneDriveAuthError::NotAuthenticated { .. }
            | OneDriveAuthError::MissingRefreshToken => {
                StorageError::PermissionDenied(err.to_string())
            }
            OneDriveAuthError::Transport(msg) => StorageError::Transient(msg),
            OneDriveAuthError::SecretStore(inner) => inner,
            other => StorageError::Permanent(other.to_string()),
        }
    }
}

/// Classifies a parsed [`OAuthErrorResponse`] into an actionable [`OneDriveAuthError`].
///
/// Inspection priority accurately distinguishes Microsoft Entra ID's `AADSTS50105` (user not
/// assigned) and `AADSTS65001` / `consent_required` (missing consent) **even when Microsoft wraps
/// them inside a top-level `"error": "invalid_grant"` response**.
pub fn classify_oauth_error_response(payload: &OAuthErrorResponse) -> OneDriveAuthError {
    classify_oauth_error(
        &payload.error,
        payload.error_description.as_deref(),
        &payload.error_codes,
        payload.suberror.as_deref(),
        payload.trace_id.as_deref(),
        payload.correlation_id.as_deref(),
    )
}

/// Classifies OAuth 2.0 error parameters (from either a JSON token error body or an authorize
/// callback query string) into an actionable [`OneDriveAuthError`].
pub fn classify_oauth_error(
    error_code: &str,
    error_description: Option<&str>,
    error_codes: &[u32],
    suberror: Option<&str>,
    trace_id: Option<&str>,
    correlation_id: Option<&str>,
) -> OneDriveAuthError {
    let detail = format_error_detail(error_code, error_description, trace_id, correlation_id);
    let trace_id = trace_id.filter(|s| !s.is_empty()).map(str::to_owned);
    let correlation_id = correlation_id.filter(|s| !s.is_empty()).map(str::to_owned);

    // 1. AADSTS50105: User not assigned to the enterprise application.
    if error_codes.contains(&50_105) || contains_aadsts_code(error_description, "AADSTS50105") {
        return OneDriveAuthError::UserNotAssigned {
            error_codes: error_codes.to_vec(),
            trace_id,
            correlation_id,
            detail,
        };
    }

    // 2. AADSTS65001 / consent_required: Missing user or tenant admin consent.
    if error_codes.contains(&65_001)
        || error_code.eq_ignore_ascii_case("consent_required")
        || suberror.is_some_and(|s| s.eq_ignore_ascii_case("consent_required"))
        || contains_aadsts_code(error_description, "AADSTS65001")
    {
        return OneDriveAuthError::ConsentRequired {
            error_codes: error_codes.to_vec(),
            trace_id,
            correlation_id,
            detail,
        };
    }

    // 3. Device code expiration.
    if error_code.eq_ignore_ascii_case("expired_token") {
        return OneDriveAuthError::DeviceCodeExpired;
    }

    // 4. Explicit user refusal / cancellation.
    if error_code.eq_ignore_ascii_case("access_denied")
        || error_code.eq_ignore_ascii_case("authorization_declined")
    {
        return OneDriveAuthError::AccessDenied { detail };
    }

    // 5. Generic invalid_grant (expired/revoked refresh token, password reset, MFA change, etc.).
    if error_code.eq_ignore_ascii_case("invalid_grant") {
        return OneDriveAuthError::InvalidGrant {
            error_codes: error_codes.to_vec(),
            trace_id,
            correlation_id,
            detail,
        };
    }

    OneDriveAuthError::OAuthError {
        error: if error_code.is_empty() {
            "unknown_error".to_owned()
        } else {
            error_code.to_owned()
        },
        error_codes: error_codes.to_vec(),
        trace_id,
        correlation_id,
        detail,
    }
}

/// Checks whether `text` contains a specific `AADSTS<digits>` token without matching a longer
/// numeric prefix (e.g., `AADSTS65001` does not match `AADSTS650010`).
fn contains_aadsts_code(text: Option<&str>, target: &str) -> bool {
    let Some(haystack) = text else {
        return false;
    };
    let upper = haystack.to_ascii_uppercase();
    let needle = target.to_ascii_uppercase();
    let mut offset = 0usize;
    while let Some(pos) = upper[offset..].find(&needle) {
        let start = offset + pos;
        let end = start + needle.len();
        let next_is_digit = upper.as_bytes().get(end).is_some_and(u8::is_ascii_digit);
        if !next_is_digit {
            return true;
        }
        offset = end;
    }
    false
}

fn format_error_detail(
    error_code: &str,
    error_description: Option<&str>,
    trace_id: Option<&str>,
    correlation_id: Option<&str>,
) -> String {
    const MAX_DESC_LEN: usize = 384;
    let base = error_description
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                if error_code.is_empty() {
                    "unknown OAuth error".to_owned()
                } else {
                    error_code.to_owned()
                }
            },
            |desc| {
                // Take only the first line of multi-line Entra ID descriptions (subsequent lines
                // repeat Trace ID / Correlation ID / Timestamp) and bound the byte length.
                let first_line = desc.lines().next().unwrap_or(desc).trim();
                truncate_utf8(first_line, MAX_DESC_LEN)
            },
        );

    let mut out = base;
    if let Some(cid) = correlation_id.filter(|s| !s.is_empty()) {
        out.push_str(" (correlation_id: ");
        out.push_str(&truncate_utf8(cid, 64));
        out.push(')');
    }
    if let Some(tid) = trace_id.filter(|s| !s.is_empty()) {
        out.push_str(" (trace_id: ");
        out.push_str(&truncate_utf8(tid, 64));
        out.push(')');
    }
    out
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &input[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_aadsts65001_and_aadsts50105_even_under_invalid_grant() {
        let consent = classify_oauth_error(
            "invalid_grant",
            Some(
                "AADSTS65001: The user or administrator has not consented to use the application.",
            ),
            &[65_001],
            Some("consent_required"),
            Some("trace-1"),
            Some("corr-1"),
        );
        assert!(matches!(consent, OneDriveAuthError::ConsentRequired { .. }));
        let msg = consent.to_string();
        assert!(msg.contains("AADSTS65001"));
        assert!(msg.contains("--client-id"));
        assert!(msg.contains("--tenant"));

        let unassigned = classify_oauth_error(
            "invalid_grant",
            Some(
                "AADSTS50105: Your administrator has configured the application to block users unless assigned.",
            ),
            &[50_105],
            None,
            Some("trace-2"),
            Some("corr-2"),
        );
        assert!(matches!(
            unassigned,
            OneDriveAuthError::UserNotAssigned { .. }
        ));
        let msg = unassigned.to_string();
        assert!(msg.contains("AADSTS50105"));
        assert!(msg.contains("assign"));

        let revoked = classify_oauth_error(
            "invalid_grant",
            Some("AADSTS70000: The refresh token has expired or been revoked."),
            &[70_000],
            None,
            None,
            None,
        );
        assert!(matches!(revoked, OneDriveAuthError::InvalidGrant { .. }));
        assert!(revoked.to_string().contains("sumsync auth login onedrive"));
    }

    #[test]
    fn aadsts_prefix_match_respects_digit_boundary() {
        assert!(contains_aadsts_code(
            Some("AADSTS65001: consent needed"),
            "AADSTS65001"
        ));
        assert!(!contains_aadsts_code(
            Some("AADSTS650010: other error"),
            "AADSTS65001"
        ));
    }
}
