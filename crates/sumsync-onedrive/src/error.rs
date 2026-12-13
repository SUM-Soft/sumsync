//! Microsoft Graph v1.0 error-body parsing, URL redaction, and mapping to [`StorageError`].

use reqwest::StatusCode;
use serde::Deserialize;
use sumsync_model::RelPath;
use sumsync_storage::StorageError;

/// Top-level Microsoft Graph JSON error envelope (`{ "error": { ... } }`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GraphErrorEnvelope {
    pub error: GraphErrorBody,
}

/// Structured `error` payload returned by Microsoft Graph v1.0.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GraphErrorBody {
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(rename = "innerError", alias = "innererror", default)]
    pub inner_error: Option<Box<GraphInnerError>>,
}

/// Recursive `innerError` details returned by Microsoft Graph v1.0.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GraphInnerError {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(rename = "request-id", default)]
    pub request_id: Option<String>,
    #[serde(rename = "client-request-id", default)]
    pub client_request_id: Option<String>,
    #[serde(rename = "innerError", alias = "innererror", default)]
    pub inner_error: Option<Box<GraphInnerError>>,
}

impl GraphErrorBody {
    /// Returns `true` if `self.code` or any nested `innerError.code` matches `target`
    /// (ASCII case-insensitive).
    pub fn has_code(&self, target: &str) -> bool {
        if self.code.eq_ignore_ascii_case(target) {
            return true;
        }
        let mut cursor = self.inner_error.as_deref();
        while let Some(inner) = cursor {
            if inner
                .code
                .as_deref()
                .is_some_and(|code| code.eq_ignore_ascii_case(target))
            {
                return true;
            }
            cursor = inner.inner_error.as_deref();
        }
        false
    }

    /// Returns the first `request-id` correlation identifier from the `innerError` chain, if any.
    pub fn request_id(&self) -> Option<&str> {
        let mut cursor = self.inner_error.as_deref();
        while let Some(inner) = cursor {
            if let Some(id) = inner.request_id.as_deref() {
                if !id.is_empty() {
                    return Some(id);
                }
            }
            cursor = inner.inner_error.as_deref();
        }
        None
    }

    /// Formats a compact, secret-free diagnostic summary of this Graph error.
    pub fn summary(&self) -> String {
        let mut out = if self.message.is_empty() {
            self.code.clone()
        } else {
            format!("{}: {}", self.code, self.message)
        };
        if let Some(req_id) = self.request_id() {
            out.push_str(" (request-id: ");
            out.push_str(req_id);
            out.push(')');
        }
        out
    }
}

/// Attempts to parse a Microsoft Graph JSON error envelope from a response body.
pub fn parse_graph_error_body(body: &str) -> Option<GraphErrorBody> {
    serde_json::from_str::<GraphErrorEnvelope>(body)
        .ok()
        .map(|env| env.error)
}

/// Maps a Microsoft Graph HTTP status code, response body, optional `Retry-After` seconds,
/// and optional target [`RelPath`] context into a [`StorageError`].
///
/// Key contract mappings (`docs/specs/onedrive.md` §5.2):
/// - `410 Gone` (or Graph `resyncRequired` / `syncStateNotFound`) -> [`StorageError::CursorExpired`]
/// - `412 Precondition Failed` (or `409 Conflict` / `preconditionFailed` / `eTagMismatch`) -> [`StorageError::PreconditionFailed`]
/// - `429 Too Many Requests` / `503 Service Unavailable` -> [`StorageError::Throttled`]
/// - `401 Unauthorized` / `403 Forbidden` -> [`StorageError::PermissionDenied`]
/// - `423 Locked` (or `resourceLocked`) -> [`StorageError::TargetLocked`]
/// - `408` / `500` / `502` / `504` -> [`StorageError::Transient`]
/// - Other `4xx` / unrecognized responses -> [`StorageError::Permanent`]
pub fn map_graph_error(
    status: StatusCode,
    body: &str,
    retry_after_secs: Option<u64>,
    context_path: Option<&RelPath>,
) -> StorageError {
    let parsed = parse_graph_error_body(body);
    let detail = parsed.as_ref().map_or_else(
        || format_fallback_body(status, body),
        |err| format!("HTTP {}: {}", status.as_u16(), err.summary()),
    );

    // 410 Gone or explicit Graph resyncRequired -> CursorExpired.
    if status == StatusCode::GONE
        || parsed
            .as_ref()
            .is_some_and(|e| e.has_code("resyncRequired") || e.has_code("syncStateNotFound"))
    {
        return StorageError::CursorExpired;
    }

    // 429 / 503 throttling or explicit activityLimitReached.
    if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::SERVICE_UNAVAILABLE
        || parsed
            .as_ref()
            .is_some_and(|e| e.has_code("activityLimitReached"))
    {
        return StorageError::Throttled {
            retry_after_secs: retry_after_secs.unwrap_or(1),
        };
    }

    // 412 Precondition Failed / 409 Conflict (concurrent modification / ETag mismatch).
    if status == StatusCode::PRECONDITION_FAILED
        || status == StatusCode::CONFLICT
        || parsed.as_ref().is_some_and(|e| {
            e.has_code("preconditionFailed")
                || e.has_code("eTagMismatch")
                || e.has_code("resourceModified")
                || e.has_code("nameAlreadyExists")
        })
    {
        return StorageError::PreconditionFailed {
            path: fallback_path(context_path),
            reason: detail,
        };
    }

    // 423 Locked / resourceLocked (e.g., Office co-authoring lock).
    if status == StatusCode::LOCKED
        || parsed
            .as_ref()
            .is_some_and(|e| e.has_code("resourceLocked") || e.has_code("itemLocked"))
    {
        return StorageError::TargetLocked(fallback_path(context_path));
    }

    // 401 / 403 authentication or authorization failures.
    if status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
        || parsed.as_ref().is_some_and(|e| {
            e.has_code("accessDenied")
                || e.has_code("unauthenticated")
                || e.has_code("invalidAuthenticationToken")
        })
    {
        return StorageError::PermissionDenied(detail);
    }

    // Transient server/gateway/timeout statuses.
    if matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::GATEWAY_TIMEOUT
    ) || status.is_server_error()
    {
        return StorageError::Transient(detail);
    }

    StorageError::Permanent(detail)
}

/// Redacts query strings, fragments, and userinfo from a URL before placing it into any log
/// message or error string so signed query params or credentials never leak.
pub fn redact_url_for_log(raw_url: &str) -> String {
    let without_fragment = raw_url.split('#').next().unwrap_or(raw_url);
    let (base, has_query) = match without_fragment.split_once('?') {
        Some((before, _)) => (before, true),
        None => (without_fragment, false),
    };

    let sanitized = if let Some((scheme, rest)) = base.split_once("://") {
        if let Some((authority, path)) = rest.split_once('/') {
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{scheme}://{host}/{path}")
        } else {
            let host = rest.rsplit('@').next().unwrap_or(rest);
            format!("{scheme}://{host}")
        }
    } else {
        base.to_owned()
    };

    if has_query {
        format!("{sanitized}?<redacted>")
    } else {
        sanitized
    }
}

/// Redacts userinfo, path, query string, and fragment from a secret capability URL
/// (such as OneDrive pre-authenticated upload session URLs whose secret token lives in the path,
/// e.g. `https://sn3302.up.1drv.com/up/<token>`), retaining only `<scheme>://<host>/<redacted>`.
pub fn redact_secret_url_for_log(raw_url: &str) -> String {
    let without_fragment = raw_url.split('#').next().unwrap_or(raw_url);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let host = authority.rsplit('@').next().unwrap_or(authority);
        if !scheme.is_empty() && !host.is_empty() {
            return format!("{scheme}://{host}/<redacted>");
        }
    }
    "<redacted>".to_owned()
}

/// Formats a `reqwest::Error` without exposing any query parameters, credentials, or
/// secret capability URL paths (redacting the full path whenever `redact_path` is `true`
/// or `should_redact_url_path(url)` returns `true`, e.g. for off-origin redirects).
pub(crate) fn format_transport_error<F>(
    err: reqwest::Error,
    fallback_url: Option<&reqwest::Url>,
    redact_path: bool,
    should_redact_url_path: F,
) -> String
where
    F: Fn(&reqwest::Url) -> bool,
{
    let url_part = err
        .url()
        .or(fallback_url)
        .map(|u| {
            let redacted = if redact_path || should_redact_url_path(u) {
                redact_secret_url_for_log(u.as_str())
            } else {
                redact_url_for_log(u.as_str())
            };
            format!(" (url: {redacted})")
        })
        .unwrap_or_default();
    format!("{}{url_part}", err.without_url())
}

fn fallback_path(context_path: Option<&RelPath>) -> RelPath {
    context_path
        .cloned()
        .unwrap_or_else(|| RelPath::new("<root>").expect("static fallback path is valid"))
}

fn format_fallback_body(status: StatusCode, body: &str) -> String {
    const MAX_LEN: usize = 256;
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return format!(
            "HTTP {} {}",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Unknown")
        );
    }
    if trimmed.len() <= MAX_LEN {
        format!("HTTP {}: {trimmed}", status.as_u16())
    } else {
        let mut end = MAX_LEN;
        while !trimmed.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("HTTP {}: {}...", status.as_u16(), &trimmed[..end])
    }
}
