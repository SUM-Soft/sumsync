//! Panic-free RFC 4918 `PROPFIND` XML parser and `<D:href>` normalizer (`docs/specs/remote.md`
//! §8.3.3, §8.4.2, Invariant **I10**).
//!
//! Replaces `opendal-service-webdav 0.57.0`'s `parse_propstat` and `WebdavLister` which:
//! - panic on `<D:status>` with `< 3` tokens or empty `<D:getcontentlength/>`,
//! - fail on RFC 4918 multi-`<D:propstat>` responses (Apache `mod_dav`, Nextcloud, `SabreDAV`),
//! - fail when collections omit `<D:getlastmodified>`,
//! - panic/OOB-slice on absolute `<D:href>https://...</D:href>` (RFC 4918 §8.3), and
//! - turn subdirectory HTTP `404` responses into `Ok(vec![])`.
//!
//! This parser is zero-dependency, `#![forbid(unsafe_code)]`, single-pass (immune to entity
//! expansion bombs), bounded in input size and nesting depth, and completely panic-free on
//! arbitrary malformed/truncated input.

use sumsync_model::EntryKind;

/// Maximum `PROPFIND` XML response body size accepted (`64 MiB`).
pub(crate) const MAX_PROPFIND_XML_BYTES: usize = 64 * 1024 * 1024;
/// Maximum XML element nesting depth accepted.
const MAX_XML_DEPTH: usize = 64;

/// Error returned when a `PROPFIND` XML document or `<D:href>` cannot be safely parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PropfindError {
    #[error("PROPFIND response exceeds maximum size ({MAX_PROPFIND_XML_BYTES} bytes)")]
    TooLarge,
    #[error("malformed or truncated PROPFIND XML: {0}")]
    InvalidXml(String),
    #[error("malformed HTTP status line in PROPFIND response: {0}")]
    MalformedStatus(String),
    #[error("PROPFIND response reported error HTTP status {status}: {raw}")]
    ResponseErrorStatus { status: u16, raw: String },
    #[error("invalid or out-of-root WebDAV href '{href}': {reason}")]
    InvalidHref { href: String, reason: String },
}

/// One parsed `<D:propstat>` block within a `<D:response>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Propstat {
    pub status_code: Option<u16>,
    pub is_collection: bool,
    pub content_length: Option<u64>,
    pub last_modified_ms: Option<i64>,
    pub etag: Option<String>,
}

/// One parsed `<D:response>` entry from a `<D:multistatus>` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PropfindResponse {
    /// Raw decoded text of `<D:href>`.
    pub href: String,
    /// Optional response-level `<D:status>` code (RFC 4918 §14.24).
    pub status_code: Option<u16>,
    /// All `<D:propstat>` blocks inside this `<D:response>`.
    pub propstats: Vec<Propstat>,
}

/// Merged, validated metadata for one `<D:response>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDavEntry {
    /// Normalized path component starting with `/` (scheme/authority stripped, percent-decoded).
    pub href_path: String,
    /// Resource kind (`File` or `Directory`).
    pub kind: EntryKind,
    /// Content length (`0` for directories or when omitted/empty).
    pub size: u64,
    /// Last-modified timestamp in Unix epoch milliseconds (`0` when omitted or unparseable).
    pub mtime_ms: i64,
    /// Verbatim trimmed `ETag` (never used as a `ContentHash`).
    pub etag: Option<String>,
}

/// Classification of a normalized `<D:href>` path relative to the queried parent directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HrefMatch {
    /// Exact match for the queried directory itself.
    SelfEntry,
    /// Direct child segment inside the queried directory (no embedded `/`).
    Child(String),
}

// ============================================================================
// Public (crate) parser entry points
// ============================================================================

/// Parses a `PROPFIND` `207 Multi-Status` XML body into validated [`ParsedDavEntry`] items.
///
/// Fails closed on:
/// - oversized or truncated/malformed XML,
/// - missing `<D:multistatus>` root or missing `<D:href>`,
/// - malformed `<D:status>` lines (without panicking on `< 3` tokens),
/// - responses containing only non-`2xx` `<D:propstat>` blocks or a non-`2xx` `<D:status>`,
/// - non-numeric non-empty `<D:getcontentlength>`, and
/// - invalid/traversal/wrong-scheme `<D:href>` URLs.
pub(crate) fn parse_multistatus(xml_bytes: &[u8]) -> Result<Vec<ParsedDavEntry>, PropfindError> {
    if xml_bytes.len() > MAX_PROPFIND_XML_BYTES {
        return Err(PropfindError::TooLarge);
    }
    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|e| PropfindError::InvalidXml(format!("invalid UTF-8: {e}")))?;
    let raw_responses = parse_multistatus_raw(xml)?;
    let mut entries = Vec::with_capacity(raw_responses.len());
    for resp in raw_responses {
        entries.push(resolve_response(resp)?);
    }
    Ok(entries)
}

/// Parses a `<D:status>` line like `"HTTP/1.1 200 OK"` or `"HTTP/1.1 404 Not Found"` without
/// panicking on `< 3` tokens.
///
/// RFC 9112 §4 allows an empty reason phrase (`"HTTP/1.1 200"` or `"HTTP/1.1 200 "`), so we
/// require the first token to start with `HTTP/` and the second token to parse as a `u16` HTTP
/// status code in `100..=599`.
pub(crate) fn parse_dav_status_code(raw: &str) -> Result<u16, PropfindError> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(version) = parts.next() else {
        return Err(PropfindError::MalformedStatus(trimmed.to_owned()));
    };
    if !version.starts_with("HTTP/") {
        return Err(PropfindError::MalformedStatus(trimmed.to_owned()));
    }
    let Some(code_str) = parts.next() else {
        return Err(PropfindError::MalformedStatus(trimmed.to_owned()));
    };
    let code = code_str
        .parse::<u16>()
        .map_err(|_| PropfindError::MalformedStatus(trimmed.to_owned()))?;
    if !(100..=599).contains(&code) {
        return Err(PropfindError::MalformedStatus(trimmed.to_owned()));
    }
    Ok(code)
}

/// Normalizes an RFC 4918 §8.3 `<D:href>` value (relative path or absolute `http(s)://...` URI)
/// into a percent-decoded absolute path starting with `/`.
///
/// Rejects non-HTTP(S) schemes, invalid percent-encoding, invalid UTF-8, NUL bytes, and `.`/`..`
/// traversal segments.
pub(crate) fn normalize_href_path(href: &str) -> Result<String, PropfindError> {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return Err(PropfindError::InvalidHref {
            href: href.to_owned(),
            reason: "empty href".to_owned(),
        });
    }

    // Strip scheme + authority if absolute URI (valid per RFC 4918 §8.3).
    let path_and_rest = if let Some(scheme_sep) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_sep];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(PropfindError::InvalidHref {
                href: href.to_owned(),
                reason: format!("unsupported URI scheme '{scheme}'"),
            });
        }
        let after_scheme = &trimmed[scheme_sep + 3..];
        after_scheme
            .find('/')
            .map_or("/", |idx| &after_scheme[idx..])
    } else if let Some(after_slashes) = trimmed.strip_prefix("//") {
        // Scheme-relative URL (`//host/path`).
        after_slashes
            .find('/')
            .map_or("/", |idx| &after_slashes[idx..])
    } else {
        trimmed
    };

    // Strip query and fragment without ever slicing out of bounds.
    let path_only = path_and_rest
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_rest);

    if !path_only.starts_with('/') {
        return Err(PropfindError::InvalidHref {
            href: href.to_owned(),
            reason: "href path must start with '/'".to_owned(),
        });
    }

    let decoded =
        percent_decode_strict(path_only).map_err(|reason| PropfindError::InvalidHref {
            href: href.to_owned(),
            reason,
        })?;

    if decoded.contains('\0') {
        return Err(PropfindError::InvalidHref {
            href: href.to_owned(),
            reason: "href contains NUL byte".to_owned(),
        });
    }
    if decoded.contains('\\') {
        return Err(PropfindError::InvalidHref {
            href: href.to_owned(),
            reason: "href contains backslash".to_owned(),
        });
    }

    // Validate path segments (reject `.` and `..` traversal).
    let had_trailing_slash = decoded.len() > 1 && decoded.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(PropfindError::InvalidHref {
                href: href.to_owned(),
                reason: format!("href contains forbidden segment '{seg}'"),
            });
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        Ok("/".to_owned())
    } else if had_trailing_slash {
        Ok(format!("/{}/", segments.join("/")))
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Strictly classifies a normalized `href_path` relative to `parent_abs` (which MUST lie within
/// `root_abs`).
///
/// Only the exact self-entry (`parent_abs`) or a direct child (single segment beneath
/// `parent_abs`) is accepted. Any out-of-root, recased parent, or grandchild entry fails closed.
pub(crate) fn classify_propfind_href(
    href_path: &str,
    root_abs: &str,
    parent_abs: &str,
) -> Result<HrefMatch, PropfindError> {
    let norm_root = root_abs.trim_matches('/');
    let norm_parent = parent_abs.trim_matches('/');
    let norm_href = href_path.trim_matches('/');

    // Ensure href lies inside `root_abs`.
    let under_root = norm_root.is_empty()
        || norm_href == norm_root
        || norm_href
            .strip_prefix(norm_root)
            .is_some_and(|rest| rest.starts_with('/'));
    if !under_root {
        return Err(PropfindError::InvalidHref {
            href: href_path.to_owned(),
            reason: format!("href is outside configured root '/{norm_root}'"),
        });
    }

    // Exact match for self-entry (case-sensitive — never silently drop recased entries!).
    if norm_href == norm_parent {
        return Ok(HrefMatch::SelfEntry);
    }

    let rel = if norm_parent.is_empty() {
        norm_href
    } else {
        let Some(after_parent) = norm_href
            .strip_prefix(norm_parent)
            .and_then(|s| s.strip_prefix('/'))
        else {
            return Err(PropfindError::InvalidHref {
                href: href_path.to_owned(),
                reason: format!("href does not match queried parent '/{norm_parent}'"),
            });
        };
        after_parent
    };

    if rel.is_empty() || rel.contains('/') {
        return Err(PropfindError::InvalidHref {
            href: href_path.to_owned(),
            reason: format!("href is not a direct child of '/{norm_parent}'"),
        });
    }

    Ok(HrefMatch::Child(rel.to_owned()))
}

// ============================================================================
// XML state-machine parser (zero deps, panic-free, single-pass entity decode)
// ============================================================================

/// Returns the local element name with any XML namespace prefix stripped (e.g. `"D:href"` -> `"href"`).
fn local_name(tag: &str) -> &str {
    tag.rsplit_once(':').map_or(tag, |(_, local)| local)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseContext {
    Root,
    Multistatus,
    Response,
    Propstat,
    Prop,
    ResourceType,
    Href,
    Status,
    ContentLength,
    LastModified,
    Etag,
    Ignore,
}

#[allow(clippy::too_many_lines)]
fn parse_multistatus_raw(xml: &str) -> Result<Vec<PropfindResponse>, PropfindError> {
    let mut stack: Vec<(String, ParseContext)> = Vec::new();
    let mut saw_multistatus_open = false;
    let mut saw_multistatus_close = false;
    let mut responses: Vec<PropfindResponse> = Vec::new();
    let mut current_response: Option<PropfindResponse> = None;
    let mut current_propstat: Option<Propstat> = None;
    let mut text_buf = String::new();

    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    // Strip optional UTF-8 BOM.
    if xml.starts_with('\u{FEFF}') {
        pos = '\u{FEFF}'.len_utf8();
    }

    while pos < bytes.len() {
        let rest = &xml[pos..];
        let Some(lt_rel) = rest.find('<') else {
            let decoded = decode_xml_entities(rest)?;
            push_text_if_capturing(&stack, &mut text_buf, &decoded);
            break;
        };

        if lt_rel > 0 {
            let decoded = decode_xml_entities(&rest[..lt_rel])?;
            push_text_if_capturing(&stack, &mut text_buf, &decoded);
            pos += lt_rel;
        }

        let after_lt = &xml[pos..];
        // Comment: <!-- ... -->
        if let Some(comment_rest) = after_lt.strip_prefix("<!--") {
            let Some(end_rel) = comment_rest.find("-->") else {
                return Err(PropfindError::InvalidXml("unclosed XML comment".to_owned()));
            };
            pos += 4 + end_rel + 3;
            continue;
        }
        // CDATA: <![CDATA[ ... ]]>
        if let Some(cdata_rest) = after_lt.strip_prefix("<![CDATA[") {
            let Some(end_rel) = cdata_rest.find("]]>") else {
                return Err(PropfindError::InvalidXml(
                    "unclosed CDATA section".to_owned(),
                ));
            };
            let cdata = &cdata_rest[..end_rel];
            push_text_if_capturing(&stack, &mut text_buf, cdata);
            pos += 9 + end_rel + 3;
            continue;
        }
        // Processing instruction: <? ... ?>
        if let Some(pi_rest) = after_lt.strip_prefix("<?") {
            let Some(end_rel) = pi_rest.find("?>") else {
                return Err(PropfindError::InvalidXml(
                    "unclosed processing instruction".to_owned(),
                ));
            };
            pos += 2 + end_rel + 2;
            continue;
        }
        // DOCTYPE / declaration: <! ... > (reject entity definitions cleanly; skip simple ones).
        if let Some(decl_rest) = after_lt.strip_prefix("<!") {
            let Some(end_rel) = decl_rest.find('>') else {
                return Err(PropfindError::InvalidXml(
                    "unclosed XML declaration".to_owned(),
                ));
            };
            if decl_rest[..end_rel].contains("ENTITY") {
                return Err(PropfindError::InvalidXml(
                    "DTD ENTITY declarations are rejected".to_owned(),
                ));
            }
            pos += 2 + end_rel + 1;
            continue;
        }

        // Regular start, end, or self-closing tag — locate closing `>` respecting quoted attrs.
        let Some(gt_rel) = find_tag_end(after_lt) else {
            return Err(PropfindError::InvalidXml("unclosed XML tag".to_owned()));
        };
        let raw_tag = after_lt[1..gt_rel].trim();
        pos += gt_rel + 1;

        if raw_tag.is_empty() {
            return Err(PropfindError::InvalidXml("empty XML tag '<>'".to_owned()));
        }

        if let Some(close_name_raw) = raw_tag.strip_prefix('/') {
            let close_name = close_name_raw
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_owned();
            if close_name.is_empty() {
                return Err(PropfindError::InvalidXml("empty closing tag".to_owned()));
            }
            let Some((open_name, ctx)) = stack.pop() else {
                return Err(PropfindError::InvalidXml(format!(
                    "unexpected closing tag '</{close_name}>'"
                )));
            };
            if open_name != close_name {
                return Err(PropfindError::InvalidXml(format!(
                    "mismatched closing tag: expected '</{open_name}>', found '</{close_name}>'"
                )));
            }
            finish_element(
                ctx,
                &mut text_buf,
                &mut current_response,
                &mut current_propstat,
                &mut responses,
                &mut saw_multistatus_close,
            )?;
            continue;
        }

        let (tag_body, self_closing) = if let Some(stripped) = raw_tag.strip_suffix('/') {
            (stripped.trim_end(), true)
        } else {
            (raw_tag, false)
        };
        let tag_name = tag_body
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if tag_name.is_empty() {
            return Err(PropfindError::InvalidXml("empty tag name".to_owned()));
        }

        let parent_ctx = stack.last().map_or(ParseContext::Root, |(_, c)| *c);
        let local = local_name(tag_name);
        let ctx = enter_element(
            parent_ctx,
            local,
            &mut saw_multistatus_open,
            &mut current_response,
            &mut current_propstat,
            &mut text_buf,
        );

        if self_closing {
            finish_element(
                ctx,
                &mut text_buf,
                &mut current_response,
                &mut current_propstat,
                &mut responses,
                &mut saw_multistatus_close,
            )?;
        } else {
            if stack.len() >= MAX_XML_DEPTH {
                return Err(PropfindError::InvalidXml(format!(
                    "XML nesting depth exceeds {MAX_XML_DEPTH}"
                )));
            }
            stack.push((tag_name.to_owned(), ctx));
        }
    }

    if !stack.is_empty() {
        return Err(PropfindError::InvalidXml(
            "truncated XML: unclosed elements remain".to_owned(),
        ));
    }
    if !saw_multistatus_open || !saw_multistatus_close {
        return Err(PropfindError::InvalidXml(
            "missing <multistatus> root element".to_owned(),
        ));
    }

    Ok(responses)
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut in_quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'>' => return Some(idx),
                _ => {}
            },
        }
    }
    None
}

fn is_capturing_context(ctx: ParseContext) -> bool {
    matches!(
        ctx,
        ParseContext::Href
            | ParseContext::Status
            | ParseContext::ContentLength
            | ParseContext::LastModified
            | ParseContext::Etag
    )
}

fn push_text_if_capturing(stack: &[(String, ParseContext)], text_buf: &mut String, text: &str) {
    if let Some((_, ctx)) = stack.last()
        && is_capturing_context(*ctx)
    {
        text_buf.push_str(text);
    }
}

fn enter_element(
    parent_ctx: ParseContext,
    local: &str,
    saw_multistatus_open: &mut bool,
    current_response: &mut Option<PropfindResponse>,
    current_propstat: &mut Option<Propstat>,
    text_buf: &mut String,
) -> ParseContext {
    match (parent_ctx, local) {
        (ParseContext::Root, "multistatus") => {
            *saw_multistatus_open = true;
            ParseContext::Multistatus
        }
        (ParseContext::Multistatus, "response") => {
            *current_response = Some(PropfindResponse {
                href: String::new(),
                status_code: None,
                propstats: Vec::new(),
            });
            ParseContext::Response
        }
        (ParseContext::Response, "href") => {
            text_buf.clear();
            ParseContext::Href
        }
        (ParseContext::Response | ParseContext::Propstat, "status") => {
            text_buf.clear();
            ParseContext::Status
        }
        (ParseContext::Response, "propstat") => {
            *current_propstat = Some(Propstat::default());
            ParseContext::Propstat
        }
        (ParseContext::Propstat, "prop") => ParseContext::Prop,
        (ParseContext::Prop, "resourcetype") => ParseContext::ResourceType,
        (ParseContext::ResourceType, "collection") => {
            if let Some(ps) = current_propstat.as_mut() {
                ps.is_collection = true;
            }
            ParseContext::Ignore
        }
        (ParseContext::Prop, "getcontentlength") => {
            text_buf.clear();
            ParseContext::ContentLength
        }
        (ParseContext::Prop, "getlastmodified") => {
            text_buf.clear();
            ParseContext::LastModified
        }
        (ParseContext::Prop, "getetag") => {
            text_buf.clear();
            ParseContext::Etag
        }
        _ => ParseContext::Ignore,
    }
}

fn finish_element(
    ctx: ParseContext,
    text_buf: &mut String,
    current_response: &mut Option<PropfindResponse>,
    current_propstat: &mut Option<Propstat>,
    responses: &mut Vec<PropfindResponse>,
    saw_multistatus_close: &mut bool,
) -> Result<(), PropfindError> {
    match ctx {
        ParseContext::Multistatus => {
            *saw_multistatus_close = true;
        }
        ParseContext::Response => {
            let Some(resp) = current_response.take() else {
                return Err(PropfindError::InvalidXml(
                    "response state missing at </response>".to_owned(),
                ));
            };
            responses.push(resp);
        }
        ParseContext::Propstat => {
            if let (Some(resp), Some(ps)) = (current_response.as_mut(), current_propstat.take()) {
                resp.propstats.push(ps);
            }
        }
        ParseContext::Href => {
            if let Some(resp) = current_response.as_mut() {
                text_buf.trim().clone_into(&mut resp.href);
            }
            text_buf.clear();
        }
        ParseContext::Status => {
            let raw = text_buf.trim().to_owned();
            text_buf.clear();
            let code = parse_dav_status_code(&raw)?;
            if let Some(ps) = current_propstat.as_mut() {
                ps.status_code = Some(code);
            } else if let Some(resp) = current_response.as_mut() {
                resp.status_code = Some(code);
            }
        }
        ParseContext::ContentLength => {
            let trimmed = text_buf.trim();
            if !trimmed.is_empty() {
                let len = trimmed.parse::<u64>().map_err(|_| {
                    PropfindError::InvalidXml(format!("invalid getcontentlength '{trimmed}'"))
                })?;
                if let Some(ps) = current_propstat.as_mut() {
                    ps.content_length = Some(len);
                }
            }
            text_buf.clear();
        }
        ParseContext::LastModified => {
            let trimmed = text_buf.trim();
            if !trimmed.is_empty()
                && let Some(ps) = current_propstat.as_mut()
            {
                ps.last_modified_ms = parse_http_date_ms(trimmed);
            }
            text_buf.clear();
        }
        ParseContext::Etag => {
            let trimmed = text_buf.trim();
            if !trimmed.is_empty()
                && let Some(ps) = current_propstat.as_mut()
            {
                ps.etag = Some(trimmed.to_owned());
            }
            text_buf.clear();
        }
        ParseContext::Root
        | ParseContext::Prop
        | ParseContext::ResourceType
        | ParseContext::Ignore => {}
    }
    Ok(())
}

fn resolve_response(resp: PropfindResponse) -> Result<ParsedDavEntry, PropfindError> {
    if resp.href.is_empty() {
        return Err(PropfindError::InvalidXml(
            "<response> is missing <href>".to_owned(),
        ));
    }
    let href_path = normalize_href_path(&resp.href)?;

    // Response-level `<D:status>` >= 400 (RFC 4918 §14.24).
    if let Some(code) = resp.status_code
        && code >= 400
    {
        return Err(PropfindError::ResponseErrorStatus {
            status: code,
            raw: format!("response status {code} for '{href_path}'"),
        });
    }

    let mut saw_ok_propstat = false;
    let mut first_error_status: Option<u16> = None;
    let mut is_collection = false;
    let mut content_length: Option<u64> = None;
    let mut last_modified_ms: Option<i64> = None;
    let mut etag: Option<String> = None;

    for ps in resp.propstats {
        let code = ps.status_code.unwrap_or(200);
        if (200..300).contains(&code) {
            saw_ok_propstat = true;
            if ps.is_collection {
                is_collection = true;
            }
            if content_length.is_none() {
                content_length = ps.content_length;
            }
            if last_modified_ms.is_none() {
                last_modified_ms = ps.last_modified_ms;
            }
            if etag.is_none() {
                etag = ps.etag;
            }
        } else if code >= 400 && first_error_status.is_none() {
            first_error_status = Some(code);
        }
    }

    if !saw_ok_propstat {
        if let Some(code) = first_error_status {
            return Err(PropfindError::ResponseErrorStatus {
                status: code,
                raw: format!("no 2xx propstat for '{href_path}' (got {code})"),
            });
        }
        return Err(PropfindError::InvalidXml(format!(
            "<response> for '{href_path}' contained no <propstat>"
        )));
    }

    let kind = if is_collection {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let size = if kind == EntryKind::Directory {
        0
    } else {
        content_length.unwrap_or(0)
    };

    Ok(ParsedDavEntry {
        href_path,
        kind,
        size,
        mtime_ms: last_modified_ms.unwrap_or(0),
        etag,
    })
}

/// Single-pass XML entity decoder (no recursive expansion / zero entity bomb risk).
pub(crate) fn decode_xml_entities(input: &str) -> Result<String, PropfindError> {
    if !input.contains('&') {
        return Ok(input.to_owned());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(PropfindError::InvalidXml(
                "unterminated XML entity reference".to_owned(),
            ));
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let hex = &num[2..];
                let val = u32::from_str_radix(hex, 16).map_err(|_| {
                    PropfindError::InvalidXml(format!("invalid hex XML entity '&{entity};'"))
                })?;
                let ch = char::from_u32(val).ok_or_else(|| {
                    PropfindError::InvalidXml(format!("out-of-range XML char entity '&{entity};'"))
                })?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let dec = &num[1..];
                let val = dec.parse::<u32>().map_err(|_| {
                    PropfindError::InvalidXml(format!("invalid decimal XML entity '&{entity};'"))
                })?;
                let ch = char::from_u32(val).ok_or_else(|| {
                    PropfindError::InvalidXml(format!("out-of-range XML char entity '&{entity};'"))
                })?;
                out.push(ch);
            }
            _ => {
                return Err(PropfindError::InvalidXml(format!(
                    "unknown XML entity '&{entity};'"
                )));
            }
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn percent_decode_strict(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding".to_owned());
            }
            let hi = bytes[i + 1];
            let lo = bytes[i + 2];
            let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) else {
                return Err("invalid hex digit in percent-encoding".to_owned());
            };
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("invalid UTF-8 after percent-decoding: {e}"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an HTTP-date (RFC 9110 §5.6.7 IMF-fixdate / RFC 2822 / RFC 850) into Unix epoch
/// milliseconds without panicking on malformed values.
pub(crate) fn parse_http_date_ms(raw: &str) -> Option<i64> {
    // Examples:
    //   "Wed, 21 Oct 2015 07:28:00 GMT"
    //   "21 Oct 2015 07:28:00 +0000"
    let s = raw.trim();
    let body = s.split_once(',').map_or(s, |(_, rest)| rest.trim());
    let parts: Vec<&str> = body.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: i64 = time_parts[0].parse().ok()?;
    let min: i64 = time_parts[1].parse().ok()?;
    let sec: i64 = time_parts[2].parse().ok()?;
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let tz_offset_secs: i64 = parts.get(4).map_or(0, |tz| {
        if tz.eq_ignore_ascii_case("GMT") || tz.eq_ignore_ascii_case("UTC") || *tz == "Z" {
            return 0;
        }
        if tz.is_ascii() && tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            let hh = tz[1..3].parse::<i64>().unwrap_or(0);
            let mm = tz[3..5].parse::<i64>().unwrap_or(0);
            return sign
                * (hh
                    .saturating_mul(3_600)
                    .saturating_add(mm.saturating_mul(60)));
        }
        0
    });

    let days = days_from_civil(year, month, day)?;
    let epoch_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)?;
    epoch_secs.checked_mul(1_000)
}

/// Howard Hinnant's `days_from_civil` algorithm (inverse of `civil_from_days`).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_multi_propstat_optional_fields_and_empty_content_length() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
        <D:getetag>"dir-1"</D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop>
        <D:getlastmodified/>
        <D:getcontentlength/>
      </D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>https://dav.example.com:8443/dav/notes%20%26%20todo.txt?v=1#frag</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:getcontentlength></D:getcontentlength>
      </D:prop>
      <D:status>HTTP/1.1 200</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop>
        <D:getetag>&quot;etag-1&quot;</D:getetag>
        <D:getlastmodified>Wed, 21 Oct 2015 07:28:00 GMT</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let entries = parse_multistatus(xml.as_bytes()).expect("valid multi-propstat XML");
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].href_path, "/dav/");
        assert_eq!(entries[0].kind, EntryKind::Directory);
        assert_eq!(entries[0].size, 0);
        assert_eq!(entries[0].mtime_ms, 0);
        assert_eq!(entries[0].etag.as_deref(), Some("\"dir-1\""));

        assert_eq!(entries[1].href_path, "/dav/notes & todo.txt");
        assert_eq!(entries[1].kind, EntryKind::File);
        assert_eq!(entries[1].size, 0);
        assert_eq!(entries[1].etag.as_deref(), Some("\"etag-1\""));
        assert!(entries[1].mtime_ms > 1_445_000_000_000);
    }

    #[test]
    fn rejects_malformed_truncated_bad_status_and_out_of_root_href() {
        assert!(parse_multistatus(b"<D:multistatus><D:response>").is_err());
        assert!(parse_multistatus(b"<D:multistatus><D:response><D:href>/dav/a</D:href><D:propstat><D:status>BROKEN</D:status></D:propstat></D:response></D:multistatus>").is_err());
        assert!(parse_multistatus(b"<D:multistatus><D:response><D:href>/dav/a</D:href><D:propstat><D:status>HTTP/1.1</D:status></D:propstat></D:response></D:multistatus>").is_err());
        assert!(parse_multistatus(b"<D:multistatus><D:response><D:href>/dav/a</D:href><D:propstat><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response></D:multistatus>").is_err());
        assert!(parse_multistatus(b"<D:multistatus><D:response><D:href>/dav/a</D:href><D:propstat><D:prop><D:getcontentlength>abc</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>").is_err());
        assert!(parse_multistatus(b"<!DOCTYPE x [<!ENTITY lol 'lol'>]><D:multistatus/>").is_err());

        assert!(classify_propfind_href("/other/file.txt", "/dav", "/dav/").is_err());
        assert!(classify_propfind_href("/DAV/file.txt", "/dav", "/dav/").is_err());
        assert!(classify_propfind_href("/dav/sub/deep.txt", "/dav", "/dav/").is_err());
        assert!(normalize_href_path("ftp://host/dav/a").is_err());
        assert!(normalize_href_path("/dav/../secret").is_err());
        assert!(normalize_href_path("/dav/%ZZ").is_err());

        assert_eq!(
            classify_propfind_href("/dav/sub/", "/dav", "/dav/sub/").unwrap(),
            HrefMatch::SelfEntry
        );
        assert_eq!(
            classify_propfind_href("/dav/sub/file.txt", "/dav", "/dav/sub/").unwrap(),
            HrefMatch::Child("file.txt".to_owned())
        );
    }

    #[test]
    fn http_date_handles_non_ascii_5_byte_tz_and_extreme_years_without_panic() {
        // 5-byte non-ASCII timezone token ("+😀" = 1 + 4 bytes).
        assert!(parse_http_date_ms("Wed, 21 Oct 2015 07:28:00 +😀").is_some());
        // Extreme years must return None instead of overflowing/panicking.
        assert_eq!(
            parse_http_date_ms("21 Oct -9223372036854775808 07:28:00 GMT"),
            None
        );
        assert_eq!(
            parse_http_date_ms("21 Oct 9223372036854775807 07:28:00 GMT"),
            None
        );
        assert_eq!(parse_http_date_ms("21 Oct -99999999999 07:28:00 GMT"), None);
        assert_eq!(parse_http_date_ms("21 Oct 99999999999 07:28:00 GMT"), None);
        assert_eq!(parse_http_date_ms("21 Oct 0 07:28:00 GMT"), None);
        assert!(parse_http_date_ms("Wed, 21 Oct 2015 07:28:00 +0230").is_some());
    }

    proptest! {
        #[test]
        fn prop_parse_multistatus_never_panics(input in ".*") {
            let _ = parse_multistatus(input.as_bytes());
        }

        #[test]
        fn prop_parse_http_date_never_panics(input in ".*") {
            let _ = parse_http_date_ms(&input);
        }

        #[test]
        fn prop_normalize_href_never_panics(input in ".*") {
            if let Ok(norm) = normalize_href_path(&input) {
                prop_assert!(norm.starts_with('/'));
                prop_assert!(!norm.contains('\0'));
                prop_assert!(!norm.contains('\\'));
            }
        }
    }
}
