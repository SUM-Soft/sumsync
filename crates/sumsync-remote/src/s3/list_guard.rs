//! Panic-free XML helpers for S3 `ListObjectsV2` pagination validation (Invariant **I10**) and
//! `CompleteMultipartUpload` `<ETag>` extraction (`docs/specs/remote.md` §8.4.3).
//!
//! `opendal-service-s3 0.57.0`'s `S3ListerV2` loops infinitely (and OOMs) when a server returns
//! `<IsTruncated>true</IsTruncated>` with a missing/empty `<NextContinuationToken>` or repeats a
//! continuation token across pages. Checking each page inside `S3HttpFetch` fails closed with
//! `StorageError::Transient` before `S3ListerV2` can re-request the same page.

use std::collections::HashSet;

use crate::webdav::decode_xml_entities;

/// Extracted pagination fields from an S3 `ListBucketResult` XML response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListPagePagination {
    pub is_truncated: Option<bool>,
    pub next_continuation_token: Option<String>,
}

/// Validates one `ListObjectsV2` XML page and updates `seen_tokens`.
///
/// Fails closed if `<IsTruncated>true</IsTruncated>` has a missing/empty
/// `<NextContinuationToken>` or if the returned token matches any previously seen/requested token.
pub(crate) fn validate_list_v2_page(
    xml_bytes: &[u8],
    requested_token: Option<&str>,
    seen_tokens: &mut HashSet<String>,
) -> Result<(), String> {
    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|e| format!("S3 ListObjectsV2 response is not valid UTF-8: {e}"))?;
    let page = extract_list_pagination(xml)?;
    if let Some(req_tok) = requested_token
        && !req_tok.is_empty()
    {
        seen_tokens.insert(req_tok.to_owned());
    }

    if page.is_truncated == Some(true) {
        let token = page
            .next_continuation_token
            .as_deref()
            .map_or("", str::trim);
        if token.is_empty() {
            return Err(
                "S3 ListObjectsV2 returned IsTruncated=true with missing or empty NextContinuationToken"
                    .to_owned(),
            );
        }
        if !seen_tokens.insert(token.to_owned()) {
            return Err(format!(
                "S3 ListObjectsV2 repeated NextContinuationToken '{token}' (pagination cycle)"
            ));
        }
    }
    Ok(())
}

/// Extracts top-level `<IsTruncated>` and `<NextContinuationToken>` from `<ListBucketResult>`.
///
/// Only inspects direct children of `<ListBucketResult>` (depth 1) so `<Contents><Key>` values
/// containing tag-like text can never spoof pagination fields.
pub(crate) fn extract_list_pagination(xml: &str) -> Result<ListPagePagination, String> {
    let mut out = ListPagePagination::default();
    let mut root_depth = 0usize;
    let mut in_list_root = false;
    let mut capturing: Option<&'static str> = None;
    let mut buf = String::new();

    for token in iter_xml_tokens(xml) {
        match token {
            XmlToken::Open { local, self_close } => {
                if !in_list_root {
                    if local == "ListBucketResult" && !self_close {
                        in_list_root = true;
                        root_depth = 1;
                    }
                    continue;
                }
                if self_close {
                    if root_depth == 1 && local == "NextContinuationToken" {
                        out.next_continuation_token = Some(String::new());
                    }
                    continue;
                }
                root_depth += 1;
                if root_depth == 2 {
                    match local {
                        "IsTruncated" => {
                            capturing = Some("IsTruncated");
                            buf.clear();
                        }
                        "NextContinuationToken" => {
                            capturing = Some("NextContinuationToken");
                            buf.clear();
                        }
                        _ => {}
                    }
                }
            }
            XmlToken::Close { local } => {
                if !in_list_root {
                    continue;
                }
                if root_depth == 2
                    && let Some(field) = capturing.take()
                {
                    let decoded = decode_xml_entities(&buf)
                        .map_err(|e| format!("invalid XML entity in ListObjectsV2: {e}"))?;
                    let trimmed = decoded.trim();
                    match field {
                        "IsTruncated" => {
                            out.is_truncated = match trimmed.to_ascii_lowercase().as_str() {
                                "true" => Some(true),
                                "false" => Some(false),
                                _ => {
                                    return Err(format!(
                                        "invalid IsTruncated value '{trimmed}' in ListObjectsV2"
                                    ));
                                }
                            };
                        }
                        "NextContinuationToken" => {
                            out.next_continuation_token = Some(decoded);
                        }
                        _ => {}
                    }
                    buf.clear();
                }
                root_depth = root_depth.saturating_sub(1);
                if root_depth == 0 && local == "ListBucketResult" {
                    in_list_root = false;
                }
            }
            XmlToken::Text(t) => {
                if capturing.is_some() {
                    buf.push_str(t);
                }
            }
        }
    }

    Ok(out)
}

/// Extracts `<ETag>` from an S3 `CompleteMultipartUploadResult` XML body (if present).
pub(crate) fn extract_complete_multipart_etag(xml_bytes: &[u8]) -> Option<String> {
    let xml = std::str::from_utf8(xml_bytes).ok()?;
    let mut in_result = false;
    let mut depth = 0usize;
    let mut capturing = false;
    let mut buf = String::new();

    for token in iter_xml_tokens(xml) {
        match token {
            XmlToken::Open { local, self_close } => {
                if !in_result {
                    if local == "CompleteMultipartUploadResult" && !self_close {
                        in_result = true;
                        depth = 1;
                    }
                    continue;
                }
                if self_close {
                    continue;
                }
                depth += 1;
                if depth == 2 && local == "ETag" {
                    capturing = true;
                    buf.clear();
                }
            }
            XmlToken::Close { local } => {
                if !in_result {
                    continue;
                }
                if depth == 2 && capturing {
                    capturing = false;
                    let decoded = decode_xml_entities(buf.trim()).ok()?;
                    let trimmed = decoded.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                }
                depth = depth.saturating_sub(1);
                if depth == 0 && local == "CompleteMultipartUploadResult" {
                    in_result = false;
                }
            }
            XmlToken::Text(t) => {
                if capturing {
                    buf.push_str(t);
                }
            }
        }
    }
    None
}

enum XmlToken<'a> {
    Open { local: &'a str, self_close: bool },
    Close { local: &'a str },
    Text(&'a str),
}

fn iter_xml_tokens(xml: &str) -> Vec<XmlToken<'_>> {
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    let len = xml.len();
    while pos < len {
        let rest = &xml[pos..];
        let Some(lt_rel) = rest.find('<') else {
            tokens.push(XmlToken::Text(rest));
            break;
        };
        if lt_rel > 0 {
            tokens.push(XmlToken::Text(&rest[..lt_rel]));
            pos += lt_rel;
        }
        let after_lt = &xml[pos..];
        if let Some(rest) = after_lt.strip_prefix("<!--") {
            let Some(end) = rest.find("-->") else {
                break;
            };
            pos += 4 + end + 3;
            continue;
        }
        if let Some(rest) = after_lt.strip_prefix("<![CDATA[") {
            let Some(end) = rest.find("]]>") else {
                break;
            };
            tokens.push(XmlToken::Text(&rest[..end]));
            pos += 9 + end + 3;
            continue;
        }
        if let Some(rest) = after_lt.strip_prefix("<?") {
            let Some(end) = rest.find("?>") else {
                break;
            };
            pos += 2 + end + 2;
            continue;
        }
        if let Some(rest) = after_lt.strip_prefix("<!") {
            let Some(end) = rest.find('>') else {
                break;
            };
            pos += 2 + end + 1;
            continue;
        }
        let Some(gt_rel) = after_lt.find('>') else {
            break;
        };
        let raw_tag = after_lt[1..gt_rel].trim();
        pos += gt_rel + 1;
        if let Some(close_raw) = raw_tag.strip_prefix('/') {
            let name = close_raw.split_whitespace().next().unwrap_or("");
            let local = name.rsplit_once(':').map_or(name, |(_, l)| l);
            tokens.push(XmlToken::Close { local });
        } else if !raw_tag.is_empty() {
            let (body, self_close) = raw_tag
                .strip_suffix('/')
                .map_or((raw_tag, false), |s| (s.trim_end(), true));
            let name = body
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let local = name.rsplit_once(':').map_or(name, |(_, l)| l);
            tokens.push(XmlToken::Open { local, self_close });
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_empty_and_repeated_continuation_tokens() {
        let mut seen = HashSet::new();

        // Missing token while IsTruncated=true.
        let missing = b"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
        assert!(validate_list_v2_page(missing, None, &mut seen).is_err());

        // Empty token while IsTruncated=true.
        let empty = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>   </NextContinuationToken></ListBucketResult>";
        assert!(validate_list_v2_page(empty, None, &mut seen).is_err());

        // First valid token accepted, repeated token rejected.
        let p1 = b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-1</NextContinuationToken></ListBucketResult>";
        assert!(validate_list_v2_page(p1, None, &mut seen).is_ok());
        assert!(validate_list_v2_page(p1, Some("tok-1"), &mut seen).is_err());

        // Final page ok.
        let done = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
        assert!(validate_list_v2_page(done, Some("tok-1"), &mut seen).is_ok());
    }

    #[test]
    fn extracts_complete_multipart_etag() {
        let xml = br#"<?xml version="1.0"?><CompleteMultipartUploadResult><ETag>&quot;abc-3&quot;</ETag></CompleteMultipartUploadResult>"#;
        assert_eq!(
            extract_complete_multipart_etag(xml).as_deref(),
            Some("\"abc-3\"")
        );
    }
}
