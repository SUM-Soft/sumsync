//! Conditional Microsoft Graph v1.0 mutations, 0-byte `PUT .../content` carve-out,
//! `createUploadSession` `If-Match` plumbing, `create_dir_all`, streaming `read_stream`,
//! `compute_hash`, and `eTag`/`cTag` semantics (`docs/specs/onedrive.md` §5.2).
//!
//! # Safety Contract
//! No unconditional overwrite, delete, or move path exists for existing OneDrive items:
//! - `PATCH /items/{id}` (mtime updates and moves/renames) always passes a concrete `If-Match: <eTag>`.
//! - `DELETE /items/{id}` always passes a concrete `If-Match: <eTag>` and refuses non-empty folders.
//! - `POST .../createUploadSession` always passes `If-Match: <eTag>` on existing items and
//!   `@microsoft.graph.conflictBehavior: "fail"` on absent targets.
//! - 0-byte `PUT .../content` enforces `expected_target` via pre-check + `If-Match` / `conflictBehavior=fail`,
//!   verifies `QuickXorHash == "AAAAAAAAAAAAAAAAAAAAAAAAAAA="`, and updates `lastModifiedDateTime` via
//!   conditional `PATCH /items/{id}` capturing the refreshed `eTag`.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use reqwest::StatusCode;
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, HeaderValue, RANGE};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;
use sumsync_model::{
    ContentHash, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm,
    RelPath,
};
use sumsync_storage::{BoxAsyncRead, PreCommitHook, ResumeContext, StorageError, WriteReceipt};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use crate::delta::{
    DRIVE_ITEM_SELECT_QUERY, GraphDriveItem, PathLookup, ResolvedDriveItem,
    format_unix_ms_to_rfc3339, lookup_path, map_drive_item_to_resolved, parse_rfc3339_to_unix_ms,
};
use crate::endpoint::{encode_rel_path, percent_encode_segment};
use crate::error::{map_graph_error, parse_graph_error_body};
use crate::folder_cache::{FolderIdCache, ParentKey};
use crate::http::{GraphClient, GraphRequest};
use crate::quickxor::EMPTY_QUICK_XOR_HASH;
use crate::upload::validate_upload_session_url;
use crate::validate::validate_onedrive_path;

/// Active Microsoft Graph resumable upload session returned by `POST .../createUploadSession`.
///
/// The `upload_url` is a pre-authenticated capability URL wrapped in [`SecretString`] and is
/// strictly redacted in [`fmt::Debug`]. Consumed by milestone 6e chunked uploads.
#[derive(Clone)]
pub struct UploadSession {
    /// Pre-authenticated capability URL for chunk `PUT` and cancellation `DELETE` requests.
    pub upload_url: SecretString,
    /// UTC Unix epoch milliseconds when the upload session expires (`expirationDateTime`).
    pub session_expires_ms: i64,
    /// Server-reported expected byte ranges (e.g. `["0-"]`).
    pub next_expected_ranges: Vec<String>,
}

impl UploadSession {
    /// Converts this session into a [`ResumeContext`] suitable for checkpoint persistence.
    pub fn into_resume_context(self, bytes_transferred: u64) -> ResumeContext {
        ResumeContext {
            upload_session_url: self.upload_url,
            bytes_transferred,
            session_expires_ms: self.session_expires_ms,
        }
    }
}

impl fmt::Debug for UploadSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadSession")
            .field("upload_url", &"<redacted>")
            .field("session_expires_ms", &self.session_expires_ms)
            .field("next_expected_ranges", &self.next_expected_ranges)
            .finish()
    }
}

/// Returns `true` ONLY when both `cTag` values are present, non-empty, and identical.
///
/// Per `docs/specs/onedrive.md` §5.2, `cTag` is optional metadata (omitted for folders and
/// sometimes omitted by OneDrive for Business `/delta` feeds). A missing `cTag` MUST NEVER
/// be interpreted as "unchanged" — `ctags_confirm_unchanged(None, None)` is strictly `false`.
pub fn ctags_confirm_unchanged(previous: Option<&str>, current: Option<&str>) -> bool {
    match (previous, current) {
        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => a == b,
        _ => false,
    }
}

#[derive(Debug, Deserialize)]
struct GraphUploadSessionResponse {
    #[serde(rename = "uploadUrl", default)]
    upload_url: String,
    #[serde(rename = "expirationDateTime", default)]
    expiration_date_time: String,
    #[serde(rename = "nextExpectedRanges", default)]
    next_expected_ranges: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GraphProbeItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    folder: Option<serde_json::Value>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenCheckPage {
    #[serde(default)]
    value: Vec<serde_json::Value>,
}

/// Validates that an `eTag` is concrete, non-empty, non-wildcard (`*` is forbidden), and
/// contains valid HTTP header bytes so no unconditional mutation can slip through.
pub(crate) fn validate_if_match_etag<'a>(
    path: &RelPath,
    etag: Option<&'a str>,
) -> Result<&'a str, StorageError> {
    let Some(raw) = etag else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "missing eTag required for conditional Graph If-Match precondition".to_owned(),
        });
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "empty eTag is invalid for conditional Graph If-Match precondition".to_owned(),
        });
    }
    if trimmed == "*" {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "wildcard If-Match '*' is forbidden (no unconditional mutations allowed)"
                .to_owned(),
        });
    }
    if HeaderValue::from_str(trimmed).is_err() {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "eTag contains invalid HTTP header bytes".to_owned(),
        });
    }
    Ok(trimmed)
}

/// Ensures that an `expected.exists == true` precondition without an `eTag` still carries at
/// least one concrete item verifier so an unconstrained wildcard mutation cannot proceed.
const fn has_concrete_precondition(expected: &ExpectedEntryState) -> bool {
    expected.etag.is_some()
        || expected.file_id.is_some()
        || expected.ctag.is_some()
        || (expected.size.is_some() && expected.mtime_ms.is_some())
}

/// Verifies an [`ExpectedEntryState`] against a case-aware [`PathLookup`] result.
///
/// Enforces:
/// - `expected.exists == false` fails closed on exact matches, case-colliding siblings, and
///   unsupported remote items (e.g. `OneNote` packages).
/// - For [`EntryKind::Directory`], `size` and `mtime_ms` are NOT compared (`docs/specs/storage.md` §4).
/// - Missing `cTag` (`actual.ctag == None`) NEVER satisfies `expected.ctag == Some(...)`.
#[allow(clippy::too_many_lines)]
pub(crate) fn verify_expected_state(
    path: &RelPath,
    expected: &ExpectedEntryState,
    lookup: &PathLookup,
) -> Result<(), StorageError> {
    if !expected.exists {
        return match lookup {
            PathLookup::Absent => Ok(()),
            PathLookup::Exact(existing) => Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected entry to be absent, but {:?} exists",
                    existing.entry.kind
                ),
            }),
            PathLookup::CaseCollision { actual_name, .. } => {
                Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected entry to be absent, but case-colliding sibling '{actual_name}' exists"
                    ),
                })
            }
            PathLookup::UnsupportedItem { actual_name, .. } => {
                Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected entry to be absent, but remote item '{actual_name}' exists"
                    ),
                })
            }
        };
    }

    let PathLookup::Exact(actual) = lookup else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        });
    };

    if let Some(expected_kind) = expected.kind {
        if actual.entry.kind != expected_kind {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected kind {expected_kind:?}, found {:?}",
                    actual.entry.kind
                ),
            });
        }
    }

    // Spec (§4): for EntryKind::Directory, size and mtime_ms MUST NOT be compared because
    // creating/deleting children mutates parent directory timestamps.
    if actual.entry.kind != EntryKind::Directory {
        if let Some(expected_size) = expected.size {
            if actual.entry.size != expected_size {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("expected size {expected_size}, found {}", actual.entry.size),
                });
            }
        }
        if let Some(expected_mtime) = expected.mtime_ms {
            if actual.entry.mtime_ms != expected_mtime {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected mtime_ms {expected_mtime}, found {}",
                        actual.entry.mtime_ms
                    ),
                });
            }
        }
    }

    if let Some(ref expected_fid) = expected.file_id {
        if actual.entry.file_id.as_deref() != Some(expected_fid.as_str()) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected file_id '{expected_fid}', found {:?}",
                    actual.entry.file_id
                ),
            });
        }
    }

    if let Some(ref expected_etag) = expected.etag {
        let valid_etag = validate_if_match_etag(path, Some(expected_etag.as_str()))?;
        if actual.entry.etag.as_deref() != Some(valid_etag) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected etag '{valid_etag}', found {:?}",
                    actual.entry.etag
                ),
            });
        }
    }

    if let Some(ref expected_ctag) = expected.ctag {
        // Missing `cTag` (`None`) NEVER matches a concrete expected `cTag`.
        if actual.entry.ctag.as_deref() != Some(expected_ctag.as_str()) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected ctag '{expected_ctag}', found {:?}",
                    actual.entry.ctag
                ),
            });
        }
    }

    Ok(())
}

/// Updates `fileSystemInfo.lastModifiedDateTime` via `PATCH /items/{id}` with `If-Match: <eTag>`,
/// returning the updated [`FileEntry`] with its refreshed `eTag`.
pub(crate) async fn patch_mtime_if_match(
    client: &GraphClient,
    drive_prefix: &str,
    item_id: &str,
    path: &RelPath,
    mtime_ms: i64,
    etag: &str,
) -> Result<FileEntry, StorageError> {
    if item_id.trim().is_empty() {
        return Err(StorageError::Permanent(
            "patch_mtime_if_match requires a non-empty item_id".to_owned(),
        ));
    }
    let valid_etag = validate_if_match_etag(path, Some(etag))?;
    let last_modified = format_unix_ms_to_rfc3339(mtime_ms)?;

    let target = format!(
        "{drive_prefix}/items/{}?{DRIVE_ITEM_SELECT_QUERY}",
        percent_encode_segment(item_id)
    );
    let body = json!({
        "fileSystemInfo": {
            "lastModifiedDateTime": last_modified
        }
    });
    let req = GraphRequest::patch(target)
        .with_if_match(valid_etag)
        .with_context_path(path.clone())
        .with_json(&body)?;

    let resp = client.send_raw(req).await?;
    if resp.status == StatusCode::NOT_FOUND {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "HTTP 404 item missing before conditional PATCH lastModifiedDateTime: {}",
                resp.body_text()
            ),
        });
    }

    let item: GraphDriveItem = resp.into_result(Some(path))?.json()?;
    let resolved = map_drive_item_to_resolved(item, path)?;
    Ok(resolved.entry)
}

/// Creates a Microsoft Graph resumable upload session (`POST .../createUploadSession`) with
/// verified precondition plumbing (`docs/specs/onedrive.md` §5.2):
///
/// - Rejects `total_size == 0` (Microsoft Graph rejects 0-byte upload sessions; use the 0-byte
///   `PUT .../content` carve-out instead).
/// - When `expected_target.exists == true`, always sends `If-Match: <eTag>` on
///   `POST {drive_prefix}/items/{id}/createUploadSession` and maps `412` and `404` to
///   [`StorageError::PreconditionFailed`].
/// - When `expected_target.exists == false`, sends `@microsoft.graph.conflictBehavior: "fail"` on
///   `POST {drive_prefix}/root:/{full_path}:/createUploadSession` and maps `409` to
///   [`StorageError::PreconditionFailed`].
/// - Sets `item.fileSystemInfo.lastModifiedDateTime` directly in the session payload.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_upload_session(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    root_prefix_len: usize,
    path: &RelPath,
    total_size: u64,
    mtime_ms: i64,
    expected_target: &ExpectedEntryState,
) -> Result<UploadSession, StorageError> {
    if total_size == 0 {
        return Err(StorageError::Permanent(
            "Microsoft Graph rejects 0-byte createUploadSession; use the 0-byte PUT .../content carve-out"
                .to_owned(),
        ));
    }

    validate_onedrive_path(path, EntryKind::File, root_prefix_len)?;
    let last_modified = format_unix_ms_to_rfc3339(mtime_ms)?;

    let req = if expected_target.exists {
        if let Some(kind) = expected_target.kind {
            if kind != EntryKind::File {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "cannot overwrite non-file entry ({kind:?}) via createUploadSession"
                    ),
                });
            }
        }

        let (item_id, etag) = resolve_existing_file_for_conditional_op(
            client,
            drive_prefix,
            root_path,
            path,
            expected_target,
        )
        .await?;

        let target = format!(
            "{drive_prefix}/items/{}/createUploadSession",
            percent_encode_segment(&item_id)
        );
        let body = json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace",
                "fileSystemInfo": {
                    "lastModifiedDateTime": last_modified
                }
            }
        });
        GraphRequest::post(target)
            .with_if_match(etag)
            .with_context_path(path.clone())
            .with_json(&body)?
    } else {
        let full_path = join_root(root_path, path);
        let target = format!(
            "{drive_prefix}/root:/{}:/createUploadSession",
            encode_rel_path(&full_path)
        );
        let body = json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "fail",
                "fileSystemInfo": {
                    "lastModifiedDateTime": last_modified
                }
            }
        });
        GraphRequest::post(target)
            .with_context_path(path.clone())
            .with_json(&body)?
    };

    let resp = client.send_raw(req).await?;
    if expected_target.exists && resp.status == StatusCode::NOT_FOUND {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "HTTP 404 item missing before conditional createUploadSession: {}",
                resp.body_text()
            ),
        });
    }

    let session_resp: GraphUploadSessionResponse = resp.into_result(Some(path))?.json()?;
    let raw_url = session_resp.upload_url.trim();
    validate_upload_session_url(raw_url)?;

    let session_expires_ms = parse_rfc3339_to_unix_ms(&session_resp.expiration_date_time)?;

    Ok(UploadSession {
        upload_url: SecretString::from(raw_url.to_owned()),
        session_expires_ms,
        next_expected_ranges: session_resp.next_expected_ranges,
    })
}

/// 0-byte `PUT .../content` carve-out (`docs/specs/onedrive.md` §5.2):
///
/// 1. Drains/verifies the source stream is strictly 0 bytes (Invariant I12) and invokes `before_commit`.
/// 2. Enforces `expected_target` strictly (never allows `None` / unconditional overwrite):
///    - `exists == false`: verifies `PathLookup::Absent` and sends `PUT /root:/{path}:/content?@microsoft.graph.conflictBehavior=fail` (`Content-Length: 0`).
///    - `exists == true`: verifies live state via `lookup_path` and sends `PUT /items/{id}/content` with `If-Match: <eTag>` (`Content-Length: 0`).
/// 3. Verifies Graph's returned `size == 0` and `file.hashes.quickXorHash == "AAAAAAAAAAAAAAAAAAAAAAAAAAA="`.
/// 4. Sends conditional `PATCH /items/{id}` with `If-Match: <put_eTag>` to set `lastModifiedDateTime`,
///    capturing the refreshed `eTag` in [`WriteReceipt::entry`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn write_empty_file(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    root_prefix_len: usize,
    path: &RelPath,
    mtime_ms: i64,
    mut stream: BoxAsyncRead,
    expected_target: Option<&ExpectedEntryState>,
    before_commit: PreCommitHook,
) -> Result<WriteReceipt, StorageError> {
    validate_onedrive_path(path, EntryKind::File, root_prefix_len)?;
    // Validate timestamp formatting up front before any network mutations.
    let _ = format_unix_ms_to_rfc3339(mtime_ms)?;

    let Some(expected_target) = expected_target else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "OneDrive write_stream requires an explicit expected_target precondition (no unconditional overwrite)"
                .to_owned(),
        });
    };

    // Guard against mid-read source growth beyond 0 bytes (Invariant I12).
    let mut probe = [0u8; 1];
    let n = stream.read(&mut probe).await.map_err(|err| {
        StorageError::Transient(format!(
            "failed reading 0-byte source stream for '{path}': {err}"
        ))
    })?;
    if n > 0 {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: "0 bytes".to_owned(),
            actual: format!("at least {n} byte(s) (source grew during read)"),
        });
    }

    // Run PreCommitHook (source.stat stability guard, Invariant I12) BEFORE touching OneDrive.
    let source_hash = before_commit.run().await?;
    let expected_empty_hash = ContentHash::new(HashAlgorithm::QuickXor, EMPTY_QUICK_XOR_HASH)
        .expect("static empty QuickXorHash is valid");
    if let Some(ref src_hash) = source_hash {
        if src_hash.alg == HashAlgorithm::QuickXor && src_hash.value != EMPTY_QUICK_XOR_HASH {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: src_hash.value.clone(),
                actual: EMPTY_QUICK_XOR_HASH.to_owned(),
            });
        }
    }

    // Enforce target precondition strictly before sending PUT .../content (which is not
    // documented as guaranteed conditional on Graph).
    let put_req = if expected_target.exists {
        if let Some(kind) = expected_target.kind {
            if kind != EntryKind::File {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("cannot overwrite non-file entry ({kind:?}) with 0-byte file"),
                });
            }
        }
        if expected_target.etag.is_none() && !has_concrete_precondition(expected_target) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "expected_target must specify eTag or concrete item metadata (no unconditional overwrite)"
                    .to_owned(),
            });
        }

        let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
        verify_expected_state(path, expected_target, &lookup)?;
        let PathLookup::Exact(actual) = lookup else {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "expected target file to exist, but it is absent".to_owned(),
            });
        };
        if actual.entry.kind != EntryKind::File {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "cannot overwrite non-file entry ({:?}) with 0-byte file",
                    actual.entry.kind
                ),
            });
        }

        let etag = validate_if_match_etag(
            path,
            expected_target
                .etag
                .as_deref()
                .or(actual.entry.etag.as_deref()),
        )?;

        let target = format!(
            "{drive_prefix}/items/{}/content?{DRIVE_ITEM_SELECT_QUERY}",
            percent_encode_segment(&actual.item_id)
        );
        GraphRequest::put(target)
            .with_if_match(etag)
            .with_context_path(path.clone())
            .with_body("application/octet-stream", Bytes::new())
            .with_header(CONTENT_LENGTH, HeaderValue::from_static("0"))
    } else {
        let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
        verify_expected_state(path, expected_target, &lookup)?;

        let full_path = join_root(root_path, path);
        let target = format!(
            "{drive_prefix}/root:/{}:/content?@microsoft.graph.conflictBehavior=fail&{DRIVE_ITEM_SELECT_QUERY}",
            encode_rel_path(&full_path)
        );
        GraphRequest::put(target)
            .with_context_path(path.clone())
            .with_body("application/octet-stream", Bytes::new())
            .with_header(CONTENT_LENGTH, HeaderValue::from_static("0"))
    };

    let put_resp = client.send_raw(put_req).await?;
    if expected_target.exists && put_resp.status == StatusCode::NOT_FOUND {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "HTTP 404 item missing before 0-byte PUT .../content: {}",
                put_resp.body_text()
            ),
        });
    }

    let put_item: GraphDriveItem = put_resp.into_result(Some(path))?.json()?;
    let put_resolved = map_drive_item_to_resolved(put_item, path)?;

    if put_resolved.entry.kind != EntryKind::File {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: "File".to_owned(),
            actual: format!("{:?}", put_resolved.entry.kind),
        });
    }
    if put_resolved.entry.size != 0 {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: "0".to_owned(),
            actual: put_resolved.entry.size.to_string(),
        });
    }
    match put_resolved.entry.hash.as_ref() {
        Some(h) if h.alg == HashAlgorithm::QuickXor && h.value == EMPTY_QUICK_XOR_HASH => {}
        Some(other) => {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: EMPTY_QUICK_XOR_HASH.to_owned(),
                actual: other.value.clone(),
            });
        }
        None => {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: EMPTY_QUICK_XOR_HASH.to_owned(),
                actual: "<missing quickXorHash>".to_owned(),
            });
        }
    }

    // Step 2 of 0-byte carve-out: PATCH lastModifiedDateTime using the PUT response's eTag,
    // capturing the refreshed eTag returned by PATCH.
    let put_etag = validate_if_match_etag(path, put_resolved.entry.etag.as_deref())?;
    let mut patched = patch_mtime_if_match(
        client,
        drive_prefix,
        &put_resolved.item_id,
        path,
        mtime_ms,
        put_etag,
    )
    .await?;

    if patched.kind != EntryKind::File || patched.size != 0 {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: "0-byte File".to_owned(),
            actual: format!("{:?} ({} bytes)", patched.kind, patched.size),
        });
    }
    match patched.hash.as_ref() {
        Some(h) if h.alg == HashAlgorithm::QuickXor && h.value == EMPTY_QUICK_XOR_HASH => {}
        Some(other) => {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: EMPTY_QUICK_XOR_HASH.to_owned(),
                actual: other.value.clone(),
            });
        }
        None => {
            // Graph may omit unchanged file.hashes on metadata-only PATCH; retain the hash
            // verified immediately prior under the same If-Match eTag.
            patched.hash = Some(expected_empty_hash.clone());
        }
    }

    Ok(WriteReceipt {
        entry: patched,
        bytes_written: 0,
        verified_hash: Some(expected_empty_hash),
    })
}

/// Conditionally moves/renames an entry via `PATCH /items/{id}` with `If-Match: <eTag>`,
/// enforcing both `expected_source` and `expected_target` (`docs/specs/onedrive.md` §5.2).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn move_entry(
    client: &GraphClient,
    endpoint_id: &str,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    capabilities: &EndpointCapabilities,
    folder_cache: &FolderIdCache,
    from: &RelPath,
    to: &RelPath,
    expected_source: &ExpectedEntryState,
    expected_target: &ExpectedEntryState,
) -> Result<FileEntry, StorageError> {
    if !expected_source.exists {
        return Err(StorageError::PreconditionFailed {
            path: from.clone(),
            reason: "move_entry_if_unchanged requires expected_source.exists == true".to_owned(),
        });
    }
    if expected_source.kind == Some(EntryKind::Symlink) {
        return Err(StorageError::PreconditionFailed {
            path: from.clone(),
            reason: "OneDrive does not support symlink entries".to_owned(),
        });
    }

    if capabilities.is_case_only_rename(from, to) && !capabilities.supports_case_only_rename {
        return Err(StorageError::Unsupported {
            endpoint: endpoint_id.to_owned(),
            op: "case_only_rename".to_owned(),
        });
    }

    // Self-move: verify both preconditions against current state and return unchanged entry.
    if from == to {
        let lookup = lookup_path(client, drive_prefix, root_path, from).await?;
        verify_expected_state(from, expected_source, &lookup)?;
        verify_expected_state(to, expected_target, &lookup)?;
        let PathLookup::Exact(actual) = lookup else {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "move source does not exist".to_owned(),
            });
        };
        return Ok(actual.entry);
    }

    // Resolve source item_id, concrete eTag, and kind.
    // Gate the unverified fast path strictly on `!expected_target.exists`: whenever replacing an
    // existing target (which must be conditionally deleted before PATCHing `from`), always verify
    // `from` via `lookup_path` + `verify_expected_state` first so a stale or missing source never
    // deletes `to` (Invariant I2).
    let (source_id, source_etag, source_kind) = if let (false, Some(kind), Some(id), Some(etag)) = (
        expected_target.exists,
        expected_source.kind,
        expected_source
            .file_id
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        expected_source.etag.as_deref(),
    ) {
        let valid_etag = validate_if_match_etag(from, Some(etag))?;
        (id.to_owned(), valid_etag.to_owned(), kind)
    } else {
        if let Some(etag) = expected_source.etag.as_deref() {
            let _ = validate_if_match_etag(from, Some(etag))?;
        } else if !has_concrete_precondition(expected_source) {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "expected_source must specify eTag or concrete item metadata (no unconditional move)"
                    .to_owned(),
            });
        }
        let src_lookup = lookup_path(client, drive_prefix, root_path, from).await?;
        verify_expected_state(from, expected_source, &src_lookup)?;
        let PathLookup::Exact(actual) = src_lookup else {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "move source does not exist".to_owned(),
            });
        };
        let etag = validate_if_match_etag(
            from,
            expected_source
                .etag
                .as_deref()
                .or(actual.entry.etag.as_deref()),
        )?;
        (actual.item_id, etag.to_owned(), actual.entry.kind)
    };

    validate_onedrive_path(to, source_kind, capabilities.root_prefix_len)?;

    if source_kind == EntryKind::Directory && to.is_descendant_of(from) {
        return Err(StorageError::Permanent(format!(
            "cannot move directory '{from}' into its own descendant '{to}'"
        )));
    }

    // Resolve destination parent folder ID when moving across directories BEFORE any mutation.
    let (mut dest_parent_id, mut used_cached_dest_parent) = if from.parent() == to.parent() {
        (None, false)
    } else {
        let cached = match to.parent() {
            Some(parent_rel) => folder_cache.resolve_path(&parent_rel),
            None => folder_cache.root_item_id(),
        };
        if let Some(pid) = cached {
            (Some(pid), true)
        } else {
            let live_pid =
                resolve_parent_folder_id(client, drive_prefix, root_path, folder_cache, to).await?;
            (Some(live_pid), false)
        }
    };

    // Enforce expected_target strictly (no-clobber when exists == false; conditional DELETE with
    // If-Match when exists == true so no unconditional overwrite can occur).
    let target_to_delete = if expected_target.exists {
        if expected_target.etag.is_none() && !has_concrete_precondition(expected_target) {
            return Err(StorageError::PreconditionFailed {
                path: to.clone(),
                reason: "expected_target must specify eTag or concrete item metadata (no unconditional overwrite)"
                    .to_owned(),
            });
        }
        let target_lookup = lookup_path(client, drive_prefix, root_path, to).await?;
        verify_expected_state(to, expected_target, &target_lookup)?;
        let PathLookup::Exact(target_actual) = target_lookup else {
            return Err(StorageError::PreconditionFailed {
                path: to.clone(),
                reason: "expected move target to exist, but it is absent".to_owned(),
            });
        };
        if target_actual.entry.kind == EntryKind::Directory {
            return Err(StorageError::PreconditionFailed {
                path: to.clone(),
                reason: "cannot overwrite an existing directory via move".to_owned(),
            });
        }
        if source_kind == EntryKind::Directory {
            return Err(StorageError::PreconditionFailed {
                path: to.clone(),
                reason: "cannot replace a non-directory entry with a directory via move".to_owned(),
            });
        }
        if target_actual.item_id == source_id {
            return Err(StorageError::PreconditionFailed {
                path: to.clone(),
                reason: "move source and target resolved to the same item_id".to_owned(),
            });
        }
        let target_etag = validate_if_match_etag(
            to,
            expected_target
                .etag
                .as_deref()
                .or(target_actual.entry.etag.as_deref()),
        )?;
        Some((target_actual.item_id, target_etag.to_owned()))
    } else {
        let target_lookup = lookup_path(client, drive_prefix, root_path, to).await?;
        verify_expected_state(to, expected_target, &target_lookup)?;
        None
    };

    if let Some((target_id, target_etag)) = target_to_delete {
        send_conditional_delete(client, drive_prefix, &target_id, &target_etag, to).await?;
    }

    // Build PATCH /items/{source_id} with If-Match: <source_etag> and conflictBehavior: fail.
    let target = format!(
        "{drive_prefix}/items/{}?{DRIVE_ITEM_SELECT_QUERY}",
        percent_encode_segment(&source_id)
    );
    let resp = loop {
        let mut payload = serde_json::Map::new();
        payload.insert(
            "name".to_owned(),
            serde_json::Value::String(to.file_name().to_owned()),
        );
        payload.insert(
            "@microsoft.graph.conflictBehavior".to_owned(),
            serde_json::Value::String("fail".to_owned()),
        );
        if let Some(ref parent_id) = dest_parent_id {
            payload.insert("parentReference".to_owned(), json!({ "id": parent_id }));
        }

        let req = GraphRequest::patch(target.clone())
            .with_if_match(source_etag.clone())
            .with_context_path(from.clone())
            .with_json(&serde_json::Value::Object(payload))?;

        let resp = client.send_raw(req).await?;
        if resp.status == StatusCode::NOT_FOUND && used_cached_dest_parent {
            used_cached_dest_parent = false;
            if let Some(parent_rel) = to.parent() {
                folder_cache.invalidate_chain(&parent_rel);
            }
            if let Ok(live_pid) =
                resolve_parent_folder_id(client, drive_prefix, root_path, folder_cache, to).await
            {
                if dest_parent_id.as_deref() != Some(live_pid.as_str()) {
                    dest_parent_id = Some(live_pid);
                    continue;
                }
            }
        }
        break resp;
    };

    if resp.status == StatusCode::NOT_FOUND {
        folder_cache.invalidate_path(from);
        return Err(StorageError::PreconditionFailed {
            path: from.clone(),
            reason: format!(
                "HTTP 404 source item missing before conditional PATCH move: {}",
                resp.body_text()
            ),
        });
    }
    if resp.status == StatusCode::CONFLICT {
        return Err(map_graph_error(
            resp.status,
            &resp.body_text(),
            None,
            Some(to),
        ));
    }

    let item: GraphDriveItem = resp.into_result(Some(from))?.json()?;
    let resolved = map_drive_item_to_resolved(item, to)?;
    folder_cache.invalidate_path(from);
    folder_cache.invalidate_path(to);
    Ok(resolved.entry)
}

/// Conditionally deletes an item via `DELETE /items/{id}` with `If-Match: <eTag>`
/// (`docs/specs/onedrive.md` §5.2).
///
/// - Enforces non-empty directory protection (never recursively wipes a non-empty folder,
///   protecting Invariant I10 & I2).
/// - Maps `412 Precondition Failed` and `404 Not Found` (when `expected.exists == true`) to
///   [`StorageError::PreconditionFailed`].
/// - Idempotent `Ok(())` when `expected.exists == false` and the path is confirmed absent.
pub(crate) async fn delete_entry(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    folder_cache: &FolderIdCache,
    path: &RelPath,
    expected: &ExpectedEntryState,
) -> Result<(), StorageError> {
    if !expected.exists {
        let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
        verify_expected_state(path, expected, &lookup)?;
        return Ok(());
    }

    if expected.kind == Some(EntryKind::Symlink) {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "OneDrive does not support symlink entries".to_owned(),
        });
    }

    // Fast path ONLY for confirmed regular files carrying both item_id and concrete eTag:
    // Graph enforces `If-Match` atomically on `DELETE /items/{id}`.
    if expected.kind == Some(EntryKind::File) {
        if let (Some(id), Some(etag)) = (
            expected.file_id.as_deref().filter(|s| !s.trim().is_empty()),
            expected.etag.as_deref(),
        ) {
            let valid_etag = validate_if_match_etag(path, Some(etag))?;
            let res = send_conditional_delete(client, drive_prefix, id, valid_etag, path).await;
            folder_cache.invalidate_path(path);
            return res;
        }
    }

    if expected.etag.is_none() && !has_concrete_precondition(expected) {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected delete precondition must specify eTag or concrete item metadata (no unconditional delete)"
                .to_owned(),
        });
    }

    let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
    verify_expected_state(path, expected, &lookup)?;
    let PathLookup::Exact(actual) = lookup else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        });
    };

    // Guard against Microsoft Graph's recursive folder DELETE semantics (Invariants I2 & I10):
    // refuse to delete any non-empty directory.
    if actual.entry.kind == EntryKind::Directory {
        ensure_directory_is_empty(client, drive_prefix, &actual, path).await?;
    }

    let valid_etag = validate_if_match_etag(
        path,
        expected.etag.as_deref().or(actual.entry.etag.as_deref()),
    )?;

    let res =
        send_conditional_delete(client, drive_prefix, &actual.item_id, valid_etag, path).await;
    if res.is_ok() || matches!(res, Err(StorageError::PreconditionFailed { .. })) {
        folder_cache.invalidate_path(path);
    }
    res
}

/// Recursively creates directories along `path` using `@microsoft.graph.conflictBehavior: "fail"`,
/// reusing cached `(parent_key, segment) -> item_id` ancestor mappings to avoid redundant
/// root-to-leaf traversals, invalidating and retrying cleanly on stale `404` / conflict races,
/// and returning the live [`FileEntry`] for `path` (eliminating redundant post-creation `stat()`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn create_dir_all_with_entry(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    root_prefix_len: usize,
    folder_cache: &FolderIdCache,
    path: &RelPath,
) -> Result<FileEntry, StorageError> {
    validate_onedrive_path(path, EntryKind::Directory, root_prefix_len)?;

    let segments: Vec<&str> = path.segments().collect();
    let last_idx = segments.len().saturating_sub(1);

    for attempt in 0..2 {
        let allow_cache = attempt == 0;
        let mut used_cache = false;
        let mut current_rel: Option<RelPath> = None;
        let mut parent_key = folder_cache.root_parent_key();
        let mut parent_id: Option<String> = match &parent_key {
            ParentKey::ItemId(id) => Some(id.clone()),
            ParentKey::SyncRoot => None,
        };
        let mut leaf_entry: Option<FileEntry> = None;
        let mut retry_uncached = false;

        for (idx, &seg) in segments.iter().enumerate() {
            let seg_rel = RelPath::from_segments([seg]).map_err(|err| {
                StorageError::Permanent(format!("invalid directory segment '{seg}': {err}"))
            })?;
            let step_rel = match current_rel {
                None => seg_rel,
                Some(ref prev) => prev.join_path(&seg_rel),
            };

            // Reuse cached `(parent_key, exact_nfc_segment) -> item_id` for strict ancestors so
            // creating nested directories skips already-resolved parent segments.
            if allow_cache && idx < last_idx {
                if let Some(cached_id) = folder_cache.get_child(&parent_key, seg) {
                    used_cache = true;
                    parent_key = ParentKey::ItemId(cached_id.clone());
                    parent_id = Some(cached_id);
                    current_rel = Some(step_rel);
                    continue;
                }
            }

            let target = if let Some(ref pid) = parent_id {
                format!(
                    "{drive_prefix}/items/{}/children?{DRIVE_ITEM_SELECT_QUERY}",
                    percent_encode_segment(pid)
                )
            } else if let Some(root) = root_path {
                format!(
                    "{drive_prefix}/root:/{}:/children?{DRIVE_ITEM_SELECT_QUERY}",
                    encode_rel_path(root)
                )
            } else {
                format!("{drive_prefix}/root/children?{DRIVE_ITEM_SELECT_QUERY}")
            };

            let body = json!({
                "name": seg,
                "folder": {},
                "@microsoft.graph.conflictBehavior": "fail"
            });
            let req = GraphRequest::post(target)
                .with_context_path(step_rel.clone())
                .with_json(&body)?;

            let resp = client.send_raw(req).await?;
            if resp.status.is_success() {
                let created: GraphDriveItem = resp.json()?;
                let resolved = map_drive_item_to_resolved(created, &step_rel)?;
                if resolved.entry.kind != EntryKind::Directory {
                    return Err(StorageError::Permanent(format!(
                        "Graph folder creation for '{step_rel}' returned non-directory item"
                    )));
                }
                folder_cache.insert_child(parent_key.clone(), seg, resolved.item_id.clone());
                parent_key = ParentKey::ItemId(resolved.item_id.clone());
                parent_id = Some(resolved.item_id);
                if idx == last_idx {
                    leaf_entry = Some(resolved.entry);
                }
            } else if resp.status == StatusCode::NOT_FOUND && used_cache {
                // Cached ancestor folder ID was deleted or invalidated remotely: evict chain and
                // retry cleanly from root without cache.
                folder_cache.invalidate_chain(path);
                retry_uncached = true;
                break;
            } else if is_name_conflict(resp.status, &resp.body_text()) {
                let lookup = lookup_path(client, drive_prefix, root_path, &step_rel).await?;
                match lookup {
                    PathLookup::Exact(existing) if existing.entry.kind == EntryKind::Directory => {
                        // Idempotent on existing exact folder; populate cache for descendants.
                        folder_cache.insert_child(
                            parent_key.clone(),
                            seg,
                            existing.item_id.clone(),
                        );
                        parent_key = ParentKey::ItemId(existing.item_id.clone());
                        parent_id = Some(existing.item_id);
                        if idx == last_idx {
                            leaf_entry = Some(existing.entry);
                        }
                    }
                    PathLookup::Exact(existing) => {
                        return Err(StorageError::PreconditionFailed {
                            path: step_rel,
                            reason: format!(
                                "path component already exists and is not a directory ({:?})",
                                existing.entry.kind
                            ),
                        });
                    }
                    PathLookup::CaseCollision { actual_name, .. } => {
                        return Err(StorageError::PreconditionFailed {
                            path: step_rel,
                            reason: format!(
                                "case-colliding sibling '{actual_name}' exists when creating directory"
                            ),
                        });
                    }
                    PathLookup::UnsupportedItem { actual_name, .. } => {
                        return Err(StorageError::PreconditionFailed {
                            path: step_rel,
                            reason: format!(
                                "unsupported remote item '{actual_name}' exists at directory path"
                            ),
                        });
                    }
                    PathLookup::Absent => {
                        if used_cache {
                            folder_cache.invalidate_chain(path);
                            retry_uncached = true;
                            break;
                        }
                        return Err(StorageError::PreconditionFailed {
                            path: step_rel,
                            reason: "concurrent conflict while creating directory (conflicting item disappeared)"
                                .to_owned(),
                        });
                    }
                }
            } else {
                return Err(resp.into_result(Some(&step_rel)).unwrap_err());
            }

            current_rel = Some(step_rel);
        }

        if !retry_uncached {
            return leaf_entry.ok_or_else(|| {
                StorageError::Permanent(format!(
                    "create_dir_all_with_entry produced no leaf entry for '{path}'"
                ))
            });
        }
    }

    Err(StorageError::Transient(format!(
        "failed creating directory '{path}' after stale folder-ID cache invalidation"
    )))
}

/// Streams file bytes starting at `offset` via `GET /items/{id}/content` (following Graph's
/// `302 Found` redirect to the pre-authenticated download endpoint without leaking bearer auth
/// or buffering the file whole in RAM).
pub(crate) async fn read_stream(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
    offset: u64,
) -> Result<BoxAsyncRead, StorageError> {
    let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
    let PathLookup::Exact(actual) = lookup else {
        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
    };
    if actual.entry.kind != EntryKind::File {
        return Err(StorageError::Permanent(format!(
            "cannot read_stream non-file entry '{path}' ({:?})",
            actual.entry.kind
        )));
    }
    if offset > actual.entry.size {
        return Err(StorageError::Permanent(format!(
            "read offset {offset} exceeds file length {} for '{path}'",
            actual.entry.size
        )));
    }
    if actual.entry.size == 0 || offset == actual.entry.size {
        return Ok(Box::pin(tokio::io::empty()));
    }

    let target = format!(
        "{drive_prefix}/items/{}/content",
        percent_encode_segment(&actual.item_id)
    );
    let mut req = GraphRequest::get(target).with_context_path(path.clone());
    if offset > 0 {
        let range_val = HeaderValue::from_str(&format!("bytes={offset}-")).map_err(|_| {
            StorageError::Permanent(format!("invalid Range header for offset {offset}"))
        })?;
        req = req.with_header(RANGE, range_val);
    }

    let resp = client.send_stream(req).await?;
    if offset == 0 {
        return Ok(resp.reader);
    }

    match resp.status {
        StatusCode::PARTIAL_CONTENT => {
            if let Some(raw_cr) = resp.headers.get(CONTENT_RANGE) {
                let cr = raw_cr.to_str().map_err(|_| {
                    StorageError::Permanent(format!(
                        "invalid Content-Range header on partial download for '{path}'"
                    ))
                })?;
                if !content_range_starts_at(cr, offset) {
                    return Err(StorageError::Permanent(format!(
                        "unexpected Content-Range '{cr}' for requested offset {offset} on '{path}'"
                    )));
                }
            }
            Ok(resp.reader)
        }
        StatusCode::OK => Ok(Box::pin(SkipLeadingReader {
            inner: resp.reader,
            remaining: offset,
            scratch: vec![0u8; 8192],
        })),
        other => Err(StorageError::Permanent(format!(
            "unexpected HTTP {} status for ranged read_stream on '{path}'",
            other.as_u16()
        ))),
    }
}

/// Returns the Graph-provided `QuickXorHash` for `path`.
///
/// - Rejects any algorithm other than [`HashAlgorithm::QuickXor`] with [`StorageError::Unsupported`].
/// - NEVER treats `eTag` or `cTag` as a content hash.
pub(crate) async fn compute_hash(
    client: &GraphClient,
    endpoint_id: &str,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
    alg: HashAlgorithm,
) -> Result<ContentHash, StorageError> {
    if alg != HashAlgorithm::QuickXor {
        return Err(StorageError::Unsupported {
            endpoint: endpoint_id.to_owned(),
            op: format!("compute_hash({alg:?})"),
        });
    }

    let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
    let PathLookup::Exact(actual) = lookup else {
        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
    };
    if actual.entry.kind != EntryKind::File {
        return Err(StorageError::Permanent(format!(
            "cannot compute_hash on non-file entry '{path}' ({:?})",
            actual.entry.kind
        )));
    }

    match actual.entry.hash {
        Some(hash) if hash.alg == HashAlgorithm::QuickXor => Ok(hash),
        _ => Err(StorageError::Permanent(format!(
            "OneDrive item '{path}' did not include file.hashes.quickXorHash"
        ))),
    }
}

async fn resolve_existing_file_for_conditional_op(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
    expected: &ExpectedEntryState,
) -> Result<(String, String), StorageError> {
    if let (Some(id), Some(etag)) = (
        expected.file_id.as_deref().filter(|s| !s.trim().is_empty()),
        expected.etag.as_deref(),
    ) {
        let valid_etag = validate_if_match_etag(path, Some(etag))?;
        return Ok((id.to_owned(), valid_etag.to_owned()));
    }

    if expected.etag.is_none() && !has_concrete_precondition(expected) {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected_target must specify eTag or concrete item metadata (no unconditional overwrite)"
                .to_owned(),
        });
    }

    let lookup = lookup_path(client, drive_prefix, root_path, path).await?;
    verify_expected_state(path, expected, &lookup)?;
    let PathLookup::Exact(actual) = lookup else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected target file to exist, but it is absent".to_owned(),
        });
    };
    if actual.entry.kind != EntryKind::File {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "expected regular file for conditional upload session, found {:?}",
                actual.entry.kind
            ),
        });
    }

    let valid_etag = validate_if_match_etag(
        path,
        expected.etag.as_deref().or(actual.entry.etag.as_deref()),
    )?;
    Ok((actual.item_id, valid_etag.to_owned()))
}

async fn send_conditional_delete(
    client: &GraphClient,
    drive_prefix: &str,
    item_id: &str,
    etag: &str,
    path: &RelPath,
) -> Result<(), StorageError> {
    let valid_etag = validate_if_match_etag(path, Some(etag))?;
    let target = format!("{drive_prefix}/items/{}", percent_encode_segment(item_id));
    let req = GraphRequest::delete(target)
        .with_if_match(valid_etag)
        .with_context_path(path.clone());

    let resp = client.send_raw(req).await?;
    if resp.status == StatusCode::NOT_FOUND {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "HTTP 404 item missing before conditional DELETE: {}",
                resp.body_text()
            ),
        });
    }

    let _ = resp.into_result(Some(path))?;
    Ok(())
}

async fn ensure_directory_is_empty(
    client: &GraphClient,
    drive_prefix: &str,
    dir: &ResolvedDriveItem,
    path: &RelPath,
) -> Result<(), StorageError> {
    if let Some(count) = dir.folder_child_count {
        if count > 0 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("cannot delete non-empty directory ({count} children)"),
            });
        }
        return Ok(());
    }

    // `folder.childCount` was omitted by Graph: explicitly probe for at least one child.
    let target = format!(
        "{drive_prefix}/items/{}/children?$top=1&$select=id",
        percent_encode_segment(&dir.item_id)
    );
    let page: GraphChildrenCheckPage = client.get_json(target, Some(path.clone())).await?;
    if !page.value.is_empty() {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "cannot delete non-empty directory".to_owned(),
        });
    }
    Ok(())
}

async fn resolve_parent_folder_id(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    folder_cache: &FolderIdCache,
    target_path: &RelPath,
) -> Result<String, StorageError> {
    match target_path.parent() {
        Some(parent_rel) => {
            let lookup = lookup_path(client, drive_prefix, root_path, &parent_rel).await?;
            match lookup {
                PathLookup::Exact(item) if item.entry.kind == EntryKind::Directory => {
                    Ok(item.item_id)
                }
                PathLookup::Exact(item) => Err(StorageError::Permanent(format!(
                    "destination parent '{parent_rel}' is not a directory ({:?})",
                    item.entry.kind
                ))),
                _ => Err(StorageError::Permanent(format!(
                    "destination parent directory '{parent_rel}' does not exist"
                ))),
            }
        }
        None => {
            // Destination is directly under the sync root (`root_path` or drive `/root`).
            if let Some(root) = root_path {
                let lookup = lookup_path(client, drive_prefix, None, root).await?;
                match lookup {
                    PathLookup::Exact(item) if item.entry.kind == EntryKind::Directory => {
                        folder_cache.set_root_item_id(item.item_id.clone());
                        Ok(item.item_id)
                    }
                    _ => Err(StorageError::RootUnavailable(format!(
                        "OneDrive subfolder sync root '{root}' is unavailable"
                    ))),
                }
            } else {
                let target = format!("{drive_prefix}/root?$select=id,folder,deleted");
                let resp = client.send_raw(GraphRequest::get(target)).await?;
                if resp.status == StatusCode::NOT_FOUND {
                    return Err(StorageError::RootUnavailable(
                        "OneDrive drive root not found (HTTP 404)".to_owned(),
                    ));
                }
                let root_item: GraphProbeItem = resp.into_result(None)?.json()?;
                if root_item.id.trim().is_empty()
                    || root_item.deleted.is_some()
                    || root_item.folder.is_none()
                {
                    return Err(StorageError::RootUnavailable(
                        "OneDrive drive root is unavailable or not a folder".to_owned(),
                    ));
                }
                folder_cache.set_root_item_id(root_item.id.clone());
                Ok(root_item.id)
            }
        }
    }
}

fn join_root(root_path: Option<&RelPath>, path: &RelPath) -> RelPath {
    match root_path {
        Some(root) => root.join_path(path),
        None => path.clone(),
    }
}

fn is_name_conflict(status: StatusCode, body: &str) -> bool {
    status == StatusCode::CONFLICT
        || parse_graph_error_body(body).is_some_and(|e| e.has_code("nameAlreadyExists"))
}

fn content_range_starts_at(header_val: &str, expected_offset: u64) -> bool {
    let trimmed = header_val.trim();
    let Some(rest) = trimmed
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bytes "))
        .map(|_| trimmed[6..].trim_start())
    else {
        return false;
    };
    let Some((start_str, _)) = rest.split_once('-') else {
        return false;
    };
    start_str.trim().parse::<u64>().ok() == Some(expected_offset)
}

/// Discards the leading `remaining` bytes from an underlying [`BoxAsyncRead`] when a server
/// ignores `Range` and responds with `200 OK`. Returns `UnexpectedEof` if the stream terminates
/// before `remaining` bytes are skipped.
struct SkipLeadingReader {
    inner: BoxAsyncRead,
    remaining: u64,
    scratch: Vec<u8>,
}

impl AsyncRead for SkipLeadingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.remaining > 0 {
            let max_chunk = usize::try_from(this.remaining)
                .unwrap_or(this.scratch.len())
                .min(this.scratch.len());
            let mut tmp = ReadBuf::new(&mut this.scratch[..max_chunk]);
            match this.inner.as_mut().poll_read(cx, &mut tmp) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let read_len = tmp.filled().len();
                    if read_len == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "download stream ended before requested byte offset",
                        )));
                    }
                    this.remaining -= read_len as u64;
                }
            }
        }
        this.inner.as_mut().poll_read(cx, buf)
    }
}
