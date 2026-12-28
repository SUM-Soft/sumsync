//! Microsoft Graph v1.0 `/delta` scan, recursive `children` subtree enumeration, `stat()`,
//! `DriveItem` mapping, and RFC 3339 timestamp parsing (`docs/specs/onedrive.md` §5.2).
//!
//! # Strict DAG Contract
//! This module performs ZERO SQLite / `sumsync-state` operations.
//! [`crate::OneDriveEndpoint`]'s `/delta` scan returns a
//! pathless, last-occurrence-deduplicated [`DeltaBatch`] that `sumsync-runner` merges against
//! `remote_item_index` in memory and commits in one short SQLite transaction.

use std::collections::{HashMap, HashSet, VecDeque};

use reqwest::StatusCode;
use serde::Deserialize;
use sumsync_model::{
    ContentHash, DeltaBatch, DeltaItem, EntryKind, FileEntry, HashAlgorithm, RelPath,
    RemoteItemMetadata,
};
use sumsync_storage::{ScanOptions, StorageError};

use crate::endpoint::{encode_rel_path, percent_encode_segment};
use crate::http::{GraphClient, GraphRequest};

/// Graph `$select` clause requesting all `DriveItem` facets required by SumSync.
pub(crate) const DRIVE_ITEM_SELECT_QUERY: &str = "$select=id,name,parentReference,file,folder,package,deleted,eTag,cTag,size,fileSystemInfo,lastModifiedDateTime,root";

#[derive(Debug, Deserialize)]
struct GraphDeltaPage {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink", default)]
    delta_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenPage {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphDriveItem {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(rename = "parentReference", default)]
    pub(crate) parent_reference: Option<GraphParentReference>,
    #[serde(default)]
    pub(crate) file: Option<GraphFileFacet>,
    #[serde(default)]
    pub(crate) folder: Option<GraphFolderFacet>,
    #[serde(default)]
    pub(crate) package: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) root: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) deleted: Option<serde_json::Value>,
    #[serde(rename = "eTag", default)]
    pub(crate) etag: Option<String>,
    #[serde(rename = "cTag", default)]
    pub(crate) ctag: Option<String>,
    #[serde(default)]
    pub(crate) size: Option<i64>,
    #[serde(rename = "fileSystemInfo", default)]
    pub(crate) file_system_info: Option<GraphFileSystemInfo>,
    #[serde(rename = "lastModifiedDateTime", default)]
    pub(crate) last_modified_date_time: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphFolderFacet {
    #[serde(rename = "childCount", default)]
    pub(crate) child_count: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphParentReference {
    #[serde(default)]
    pub(crate) id: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphFileFacet {
    #[serde(default)]
    pub(crate) hashes: Option<GraphHashesFacet>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphHashesFacet {
    #[serde(rename = "quickXorHash", default)]
    pub(crate) quick_xor_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphFileSystemInfo {
    #[serde(rename = "lastModifiedDateTime", default)]
    pub(crate) last_modified_date_time: Option<String>,
}

/// Exact resolved OneDrive item metadata returned by [`lookup_path`].
#[derive(Debug, Clone)]
pub(crate) struct ResolvedDriveItem {
    pub(crate) item_id: String,
    pub(crate) entry: FileEntry,
    pub(crate) folder_child_count: Option<u64>,
}

/// Case-aware path lookup outcome on case-insensitive OneDrive (`UnicodeSimple`).
///
/// Distinguishes a genuinely vacant slot ([`Self::Absent`]) from a case-colliding sibling
/// ([`Self::CaseCollision`]) or unsupported remote object ([`Self::UnsupportedItem`]) so
/// `stat()` can return `Ok(None)` for case-aliases while `expected.exists == false`
/// preconditions fail closed with `StorageError::PreconditionFailed`.
#[derive(Debug, Clone)]
pub(crate) enum PathLookup {
    /// HTTP 404 Not Found or soft-deleted item — slot is genuinely vacant.
    Absent,
    /// Exact case-sensitive match (basename and all parent segments match NFC-identically).
    Exact(ResolvedDriveItem),
    /// A live syncable item occupies the case-folded slot under different casing.
    CaseCollision { actual_name: String },
    /// A live non-syncable or unnamed Graph item (e.g., `OneNote` package) occupies the slot.
    UnsupportedItem { actual_name: String },
}

/// Deduplicates [`DeltaItem`] entries per `item_id`, keeping the **last** occurrence in feed order.
#[derive(Debug, Default)]
struct DeltaDeduplicator {
    slots: Vec<Option<DeltaItem>>,
    last_index: HashMap<String, usize>,
}

impl DeltaDeduplicator {
    fn push(&mut self, item: DeltaItem) {
        let next_idx = self.slots.len();
        if let Some(prev_idx) = self.last_index.insert(item.item_id.clone(), next_idx) {
            self.slots[prev_idx] = None;
        }
        self.slots.push(Some(item));
    }

    fn finish(self) -> Vec<DeltaItem> {
        self.slots.into_iter().flatten().collect()
    }
}

/// Executes a full (`cursor == None`) or incremental (`cursor == Some(...)`) Microsoft Graph
/// `/drive/root/delta` scan across all `@odata.nextLink` pages up to `@odata.deltaLink`.
///
/// - Deduplicates repeated `item_id` entries across all pages keeping the **last** occurrence.
/// - Returns `is_full_reset: cursor.is_none()`.
/// - Maps `HTTP 410 Gone` / `resyncRequired` to [`StorageError::CursorExpired`].
pub(crate) async fn scan_delta(
    client: &GraphClient,
    drive_prefix: &str,
    cursor: Option<&str>,
    options: &ScanOptions,
) -> Result<DeltaBatch, StorageError> {
    let is_full_reset = cursor.is_none();
    let mut next_target = match cursor {
        None => format!("{drive_prefix}/root/delta?{DRIVE_ITEM_SELECT_QUERY}"),
        Some(raw) => resolve_cursor_target(drive_prefix, raw)?,
    };

    let mut dedup = DeltaDeduplicator::default();
    let mut seen_links: HashSet<String> = HashSet::new();

    let new_cursor = loop {
        let page: GraphDeltaPage = client.get_json(next_target, None).await?;
        options.record_discovered(page.value.len());

        for raw_item in page.value {
            if let Some(delta_item) = map_drive_item_to_delta(raw_item, None)? {
                dedup.push(delta_item);
            }
        }

        if let Some(link) = page.next_link.filter(|s| !s.trim().is_empty()) {
            if !seen_links.insert(link.clone()) {
                return Err(StorageError::Permanent(
                    "Graph /delta pagination loop detected (@odata.nextLink repeated)".to_owned(),
                ));
            }
            next_target = link;
            continue;
        }

        if let Some(delta_link) = page.delta_link.filter(|s| !s.trim().is_empty()) {
            break delta_link;
        }

        return Err(StorageError::Permanent(
            "Graph /delta response missing both @odata.nextLink and @odata.deltaLink".to_owned(),
        ));
    };

    Ok(DeltaBatch {
        items: dedup.finish(),
        issues: Vec::new(),
        new_cursor,
        is_full_reset,
    })
}

/// Recursively enumerates all descendants under `item_id` via paginated
/// `GET {drive_prefix}/items/{item_id}/children` calls (used when Graph `/delta` reports a
/// moved-in folder without emitting its children).
pub(crate) async fn enumerate_subtree(
    client: &GraphClient,
    drive_prefix: &str,
    item_id: &str,
) -> Result<Vec<DeltaItem>, StorageError> {
    if item_id.trim().is_empty() {
        return Err(StorageError::Permanent(
            "enumerate_subtree_by_id requires a non-empty item_id".to_owned(),
        ));
    }

    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited_dirs: HashSet<String> = HashSet::new();
    let mut dedup = DeltaDeduplicator::default();

    queue.push_back(item_id.to_owned());
    visited_dirs.insert(item_id.to_owned());

    while let Some(dir_id) = queue.pop_front() {
        let mut next_target = format!(
            "{drive_prefix}/items/{}/children?{DRIVE_ITEM_SELECT_QUERY}",
            percent_encode_segment(&dir_id)
        );
        let mut seen_links: HashSet<String> = HashSet::new();

        loop {
            let resp = client.send_raw(GraphRequest::get(next_target)).await?;
            if resp.status == StatusCode::NOT_FOUND {
                return Err(StorageError::PreconditionFailed {
                    path: RelPath::from_segments(["_item"])
                        .expect("static single-segment RelPath is valid"),
                    reason: format!(
                        "OneDrive folder '{dir_id}' vanished concurrently (HTTP 404) during subtree enumeration"
                    ),
                });
            }
            let page: GraphChildrenPage = resp.into_result(None)?.json()?;

            for raw_item in page.value {
                if let Some(delta_item) = map_drive_item_to_delta(raw_item, Some(&dir_id))? {
                    // Never emit a cyclic reference back to the enumerated root `item_id` itself,
                    // which could otherwise re-parent and orphan the entire subtree during merge.
                    if delta_item.item_id == item_id {
                        continue;
                    }
                    let is_active_dir = !delta_item.deleted
                        && delta_item
                            .metadata
                            .as_ref()
                            .is_some_and(|meta| meta.kind == EntryKind::Directory);
                    if is_active_dir && visited_dirs.insert(delta_item.item_id.clone()) {
                        queue.push_back(delta_item.item_id.clone());
                    }
                    dedup.push(delta_item);
                }
            }

            if let Some(link) = page.next_link.filter(|s| !s.trim().is_empty()) {
                if !seen_links.insert(link.clone()) {
                    return Err(StorageError::Permanent(
                        "Graph children pagination loop detected (@odata.nextLink repeated)"
                            .to_owned(),
                    ));
                }
                next_target = link;
            } else {
                break;
            }
        }
    }

    Ok(dedup.finish())
}

/// Fetches fresh metadata for a single item at `path` (relative to `root_path` if configured)
/// via `GET {drive_prefix}/root:/{encoded_path}:`.
///
/// Returns `Ok(None)` on `HTTP 404 Not Found`, soft-deleted items, non-file/non-folder packages,
/// or case-only basename/ancestor aliases (preventing case-insensitive aliasing on OneDrive).
pub(crate) async fn stat_path(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
) -> Result<Option<FileEntry>, StorageError> {
    match lookup_path(client, drive_prefix, root_path, path).await? {
        PathLookup::Exact(resolved) => Ok(Some(resolved.entry)),
        PathLookup::Absent
        | PathLookup::CaseCollision { .. }
        | PathLookup::UnsupportedItem { .. } => Ok(None),
    }
}

/// Lists immediate children of `path` (non-recursive) via Microsoft Graph `/items/{id}/children`.
///
/// Returns `Ok(None)` when `path` is absent, is a case-only alias, or is not a folder.
/// Enforces NFC normalization and fails closed with [`StorageError::Permanent`] on NFC
/// normalization collisions and [`StorageError::PermissionDenied`] on `401`/`403`.
pub(crate) async fn list_dir_entries(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
) -> Result<Option<Vec<FileEntry>>, StorageError> {
    let resolved = match lookup_path(client, drive_prefix, root_path, path).await? {
        PathLookup::Exact(resolved) => resolved,
        PathLookup::Absent
        | PathLookup::CaseCollision { .. }
        | PathLookup::UnsupportedItem { .. } => return Ok(None),
    };
    if resolved.entry.kind != EntryKind::Directory {
        return Ok(None);
    }

    let initial_target = format!(
        "{drive_prefix}/items/{}/children?{DRIVE_ITEM_SELECT_QUERY}",
        percent_encode_segment(&resolved.item_id)
    );
    list_children_by_target(
        client,
        initial_target,
        Some(resolved.item_id.as_str()),
        Some(path),
        false,
    )
    .await
}

/// Lists immediate children of the configured sync root (drive root or `root_path` subfolder,
/// non-recursive) via Microsoft Graph `/root/children` or `/items/{root_id}/children`.
pub(crate) async fn list_root_dir_entries(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
) -> Result<Vec<FileEntry>, StorageError> {
    let (initial_target, fallback_parent_id) = if let Some(root_rel) = root_path {
        let lookup_target = format!(
            "{drive_prefix}/root:/{}:?{DRIVE_ITEM_SELECT_QUERY}",
            encode_rel_path(root_rel)
        );
        let resp = client
            .send_raw(GraphRequest::get(lookup_target).with_context_path(root_rel.clone()))
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Err(StorageError::RootUnavailable(format!(
                "OneDrive root '{root_rel}' not found (HTTP 404)"
            )));
        }
        let item: GraphDriveItem = resp.into_result(Some(root_rel))?.json()?;
        if item.deleted.is_some() || item.folder.is_none() || item.id.trim().is_empty() {
            return Err(StorageError::RootUnavailable(format!(
                "OneDrive root '{root_rel}' is unavailable or not a folder"
            )));
        }
        // Verify exact casing of the configured subfolder root.
        match classify_path_item(
            GraphDriveItem {
                id: item.id.clone(),
                name: item.name,
                parent_reference: item.parent_reference,
                file: item.file,
                folder: item.folder,
                package: item.package,
                root: item.root,
                deleted: item.deleted,
                etag: item.etag,
                ctag: item.ctag,
                size: item.size,
                file_system_info: item.file_system_info,
                last_modified_date_time: item.last_modified_date_time,
            },
            root_rel,
            root_rel,
        )? {
            PathLookup::Exact(resolved) => (
                format!(
                    "{drive_prefix}/items/{}/children?{DRIVE_ITEM_SELECT_QUERY}",
                    percent_encode_segment(&resolved.item_id)
                ),
                Some(resolved.item_id),
            ),
            PathLookup::Absent
            | PathLookup::CaseCollision { .. }
            | PathLookup::UnsupportedItem { .. } => {
                return Err(StorageError::RootUnavailable(format!(
                    "OneDrive root '{root_rel}' not found or case-mismatched"
                )));
            }
        }
    } else {
        (
            format!("{drive_prefix}/root/children?{DRIVE_ITEM_SELECT_QUERY}"),
            None,
        )
    };

    list_children_by_target(
        client,
        initial_target,
        fallback_parent_id.as_deref(),
        None,
        true,
    )
    .await?
    .ok_or_else(|| StorageError::RootUnavailable("OneDrive root not found (HTTP 404)".to_owned()))
}

async fn list_children_by_target(
    client: &GraphClient,
    initial_target: String,
    fallback_parent_id: Option<&str>,
    parent_path: Option<&RelPath>,
    not_found_is_root_unavailable: bool,
) -> Result<Option<Vec<FileEntry>>, StorageError> {
    let mut next_target = initial_target;
    let mut seen_links: HashSet<String> = HashSet::new();
    let mut dedup = DeltaDeduplicator::default();

    loop {
        let mut req = GraphRequest::get(next_target);
        if let Some(p) = parent_path {
            req = req.with_context_path(p.clone());
        }
        let resp = client.send_raw(req).await?;
        if resp.status == StatusCode::NOT_FOUND {
            if not_found_is_root_unavailable {
                return Err(StorageError::RootUnavailable(
                    "OneDrive root directory not found (HTTP 404)".to_owned(),
                ));
            }
            return Ok(None);
        }
        let page: GraphChildrenPage = resp.into_result(parent_path)?.json()?;

        for raw_item in page.value {
            if let Some(delta_item) = map_drive_item_to_delta(raw_item, fallback_parent_id)? {
                dedup.push(delta_item);
            }
        }

        if let Some(link) = page.next_link.filter(|s| !s.trim().is_empty()) {
            if !seen_links.insert(link.clone()) {
                return Err(StorageError::Permanent(
                    "Graph children pagination loop detected (@odata.nextLink repeated)".to_owned(),
                ));
            }
            next_target = link;
        } else {
            break;
        }
    }

    let items = dedup.finish();
    let mut children = Vec::with_capacity(items.len());
    let mut seen_nfc: HashMap<RelPath, String> = HashMap::with_capacity(items.len());

    for item in items {
        if item.deleted {
            continue;
        }
        let Some(meta) = item.metadata else {
            continue;
        };
        let seg = RelPath::from_segments([item.name.as_str()]).map_err(|err| {
            StorageError::Permanent(format!(
                "invalid OneDrive child name '{}': {err}",
                item.name
            ))
        })?;
        let child_rel = match parent_path {
            Some(parent) => parent.join_path(&seg),
            None => seg,
        };
        if let Some(prev) = seen_nfc.insert(child_rel.clone(), item.name.clone()) {
            return Err(StorageError::Permanent(format!(
                "NFC normalization collision at '{child_rel}' between '{prev}' and '{}'",
                item.name
            )));
        }
        children.push(FileEntry {
            path: child_rel,
            kind: meta.kind,
            size: meta.size,
            mtime_ms: meta.mtime_ms,
            file_id: meta.file_id,
            etag: meta.etag,
            ctag: meta.ctag,
            hash: meta.hash,
            symlink_target: meta.symlink_target,
            unix_mode: meta.unix_mode,
        });
    }

    Ok(Some(children))
}

/// Performs a case-aware metadata lookup for `path` (relative to `root_path` if configured),
/// distinguishing vacant slots from exact matches, case-colliding siblings, and unsupported items.
pub(crate) async fn lookup_path(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
) -> Result<PathLookup, StorageError> {
    let full_path = match root_path {
        Some(root) => root.join_path(path),
        None => path.clone(),
    };
    let target = format!(
        "{drive_prefix}/root:/{}:?{DRIVE_ITEM_SELECT_QUERY}",
        encode_rel_path(&full_path)
    );

    let req = GraphRequest::get(target).with_context_path(path.clone());
    let resp = client.send_raw(req).await?;
    if resp.status == StatusCode::NOT_FOUND {
        return Ok(PathLookup::Absent);
    }

    let resp = resp.into_result(Some(path))?;
    let item: GraphDriveItem = resp.json()?;
    classify_path_item(item, &full_path, path)
}

pub(crate) fn classify_path_item(
    item: GraphDriveItem,
    full_path: &RelPath,
    rel_path: &RelPath,
) -> Result<PathLookup, StorageError> {
    if item.deleted.is_some() {
        return Ok(PathLookup::Absent);
    }

    if item.id.trim().is_empty() {
        return Err(StorageError::Permanent(
            "Graph DriveItem response is missing a non-empty `id`".to_owned(),
        ));
    }

    let folder_child_count = item
        .folder
        .as_ref()
        .and_then(|f| f.child_count)
        .and_then(|c| u64::try_from(c).ok());
    let item_id = item.id.clone();

    let Some(raw_name) = item
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return Ok(PathLookup::UnsupportedItem {
            actual_name: "<unnamed>".to_owned(),
        });
    };

    let parent_matches = item
        .parent_reference
        .as_ref()
        .and_then(|p| p.path.as_deref())
        .filter(|s| !s.is_empty())
        .is_none_or(|parent_ref_path| parent_reference_path_matches(parent_ref_path, full_path));

    let basename_matches = RelPath::from_segments([raw_name.as_str()])
        .is_ok_and(|norm_name| norm_name.as_str() == rel_path.file_name());

    let Some(delta_item) = map_drive_item_to_delta(item, None)? else {
        return Ok(PathLookup::UnsupportedItem {
            actual_name: raw_name,
        });
    };
    let Some(meta) = delta_item.metadata else {
        return Ok(PathLookup::Absent);
    };

    // OneDrive is case-insensitive (`UnicodeSimple`): verify both the basename AND any returned
    // `parentReference.path` ancestor segments case-sensitively (after percent-decoding and NFC
    // normalization) so a case-only alias like `DOCS/report.txt` or `FILE.TXT` is never returned
    // as an exact match for `docs/report.txt` or `file.txt` (Invariants I6 & I11).
    if !basename_matches || !parent_matches {
        return Ok(PathLookup::CaseCollision {
            actual_name: raw_name,
        });
    }

    let entry = FileEntry {
        path: rel_path.clone(),
        kind: meta.kind,
        size: meta.size,
        mtime_ms: meta.mtime_ms,
        file_id: meta.file_id,
        etag: meta.etag,
        ctag: meta.ctag,
        hash: meta.hash,
        symlink_target: meta.symlink_target,
        unix_mode: meta.unix_mode,
    };

    Ok(PathLookup::Exact(ResolvedDriveItem {
        item_id,
        entry,
        folder_child_count,
    }))
}

/// Converts a live [`GraphDriveItem`] returned by a mutation response (`PUT`, `PATCH`, `POST`)
/// into a [`ResolvedDriveItem`] bound to `path`.
pub(crate) fn map_drive_item_to_resolved(
    item: GraphDriveItem,
    path: &RelPath,
) -> Result<ResolvedDriveItem, StorageError> {
    if item.deleted.is_some() {
        return Err(StorageError::Permanent(format!(
            "Graph mutation for '{path}' unexpectedly returned a deleted DriveItem"
        )));
    }
    let folder_child_count = item
        .folder
        .as_ref()
        .and_then(|f| f.child_count)
        .and_then(|c| u64::try_from(c).ok());
    let item_id = item.id.clone();
    let Some(delta_item) = map_drive_item_to_delta(item, None)? else {
        return Err(StorageError::Permanent(format!(
            "Graph mutation for '{path}' returned an unsupported non-file/non-folder item"
        )));
    };
    let Some(meta) = delta_item.metadata else {
        return Err(StorageError::Permanent(format!(
            "Graph mutation for '{path}' returned missing metadata"
        )));
    };
    let entry = FileEntry {
        path: path.clone(),
        kind: meta.kind,
        size: meta.size,
        mtime_ms: meta.mtime_ms,
        file_id: meta.file_id,
        etag: meta.etag,
        ctag: meta.ctag,
        hash: meta.hash,
        symlink_target: meta.symlink_target,
        unix_mode: meta.unix_mode,
    };
    Ok(ResolvedDriveItem {
        item_id,
        entry,
        folder_child_count,
    })
}

fn resolve_cursor_target(drive_prefix: &str, raw_cursor: &str) -> Result<String, StorageError> {
    let trimmed = raw_cursor.trim();
    if trimmed.is_empty() {
        return Err(StorageError::Permanent(
            "OneDrive delta cursor must not be empty".to_owned(),
        ));
    }

    let is_http = trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let is_https = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));

    if is_https || is_http || trimmed.starts_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!(
            "{drive_prefix}/root/delta?token={}&{DRIVE_ITEM_SELECT_QUERY}",
            percent_encode_segment(trimmed)
        ))
    }
}

/// Verifies that a Graph `parentReference.path` (e.g. `"/drive/root:/Docs/Sub"` or
/// `"/drives/{id}/root:"`) matches `full_path.parent()` case-sensitively after percent-decoding
/// and Unicode NFC normalization.
fn parent_reference_path_matches(parent_ref_path: &str, full_path: &RelPath) -> bool {
    let Some((_, after_root)) = parent_ref_path.split_once("root:") else {
        return false;
    };
    let trimmed = after_root.trim_matches('/');
    match full_path.parent() {
        None => trimmed.is_empty(),
        Some(expected_parent) => {
            if trimmed.is_empty() {
                return false;
            }
            let mut decoded_segments = Vec::new();
            for raw_seg in trimmed.split('/') {
                let Some(decoded) = percent_decode_str(raw_seg) else {
                    return false;
                };
                decoded_segments.push(decoded);
            }
            RelPath::from_segments(decoded_segments.iter().map(String::as_str))
                .is_ok_and(|actual_parent| actual_parent == expected_parent)
        }
    }
}

fn percent_decode_str(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn map_drive_item_to_delta(
    item: GraphDriveItem,
    fallback_parent_id: Option<&str>,
) -> Result<Option<DeltaItem>, StorageError> {
    if item.id.trim().is_empty() {
        return Err(StorageError::Permanent(
            "Graph DriveItem response is missing a non-empty `id`".to_owned(),
        ));
    }

    let parent_id = item
        .parent_reference
        .and_then(|p| p.id)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_parent_id.map(str::to_owned));

    if item.deleted.is_some() {
        return Ok(Some(DeltaItem {
            item_id: item.id,
            parent_id,
            name: item.name.unwrap_or_default(),
            deleted: true,
            metadata: None,
        }));
    }

    // OneDrive special package items (e.g. OneNote notebooks) are neither syncable files nor
    // standard folders; omit them cleanly instead of failing the delta feed.
    if item.package.is_some() {
        return Ok(None);
    }

    let kind = if item.folder.is_some() || item.root.is_some() {
        EntryKind::Directory
    } else if item.file.is_some() {
        EntryKind::File
    } else {
        // Skip unsupported non-file/non-folder Graph facets (e.g. remoteItem/bundle).
        return Ok(None);
    };

    let name = match item.name.filter(|s| !s.is_empty()) {
        Some(n) => n,
        None if item.root.is_some() => "root".to_owned(),
        None => String::new(),
    };

    let mtime_raw = item
        .file_system_info
        .and_then(|fsi| fsi.last_modified_date_time)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            item.last_modified_date_time
                .filter(|s| !s.trim().is_empty())
        });
    let mtime_ms = match mtime_raw {
        Some(raw) => parse_rfc3339_to_unix_ms(&raw)?,
        None => 0,
    };

    let (size, ctag, hash) = match kind {
        EntryKind::Directory => (0, None, None),
        EntryKind::File => {
            let size = match item.size {
                Some(raw_size) => u64::try_from(raw_size).map_err(|_| {
                    StorageError::Permanent(format!(
                        "Graph file item '{}' reported negative size {raw_size}",
                        item.id
                    ))
                })?,
                None => 0,
            };
            // `cTag` is optional metadata; missing `cTag` stays `None` and NEVER means unchanged.
            let ctag = item.ctag.filter(|s| !s.is_empty());
            let hash = match item
                .file
                .and_then(|f| f.hashes)
                .and_then(|h| h.quick_xor_hash)
                .filter(|s| !s.is_empty())
            {
                Some(raw_hash) => {
                    let parsed =
                        ContentHash::new(HashAlgorithm::QuickXor, raw_hash).map_err(|err| {
                            StorageError::Permanent(format!(
                                "Graph item '{}' returned invalid QuickXorHash: {err}",
                                item.id
                            ))
                        })?;
                    Some(parsed)
                }
                None => None,
            };
            (size, ctag, hash)
        }
        EntryKind::Symlink => unreachable!("OneDrive does not emit symlinks"),
    };

    let etag = item.etag.filter(|s| !s.is_empty());

    Ok(Some(DeltaItem {
        item_id: item.id.clone(),
        parent_id,
        name,
        deleted: false,
        metadata: Some(RemoteItemMetadata {
            kind,
            size,
            mtime_ms,
            file_id: Some(item.id),
            etag,
            ctag,
            hash,
            symlink_target: None,
            unix_mode: None,
        }),
    }))
}

/// Parses an RFC 3339 / ISO 8601 timestamp string (e.g. `2026-03-15T14:22:35.1234567Z` or
/// `2026-03-15T16:22:35+02:00`) into UTC Unix epoch milliseconds.
pub fn parse_rfc3339_to_unix_ms(input: &str) -> Result<i64, StorageError> {
    parse_rfc3339_inner(input.trim()).ok_or_else(|| {
        StorageError::Permanent(format!("invalid Graph RFC 3339 timestamp: '{input}'"))
    })
}

fn parse_rfc3339_inner(s: &str) -> Option<i64> {
    // Minimum valid length: "YYYY-MM-DDTHH:MM:SSZ" (20 ASCII bytes).
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i32 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    let sec: u32 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let mut rest = s.get(19..)?;
    let frac_ms: i64 = if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return None;
        }
        let frac_str = &after_dot[..digit_len];
        rest = &after_dot[digit_len..];

        let mut ms = 0i64;
        let frac_bytes = frac_str.as_bytes();
        for idx in 0..3 {
            let digit = frac_bytes.get(idx).map_or(0i64, |b| i64::from(b - b'0'));
            ms = ms * 10 + digit;
        }
        ms
    } else {
        0
    };

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 {
        let rb = rest.as_bytes();
        let sign: i64 = match rb[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        if rb[3] != b':' {
            return None;
        }
        let off_h: i64 = rest.get(1..3)?.parse().ok()?;
        let off_m: i64 = rest.get(4..6)?.parse().ok()?;
        if off_h > 23 || off_m > 59 {
            return None;
        }
        sign * (off_h * 3_600 + off_m * 60)
    } else {
        return None;
    };

    let days_since_epoch = days_from_civil(year, month, day);
    let local_secs = days_since_epoch
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(min) * 60)?
        .checked_add(i64::from(sec.min(59)))?;
    let utc_secs = local_secs.checked_sub(offset_secs)?;
    utc_secs.checked_mul(1_000)?.checked_add(frac_ms)
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Formats UTC Unix epoch milliseconds into canonical RFC 3339 UTC timestamp format
/// (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS.fffZ`) suitable for Microsoft Graph
/// `fileSystemInfo.lastModifiedDateTime` payloads.
pub fn format_unix_ms_to_rfc3339(mtime_ms: i64) -> Result<String, StorageError> {
    let total_secs = mtime_ms.div_euclid(1_000);
    let rem_ms = mtime_ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return Err(StorageError::Permanent(format!(
            "mtime_ms {mtime_ms} produces year {year} outside valid RFC 3339 range 0001..=9999"
        )));
    }

    if rem_ms == 0 {
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"
        ))
    } else {
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{rem_ms:03}Z"
        ))
    }
}

/// Howard Hinnant's days-to-civil conversion (signed days relative to 1970-01-01).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

/// Howard Hinnant's civil-to-days conversion (returns signed days relative to 1970-01-01).
const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_handles_utc_fractional_offsets_and_pre_epoch() {
        assert_eq!(parse_rfc3339_to_unix_ms("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(
            parse_rfc3339_to_unix_ms("1970-01-01T00:00:00.5Z").unwrap(),
            500
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("1970-01-01T00:00:00.05Z").unwrap(),
            50
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("1970-01-01T00:00:00.1234567Z").unwrap(),
            123
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-14T22:13:20Z").unwrap(),
            1_700_000_000_000
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-15T00:13:20.789+02:00").unwrap(),
            1_700_000_000_789
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("2023-11-14T16:43:20-05:30").unwrap(),
            1_700_000_000_000
        );
        assert_eq!(
            parse_rfc3339_to_unix_ms("1969-12-31T23:59:59.500Z").unwrap(),
            -500
        );
        // Leap day valid in 2024, invalid in 2023.
        assert!(parse_rfc3339_to_unix_ms("2024-02-29T12:00:00Z").is_ok());
        assert!(parse_rfc3339_to_unix_ms("2023-02-29T12:00:00Z").is_err());
        assert!(parse_rfc3339_to_unix_ms("not-a-timestamp").is_err());
        assert!(parse_rfc3339_to_unix_ms("2024-02-28T12:00:00.").is_err());
        assert!(parse_rfc3339_to_unix_ms("2024-02-28T12:00:00").is_err());
    }

    #[test]
    fn directory_with_negative_graph_size_and_child_count_deserializes_cleanly() {
        let json = r#"{
            "id": "dir-1",
            "name": "test",
            "size": -14995,
            "folder": { "childCount": -1 },
            "parentReference": { "path": "/drive/root:/sumsync-test" },
            "lastModifiedDateTime": "2026-12-14T19:00:00Z"
        }"#;
        let item: GraphDriveItem = serde_json::from_str(json).expect("should deserialize");
        let full_path = RelPath::from_segments(["sumsync-test", "test"]).unwrap();
        let rel_path = RelPath::from_segments(["test"]).unwrap();
        let lookup = classify_path_item(item, &full_path, &rel_path).expect("should classify");
        match lookup {
            PathLookup::Exact(resolved) => {
                assert_eq!(resolved.entry.kind, EntryKind::Directory);
                assert_eq!(resolved.entry.size, 0);
                assert_eq!(resolved.folder_child_count, None);
            }
            other => panic!("expected Exact, got {other:?}"),
        }
    }

    #[test]
    fn file_with_negative_graph_size_returns_permanent_error() {
        let json = r#"{
            "id": "file-1",
            "name": "index.html",
            "size": -14995,
            "file": {},
            "parentReference": { "path": "/drive/root:/sumsync-test/test" },
            "lastModifiedDateTime": "2026-12-14T19:00:00Z"
        }"#;
        let item: GraphDriveItem = serde_json::from_str(json).expect("should deserialize");
        let full_path = RelPath::from_segments(["sumsync-test", "test", "index.html"]).unwrap();
        let rel_path = RelPath::from_segments(["test", "index.html"]).unwrap();
        let err = classify_path_item(item, &full_path, &rel_path).unwrap_err();
        assert!(matches!(err, StorageError::Permanent(_)));
    }
}
