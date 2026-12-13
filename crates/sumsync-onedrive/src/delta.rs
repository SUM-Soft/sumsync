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
use sumsync_storage::StorageError;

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
struct GraphDriveItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "parentReference", default)]
    parent_reference: Option<GraphParentReference>,
    #[serde(default)]
    file: Option<GraphFileFacet>,
    #[serde(default)]
    folder: Option<serde_json::Value>,
    #[serde(default)]
    package: Option<serde_json::Value>,
    #[serde(default)]
    root: Option<serde_json::Value>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
    #[serde(rename = "eTag", default)]
    etag: Option<String>,
    #[serde(rename = "cTag", default)]
    ctag: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(rename = "fileSystemInfo", default)]
    file_system_info: Option<GraphFileSystemInfo>,
    #[serde(rename = "lastModifiedDateTime", default)]
    last_modified_date_time: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphParentReference {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphFileFacet {
    #[serde(default)]
    hashes: Option<GraphHashesFacet>,
}

#[derive(Debug, Deserialize)]
struct GraphHashesFacet {
    #[serde(rename = "quickXorHash", default)]
    quick_xor_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphFileSystemInfo {
    #[serde(rename = "lastModifiedDateTime", default)]
    last_modified_date_time: Option<String>,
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
            let page: GraphChildrenPage = client.get_json(next_target, None).await?;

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
/// or case-only basename aliases (preventing case-insensitive aliasing on OneDrive).
pub(crate) async fn stat_path(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    path: &RelPath,
) -> Result<Option<FileEntry>, StorageError> {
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
        return Ok(None);
    }

    let resp = resp.into_result(Some(path))?;
    let item: GraphDriveItem = resp.json()?;

    if item.deleted.is_some() {
        return Ok(None);
    }

    // OneDrive is case-insensitive (`UnicodeSimple`): verify both the basename AND any returned
    // `parentReference.path` ancestor segments case-sensitively (after percent-decoding and NFC
    // normalization) so a case-only alias like `DOCS/report.txt` or `FILE.TXT` is never returned
    // as an exact match for `docs/report.txt` or `file.txt` (Invariants I6 & I11).
    let Some(raw_name) = item.name.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match RelPath::from_segments([raw_name]) {
        Ok(norm_name) if norm_name.as_str() == path.file_name() => {}
        _ => return Ok(None),
    }

    if let Some(parent_ref_path) = item
        .parent_reference
        .as_ref()
        .and_then(|p| p.path.as_deref())
        .filter(|s| !s.is_empty())
    {
        if !parent_reference_path_matches(parent_ref_path, &full_path) {
            return Ok(None);
        }
    }

    let Some(delta_item) = map_drive_item_to_delta(item, None)? else {
        return Ok(None);
    };
    let Some(meta) = delta_item.metadata else {
        return Ok(None);
    };

    Ok(Some(FileEntry {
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
    }))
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
            let size = item.size.unwrap_or(0);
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
}
