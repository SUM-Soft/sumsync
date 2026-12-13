//! Stateful in-process mocked Microsoft Graph v1.0 Personal OneDrive server for E2E runner,
//! crash/resume, chaos, and CLI integration tests (Issue #66).
//!
//! Faithfully models:
//! - Hierarchical drive items with stable `item_id` across moves/renames, `UnicodeSimple`
//!   case-insensitive sibling lookup, `eTag` (bumped on every change) vs optional `cTag` (bumped
//!   only on content changes, omitted for folders and optionally omitted in `/delta`)
//! - Paginated `/delta` feed with monotonic cursors, `deleted` tombstones, out-of-scope folder
//!   move-in semantics (omitting untouched children until `/items/{id}/children` is enumerated),
//!   and `HTTP 410 Gone` (`resyncRequired`) cursor expiry simulation
//! - Conditional `If-Match: <eTag>` preconditions (`412 Precondition Failed`) on `PATCH`, `DELETE`,
//!   `createUploadSession`, and 0-byte `PUT .../content`, plus `@microsoft.graph.conflictBehavior: "fail"` (`409`)
//! - Pre-authenticated resumable 320 KiB chunked upload sessions (`GET`, `PUT Content-Range`,
//!   `DELETE`) with per-chunk `expirationDateTime` refresh, `416` range checks, `Authorization`
//!   leak rejection, and real `QuickXorHash` digests
//! - Programmable throttling (`429`/`503` `Retry-After`) and fault injection (mid-chunked-upload
//!   kill, dual-write crash after final chunk commit, mid-delta-merge failure, `403 PermissionDenied`
//!   on folders, and corrupted `quickXorHash` responses for Invariant I9)

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use serde_json::{Value, json};
use sumsync_model::{EndpointCapabilities, EntryKind, RelPath};

use crate::delta::{format_unix_ms_to_rfc3339, parse_rfc3339_to_unix_ms};
use crate::endpoint::{OneDriveEndpoint, OneDriveEndpointConfig};
use crate::http::{GraphClientConfig, StaticTokenProvider};
use crate::mock::{MockGraphServer, MockResponse, RecordedRequest, RecordingSleeper};
use crate::quickxor::QuickXorHash;

const DEFAULT_DRIVE_ID: &str = "drv-personal-mock-1";
const ROOT_ITEM_ID: &str = "root";
const UPLOAD_CAPABILITY_SECRET: &str = "MOCK_UPLOAD_CAPABILITY_SECRET_TOKEN_v1";
const SESSION_INITIAL_TTL_MS: i64 = 30 * 60 * 1_000;
const SESSION_EXTEND_MS: i64 = 5 * 60 * 1_000;

/// Event emitted by [`StatefulMockGraphServer`] during resumable chunked uploads so tests can
/// simulate exact `SIGKILL` crashes mid-chunked-upload or immediately after final commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockUploadEvent {
    /// An intermediate chunk was accepted (`202 Accepted`); carries `(target_path, chunks_accepted, bytes_received)`.
    ChunkAccepted {
        path: RelPath,
        chunks_accepted: usize,
        bytes_received: u64,
    },
    /// The final chunk was durably committed into the fake drive (`200`/`201` about to be returned).
    FinalCommitted { path: RelPath, total_bytes: u64 },
}

type UploadEventHook = Arc<dyn Fn(MockUploadEvent) + Send + Sync>;

/// Snapshot of a live item in [`StatefulMockGraphServer`] returned by test inspection helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockDriveItemSnapshot {
    pub id: String,
    pub path: RelPath,
    pub kind: EntryKind,
    pub content: Vec<u8>,
    pub mtime_ms: i64,
    pub etag: String,
    pub ctag: Option<String>,
    pub quick_xor_hash: Option<String>,
}

/// Scripted one-shot fault that intercepts a matching Graph request on [`StatefulMockGraphServer`].
#[derive(Clone)]
pub struct FaultRule {
    matcher: Arc<dyn Fn(&RecordedRequest) -> bool + Send + Sync>,
    response: MockResponse,
}

impl fmt::Debug for FaultRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FaultRule")
            .field("status", &self.response.status)
            .finish_non_exhaustive()
    }
}

impl FaultRule {
    /// Creates a one-shot fault returning `response` for the first request matching `predicate`.
    pub fn new<F>(predicate: F, response: MockResponse) -> Self
    where
        F: Fn(&RecordedRequest) -> bool + Send + Sync + 'static,
    {
        Self {
            matcher: Arc::new(predicate),
            response,
        }
    }
}

#[derive(Debug, Clone)]
enum FakeItemData {
    File { content: Vec<u8>, quick_xor: String },
    Directory,
}

#[derive(Debug, Clone)]
struct FakeDriveItem {
    id: String,
    parent_id: Option<String>,
    name: String,
    data: FakeItemData,
    mtime_ms: i64,
    etag: String,
    ctag: Option<String>,
    deleted: bool,
    change_seq: u64,
}

#[derive(Debug, Clone)]
struct FakeUploadSession {
    target_path: RelPath,
    target_item_id: Option<String>,
    expected_etag: Option<String>,
    conflict_fail: bool,
    mtime_ms: i64,
    expires_ms: i64,
    received: Vec<u8>,
    chunks_accepted: usize,
}

struct DriveState {
    origin: String,
    drive_id: String,
    items: HashMap<String, FakeDriveItem>,
    sessions: HashMap<String, FakeUploadSession>,
    next_item_num: u64,
    next_etag_num: u64,
    next_ctag_num: u64,
    next_session_num: u64,
    change_seq: u64,
    min_valid_cursor_seq: u64,
    delta_page_size: Option<usize>,
    children_page_size: Option<usize>,
    omit_ctag_in_delta: bool,
    permission_denied_ids: HashSet<String>,
    fault_rules: VecDeque<FaultRule>,
    corrupt_quickxor_commits_remaining: usize,
    dual_write_crash_commits_remaining: usize,
    upload_chunks_accepted_total: usize,
    upload_sessions_created_total: usize,
    upload_sessions_cancelled_total: usize,
    upload_event_hook: Option<UploadEventHook>,
    post_commit_delay: Duration,
    caps: EndpointCapabilities,
}

impl DriveState {
    fn new(origin: String) -> Self {
        let mut items = HashMap::new();
        items.insert(
            ROOT_ITEM_ID.to_owned(),
            FakeDriveItem {
                id: ROOT_ITEM_ID.to_owned(),
                parent_id: None,
                name: "root".to_owned(),
                data: FakeItemData::Directory,
                mtime_ms: 1_700_000_000_000,
                etag: "\"etag-root-1\"".to_owned(),
                ctag: None,
                deleted: false,
                change_seq: 1,
            },
        );
        Self {
            origin,
            drive_id: DEFAULT_DRIVE_ID.to_owned(),
            items,
            sessions: HashMap::new(),
            next_item_num: 1,
            next_etag_num: 2,
            next_ctag_num: 1,
            next_session_num: 1,
            change_seq: 1,
            min_valid_cursor_seq: 0,
            delta_page_size: None,
            children_page_size: None,
            omit_ctag_in_delta: false,
            permission_denied_ids: HashSet::new(),
            fault_rules: VecDeque::new(),
            corrupt_quickxor_commits_remaining: 0,
            dual_write_crash_commits_remaining: 0,
            upload_chunks_accepted_total: 0,
            upload_sessions_created_total: 0,
            upload_sessions_cancelled_total: 0,
            upload_event_hook: None,
            post_commit_delay: Duration::ZERO,
            caps: EndpointCapabilities::onedrive_business(),
        }
    }

    fn base_url(&self) -> String {
        format!("{}/v1.0", self.origin)
    }

    fn alloc_item_id(&mut self) -> String {
        let id = format!("item-{}", self.next_item_num);
        self.next_item_num += 1;
        id
    }

    fn alloc_etag(&mut self) -> String {
        let tag = format!("\"etag-{}\"", self.next_etag_num);
        self.next_etag_num += 1;
        tag
    }

    fn alloc_ctag(&mut self) -> String {
        let tag = format!("\"ctag-{}\"", self.next_ctag_num);
        self.next_ctag_num += 1;
        tag
    }

    fn bump_seq(&mut self) -> u64 {
        self.change_seq += 1;
        self.change_seq
    }

    fn fold_name(&self, name: &str) -> String {
        RelPath::from_segments([name])
            .map_or_else(|_| name.to_lowercase(), |p| self.caps.case_fold(&p))
    }

    fn find_active_child(&self, parent_id: &str, name: &str) -> Option<&FakeDriveItem> {
        let target_folded = self.fold_name(name);
        self.items.values().find(|item| {
            !item.deleted
                && item.parent_id.as_deref() == Some(parent_id)
                && self.fold_name(&item.name) == target_folded
        })
    }

    fn active_child_count(&self, dir_id: &str) -> u64 {
        self.items
            .values()
            .filter(|item| !item.deleted && item.parent_id.as_deref() == Some(dir_id))
            .count() as u64
    }

    fn resolve_path_id(&self, path: &RelPath) -> Option<String> {
        let mut cur_id = ROOT_ITEM_ID.to_owned();
        for seg in path.segments() {
            let child = self.find_active_child(&cur_id, seg)?;
            cur_id = child.id.clone();
        }
        Some(cur_id)
    }

    fn parent_reference_path(&self, parent_id: &str) -> String {
        if parent_id == ROOT_ITEM_ID {
            return "/drive/root:".to_owned();
        }
        let mut segs = Vec::new();
        let mut cur = parent_id;
        let mut depth = 0usize;
        while cur != ROOT_ITEM_ID && depth < 128 {
            depth += 1;
            let Some(item) = self.items.get(cur) else {
                break;
            };
            segs.push(item.name.clone());
            match item.parent_id.as_deref() {
                Some(pid) => cur = pid,
                None => break,
            }
        }
        segs.reverse();
        if segs.is_empty() {
            "/drive/root:".to_owned()
        } else {
            format!("/drive/root:/{}", segs.join("/"))
        }
    }

    fn reconstruct_full_path(&self, item_id: &str) -> Option<RelPath> {
        if item_id == ROOT_ITEM_ID {
            return None;
        }
        let mut segs = Vec::new();
        let mut cur = item_id;
        let mut depth = 0usize;
        while cur != ROOT_ITEM_ID {
            depth += 1;
            if depth > 128 {
                return None;
            }
            let item = self.items.get(cur)?;
            if item.deleted {
                return None;
            }
            segs.push(item.name.clone());
            cur = item.parent_id.as_deref()?;
        }
        segs.reverse();
        RelPath::from_segments(segs.iter().map(String::as_str)).ok()
    }

    fn ensure_dir_chain(&mut self, segments: &[&str], mtime_ms: i64) -> Result<String, String> {
        let mut cur_id = ROOT_ITEM_ID.to_owned();
        for seg in segments {
            if let Some(existing) = self.find_active_child(&cur_id, seg) {
                match existing.data {
                    FakeItemData::Directory => {
                        cur_id = existing.id.clone();
                    }
                    FakeItemData::File { .. } => {
                        return Err(format!("ancestor '{seg}' is a file, not a folder"));
                    }
                }
            } else {
                let id = self.alloc_item_id();
                let etag = self.alloc_etag();
                let seq = self.bump_seq();
                self.items.insert(
                    id.clone(),
                    FakeDriveItem {
                        id: id.clone(),
                        parent_id: Some(cur_id.clone()),
                        name: (*seg).to_owned(),
                        data: FakeItemData::Directory,
                        mtime_ms: quantize_1s(mtime_ms),
                        etag,
                        ctag: None,
                        deleted: false,
                        change_seq: seq,
                    },
                );
                cur_id = id;
            }
        }
        Ok(cur_id)
    }

    fn item_to_json(&self, item: &FakeDriveItem, for_delta: bool, corrupt_quickxor: bool) -> Value {
        let mtime_str = format_unix_ms_to_rfc3339(item.mtime_ms)
            .unwrap_or_else(|_| "2026-01-01T00:00:00Z".to_owned());

        let mut obj = serde_json::Map::new();
        obj.insert("id".to_owned(), json!(item.id));
        obj.insert("name".to_owned(), json!(item.name));
        obj.insert("eTag".to_owned(), json!(item.etag));
        if item.id == ROOT_ITEM_ID {
            obj.insert("root".to_owned(), json!({}));
        }

        if let Some(ref pid) = item.parent_id {
            obj.insert(
                "parentReference".to_owned(),
                json!({
                    "driveId": self.drive_id,
                    "id": pid,
                    "path": self.parent_reference_path(pid),
                }),
            );
        } else {
            obj.insert(
                "parentReference".to_owned(),
                json!({
                    "driveId": self.drive_id,
                }),
            );
        }

        if item.deleted {
            obj.insert("deleted".to_owned(), json!({ "state": "deleted" }));
            return Value::Object(obj);
        }

        obj.insert("lastModifiedDateTime".to_owned(), json!(mtime_str));
        obj.insert(
            "fileSystemInfo".to_owned(),
            json!({ "lastModifiedDateTime": mtime_str }),
        );

        match &item.data {
            FakeItemData::Directory => {
                obj.insert("size".to_owned(), json!(0));
                obj.insert(
                    "folder".to_owned(),
                    json!({ "childCount": self.active_child_count(&item.id) }),
                );
            }
            FakeItemData::File { content, quick_xor } => {
                obj.insert("size".to_owned(), json!(content.len() as u64));
                if !(for_delta && self.omit_ctag_in_delta) {
                    if let Some(ref ctag) = item.ctag {
                        obj.insert("cTag".to_owned(), json!(ctag));
                    }
                }
                let qx_val = if corrupt_quickxor {
                    corrupt_quickxor_string(quick_xor)
                } else {
                    quick_xor.clone()
                };
                obj.insert(
                    "file".to_owned(),
                    json!({ "hashes": { "quickXorHash": qx_val } }),
                );
            }
        }

        Value::Object(obj)
    }

    fn seed_dir(&mut self, path: &RelPath, mtime_ms: i64) -> String {
        let segs: Vec<&str> = path.segments().collect();
        self.ensure_dir_chain(&segs, mtime_ms)
            .expect("seed_dir parent chain")
    }

    fn seed_file(&mut self, path: &RelPath, content: Vec<u8>, mtime_ms: i64) -> String {
        let segs: Vec<&str> = path.segments().collect();
        let (file_name, parent_segs) = segs.split_last().expect("non-empty RelPath");
        let parent_id = self
            .ensure_dir_chain(parent_segs, mtime_ms)
            .expect("seed_file parent chain");
        let qx = QuickXorHash::digest(&content).value;
        let q_mtime = quantize_1s(mtime_ms);

        if let Some(existing_id) = self
            .find_active_child(&parent_id, file_name)
            .map(|i| i.id.clone())
        {
            let etag = self.alloc_etag();
            let ctag = self.alloc_ctag();
            let seq = self.bump_seq();
            let item = self.items.get_mut(&existing_id).expect("existing item");
            (*file_name).clone_into(&mut item.name);
            item.data = FakeItemData::File {
                content,
                quick_xor: qx,
            };
            item.mtime_ms = q_mtime;
            item.etag = etag;
            item.ctag = Some(ctag);
            item.change_seq = seq;
            existing_id
        } else {
            let id = self.alloc_item_id();
            let etag = self.alloc_etag();
            let ctag = self.alloc_ctag();
            let seq = self.bump_seq();
            self.items.insert(
                id.clone(),
                FakeDriveItem {
                    id: id.clone(),
                    parent_id: Some(parent_id),
                    name: (*file_name).to_owned(),
                    data: FakeItemData::File {
                        content,
                        quick_xor: qx,
                    },
                    mtime_ms: q_mtime,
                    etag,
                    ctag: Some(ctag),
                    deleted: false,
                    change_seq: seq,
                },
            );
            id
        }
    }

    fn move_item_out_of_band(&mut self, from: &RelPath, to: &RelPath) -> String {
        let id = self
            .resolve_path_id(from)
            .unwrap_or_else(|| panic!("move_item_out_of_band: '{from}' not found"));
        let to_segs: Vec<&str> = to.segments().collect();
        let (new_name, parent_segs) = to_segs.split_last().expect("non-empty target RelPath");
        let new_parent_id = self
            .ensure_dir_chain(parent_segs, 1_700_000_000_000)
            .expect("ensure target parent");
        let etag = self.alloc_etag();
        let seq = self.bump_seq();
        let item = self.items.get_mut(&id).expect("source item");
        item.parent_id = Some(new_parent_id);
        (*new_name).clone_into(&mut item.name);
        item.etag = etag;
        item.change_seq = seq;
        id
    }

    /// Simulates Microsoft Graph's folder move-in quirk: creates a folder + children outside the
    /// sync root at an earlier `change_seq` (before the caller's delta cursor), then moves ONLY
    /// the folder into `dest_path_in_scope` at a newer `change_seq` so `/delta` emits only the
    /// moved folder and NOT its untouched children (requiring `enumerate_subtree_by_id`).
    fn move_folder_into_scope_without_child_delta(
        &mut self,
        dest_path: &RelPath,
        files: &[(RelPath, Vec<u8>, i64)],
        cursor_seq_before_move: u64,
    ) -> String {
        let to_segs: Vec<&str> = dest_path.segments().collect();
        let (folder_name, parent_segs) = to_segs.split_last().expect("non-empty dest_path");
        let target_parent_id = self
            .ensure_dir_chain(parent_segs, 1_700_000_000_000)
            .expect("ensure dest parent");

        let folder_id = self.alloc_item_id();
        let folder_etag = self.alloc_etag();
        let move_seq = self.bump_seq();

        self.items.insert(
            folder_id.clone(),
            FakeDriveItem {
                id: folder_id.clone(),
                parent_id: Some(target_parent_id),
                name: (*folder_name).to_owned(),
                data: FakeItemData::Directory,
                mtime_ms: 1_700_000_000_000,
                etag: folder_etag,
                ctag: None,
                deleted: false,
                change_seq: move_seq,
            },
        );

        // Stamp children with `change_seq = cursor_seq_before_move` so incremental `/delta`
        // (which returns `change_seq > cursor_seq_before_move`) omits them, forcing the runner
        // to invoke `enumerate_subtree_by_id(folder_id)`.
        for (rel_child, content, mtime_ms) in files {
            let segs: Vec<&str> = rel_child.segments().collect();
            let (fname, subdirs) = segs.split_last().expect("non-empty child RelPath");
            let mut cur_parent = folder_id.clone();
            for sub in subdirs {
                if let Some(existing) = self.find_active_child(&cur_parent, sub) {
                    cur_parent.clone_from(&existing.id);
                } else {
                    let sub_id = self.alloc_item_id();
                    let sub_etag = self.alloc_etag();
                    self.items.insert(
                        sub_id.clone(),
                        FakeDriveItem {
                            id: sub_id.clone(),
                            parent_id: Some(cur_parent.clone()),
                            name: (*sub).to_owned(),
                            data: FakeItemData::Directory,
                            mtime_ms: quantize_1s(*mtime_ms),
                            etag: sub_etag,
                            ctag: None,
                            deleted: false,
                            change_seq: cursor_seq_before_move,
                        },
                    );
                    cur_parent = sub_id;
                }
            }
            let file_id = self.alloc_item_id();
            let entry_etag = self.alloc_etag();
            let content_tag = self.alloc_ctag();
            let qx = QuickXorHash::digest(content).value;
            self.items.insert(
                file_id.clone(),
                FakeDriveItem {
                    id: file_id,
                    parent_id: Some(cur_parent),
                    name: (*fname).to_owned(),
                    data: FakeItemData::File {
                        content: content.clone(),
                        quick_xor: qx,
                    },
                    mtime_ms: quantize_1s(*mtime_ms),
                    etag: entry_etag,
                    ctag: Some(content_tag),
                    deleted: false,
                    change_seq: cursor_seq_before_move,
                },
            );
        }

        folder_id
    }

    fn delete_item_out_of_band(&mut self, path: &RelPath) -> bool {
        let Some(id) = self.resolve_path_id(path) else {
            return false;
        };
        self.soft_delete_subtree(&id);
        true
    }

    fn soft_delete_subtree(&mut self, root_id: &str) {
        let mut to_delete = vec![root_id.to_owned()];
        let mut idx = 0;
        while idx < to_delete.len() {
            let cur = to_delete[idx].clone();
            idx += 1;
            let children: Vec<String> = self
                .items
                .values()
                .filter(|item| !item.deleted && item.parent_id.as_deref() == Some(cur.as_str()))
                .map(|item| item.id.clone())
                .collect();
            to_delete.extend(children);
        }
        for id in to_delete {
            let seq = self.bump_seq();
            if let Some(item) = self.items.get_mut(&id) {
                item.deleted = true;
                item.change_seq = seq;
            }
        }
    }

    fn handle_request(&mut self, req: &RecordedRequest) -> MockResponse {
        // Check one-shot injected faults first.
        if let Some(pos) = self.fault_rules.iter().position(|rule| (rule.matcher)(req)) {
            let rule = self.fault_rules.remove(pos).expect("fault rule at pos");
            return rule.response;
        }

        // Pre-authenticated upload session routes (`/up/<secret>/<session_id>`).
        if let Some(rest) = req.path.strip_prefix("/up/") {
            return self.handle_upload_session_request(req, rest);
        }

        // Normalize Graph v1.0 drive prefix (`/v1.0/me/drive` or `/v1.0/drives/{id}`).
        let Some(v1_path) = req.path.strip_prefix("/v1.0") else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("unknown path {}", req.path),
            );
        };

        let (drive_prefix, drive_subpath) = if let Some(sub) = v1_path.strip_prefix("/me/drive") {
            ("/me/drive".to_owned(), sub.to_owned())
        } else if let Some(after_drives) = v1_path.strip_prefix("/drives/") {
            if let Some((drv_id, sub)) = after_drives.split_once('/') {
                (format!("/drives/{drv_id}"), format!("/{sub}"))
            } else {
                (format!("/drives/{after_drives}"), String::new())
            }
        } else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("unsupported Graph route {}", req.path),
            );
        };

        self.handle_drive_request(req, &drive_prefix, drive_subpath.as_str())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_drive_request(
        &mut self,
        req: &RecordedRequest,
        drive_prefix: &str,
        subpath: &str,
    ) -> MockResponse {
        let query_map = parse_query(req.query.as_deref());

        // `GET /me/drive`
        if subpath.is_empty() && req.method == "GET" {
            return MockResponse::ok_json(&json!({ "id": self.drive_id }));
        }

        // `GET /me/drive/root`
        if subpath == "/root" && req.method == "GET" {
            let root = self.items.get(ROOT_ITEM_ID).expect("root item");
            return MockResponse::ok_json(&self.item_to_json(root, false, false));
        }

        // `POST /me/drive/root/children`
        if subpath == "/root/children" && req.method == "POST" {
            return self.handle_create_folder(req, ROOT_ITEM_ID);
        }

        // `GET /me/drive/root/delta`
        if subpath == "/root/delta" && req.method == "GET" {
            return self.handle_delta(drive_prefix, &query_map);
        }

        // Path-addressed routes: `/root:/<encoded_path>:` + optional suffix (`/content`, `/createUploadSession`)
        if let Some(after_colon) = subpath.strip_prefix("/root:/") {
            return self.handle_root_path_route(req, after_colon, &query_map);
        }

        // Item-addressed routes: `/items/<id>[/children|/content|/createUploadSession]`
        if let Some(after_items) = subpath.strip_prefix("/items/") {
            return self.handle_item_id_route(req, drive_prefix, after_items, &query_map);
        }

        MockResponse::graph_error(
            StatusCode::NOT_FOUND,
            "itemNotFound",
            &format!("unhandled Graph route {} {}", req.method, req.path),
        )
    }

    fn handle_delta(&self, drive_prefix: &str, query: &BTreeMap<String, String>) -> MockResponse {
        let token_seq: Option<u64> = query
            .get("token")
            .or_else(|| query.get("delta_from"))
            .and_then(|s| s.parse().ok());

        if let Some(from_seq) = token_seq {
            if from_seq < self.min_valid_cursor_seq {
                return MockResponse::graph_error(
                    StatusCode::GONE,
                    "resyncRequired",
                    "Delta token expired; full resync required",
                );
            }
        }

        let snapshot_to_seq: u64 = query
            .get("delta_to")
            .and_then(|s| s.parse().ok())
            .unwrap_or(self.change_seq);
        let skip: usize = query.get("skip").and_then(|s| s.parse().ok()).unwrap_or(0);

        let mut selected: Vec<&FakeDriveItem> = match token_seq {
            None => self
                .items
                .values()
                .filter(|item| !item.deleted && item.change_seq <= snapshot_to_seq)
                .collect(),
            Some(from_seq) => self
                .items
                .values()
                .filter(|item| item.change_seq > from_seq && item.change_seq <= snapshot_to_seq)
                .collect(),
        };

        // Deterministic ordering: root first, then by `change_seq`, then `id`.
        selected.sort_by(|a, b| {
            let a_root = a.id == ROOT_ITEM_ID;
            let b_root = b.id == ROOT_ITEM_ID;
            b_root
                .cmp(&a_root)
                .then_with(|| a.change_seq.cmp(&b.change_seq))
                .then_with(|| a.id.cmp(&b.id))
        });

        let total = selected.len();
        let page_slice: &[&FakeDriveItem] = if let Some(page_size) = self.delta_page_size {
            let start = skip.min(total);
            let end = (start + page_size.max(1)).min(total);
            &selected[start..end]
        } else {
            let start = skip.min(total);
            &selected[start..]
        };

        let values: Vec<Value> = page_slice
            .iter()
            .map(|item| self.item_to_json(item, true, false))
            .collect();

        let next_skip = skip + page_slice.len();
        let mut resp_obj = serde_json::Map::new();
        resp_obj.insert("value".to_owned(), Value::Array(values));

        if self.delta_page_size.is_some() && next_skip < total {
            let from_part = match token_seq {
                Some(f) => format!("delta_from={f}&"),
                None => String::new(),
            };
            let next_link = format!(
                "{}{drive_prefix}/root/delta?{from_part}delta_to={snapshot_to_seq}&skip={next_skip}",
                self.base_url()
            );
            resp_obj.insert("@odata.nextLink".to_owned(), json!(next_link));
        } else {
            let delta_link = format!(
                "{}{drive_prefix}/root/delta?token={snapshot_to_seq}",
                self.base_url()
            );
            resp_obj.insert("@odata.deltaLink".to_owned(), json!(delta_link));
        }

        MockResponse::ok_json(&Value::Object(resp_obj))
    }

    fn handle_root_path_route(
        &mut self,
        req: &RecordedRequest,
        after_colon: &str,
        query: &BTreeMap<String, String>,
    ) -> MockResponse {
        let Some((encoded_rel, suffix)) = after_colon.rsplit_once(':') else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "missing closing ':' in /root:/<path>:",
            );
        };
        let decoded_str = percent_decode_path(encoded_rel);
        let Ok(rel_path) = RelPath::new(&decoded_str) else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                &format!("invalid OneDrive path '{decoded_str}'"),
            );
        };

        match (req.method.as_str(), suffix) {
            ("GET", "") => match self.resolve_path_id(&rel_path) {
                Some(id) => {
                    let item = self.items.get(&id).expect("resolved item");
                    MockResponse::ok_json(&self.item_to_json(item, false, false))
                }
                None => MockResponse::graph_error(
                    StatusCode::NOT_FOUND,
                    "itemNotFound",
                    &format!("item '{rel_path}' not found"),
                ),
            },
            ("GET", "/content") => match self.resolve_path_id(&rel_path) {
                Some(id) => self.serve_item_content(req, &id),
                None => MockResponse::graph_error(
                    StatusCode::NOT_FOUND,
                    "itemNotFound",
                    &format!("item '{rel_path}' not found"),
                ),
            },
            ("PUT", "/content") => self.handle_simple_put_by_path(req, &rel_path, query),
            ("POST", "/createUploadSession") => {
                self.handle_create_upload_session_by_path(req, &rel_path)
            }
            _ => MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("unhandled path route {} {}", req.method, req.path),
            ),
        }
    }

    fn handle_item_id_route(
        &mut self,
        req: &RecordedRequest,
        drive_prefix: &str,
        after_items: &str,
        query: &BTreeMap<String, String>,
    ) -> MockResponse {
        let (raw_id, suffix) = match after_items.split_once('/') {
            Some((id, rest)) => (id, format!("/{rest}")),
            None => (after_items, String::new()),
        };
        let item_id = percent_decode_segment(raw_id);

        match (req.method.as_str(), suffix.as_str()) {
            ("GET", "") => match self.items.get(&item_id).filter(|i| !i.deleted) {
                Some(item) => MockResponse::ok_json(&self.item_to_json(item, false, false)),
                None => MockResponse::graph_error(
                    StatusCode::NOT_FOUND,
                    "itemNotFound",
                    &format!("item '{item_id}' not found"),
                ),
            },
            ("GET", "/children") => self.handle_list_children(drive_prefix, &item_id, query),
            ("POST", "/children") => self.handle_create_folder(req, &item_id),
            ("GET", "/content") => self.serve_item_content(req, &item_id),
            ("PUT", "/content") => self.handle_simple_put_by_id(req, &item_id),
            ("POST", "/createUploadSession") => {
                self.handle_create_upload_session_by_id(req, &item_id)
            }
            ("PATCH", "") => self.handle_patch_item(req, &item_id),
            ("DELETE", "") => self.handle_delete_item(req, &item_id),
            _ => MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("unhandled item route {} {}", req.method, req.path),
            ),
        }
    }

    fn handle_list_children(
        &self,
        drive_prefix: &str,
        dir_id: &str,
        query: &BTreeMap<String, String>,
    ) -> MockResponse {
        if self.permission_denied_ids.contains(dir_id) {
            return MockResponse::graph_error(
                StatusCode::FORBIDDEN,
                "accessDenied",
                "Access denied enumerating OneDrive folder",
            );
        }
        let Some(dir) = self.items.get(dir_id).filter(|i| !i.deleted) else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("folder '{dir_id}' not found"),
            );
        };
        if !matches!(dir.data, FakeItemData::Directory) {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "target item is not a folder",
            );
        }

        let mut children: Vec<&FakeDriveItem> = self
            .items
            .values()
            .filter(|i| !i.deleted && i.parent_id.as_deref() == Some(dir_id))
            .collect();
        children.sort_by(|a, b| a.id.cmp(&b.id));

        let skip: usize = query.get("skip").and_then(|s| s.parse().ok()).unwrap_or(0);
        let total = children.len();
        let slice = if let Some(page_size) = self.children_page_size {
            let start = skip.min(total);
            let end = (start + page_size.max(1)).min(total);
            &children[start..end]
        } else {
            let start = skip.min(total);
            &children[start..]
        };

        let values: Vec<Value> = slice
            .iter()
            .map(|item| self.item_to_json(item, false, false))
            .collect();
        let next_skip = skip + slice.len();
        let mut resp = serde_json::Map::new();
        resp.insert("value".to_owned(), Value::Array(values));
        if self.children_page_size.is_some() && next_skip < total {
            let next_link = format!(
                "{}{drive_prefix}/items/{dir_id}/children?skip={next_skip}",
                self.base_url()
            );
            resp.insert("@odata.nextLink".to_owned(), json!(next_link));
        }

        MockResponse::ok_json(&Value::Object(resp))
    }

    fn handle_create_folder(&mut self, req: &RecordedRequest, parent_id: &str) -> MockResponse {
        let Some(parent) = self.items.get(parent_id).filter(|i| !i.deleted) else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("parent '{parent_id}' not found"),
            );
        };
        if !matches!(parent.data, FakeItemData::Directory) {
            return MockResponse::graph_error(
                StatusCode::CONFLICT,
                "invalidRequest",
                "parent is not a folder",
            );
        }

        let Ok(body_json) = serde_json::from_slice::<Value>(&req.body) else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "invalid JSON body",
            );
        };
        let Some(name) = body_json
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "missing folder name",
            );
        };

        let conflict_behavior = body_json
            .get("@microsoft.graph.conflictBehavior")
            .and_then(Value::as_str)
            .unwrap_or("fail");

        if let Some(existing) = self.find_active_child(parent_id, name) {
            if conflict_behavior == "fail" {
                return MockResponse::graph_error(
                    StatusCode::CONFLICT,
                    "nameAlreadyExists",
                    &format!("item '{name}' already exists"),
                );
            }
            return MockResponse::ok_json(&self.item_to_json(existing, false, false));
        }

        let id = self.alloc_item_id();
        let etag = self.alloc_etag();
        let seq = self.bump_seq();
        let item = FakeDriveItem {
            id: id.clone(),
            parent_id: Some(parent_id.to_owned()),
            name: name.to_owned(),
            data: FakeItemData::Directory,
            mtime_ms: quantize_1s(now_unix_ms()),
            etag,
            ctag: None,
            deleted: false,
            change_seq: seq,
        };
        let json_val = self.item_to_json(&item, false, false);
        self.items.insert(id, item);
        MockResponse::json(StatusCode::CREATED, &json_val)
    }

    fn serve_item_content(&self, req: &RecordedRequest, item_id: &str) -> MockResponse {
        let Some(item) = self.items.get(item_id).filter(|i| !i.deleted) else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("item '{item_id}' not found"),
            );
        };
        let FakeItemData::File { content, .. } = &item.data else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "cannot download folder content",
            );
        };

        if let Some(range_hdr) = req.header("range") {
            if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                if let Some((start_s, end_s)) = spec.split_once('-') {
                    if let Ok(start) = start_s.trim().parse::<usize>() {
                        if start >= content.len() {
                            return MockResponse::graph_error(
                                StatusCode::RANGE_NOT_SATISFIABLE,
                                "invalidRange",
                                "Range start >= file length",
                            );
                        }
                        let end = if end_s.trim().is_empty() {
                            content.len() - 1
                        } else {
                            end_s
                                .trim()
                                .parse::<usize>()
                                .unwrap_or(content.len() - 1)
                                .min(content.len() - 1)
                        };
                        if end < start {
                            return MockResponse::graph_error(
                                StatusCode::RANGE_NOT_SATISFIABLE,
                                "invalidRange",
                                "Range end < start",
                            );
                        }
                        let slice = content[start..=end].to_vec();
                        return MockResponse {
                            status: StatusCode::PARTIAL_CONTENT,
                            headers: vec![
                                (
                                    "Content-Type".to_owned(),
                                    "application/octet-stream".to_owned(),
                                ),
                                (
                                    "Content-Range".to_owned(),
                                    format!("bytes {start}-{end}/{}", content.len()),
                                ),
                            ],
                            body: slice,
                            delay: Duration::ZERO,
                        };
                    }
                }
            }
        }

        MockResponse {
            status: StatusCode::OK,
            headers: vec![(
                "Content-Type".to_owned(),
                "application/octet-stream".to_owned(),
            )],
            body: content.clone(),
            delay: Duration::ZERO,
        }
    }

    fn handle_simple_put_by_id(&mut self, req: &RecordedRequest, item_id: &str) -> MockResponse {
        let Some(existing_etag) = self
            .items
            .get(item_id)
            .filter(|i| !i.deleted && matches!(i.data, FakeItemData::File { .. }))
            .map(|i| i.etag.clone())
        else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("file '{item_id}' not found"),
            );
        };

        if let Some(if_match) = req.header("if-match") {
            if if_match != existing_etag {
                return MockResponse::graph_error(
                    StatusCode::PRECONDITION_FAILED,
                    "preconditionFailed",
                    "If-Match eTag mismatch on PUT /content",
                );
            }
        }

        let etag = self.alloc_etag();
        let ctag = self.alloc_ctag();
        let seq = self.bump_seq();
        let qx = QuickXorHash::digest(&req.body).value;
        let item = self.items.get_mut(item_id).expect("existing item");
        item.data = FakeItemData::File {
            content: req.body.clone(),
            quick_xor: qx,
        };
        item.etag = etag;
        item.ctag = Some(ctag);
        item.change_seq = seq;

        let corrupt = self.take_corrupt_quickxor_flag();
        let item_ref = self.items.get(item_id).expect("updated item");
        MockResponse::ok_json(&self.item_to_json(item_ref, false, corrupt))
    }

    fn handle_simple_put_by_path(
        &mut self,
        req: &RecordedRequest,
        rel_path: &RelPath,
        query: &BTreeMap<String, String>,
    ) -> MockResponse {
        let conflict_fail = query
            .get("@microsoft.graph.conflictBehavior")
            .is_some_and(|v| v == "fail");

        if let Some(existing_id) = self.resolve_path_id(rel_path) {
            if conflict_fail {
                return MockResponse::graph_error(
                    StatusCode::CONFLICT,
                    "nameAlreadyExists",
                    &format!("item '{rel_path}' already exists"),
                );
            }
            return self.handle_simple_put_by_id(req, &existing_id);
        }

        let segs: Vec<&str> = rel_path.segments().collect();
        let (file_name, parent_segs) = segs.split_last().expect("non-empty RelPath");
        let parent_id = match self.ensure_dir_chain(parent_segs, now_unix_ms()) {
            Ok(id) => id,
            Err(msg) => {
                return MockResponse::graph_error(StatusCode::CONFLICT, "invalidRequest", &msg);
            }
        };

        let id = self.alloc_item_id();
        let etag = self.alloc_etag();
        let ctag = self.alloc_ctag();
        let seq = self.bump_seq();
        let qx = QuickXorHash::digest(&req.body).value;
        let item = FakeDriveItem {
            id: id.clone(),
            parent_id: Some(parent_id),
            name: (*file_name).to_owned(),
            data: FakeItemData::File {
                content: req.body.clone(),
                quick_xor: qx,
            },
            mtime_ms: quantize_1s(now_unix_ms()),
            etag,
            ctag: Some(ctag),
            deleted: false,
            change_seq: seq,
        };
        let corrupt = self.take_corrupt_quickxor_flag();
        let json_val = self.item_to_json(&item, false, corrupt);
        self.items.insert(id, item);
        MockResponse::json(StatusCode::CREATED, &json_val)
    }

    fn handle_create_upload_session_by_id(
        &mut self,
        req: &RecordedRequest,
        item_id: &str,
    ) -> MockResponse {
        let Some((existing_etag, target_path)) = self
            .items
            .get(item_id)
            .filter(|i| !i.deleted && matches!(i.data, FakeItemData::File { .. }))
            .and_then(|i| {
                let path = self.reconstruct_full_path(&i.id)?;
                Some((i.etag.clone(), path))
            })
        else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("file '{item_id}' not found"),
            );
        };

        let Some(if_match) = req.header("if-match") else {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "overwrite createUploadSession requires If-Match header",
            );
        };
        if if_match != existing_etag {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "If-Match eTag mismatch on createUploadSession",
            );
        }

        let mtime_ms = extract_upload_session_mtime(&req.body).unwrap_or_else(now_unix_ms);
        self.create_session_response(
            target_path,
            Some(item_id.to_owned()),
            Some(existing_etag),
            false,
            mtime_ms,
        )
    }

    fn handle_create_upload_session_by_path(
        &mut self,
        req: &RecordedRequest,
        rel_path: &RelPath,
    ) -> MockResponse {
        let body_json = serde_json::from_slice::<Value>(&req.body).unwrap_or(Value::Null);
        let conflict_fail = body_json
            .pointer("/item/@microsoft.graph.conflictBehavior")
            .and_then(Value::as_str)
            .is_some_and(|v| v == "fail");
        let mtime_ms = extract_upload_session_mtime(&req.body).unwrap_or_else(now_unix_ms);

        if let Some(existing_id) = self.resolve_path_id(rel_path) {
            if conflict_fail {
                return MockResponse::graph_error(
                    StatusCode::CONFLICT,
                    "nameAlreadyExists",
                    &format!("item '{rel_path}' already exists"),
                );
            }
            if let Some(if_match) = req.header("if-match") {
                let current_etag = self
                    .items
                    .get(&existing_id)
                    .map(|i| i.etag.as_str())
                    .unwrap_or_default();
                if if_match != current_etag {
                    return MockResponse::graph_error(
                        StatusCode::PRECONDITION_FAILED,
                        "preconditionFailed",
                        "If-Match eTag mismatch on createUploadSession",
                    );
                }
                return self.create_session_response(
                    rel_path.clone(),
                    Some(existing_id),
                    Some(if_match.to_owned()),
                    false,
                    mtime_ms,
                );
            }
        }

        self.create_session_response(rel_path.clone(), None, None, conflict_fail, mtime_ms)
    }

    fn create_session_response(
        &mut self,
        target_path: RelPath,
        target_item_id: Option<String>,
        expected_etag: Option<String>,
        conflict_fail: bool,
        mtime_ms: i64,
    ) -> MockResponse {
        let session_id = format!("sess-{}", self.next_session_num);
        self.next_session_num += 1;
        self.upload_sessions_created_total += 1;
        let expires_ms = now_unix_ms() + SESSION_INITIAL_TTL_MS;
        let expires_str = format_unix_ms_to_rfc3339(expires_ms)
            .unwrap_or_else(|_| "2030-01-01T00:00:00Z".to_owned());

        let upload_url = format!(
            "{}/up/{UPLOAD_CAPABILITY_SECRET}/{session_id}?sig=mock-sig",
            self.origin
        );
        self.sessions.insert(
            session_id,
            FakeUploadSession {
                target_path,
                target_item_id,
                expected_etag,
                conflict_fail,
                mtime_ms: quantize_1s(mtime_ms),
                expires_ms,
                received: Vec::new(),
                chunks_accepted: 0,
            },
        );

        MockResponse::ok_json(&json!({
            "uploadUrl": upload_url,
            "expirationDateTime": expires_str,
            "nextExpectedRanges": ["0-"]
        }))
    }

    #[allow(clippy::too_many_lines)]
    fn handle_upload_session_request(&mut self, req: &RecordedRequest, rest: &str) -> MockResponse {
        // Pre-authenticated capability URLs MUST NEVER receive an Authorization header!
        if req.header("authorization").is_some() {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "Authorization header leaked to pre-authenticated upload session URL",
            );
        }

        let Some((secret, session_id)) = rest.split_once('/') else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                "malformed upload session path",
            );
        };
        if secret != UPLOAD_CAPABILITY_SECRET {
            return MockResponse::graph_error(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "invalid upload capability token",
            );
        }

        match req.method.as_str() {
            "GET" => {
                let Some(sess) = self.sessions.get(session_id) else {
                    return MockResponse::graph_error(
                        StatusCode::NOT_FOUND,
                        "itemNotFound",
                        "upload session not found or expired",
                    );
                };
                let expires_str = format_unix_ms_to_rfc3339(sess.expires_ms)
                    .unwrap_or_else(|_| "2030-01-01T00:00:00Z".to_owned());
                MockResponse::ok_json(&json!({
                    "expirationDateTime": expires_str,
                    "nextExpectedRanges": [format!("{}-", sess.received.len())]
                }))
            }
            "DELETE" => {
                if self.sessions.remove(session_id).is_some() {
                    self.upload_sessions_cancelled_total += 1;
                    MockResponse::empty(StatusCode::NO_CONTENT)
                } else {
                    MockResponse::graph_error(
                        StatusCode::NOT_FOUND,
                        "itemNotFound",
                        "upload session not found",
                    )
                }
            }
            "PUT" => {
                let Some(range_hdr) = req.header("content-range") else {
                    return MockResponse::graph_error(
                        StatusCode::BAD_REQUEST,
                        "invalidRequest",
                        "missing Content-Range header on chunk PUT",
                    );
                };
                let Ok((start, end, total)) = parse_content_range(range_hdr) else {
                    return MockResponse::graph_error(
                        StatusCode::BAD_REQUEST,
                        "invalidRequest",
                        &format!("malformed Content-Range '{range_hdr}'"),
                    );
                };
                let chunk_len = end
                    .checked_sub(start)
                    .and_then(|d| d.checked_add(1))
                    .unwrap_or(0);
                if chunk_len != req.body.len() as u64 || end >= total {
                    return MockResponse::graph_error(
                        StatusCode::BAD_REQUEST,
                        "invalidRequest",
                        "Content-Range length mismatch",
                    );
                }

                let Some(sess) = self.sessions.get_mut(session_id) else {
                    return MockResponse::graph_error(
                        StatusCode::NOT_FOUND,
                        "itemNotFound",
                        "upload session expired or unknown",
                    );
                };
                if start != sess.received.len() as u64 {
                    return MockResponse::graph_error(
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        "invalidRange",
                        &format!(
                            "expected range starting at {}, got {start}",
                            sess.received.len()
                        ),
                    );
                }

                sess.received.extend_from_slice(&req.body);
                sess.chunks_accepted += 1;
                sess.expires_ms += SESSION_EXTEND_MS;
                let received_len = sess.received.len() as u64;
                let expires_ms = sess.expires_ms;
                let chunks_accepted = sess.chunks_accepted;
                let target_path = sess.target_path.clone();
                self.upload_chunks_accepted_total += 1;

                if received_len < total {
                    if let Some(ref hook) = self.upload_event_hook {
                        hook(MockUploadEvent::ChunkAccepted {
                            path: target_path,
                            chunks_accepted,
                            bytes_received: received_len,
                        });
                    }
                    let expires_str = format_unix_ms_to_rfc3339(expires_ms)
                        .unwrap_or_else(|_| "2030-01-01T00:00:00Z".to_owned());
                    return MockResponse::json(
                        StatusCode::ACCEPTED,
                        &json!({
                            "expirationDateTime": expires_str,
                            "nextExpectedRanges": [format!("{received_len}-")]
                        }),
                    );
                }

                // Final chunk: commit atomically into drive state.
                let completed = self.sessions.remove(session_id).expect("session present");
                self.commit_upload_session(completed)
            }
            _ => MockResponse::graph_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "invalidRequest",
                "unsupported upload session method",
            ),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn commit_upload_session(&mut self, session: FakeUploadSession) -> MockResponse {
        // Re-check preconditions at commit time to catch concurrent remote drift.
        if let Some(ref expected_etag) = session.expected_etag {
            let target_id = session
                .target_item_id
                .clone()
                .or_else(|| self.resolve_path_id(&session.target_path));
            let matches = target_id
                .as_deref()
                .and_then(|id| self.items.get(id))
                .filter(|i| !i.deleted)
                .is_some_and(|i| i.etag == *expected_etag);
            if !matches {
                return MockResponse::graph_error(
                    StatusCode::PRECONDITION_FAILED,
                    "preconditionFailed",
                    "concurrent modification detected at upload commit",
                );
            }
        } else if session.conflict_fail && self.resolve_path_id(&session.target_path).is_some() {
            return MockResponse::graph_error(
                StatusCode::CONFLICT,
                "nameAlreadyExists",
                &format!("item '{}' appeared concurrently", session.target_path),
            );
        }

        let qx = QuickXorHash::digest(&session.received).value;
        let total_bytes = session.received.len() as u64;
        let target_path_for_event = session.target_path.clone();
        let is_overwrite;
        let committed_id;

        if let Some(existing_id) = session
            .target_item_id
            .filter(|id| self.items.get(id).is_some_and(|i| !i.deleted))
            .or_else(|| self.resolve_path_id(&session.target_path))
        {
            is_overwrite = true;
            committed_id = existing_id.clone();
            let etag = self.alloc_etag();
            let ctag = self.alloc_ctag();
            let seq = self.bump_seq();
            let item = self.items.get_mut(&existing_id).expect("existing item");
            item.data = FakeItemData::File {
                content: session.received,
                quick_xor: qx,
            };
            item.mtime_ms = session.mtime_ms;
            item.etag = etag;
            item.ctag = Some(ctag);
            item.change_seq = seq;
        } else {
            is_overwrite = false;
            let segs: Vec<&str> = session.target_path.segments().collect();
            let (fname, parent_segs) = segs.split_last().expect("non-empty path");
            let parent_id = match self.ensure_dir_chain(parent_segs, session.mtime_ms) {
                Ok(id) => id,
                Err(msg) => {
                    return MockResponse::graph_error(StatusCode::CONFLICT, "invalidRequest", &msg);
                }
            };
            let id = self.alloc_item_id();
            let etag = self.alloc_etag();
            let ctag = self.alloc_ctag();
            let seq = self.bump_seq();
            self.items.insert(
                id.clone(),
                FakeDriveItem {
                    id: id.clone(),
                    parent_id: Some(parent_id),
                    name: (*fname).to_owned(),
                    data: FakeItemData::File {
                        content: session.received,
                        quick_xor: qx,
                    },
                    mtime_ms: session.mtime_ms,
                    etag,
                    ctag: Some(ctag),
                    deleted: false,
                    change_seq: seq,
                },
            );
            committed_id = id;
        }

        if let Some(ref hook) = self.upload_event_hook {
            hook(MockUploadEvent::FinalCommitted {
                path: target_path_for_event,
                total_bytes,
            });
        }

        // Dual-write crash fault injection: the file IS durably committed on OneDrive,
        // but we return a non-retryable error to simulate a crash right after target commit
        // and before SQLite ack (testing Case A Startup Reconciliation!).
        if self.dual_write_crash_commits_remaining > 0 {
            self.dual_write_crash_commits_remaining -= 1;
            return MockResponse::graph_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "injectedDualWriteCrash",
                "injected dual-write crash after OneDrive commit before client ACK",
            );
        }

        let corrupt = self.take_corrupt_quickxor_flag();
        let item = self.items.get(&committed_id).expect("committed item");
        let status = if is_overwrite {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        };
        let mut resp = MockResponse::json(status, &self.item_to_json(item, false, corrupt));
        if !self.post_commit_delay.is_zero() {
            resp = resp.with_delay(self.post_commit_delay);
        }
        resp
    }

    fn handle_patch_item(&mut self, req: &RecordedRequest, item_id: &str) -> MockResponse {
        let Some((current_etag, current_parent_id, current_name)) = self
            .items
            .get(item_id)
            .filter(|i| !i.deleted)
            .map(|i| (i.etag.clone(), i.parent_id.clone(), i.name.clone()))
        else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("item '{item_id}' not found"),
            );
        };

        let Some(if_match) = req.header("if-match") else {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "PATCH /items/{id} requires If-Match header",
            );
        };
        if if_match != current_etag {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "If-Match eTag mismatch on PATCH",
            );
        }

        let Ok(body_json) = serde_json::from_slice::<Value>(&req.body) else {
            return MockResponse::graph_error(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                "invalid PATCH JSON",
            );
        };

        let new_name = body_json
            .get("name")
            .and_then(Value::as_str)
            .map_or(current_name, str::to_owned);
        let new_parent_id = body_json
            .pointer("/parentReference/id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or(current_parent_id);

        if let Some(ref pid) = new_parent_id {
            let Some(parent) = self.items.get(pid).filter(|i| !i.deleted) else {
                return MockResponse::graph_error(
                    StatusCode::NOT_FOUND,
                    "itemNotFound",
                    &format!("target parent '{pid}' not found"),
                );
            };
            if !matches!(parent.data, FakeItemData::Directory) {
                return MockResponse::graph_error(
                    StatusCode::CONFLICT,
                    "invalidRequest",
                    "target parent is not a folder",
                );
            }
            // Check sibling collision with any OTHER active item in target parent.
            if let Some(other) = self.find_active_child(pid, &new_name) {
                if other.id != item_id {
                    return MockResponse::graph_error(
                        StatusCode::CONFLICT,
                        "nameAlreadyExists",
                        &format!("sibling '{new_name}' already exists in target folder"),
                    );
                }
            }
        }

        let new_mtime_ms = body_json
            .pointer("/fileSystemInfo/lastModifiedDateTime")
            .and_then(Value::as_str)
            .and_then(|s| parse_rfc3339_to_unix_ms(s).ok())
            .map(quantize_1s);

        let etag = self.alloc_etag();
        let seq = self.bump_seq();
        let item = self.items.get_mut(item_id).expect("patched item");
        item.name = new_name;
        item.parent_id = new_parent_id;
        if let Some(ms) = new_mtime_ms {
            item.mtime_ms = ms;
        }
        item.etag = etag;
        item.change_seq = seq;

        let item_ref = self.items.get(item_id).expect("patched item");
        MockResponse::ok_json(&self.item_to_json(item_ref, false, false))
    }

    fn handle_delete_item(&mut self, req: &RecordedRequest, item_id: &str) -> MockResponse {
        let Some(current_etag) = self
            .items
            .get(item_id)
            .filter(|i| !i.deleted)
            .map(|i| i.etag.clone())
        else {
            return MockResponse::graph_error(
                StatusCode::NOT_FOUND,
                "itemNotFound",
                &format!("item '{item_id}' not found"),
            );
        };

        let Some(if_match) = req.header("if-match") else {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "DELETE /items/{id} requires If-Match header",
            );
        };
        if if_match != current_etag {
            return MockResponse::graph_error(
                StatusCode::PRECONDITION_FAILED,
                "preconditionFailed",
                "If-Match eTag mismatch on DELETE",
            );
        }

        self.soft_delete_subtree(item_id);
        MockResponse::empty(StatusCode::NO_CONTENT)
    }

    fn take_corrupt_quickxor_flag(&mut self) -> bool {
        if self.corrupt_quickxor_commits_remaining > 0 {
            self.corrupt_quickxor_commits_remaining -= 1;
            true
        } else {
            false
        }
    }
}

/// Stateful in-process Microsoft Graph v1.0 mock server with drive semantics, `/delta` cursors,
/// resumable upload sessions, throttling, and fault injection.
pub struct StatefulMockGraphServer {
    server: MockGraphServer,
    state: Arc<Mutex<DriveState>>,
}

impl fmt::Debug for StatefulMockGraphServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulMockGraphServer")
            .field("base_url", &self.base_url())
            .field("request_count", &self.request_count())
            .finish_non_exhaustive()
    }
}

impl StatefulMockGraphServer {
    /// Starts a new empty stateful mocked Personal OneDrive server on `127.0.0.1:0`.
    pub async fn start() -> Self {
        let state_cell: Arc<Mutex<Option<Arc<Mutex<DriveState>>>>> = Arc::new(Mutex::new(None));
        let handler_cell = Arc::clone(&state_cell);

        let server = MockGraphServer::start_with_handler(move |req| {
            let state_arc = {
                let guard = handler_cell.lock().expect("state cell lock");
                guard.clone().expect("StatefulMockGraphServer initialized")
            };
            let mut drive = state_arc.lock().expect("drive state lock");
            drive.handle_request(req)
        })
        .await;

        let origin = server
            .base_url()
            .strip_suffix("/v1.0")
            .expect("base_url ends with /v1.0")
            .to_owned();
        let state = Arc::new(Mutex::new(DriveState::new(origin)));
        {
            let mut guard = state_cell.lock().expect("state cell lock");
            *guard = Some(Arc::clone(&state));
        }

        Self { server, state }
    }

    /// Returns the mock server's Graph v1.0 base URL (e.g. `http://127.0.0.1:<port>/v1.0`).
    pub fn base_url(&self) -> &str {
        self.server.base_url()
    }

    /// Returns the server origin (`http://127.0.0.1:<port>`).
    pub fn origin(&self) -> String {
        self.server
            .base_url()
            .strip_suffix("/v1.0")
            .expect("base_url ends with /v1.0")
            .to_owned()
    }

    /// Constructs a [`OneDriveEndpoint`] wired to this stateful server with a deterministic
    /// zero-wait [`RecordingSleeper`].
    pub fn build_endpoint(
        &self,
        id: &str,
        root_path: Option<RelPath>,
        chunk_size: usize,
    ) -> (OneDriveEndpoint, Arc<RecordingSleeper>) {
        let sleeper = Arc::new(RecordingSleeper::new());
        let mut graph_cfg = GraphClientConfig::with_base_url(self.base_url());
        graph_cfg.max_jitter = Duration::ZERO;
        graph_cfg.base_backoff = Duration::from_millis(10);
        graph_cfg.max_retries = 4;
        let mut cfg = OneDriveEndpointConfig::personal_root(id)
            .with_graph_config(graph_cfg)
            .with_upload_chunk_size(chunk_size);
        if let Some(root) = root_path {
            cfg = cfg.with_root_path(root);
        }
        let endpoint = OneDriveEndpoint::with_sleeper(
            cfg,
            Arc::new(StaticTokenProvider::new("mock-stateful-access-token")),
            sleeper.clone(),
        )
        .expect("build OneDriveEndpoint against StatefulMockGraphServer");
        (endpoint, sleeper)
    }

    /// Seeds or updates a directory out-of-band on the fake drive, returning its `item_id`.
    pub fn seed_dir(&self, path: &RelPath, mtime_ms: i64) -> String {
        self.state
            .lock()
            .expect("drive state lock")
            .seed_dir(path, mtime_ms)
    }

    /// Seeds or overwrites a file out-of-band on the fake drive, returning its `item_id`.
    pub fn seed_file(&self, path: &RelPath, content: Vec<u8>, mtime_ms: i64) -> String {
        self.state
            .lock()
            .expect("drive state lock")
            .seed_file(path, content, mtime_ms)
    }

    /// Moves or renames an item out-of-band (preserving its stable `item_id` and bumping `eTag`).
    pub fn move_item(&self, from: &RelPath, to: &RelPath) -> String {
        self.state
            .lock()
            .expect("drive state lock")
            .move_item_out_of_band(from, to)
    }

    /// Simulates moving a pre-existing out-of-scope folder into `dest_path` so incremental
    /// `/delta` emits ONLY the moved folder and NOT its untouched children, requiring
    /// `enumerate_subtree_by_id`.
    pub fn move_folder_into_scope_without_child_delta(
        &self,
        dest_path: &RelPath,
        files: &[(RelPath, Vec<u8>, i64)],
    ) -> String {
        let mut drive = self.state.lock().expect("drive state lock");
        let cur_seq = drive.change_seq;
        drive.move_folder_into_scope_without_child_delta(dest_path, files, cur_seq)
    }

    /// Soft-deletes an item (and its subtree if a folder) out-of-band on the fake drive.
    pub fn delete_item(&self, path: &RelPath) -> bool {
        self.state
            .lock()
            .expect("drive state lock")
            .delete_item_out_of_band(path)
    }

    /// Reads the current bytes of a live file on the fake drive, if present.
    pub fn read_file(&self, path: &RelPath) -> Option<Vec<u8>> {
        let drive = self.state.lock().expect("drive state lock");
        let id = drive.resolve_path_id(path)?;
        match &drive.items.get(&id)?.data {
            FakeItemData::File { content, .. } => Some(content.clone()),
            FakeItemData::Directory => None,
        }
    }

    /// Returns metadata + content snapshot of a live item by full drive path.
    pub fn get_item(&self, path: &RelPath) -> Option<MockDriveItemSnapshot> {
        let drive = self.state.lock().expect("drive state lock");
        let id = drive.resolve_path_id(path)?;
        let item = drive.items.get(&id).filter(|i| !i.deleted)?;
        let full_path = drive.reconstruct_full_path(&item.id)?;
        let (kind, content, quick_xor_hash) = match &item.data {
            FakeItemData::Directory => (EntryKind::Directory, Vec::new(), None),
            FakeItemData::File { content, quick_xor } => {
                (EntryKind::File, content.clone(), Some(quick_xor.clone()))
            }
        };
        Some(MockDriveItemSnapshot {
            id: item.id.clone(),
            path: full_path,
            kind,
            content,
            mtime_ms: item.mtime_ms,
            etag: item.etag.clone(),
            ctag: item.ctag.clone(),
            quick_xor_hash,
        })
    }

    /// Lists all active items under `root_path` (or the whole drive when `None`), keyed by
    /// path relative to `root_path`.
    pub fn list_live_items(
        &self,
        root_path: Option<&RelPath>,
    ) -> BTreeMap<RelPath, MockDriveItemSnapshot> {
        let drive = self.state.lock().expect("drive state lock");
        let mut out = BTreeMap::new();
        for item in drive.items.values() {
            if item.deleted || item.id == ROOT_ITEM_ID {
                continue;
            }
            let Some(full_path) = drive.reconstruct_full_path(&item.id) else {
                continue;
            };
            let rel_path = if let Some(root) = root_path {
                if full_path == *root {
                    continue;
                }
                let prefix = format!("{root}/");
                let Some(stripped) = full_path.as_str().strip_prefix(&prefix) else {
                    continue;
                };
                let Ok(rel) = RelPath::new(stripped) else {
                    continue;
                };
                rel
            } else {
                full_path
            };

            let (kind, content, quick_xor_hash) = match &item.data {
                FakeItemData::Directory => (EntryKind::Directory, Vec::new(), None),
                FakeItemData::File { content, quick_xor } => {
                    (EntryKind::File, content.clone(), Some(quick_xor.clone()))
                }
            };
            out.insert(
                rel_path.clone(),
                MockDriveItemSnapshot {
                    id: item.id.clone(),
                    path: rel_path,
                    kind,
                    content,
                    mtime_ms: item.mtime_ms,
                    etag: item.etag.clone(),
                    ctag: item.ctag.clone(),
                    quick_xor_hash,
                },
            );
        }
        out
    }

    /// Configures pagination page size for `/delta` responses (`None` disables pagination).
    pub fn set_delta_page_size(&self, page_size: Option<usize>) {
        self.state.lock().expect("drive state lock").delta_page_size = page_size;
    }

    /// Configures pagination page size for `/items/{id}/children` responses.
    pub fn set_children_page_size(&self, page_size: Option<usize>) {
        self.state
            .lock()
            .expect("drive state lock")
            .children_page_size = page_size;
    }

    /// Configures whether `/delta` responses omit `cTag` (simulating OneDrive for Business feeds).
    pub fn set_omit_ctag_in_delta(&self, omit: bool) {
        self.state
            .lock()
            .expect("drive state lock")
            .omit_ctag_in_delta = omit;
    }

    /// Expires all previously issued `/delta` cursors so the next incremental `/delta` returns
    /// `HTTP 410 Gone` (`resyncRequired`).
    pub fn expire_all_cursors(&self) {
        let mut drive = self.state.lock().expect("drive state lock");
        let next = drive.bump_seq();
        drive.min_valid_cursor_seq = next;
    }

    /// Marks a folder `item_id` as returning `403 accessDenied` when `/items/{id}/children` is queried.
    pub fn set_folder_permission_denied(&self, item_id: impl Into<String>) {
        self.state
            .lock()
            .expect("drive state lock")
            .permission_denied_ids
            .insert(item_id.into());
    }

    /// Enqueues a one-shot [`FaultRule`] that intercepts the next matching Graph request.
    pub fn inject_fault(&self, rule: FaultRule) {
        self.state
            .lock()
            .expect("drive state lock")
            .fault_rules
            .push_back(rule);
    }

    /// Enqueues `count` one-shot throttled (`429` or `503`) responses for requests matching `predicate`.
    pub fn inject_throttle<F>(
        &self,
        count: usize,
        status: StatusCode,
        retry_after: Option<&str>,
        predicate: F,
    ) where
        F: Fn(&RecordedRequest) -> bool + Send + Sync + 'static,
    {
        let pred = Arc::new(predicate);
        let mut drive = self.state.lock().expect("drive state lock");
        for _ in 0..count {
            let p = Arc::clone(&pred);
            drive.fault_rules.push_back(FaultRule {
                matcher: p,
                response: MockResponse::throttled(status, retry_after),
            });
        }
    }

    /// Causes the next `count` file upload commits to return a corrupted `quickXorHash` in the
    /// response JSON (verifying Invariant I9 `VerificationMismatch`).
    pub fn inject_corrupt_quickxor_commits(&self, count: usize) {
        self.state
            .lock()
            .expect("drive state lock")
            .corrupt_quickxor_commits_remaining += count;
    }

    /// Causes the next `count` chunked upload final commits to durably commit the file on
    /// OneDrive AND THEN return `HTTP 500` to simulate a dual-write crash before client ACK.
    pub fn inject_dual_write_crash_after_commit(&self, count: usize) {
        self.state
            .lock()
            .expect("drive state lock")
            .dual_write_crash_commits_remaining += count;
    }

    /// Registers an observer callback invoked when upload chunks are accepted or committed.
    pub fn set_upload_event_hook<F>(&self, hook: F)
    where
        F: Fn(MockUploadEvent) + Send + Sync + 'static,
    {
        self.state
            .lock()
            .expect("drive state lock")
            .upload_event_hook = Some(Arc::new(hook));
    }

    /// Clears any registered upload event hook.
    pub fn clear_upload_event_hook(&self) {
        self.state
            .lock()
            .expect("drive state lock")
            .upload_event_hook = None;
    }

    /// Delays sending the `200`/`201` HTTP response after durably committing an upload session
    /// (used to deterministically simulate dual-write `SIGKILL` crashes after commit, before ACK).
    pub fn set_post_commit_delay(&self, delay: Duration) {
        self.state
            .lock()
            .expect("drive state lock")
            .post_commit_delay = delay;
    }

    /// Returns the number of currently open (uncommitted, uncancelled) upload sessions.
    pub fn active_upload_sessions(&self) -> usize {
        self.state.lock().expect("drive state lock").sessions.len()
    }

    /// Returns total upload sessions created since server start.
    pub fn upload_sessions_created(&self) -> usize {
        self.state
            .lock()
            .expect("drive state lock")
            .upload_sessions_created_total
    }

    /// Returns total upload sessions cancelled via `DELETE uploadUrl`.
    pub fn upload_sessions_cancelled(&self) -> usize {
        self.state
            .lock()
            .expect("drive state lock")
            .upload_sessions_cancelled_total
    }

    /// Returns total chunk `PUT` requests accepted across all upload sessions.
    pub fn upload_chunks_accepted(&self) -> usize {
        self.state
            .lock()
            .expect("drive state lock")
            .upload_chunks_accepted_total
    }

    /// Returns all HTTP requests recorded by the underlying mock server.
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.server.recorded_requests()
    }

    /// Clears recorded HTTP requests.
    pub fn reset_recorded(&self) {
        self.server.reset_recorded();
    }

    /// Returns the total number of HTTP requests received so far.
    pub fn request_count(&self) -> usize {
        self.server.request_count()
    }

    /// Returns the peak simultaneous in-flight request count observed.
    pub fn max_concurrent_observed(&self) -> usize {
        self.server.max_concurrent_observed()
    }
}

fn now_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

fn quantize_1s(ms: i64) -> i64 {
    ms.div_euclid(1_000) * 1_000
}

fn corrupt_quickxor_string(valid: &str) -> String {
    let mut bytes = valid.as_bytes().to_vec();
    if let Some(first) = bytes.first_mut() {
        *first = if *first == b'A' { b'B' } else { b'A' };
    }
    String::from_utf8(bytes).unwrap_or_else(|_| "BBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_owned())
}

fn extract_upload_session_mtime(body: &[u8]) -> Option<i64> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let s = v
        .pointer("/item/fileSystemInfo/lastModifiedDateTime")
        .and_then(Value::as_str)?;
    parse_rfc3339_to_unix_ms(s).ok()
}

fn parse_content_range(raw: &str) -> Result<(u64, u64, u64), ()> {
    let rest = raw.trim().strip_prefix("bytes ").ok_or(())?;
    let (range_part, total_part) = rest.split_once('/').ok_or(())?;
    let (start_part, end_part) = range_part.split_once('-').ok_or(())?;
    let start: u64 = start_part.trim().parse().map_err(|_| ())?;
    let end: u64 = end_part.trim().parse().map_err(|_| ())?;
    let total: u64 = total_part.trim().parse().map_err(|_| ())?;
    Ok((start, end, total))
}

fn parse_query(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode_segment(k), percent_decode_segment(v));
    }
    map
}

fn percent_decode_path(raw: &str) -> String {
    raw.split('/')
        .map(percent_decode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_decode_segment(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
