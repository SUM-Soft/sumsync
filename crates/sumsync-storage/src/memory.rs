//! Raw-name in-memory [`StorageEndpoint`] chaos test harness (`MemoryEndpoint`).
//!
//! Stores entries in a hierarchical directory tree keyed by **raw, unnormalized segment names**
//! (rather than pre-normalized [`RelPath`] keys) and enforces the same NFC normalization-collision
//! detection, sparse `RelPath -> raw` exception map, case-alias anti-aliasing guards, and
//! `file_id` preconditions as `LocalEndpoint` (`docs/specs/storage.md` §4.1–§4.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};
use sumsync_model::{
    CompiledFilterRules, ContentHash, DeltaBatch, DeltaItem, EndpointCapabilities,
    EndpointSnapshot, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, RelPath,
    RemoteItemMetadata, RootInfo, ScanIssue, VerifyPolicy,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use unicode_normalization::UnicodeNormalization;

use crate::endpoint::StorageEndpoint;
use crate::error::StorageError;
use crate::hash::{ContentHasher, compute_bytes_hash};
use crate::temp::{is_matching_temp_file, job_prefix, temp_file_name};
use crate::types::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions, ScanResult,
    WriteReceipt, should_descend,
};

const DEFAULT_BASE_CLOCK_MS: i64 = 1_700_000_000_000;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct DirNode {
    file_id: Option<String>,
    mtime_ms: i64,
    etag: Option<String>,
    /// Children keyed by exact raw (unnormalized) segment name.
    children: BTreeMap<String, Node>,
}

#[derive(Debug, Clone)]
struct FileNode {
    file_id: Option<String>,
    mtime_ms: i64,
    etag: Option<String>,
    ctag: Option<String>,
    data: Bytes,
    unix_mode: Option<u32>,
}

#[derive(Debug, Clone)]
struct SymlinkNode {
    file_id: Option<String>,
    mtime_ms: i64,
    etag: Option<String>,
    target: String,
    unix_mode: Option<u32>,
}

#[derive(Debug, Clone)]
enum Node {
    File(FileNode),
    Directory(DirNode),
    Symlink(SymlinkNode),
}

impl Node {
    fn kind(&self) -> EntryKind {
        match self {
            Self::File(_) => EntryKind::File,
            Self::Directory(_) => EntryKind::Directory,
            Self::Symlink(_) => EntryKind::Symlink,
        }
    }

    fn file_id(&self) -> Option<&str> {
        match self {
            Self::File(f) => f.file_id.as_deref(),
            Self::Directory(d) => d.file_id.as_deref(),
            Self::Symlink(s) => s.file_id.as_deref(),
        }
    }

    fn file_data(&self) -> Option<&[u8]> {
        match self {
            Self::File(f) => Some(f.data.as_ref()),
            Self::Directory(_) | Self::Symlink(_) => None,
        }
    }

    fn to_file_entry(&self, path: RelPath, emit_file_ids: bool) -> FileEntry {
        let filter_id = |id: &Option<String>| {
            if emit_file_ids { id.clone() } else { None }
        };
        match self {
            Self::File(f) => FileEntry {
                path,
                kind: EntryKind::File,
                size: f.data.len() as u64,
                mtime_ms: f.mtime_ms,
                file_id: filter_id(&f.file_id),
                etag: f.etag.clone(),
                ctag: f.ctag.clone(),
                hash: None,
                symlink_target: None,
                unix_mode: f.unix_mode,
            },
            Self::Directory(d) => FileEntry {
                path,
                kind: EntryKind::Directory,
                size: 0,
                mtime_ms: d.mtime_ms,
                file_id: filter_id(&d.file_id),
                etag: d.etag.clone(),
                ctag: None,
                hash: None,
                symlink_target: None,
                unix_mode: None,
            },
            Self::Symlink(s) => FileEntry {
                path,
                kind: EntryKind::Symlink,
                size: s.target.len() as u64,
                mtime_ms: s.mtime_ms,
                file_id: filter_id(&s.file_id),
                etag: s.etag.clone(),
                ctag: None,
                hash: None,
                symlink_target: Some(s.target.clone()),
                unix_mode: s.unix_mode,
            },
        }
    }

    fn to_remote_metadata(&self, emit_file_ids: bool) -> RemoteItemMetadata {
        let filter_id = |id: &Option<String>| {
            if emit_file_ids { id.clone() } else { None }
        };
        match self {
            Self::File(f) => RemoteItemMetadata {
                kind: EntryKind::File,
                size: f.data.len() as u64,
                mtime_ms: f.mtime_ms,
                file_id: filter_id(&f.file_id),
                etag: f.etag.clone(),
                ctag: f.ctag.clone(),
                hash: None,
                symlink_target: None,
                unix_mode: f.unix_mode,
            },
            Self::Directory(d) => RemoteItemMetadata {
                kind: EntryKind::Directory,
                size: 0,
                mtime_ms: d.mtime_ms,
                file_id: filter_id(&d.file_id),
                etag: d.etag.clone(),
                ctag: None,
                hash: None,
                symlink_target: None,
                unix_mode: None,
            },
            Self::Symlink(s) => RemoteItemMetadata {
                kind: EntryKind::Symlink,
                size: s.target.len() as u64,
                mtime_ms: s.mtime_ms,
                file_id: filter_id(&s.file_id),
                etag: s.etag.clone(),
                ctag: None,
                hash: None,
                symlink_target: Some(s.target.clone()),
                unix_mode: s.unix_mode,
            },
        }
    }
}

#[derive(Debug, Clone)]
struct SourceMutationTrap {
    after_bytes: u64,
    replacement: Bytes,
}

#[derive(Debug, Default)]
struct FaultState {
    fail_after_bytes: Option<u64>,
    fail_on_op_indices: BTreeSet<usize>,
    crash_after_ack_indices: BTreeSet<usize>,
    clock_skew_ms: i64,
    target_mutations: HashMap<RelPath, Bytes>,
    source_mutations: HashMap<RelPath, SourceMutationTrap>,
    unmounted_root: bool,
    root_unavailable: bool,
    permission_denied_dirs: BTreeSet<RelPath>,
}

struct ResumableSession {
    data: Vec<u8>,
    temp_locations: Vec<(Vec<String>, String)>,
}

/// Internal redacted map storing partial upload buffers keyed by session URL.
#[derive(Default)]
struct ResumableSessionStore(HashMap<String, ResumableSession>);

impl fmt::Debug for ResumableSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumableSessionStore")
            .field("active_sessions", &self.0.len())
            .finish()
    }
}

#[derive(Debug)]
struct InnerState {
    root: DirNode,
    /// Sparse `RelPath (NFC) -> raw basename` exception map storing ONLY entries where `raw != NFC`.
    raw_name_exceptions: HashMap<RelPath, String>,
    /// Monotonic flag: `true` once a raw (possibly unnormalized / NFD) basename has been
    /// inserted anywhere in the tree. While `false`, every raw child key is canonical NFC, so
    /// byte-exact lookups are complete and correct for NFC-equivalent resolution (distinct NFC
    /// strings never normalize equal). This keeps per-operation sibling resolution O(1) instead
    /// of O(children) for large trees (`docs/SPEC.md` §13 scale budget).
    has_non_nfc_raw_names: bool,
    /// In-memory resumable upload buffers keyed by upload session URL (supporting cross-run
    /// `resumed_from_op_id` adoption with a fresh `op_id`).
    resumable_sessions: ResumableSessionStore,
    next_id: u64,
    next_rev: u64,
    next_session_id: u64,
    logical_clock_ms: i64,
    op_counter: usize,
    /// Directories whose children were listed by the most recent full snapshot scan.
    last_scan_dir_count: usize,
    /// Cumulative number of full-tree `cleanup_temp_files` calls.
    cleanup_temp_files_calls: usize,
    /// Cumulative number of targeted O(1) `cleanup_temp_file` calls.
    cleanup_temp_file_calls: usize,
    delta_seq: u64,
    min_valid_cursor: u64,
    delta_log: Vec<(u64, DeltaItem)>,
    faults: FaultState,
}

impl InnerState {
    fn new(root_id: Option<String>) -> Self {
        Self {
            root: DirNode {
                file_id: root_id,
                mtime_ms: DEFAULT_BASE_CLOCK_MS,
                etag: Some("etag-root-0".to_owned()),
                children: BTreeMap::new(),
            },
            raw_name_exceptions: HashMap::new(),
            has_non_nfc_raw_names: false,
            resumable_sessions: ResumableSessionStore::default(),
            next_id: 1,
            next_rev: 1,
            next_session_id: 1,
            logical_clock_ms: DEFAULT_BASE_CLOCK_MS,
            op_counter: 0,
            last_scan_dir_count: 0,
            cleanup_temp_files_calls: 0,
            cleanup_temp_file_calls: 0,
            delta_seq: 0,
            min_valid_cursor: 0,
            delta_log: Vec::new(),
            faults: FaultState::default(),
        }
    }

    fn alloc_session_url(&mut self, endpoint_id: &str) -> SecretString {
        let sid = self.next_session_id;
        self.next_session_id += 1;
        SecretString::from(format!(
            "https://memory.sumsync.local/{endpoint_id}/upload-session/{sid}"
        ))
    }

    fn alloc_file_id(&mut self) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("mem-id-{id}")
    }

    fn alloc_etag(&mut self) -> String {
        let rev = self.next_rev;
        self.next_rev += 1;
        format!("etag-{rev}")
    }

    fn alloc_ctag(&mut self) -> String {
        let rev = self.next_rev;
        self.next_rev += 1;
        format!("ctag-{rev}")
    }

    fn now_ms(&mut self) -> i64 {
        let ts = self
            .logical_clock_ms
            .saturating_add(self.faults.clock_skew_ms);
        self.logical_clock_ms = self.logical_clock_ms.saturating_add(1);
        ts
    }

    fn next_op_index(&mut self) -> usize {
        let idx = self.op_counter;
        self.op_counter += 1;
        idx
    }

    fn record_delta(&mut self, item: DeltaItem) {
        self.delta_seq += 1;
        self.delta_log.push((self.delta_seq, item));
    }

    fn evict_exceptions_under(&mut self, path: &RelPath) {
        self.raw_name_exceptions
            .retain(|k, _| k != path && !k.is_descendant_of(path));
    }

    fn record_session_progress(
        &mut self,
        session_key: &str,
        data: Vec<u8>,
        temp_location: Option<(Vec<String>, String)>,
    ) {
        let entry = self
            .resumable_sessions
            .0
            .entry(session_key.to_owned())
            .or_insert_with(|| ResumableSession {
                data: Vec::new(),
                temp_locations: Vec::new(),
            });
        entry.data = data;
        if let Some(loc) = temp_location
            && !entry.temp_locations.contains(&loc)
        {
            entry.temp_locations.push(loc);
        }
    }

    fn remove_session_and_temps(&mut self, session_key: &str, record_delta: bool) {
        let Some(session) = self.resumable_sessions.0.remove(session_key) else {
            return;
        };
        for (parent_raw, temp_name) in session.temp_locations {
            let removed = remove_child_returning_delta(&mut self.root, &parent_raw, &temp_name);
            if record_delta && let Some(delta_item) = removed {
                self.record_delta(delta_item);
            }
        }
    }

    fn is_under_denied_dir(&self, path: &RelPath) -> bool {
        self.faults
            .permission_denied_dirs
            .iter()
            .any(|denied| path.is_descendant_of(denied))
    }

    fn is_denied_dir_or_descendant(&self, path: &RelPath) -> bool {
        self.faults
            .permission_denied_dirs
            .iter()
            .any(|denied| path == denied || path.is_descendant_of(denied))
    }
}

/// Deterministic, raw-name in-memory [`StorageEndpoint`] chaos harness.
///
/// Designed for `proptest` and crash-recovery invariant testing (**I1–I12**), supporting all 7
/// capability presets and deterministic fault injection.
#[derive(Clone)]
pub struct MemoryEndpoint {
    id: String,
    capabilities: EndpointCapabilities,
    job8: String,
    fingerprint: String,
    root_id: Option<String>,
    emit_file_ids: bool,
    state: Arc<Mutex<InnerState>>,
}

impl fmt::Debug for MemoryEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryEndpoint")
            .field("id", &self.id)
            .field("capabilities", &self.capabilities)
            .field("job8", &self.job8)
            .field("fingerprint", &self.fingerprint)
            .field("root_id", &self.root_id)
            .field("emit_file_ids", &self.emit_file_ids)
            .finish_non_exhaustive()
    }
}

impl MemoryEndpoint {
    /// Creates a new empty `MemoryEndpoint` with the supplied `id` and [`EndpointCapabilities`].
    pub fn new(id: impl Into<String>, capabilities: EndpointCapabilities) -> Self {
        let id = id.into();
        let fingerprint = format!("memory:{id}");
        let root_id = if capabilities.supports_delta_scan {
            Some(format!("root-{id}"))
        } else {
            None
        };
        let state = InnerState::new(root_id.clone());
        Self {
            id,
            capabilities,
            job8: job_prefix("default0"),
            fingerprint,
            root_id,
            emit_file_ids: true,
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Preset matching local Linux `ext4` / POSIX filesystems.
    pub fn linux_ext4(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::linux_ext4())
    }

    /// Preset matching local Windows `NTFS` filesystems (`UnicodeSimple` case folding).
    pub fn windows_ntfs(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::windows_ntfs())
    }

    /// Preset matching macOS `APFS` default case-insensitive volumes (`UnicodeFull`).
    pub fn macos_apfs(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::macos_apfs())
    }

    /// Preset matching `FAT32` / `exFAT` USB drives (2s mtime granularity, no symlinks, no stable `file_id`).
    pub fn fat32_usb(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::fat32_usb()).with_volatile_file_ids(true)
    }

    /// Preset matching Microsoft OneDrive Personal / Business / SharePoint (`QuickXor`, delta scan).
    pub fn onedrive_business(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::onedrive_business())
    }

    /// Preset matching SMB2/3 NAS shares (`UnicodeFull`, no server hashes).
    pub fn smb_nas(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::smb_nas())
    }

    /// Preset matching non-atomic WebDAV / legacy SFTP servers (`supports_atomic_rename = false`).
    pub fn non_atomic_webdav(id: impl Into<String>) -> Self {
        Self::new(id, EndpointCapabilities::non_atomic_webdav())
    }

    /// Sets the job identifier used to scope temporary `.sumsync.tmp.<job8>.<op_id>` filenames.
    #[must_use]
    pub fn with_job_id(mut self, job_id: impl AsRef<str>) -> Self {
        self.job8 = job_prefix(job_id.as_ref());
        self
    }

    /// Overrides the volume/drive fingerprint returned by [`StorageEndpoint::probe_root`].
    #[must_use]
    pub fn with_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = fingerprint.into();
        self
    }

    /// Overrides the optional remote `root_id` returned by [`StorageEndpoint::probe_root`].
    #[must_use]
    pub fn with_root_id(mut self, root_id: Option<String>) -> Self {
        self.root_id.clone_from(&root_id);
        if let Ok(mut guard) = self.state.lock() {
            guard.root.file_id = root_id;
        }
        self
    }

    /// Controls whether scanned [`FileEntry`] values emit `file_id: None` (simulating FAT32/exFAT).
    #[must_use]
    pub fn with_volatile_file_ids(mut self, volatile: bool) -> Self {
        self.emit_file_ids = !volatile;
        self
    }

    /// Returns the 8-character job prefix used for `.sumsync.tmp.<job8>.*` filenames.
    pub fn job8(&self) -> &str {
        &self.job8
    }

    /// Returns the current endpoint logical clock timestamp including any injected clock skew.
    pub fn current_time_ms(&self) -> Result<i64, StorageError> {
        let mut guard = self.lock_state()?;
        Ok(guard.now_ms())
    }

    // -------------------------------------------------------------------------
    // Fault Injection Hooks (`docs/specs/storage.md` §4.2)
    // -------------------------------------------------------------------------

    /// Arms a one-shot mid-stream failure after writing at most `n` bytes in `write_stream`.
    ///
    /// On atomic endpoints (`supports_atomic_rename == true`), leaves the target untouched and
    /// retains the partial `.sumsync.tmp.<job8>.<op_id>` file; on non-atomic endpoints, leaves
    /// the partial bytes directly in the target file (**I4**).
    pub fn fail_after_bytes(&self, n: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.fail_after_bytes = Some(n);
        }
    }

    /// Arms a pre-commit failure on the 0-indexed mutating operation `k` (**I3**).
    pub fn fail_on_op_index(&self, k: usize) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.fail_on_op_indices.insert(k);
        }
    }

    /// Arms a dual-write crash on the 0-indexed mutating operation `op_index`: the mutation
    /// commits fully to the endpoint tree, then returns a transient error before acknowledgement (**I3**).
    pub fn crash_after_write_before_ack(&self, op_index: usize) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.crash_after_ack_indices.insert(op_index);
        }
    }

    /// Sets the endpoint clock skew offset in milliseconds (positive or negative).
    pub fn inject_clock_skew_ms(&self, delta: i64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.clock_skew_ms = delta;
        }
    }

    /// Arms a one-shot concurrent target mutation on `path` that fires during execution
    /// (after initial check / during streaming, strictly before commit) so conditional
    /// preconditions catch the race with [`StorageError::PreconditionFailed`].
    pub fn mutate_target_during_execution(&self, path: RelPath, bytes: impl Into<Bytes>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.target_mutations.insert(path, bytes.into());
        }
    }

    /// Arms a one-shot mid-read source mutation on `path` that fires once `read_stream`
    /// has delivered `after_bytes` bytes (or upon EOF), allowing `PreCommitHook` to detect
    /// the mutation via `source.stat()` (**I12**).
    pub fn mutate_source_during_read(
        &self,
        path: RelPath,
        after_bytes: u64,
        bytes: impl Into<Bytes>,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.source_mutations.insert(
                path,
                SourceMutationTrap {
                    after_bytes,
                    replacement: bytes.into(),
                },
            );
        }
    }

    /// Simulates an unmounted NAS/USB mountpoint (0 files visible to `scan()` and `stat()`
    /// while preserving underlying data until [`Self::restore_mounted_root`], triggering **I8**
    /// `SafetyViolation::PossibleUnmountedRoot`).
    pub fn simulate_unmounted_root(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.unmounted_root = true;
        }
    }

    /// Restores the mountpoint after [`Self::simulate_unmounted_root`].
    pub fn restore_mounted_root(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.unmounted_root = false;
        }
    }

    /// Simulates a completely unreachable/missing root causing `probe_root`, `scan`, and all
    /// operations to fail with [`StorageError::RootUnavailable`].
    pub fn simulate_root_unavailable(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.root_unavailable = true;
        }
    }

    /// Restores availability after [`Self::simulate_root_unavailable`].
    pub fn restore_root_available(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.root_unavailable = false;
        }
    }

    /// Marks directory `path` as unreadable: `scan()` emits `ScanIssue::PermissionDenied`
    /// with `is_directory = true` and omits all descendants while continuing sibling scans (**I10**).
    pub fn simulate_permission_denied_dir(&self, path: RelPath) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.permission_denied_dirs.insert(path);
        }
    }

    /// Clears a previously simulated permission-denied directory barrier.
    pub fn clear_permission_denied_dir(&self, path: &RelPath) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults.permission_denied_dirs.remove(path);
        }
    }

    /// Inserts two distinct raw sibling filenames (`nfc_name` and `nfd_name`) that normalize to
    /// the same Unicode NFC [`RelPath`] under `parent` (**I11**).
    ///
    /// Both entries will be omitted from `scan()` with [`ScanIssue::NormalizationCollision`],
    /// and direct operations on the colliding path will fail closed rather than guessing.
    #[allow(clippy::similar_names)]
    pub fn simulate_normalization_collision(
        &self,
        parent: Option<&RelPath>,
        nfc_name: impl Into<String>,
        nfd_name: impl Into<String>,
    ) -> Result<(), StorageError> {
        self.simulate_normalization_collision_with_bytes(
            parent,
            nfc_name,
            Bytes::from_static(b"nfc-sibling-content"),
            nfd_name,
            Bytes::from_static(b"nfd-sibling-content"),
        )
    }

    /// Variant of [`Self::simulate_normalization_collision`] with caller-supplied file contents.
    #[allow(clippy::similar_names)]
    pub fn simulate_normalization_collision_with_bytes(
        &self,
        parent: Option<&RelPath>,
        nfc_name: impl Into<String>,
        nfc_bytes: impl Into<Bytes>,
        nfd_name: impl Into<String>,
        nfd_bytes: impl Into<Bytes>,
    ) -> Result<(), StorageError> {
        let nfc_name = nfc_name.into();
        let nfd_name = nfd_name.into();

        validate_raw_segment(&nfc_name)?;
        validate_raw_segment(&nfd_name)?;

        if nfc_name == nfd_name {
            return Err(StorageError::Permanent(
                "normalization collision requires two distinct raw filenames".to_owned(),
            ));
        }

        let norm_a = nfc_normalize(&nfc_name);
        let norm_b = nfc_normalize(&nfd_name);
        if norm_a != norm_b {
            return Err(StorageError::Permanent(format!(
                "raw names '{nfc_name}' and '{nfd_name}' do not normalize to the same NFC form"
            )));
        }

        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let now = self.quantize_mtime(guard.now_ms());
        let parent_dir = ensure_parent_dir_for_rel(
            &mut guard,
            parent,
            now,
            self.capabilities.supports_delta_scan,
            self.emit_file_ids,
        )?;
        let fid_a = guard.alloc_file_id();
        let etag_a = guard.alloc_etag();
        let ctag_a = guard.alloc_ctag();
        let fid_b = guard.alloc_file_id();
        let etag_b = guard.alloc_etag();
        let ctag_b = guard.alloc_ctag();

        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_dir)?;
        dir.children.insert(
            nfc_name,
            Node::File(FileNode {
                file_id: Some(fid_a),
                mtime_ms: now,
                etag: Some(etag_a),
                ctag: Some(ctag_a),
                data: nfc_bytes.into(),
                unix_mode: Some(0o644),
            }),
        );
        dir.children.insert(
            nfd_name,
            Node::File(FileNode {
                file_id: Some(fid_b),
                mtime_ms: now,
                etag: Some(etag_b),
                ctag: Some(ctag_b),
                data: nfd_bytes.into(),
                unix_mode: Some(0o644),
            }),
        );

        // Evict any cached exception for the colliding normalized path.
        if let Ok(seg_rel) = RelPath::from_segments([norm_a.as_str()]) {
            let colliding_rel = match parent {
                Some(p) => p.join_path(&seg_rel),
                None => seg_rel,
            };
            guard.evict_exceptions_under(&colliding_rel);
        }
        Ok(())
    }

    /// Expires all previously issued delta cursors so the next incremental `scan(Some(cursor))`
    /// returns [`StorageError::CursorExpired`].
    pub fn simulate_expired_cursor(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.min_valid_cursor = guard.delta_seq.saturating_add(1);
        }
    }

    /// Clears all armed fault hooks without modifying stored filesystem data.
    pub fn clear_faults(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.faults = FaultState::default();
        }
    }

    /// Returns the number of mutating operations executed since creation or last reset.
    pub fn op_count(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.op_counter)
            .unwrap_or_default()
    }

    /// Returns how many directories (including the root) had their children listed by the
    /// most recent full snapshot scan, so tests can assert pruned subtrees were not entered.
    pub fn scanned_dir_count(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.last_scan_dir_count)
            .unwrap_or_default()
    }

    /// Returns the cumulative count of full-tree `cleanup_temp_files` calls.
    pub fn cleanup_temp_files_calls(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.cleanup_temp_files_calls)
            .unwrap_or_default()
    }

    /// Returns the cumulative count of targeted O(1) `cleanup_temp_file` calls.
    pub fn cleanup_temp_file_calls(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.cleanup_temp_file_calls)
            .unwrap_or_default()
    }

    /// Resets the full-tree and targeted temp-cleanup call counters back to `0`.
    pub fn reset_cleanup_call_counters(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.cleanup_temp_files_calls = 0;
            guard.cleanup_temp_file_calls = 0;
        }
    }

    /// Resets the mutating operation counter back to `0`.
    pub fn reset_op_counter(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.op_counter = 0;
        }
    }

    // -------------------------------------------------------------------------
    // Direct Raw-Name Seeding & Inspection Helpers (for Chaos / Unit Tests)
    // -------------------------------------------------------------------------

    /// Seeds a canonical NFC file directly into the tree (creating intermediate directories).
    ///
    /// If a single NFC-equivalent (e.g., NFD) raw sibling already exists, replaces it in place
    /// without creating a duplicate NFC+NFD collision; fails closed if `> 1` NFC-equivalent
    /// siblings already exist.
    pub fn seed_file(
        &self,
        path: &RelPath,
        data: impl Into<Bytes>,
        mtime_ms: i64,
    ) -> Result<FileEntry, StorageError> {
        let mut guard = self.lock_state()?;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        let parent_raw = ensure_parent_dir_for_rel(
            &mut guard,
            path.parent().as_ref(),
            stored_mtime,
            self.capabilities.supports_delta_scan,
            self.emit_file_ids,
        )?;
        let (existing_raw, existing_kind, existing_fid, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
            let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
            if matches.len() > 1 {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{path}': {matches:?}"
                )));
            }
            let existing_raw = matches.into_iter().next();
            let (kind, fid) = existing_raw
                .as_ref()
                .and_then(|rk| dir.children.get(rk))
                .map_or((None, None), |n| {
                    (Some(n.kind()), n.file_id().map(ToOwned::to_owned))
                });
            (existing_raw, kind, fid, dir.file_id.clone())
        };

        if existing_kind == Some(EntryKind::Directory) {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "cannot seed file over existing directory".to_owned(),
            });
        }

        let target_raw = existing_raw.unwrap_or_else(|| path.file_name().to_owned());
        let fid = if self.capabilities.supports_delta_scan && existing_kind == Some(EntryKind::File)
        {
            existing_fid
                .clone()
                .unwrap_or_else(|| guard.alloc_file_id())
        } else {
            guard.alloc_file_id()
        };
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();

        let file_node = Node::File(FileNode {
            file_id: Some(fid.clone()),
            mtime_ms: stored_mtime,
            etag: Some(etag),
            ctag: Some(ctag),
            data: data.into(),
            unix_mode: Some(0o644),
        });
        let entry = file_node.to_file_entry(path.clone(), self.emit_file_ids);
        let meta = file_node.to_remote_metadata(self.emit_file_ids);

        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_raw)?;
        dir.children.insert(target_raw.clone(), file_node);

        if target_raw == path.file_name() {
            guard.raw_name_exceptions.remove(path);
        } else {
            guard
                .raw_name_exceptions
                .insert(path.clone(), target_raw.clone());
        }

        if self.capabilities.supports_delta_scan {
            if let Some(old_fid) = existing_fid
                && old_fid != fid
            {
                guard.record_delta(DeltaItem {
                    item_id: old_fid,
                    parent_id: parent_id.clone(),
                    name: target_raw.clone(),
                    deleted: true,
                    metadata: None,
                });
            }
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: target_raw,
                deleted: false,
                metadata: Some(meta),
            });
        }

        Ok(entry)
    }

    /// Overwrites an existing regular file at `path` in place (simulating POSIX `O_TRUNC` /
    /// in-place editor save), preserving its existing `file_id` while rotating `etag`/`ctag`
    /// and updating `data` and quantized `mtime_ms`.
    pub fn edit_file_in_place(
        &self,
        path: &RelPath,
        data: impl Into<Bytes>,
        mtime_ms: i64,
    ) -> Result<FileEntry, StorageError> {
        let mut guard = self.lock_state()?;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        let Some(parent_raw) = resolve_parent_dir_locked(&mut guard, path)? else {
            return Err(StorageError::Permanent(format!("file '{path}' not found")));
        };
        let (target_raw, existing_fid, existing_mode, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
            let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
            if matches.len() > 1 {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{path}': {matches:?}"
                )));
            }
            let Some(target_raw) = matches.into_iter().next() else {
                return Err(StorageError::Permanent(format!("file '{path}' not found")));
            };
            let Some(node) = dir.children.get(&target_raw) else {
                return Err(StorageError::Permanent(format!("file '{path}' not found")));
            };
            let Node::File(existing) = node else {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("cannot edit non-file entry ({:?}) in place", node.kind()),
                });
            };
            (
                target_raw,
                existing.file_id.clone(),
                existing.unix_mode,
                dir.file_id.clone(),
            )
        };

        let fid = existing_fid.unwrap_or_else(|| guard.alloc_file_id());
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();

        let file_node = Node::File(FileNode {
            file_id: Some(fid.clone()),
            mtime_ms: stored_mtime,
            etag: Some(etag),
            ctag: Some(ctag),
            data: data.into(),
            unix_mode: existing_mode,
        });
        let entry = file_node.to_file_entry(path.clone(), self.emit_file_ids);
        let meta = file_node.to_remote_metadata(self.emit_file_ids);

        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_raw)?;
        dir.children.insert(target_raw.clone(), file_node);

        if self.capabilities.supports_delta_scan {
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: target_raw,
                deleted: false,
                metadata: Some(meta),
            });
        }

        Ok(entry)
    }

    /// Seeds a file at an explicit **raw (possibly unnormalized / NFD)** segment path without
    /// populating the sparse `raw_name_exceptions` cache (enabling cold/pre-scan tests).
    pub fn seed_raw_file(
        &self,
        raw_segments: &[&str],
        data: impl Into<Bytes>,
        mtime_ms: i64,
    ) -> Result<(), StorageError> {
        if raw_segments.is_empty() {
            return Err(StorageError::Permanent("empty raw segment path".to_owned()));
        }
        for seg in raw_segments {
            validate_raw_segment(seg)?;
        }

        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        let (parent_segs, leaf) = (
            &raw_segments[..raw_segments.len() - 1],
            raw_segments[raw_segments.len() - 1],
        );
        ensure_raw_dir_chain(
            &mut guard,
            parent_segs,
            stored_mtime,
            self.capabilities.supports_delta_scan,
            self.emit_file_ids,
        )?;

        let parent_owned: Vec<String> = parent_segs.iter().map(|s| (*s).to_owned()).collect();
        let (existing_kind, existing_fid, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_owned)?;
            let (kind, fid) = dir.children.get(leaf).map_or((None, None), |n| {
                (Some(n.kind()), n.file_id().map(ToOwned::to_owned))
            });
            (kind, fid, dir.file_id.clone())
        };
        if existing_kind == Some(EntryKind::Directory) {
            return Err(StorageError::Permanent(format!(
                "cannot seed raw file over existing directory '{}'",
                raw_segments.join("/")
            )));
        }

        let fid = if self.capabilities.supports_delta_scan && existing_kind == Some(EntryKind::File)
        {
            existing_fid
                .clone()
                .unwrap_or_else(|| guard.alloc_file_id())
        } else {
            guard.alloc_file_id()
        };
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();

        let node = Node::File(FileNode {
            file_id: Some(fid.clone()),
            mtime_ms: stored_mtime,
            etag: Some(etag),
            ctag: Some(ctag),
            data: data.into(),
            unix_mode: Some(0o644),
        });
        let meta = node.to_remote_metadata(self.emit_file_ids);

        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_owned)?;
        dir.children.insert(leaf.to_owned(), node);

        if self.capabilities.supports_delta_scan {
            if let Some(old_fid) = existing_fid
                && old_fid != fid
            {
                guard.record_delta(DeltaItem {
                    item_id: old_fid,
                    parent_id: parent_id.clone(),
                    name: leaf.to_owned(),
                    deleted: true,
                    metadata: None,
                });
            }
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: leaf.to_owned(),
                deleted: false,
                metadata: Some(meta),
            });
        }
        Ok(())
    }

    /// Seeds a directory at an explicit raw (possibly unnormalized / NFD) segment path without
    /// populating the sparse `raw_name_exceptions` cache.
    pub fn seed_raw_dir(&self, raw_segments: &[&str], mtime_ms: i64) -> Result<(), StorageError> {
        if raw_segments.is_empty() {
            return Err(StorageError::Permanent("empty raw segment path".to_owned()));
        }
        for seg in raw_segments {
            validate_raw_segment(seg)?;
        }

        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        ensure_raw_dir_chain(
            &mut guard,
            raw_segments,
            stored_mtime,
            self.capabilities.supports_delta_scan,
            self.emit_file_ids,
        )?;
        Ok(())
    }

    /// Seeds a symlink at an explicit raw (possibly unnormalized / NFD) segment path.
    pub fn seed_raw_symlink(
        &self,
        raw_segments: &[&str],
        target: impl Into<String>,
        mtime_ms: i64,
    ) -> Result<(), StorageError> {
        if raw_segments.is_empty() {
            return Err(StorageError::Permanent("empty raw segment path".to_owned()));
        }
        for seg in raw_segments {
            validate_raw_segment(seg)?;
        }

        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        let (parent_segs, leaf) = (
            &raw_segments[..raw_segments.len() - 1],
            raw_segments[raw_segments.len() - 1],
        );
        ensure_raw_dir_chain(
            &mut guard,
            parent_segs,
            stored_mtime,
            self.capabilities.supports_delta_scan,
            self.emit_file_ids,
        )?;
        let fid = guard.alloc_file_id();
        let etag = guard.alloc_etag();
        let parent_owned: Vec<String> = parent_segs.iter().map(|s| (*s).to_owned()).collect();
        let node = Node::Symlink(SymlinkNode {
            file_id: Some(fid.clone()),
            mtime_ms: stored_mtime,
            etag: Some(etag),
            target: target.into(),
            unix_mode: Some(0o777),
        });
        let meta = node.to_remote_metadata(self.emit_file_ids);
        let (replaced, parent_id) = {
            let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_owned)?;
            if matches!(dir.children.get(leaf), Some(Node::Directory(_))) {
                return Err(StorageError::Permanent(format!(
                    "cannot seed raw symlink over existing directory '{}'",
                    raw_segments.join("/")
                )));
            }
            let parent_id = dir.file_id.clone();
            let replaced = dir.children.insert(leaf.to_owned(), node);
            (replaced, parent_id)
        };
        if self.capabilities.supports_delta_scan {
            if let Some(old_node) = replaced
                && let Some(old_id) = old_node.file_id()
                && old_id != fid
            {
                guard.record_delta(DeltaItem {
                    item_id: old_id.to_owned(),
                    parent_id: parent_id.clone(),
                    name: leaf.to_owned(),
                    deleted: true,
                    metadata: None,
                });
            }
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: leaf.to_owned(),
                deleted: false,
                metadata: Some(meta),
            });
        }
        Ok(())
    }

    /// Simulates an external process renaming an entry directly on disk without updating the
    /// endpoint's sparse `raw_name_exceptions` cache (for testing stale-cache recovery & `file_id` guards).
    pub fn rename_raw_external(
        &self,
        from_raw: &[&str],
        to_raw: &[&str],
    ) -> Result<(), StorageError> {
        if from_raw.is_empty() || to_raw.is_empty() {
            return Err(StorageError::Permanent("empty raw path".to_owned()));
        }
        for seg in to_raw {
            validate_raw_segment(seg)?;
        }
        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let from_parent: Vec<String> = from_raw[..from_raw.len() - 1]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let from_leaf = from_raw[from_raw.len() - 1];
        let to_parent: Vec<String> = to_raw[..to_raw.len() - 1]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let to_leaf = to_raw[to_raw.len() - 1];

        let node = {
            let src_dir = get_dir_mut_by_raw_path(&mut guard.root, &from_parent)?;
            src_dir.children.remove(from_leaf).ok_or_else(|| {
                StorageError::Permanent(format!("raw source '{}' not found", from_raw.join("/")))
            })?
        };
        let dst_dir = get_dir_mut_by_raw_path(&mut guard.root, &to_parent)?;
        dst_dir.children.insert(to_leaf.to_owned(), node);
        Ok(())
    }

    /// Simulates an external process atomically replacing a file at `raw_segments` with new bytes
    /// and a brand-new `file_id` (without invalidating the sparse cache).
    pub fn replace_raw_external(
        &self,
        raw_segments: &[&str],
        data: impl Into<Bytes>,
        mtime_ms: i64,
    ) -> Result<(), StorageError> {
        if raw_segments.is_empty() {
            return Err(StorageError::Permanent("empty raw path".to_owned()));
        }
        let mut guard = self.lock_state()?;
        guard.has_non_nfc_raw_names = true;
        let stored_mtime = self.quantize_mtime(mtime_ms);
        let parent_owned: Vec<String> = raw_segments[..raw_segments.len() - 1]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let leaf = raw_segments[raw_segments.len() - 1];
        let fid = guard.alloc_file_id();
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();
        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_owned)?;
        dir.children.insert(
            leaf.to_owned(),
            Node::File(FileNode {
                file_id: Some(fid),
                mtime_ms: stored_mtime,
                etag: Some(etag),
                ctag: Some(ctag),
                data: data.into(),
                unix_mode: Some(0o644),
            }),
        );
        Ok(())
    }

    /// Returns the raw file bytes stored at exact raw segment path `raw_segments`, if present.
    pub fn read_raw_bytes(&self, raw_segments: &[&str]) -> Result<Option<Bytes>, StorageError> {
        if raw_segments.is_empty() {
            return Ok(None);
        }
        let guard = self.lock_state()?;
        let parent_owned: Vec<String> = raw_segments[..raw_segments.len() - 1]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let leaf = raw_segments[raw_segments.len() - 1];
        let Ok(dir) = get_dir_by_raw_path(&guard.root, &parent_owned) else {
            return Ok(None);
        };
        match dir.children.get(leaf) {
            Some(Node::File(f)) => Ok(Some(f.data.clone())),
            _ => Ok(None),
        }
    }

    /// Lists the exact raw (unnormalized) child basenames under `parent_raw` (`&[]` for root).
    pub fn raw_children_names(&self, parent_raw: &[&str]) -> Result<Vec<String>, StorageError> {
        let guard = self.lock_state()?;
        let parent_owned: Vec<String> = parent_raw.iter().map(|s| (*s).to_owned()).collect();
        let dir = get_dir_by_raw_path(&guard.root, &parent_owned)?;
        Ok(dir.children.keys().cloned().collect())
    }

    /// Returns a snapshot of the sparse `raw_name_exceptions` map (`RelPath -> raw basename`).
    ///
    /// Used in tests to assert that ONLY entries with `raw != NFC` are stored.
    pub fn raw_name_exceptions_snapshot(&self) -> Result<HashMap<RelPath, String>, StorageError> {
        let guard = self.lock_state()?;
        Ok(guard.raw_name_exceptions.clone())
    }

    /// Produces an immutable full [`EndpointSnapshot`] directly (convenient even when
    /// `capabilities.supports_delta_scan == true`).
    pub fn snapshot(&self) -> Result<EndpointSnapshot, StorageError> {
        let mut guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            guard.last_scan_dir_count = 0;
            return Ok(EndpointSnapshot::default());
        }
        Ok(self.build_full_snapshot_locked(&mut guard, None))
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, InnerState>, StorageError> {
        self.state
            .lock()
            .map_err(|_| StorageError::Permanent("memory endpoint lock poisoned".to_owned()))
    }

    fn quantize_mtime(&self, mtime_ms: i64) -> i64 {
        let gran = i64::try_from(self.capabilities.mtime_granularity_ms).unwrap_or(1);
        if gran <= 1 {
            mtime_ms
        } else {
            mtime_ms.div_euclid(gran).saturating_mul(gran)
        }
    }

    fn ensure_root_available(&self, guard: &InnerState) -> Result<(), StorageError> {
        if guard.faults.root_unavailable || guard.faults.unmounted_root {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unmounted or unavailable",
                self.id
            )));
        }
        Ok(())
    }

    fn build_full_snapshot_locked(
        &self,
        guard: &mut InnerState,
        prune_rules: Option<&CompiledFilterRules>,
    ) -> EndpointSnapshot {
        let mut snapshot = EndpointSnapshot::default();
        let mut new_exceptions = HashMap::new();
        let mut dir_count = 0;
        let denied = guard.faults.permission_denied_dirs.clone();
        scan_dir_recursive(
            &guard.root,
            None,
            &denied,
            self.emit_file_ids,
            prune_rules,
            &mut dir_count,
            &mut snapshot,
            &mut new_exceptions,
        );
        guard.raw_name_exceptions = new_exceptions;
        guard.last_scan_dir_count = dir_count;
        snapshot
    }

    fn build_full_delta_items_locked(
        &self,
        guard: &mut InnerState,
    ) -> (Vec<DeltaItem>, Vec<ScanIssue>) {
        let mut items = Vec::new();
        let mut issues = Vec::new();
        let mut new_exceptions = HashMap::new();
        let denied = guard.faults.permission_denied_dirs.clone();
        scan_delta_recursive(
            &guard.root,
            None,
            &denied,
            self.emit_file_ids,
            &mut items,
            &mut issues,
            &mut new_exceptions,
        );
        guard.raw_name_exceptions = new_exceptions;
        (items, issues)
    }

    fn fire_target_mutation_if_armed(
        &self,
        guard: &mut InnerState,
        path: &RelPath,
    ) -> Result<(), StorageError> {
        let Some(new_bytes) = guard.faults.target_mutations.remove(path) else {
            return Ok(());
        };
        let now = self.quantize_mtime(guard.now_ms());
        let parent_raw = match resolve_parent_dir_locked(guard, path)? {
            Some(p) => p,
            None => ensure_parent_dir_for_rel(
                guard,
                path.parent().as_ref(),
                now,
                self.capabilities.supports_delta_scan,
                self.emit_file_ids,
            )?,
        };
        let (existing_raw, existing_kind, existing_fid, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
            let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
            let existing_raw = if matches.len() == 1 {
                Some(matches[0].clone())
            } else {
                None
            };
            let (kind, fid) = existing_raw
                .as_ref()
                .and_then(|rk| dir.children.get(rk))
                .map_or((None, None), |n| {
                    (Some(n.kind()), n.file_id().map(ToOwned::to_owned))
                });
            (existing_raw, kind, fid, dir.file_id.clone())
        };
        let leaf_raw = existing_raw.unwrap_or_else(|| path.file_name().to_owned());

        let fid = if self.capabilities.supports_delta_scan && existing_kind == Some(EntryKind::File)
        {
            existing_fid
                .clone()
                .unwrap_or_else(|| guard.alloc_file_id())
        } else {
            guard.alloc_file_id()
        };
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();
        let bumped_mtime = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
            match dir.children.get(&leaf_raw) {
                Some(Node::File(f)) => {
                    let step =
                        i64::try_from(self.capabilities.mtime_granularity_ms.max(1)).unwrap_or(1);
                    f.mtime_ms.saturating_add(step).max(now)
                }
                _ => now,
            }
        };
        let node = Node::File(FileNode {
            file_id: Some(fid.clone()),
            mtime_ms: self.quantize_mtime(bumped_mtime),
            etag: Some(etag),
            ctag: Some(ctag),
            data: new_bytes,
            unix_mode: Some(0o644),
        });
        let meta = node.to_remote_metadata(self.emit_file_ids);
        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_raw)?;
        dir.children.insert(leaf_raw.clone(), node);

        if self.capabilities.supports_delta_scan {
            if let Some(old_fid) = existing_fid
                && old_fid != fid
            {
                guard.record_delta(DeltaItem {
                    item_id: old_fid,
                    parent_id: parent_id.clone(),
                    name: leaf_raw.clone(),
                    deleted: true,
                    metadata: None,
                });
            }
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: leaf_raw,
                deleted: false,
                metadata: Some(meta),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn verify_expected_state(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
        actual: Option<&FileEntry>,
        case_collision_exists: bool,
        actual_data: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        if !expected.exists {
            if let Some(existing) = actual {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected entry to be absent, but {:?} exists",
                        existing.kind
                    ),
                });
            }
            if !self.capabilities.is_case_sensitive() && case_collision_exists {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "expected entry to be absent, but a case-colliding sibling exists"
                        .to_owned(),
                });
            }
            return Ok(());
        }

        let Some(actual) = actual else {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "expected entry to exist, but it is absent".to_owned(),
            });
        };

        if let Some(expected_kind) = expected.kind
            && actual.kind != expected_kind
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected kind {expected_kind:?}, found {:?}", actual.kind),
            });
        }

        // Spec (§4): for EntryKind::Directory, size and mtime_ms MUST NOT be compared
        // because creating/deleting children mutates parent directory timestamps.
        if actual.kind != EntryKind::Directory {
            if let Some(expected_size) = expected.size
                && actual.size != expected_size
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("expected size {expected_size}, found {}", actual.size),
                });
            }
            if let Some(expected_mtime) = expected.mtime_ms
                && actual.mtime_ms != expected_mtime
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected mtime_ms {expected_mtime}, found {}",
                        actual.mtime_ms
                    ),
                });
            }
        }

        if let Some(ref expected_fid) = expected.file_id
            && actual.file_id.as_deref() != Some(expected_fid.as_str())
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected file_id '{expected_fid}', found {:?}",
                    actual.file_id
                ),
            });
        }

        if let Some(ref expected_etag) = expected.etag
            && actual.etag.as_deref() != Some(expected_etag.as_str())
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected etag '{expected_etag}', found {:?}", actual.etag),
            });
        }

        if let Some(ref expected_ctag) = expected.ctag
            && actual.ctag.as_deref() != Some(expected_ctag.as_str())
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected ctag '{expected_ctag}', found {:?}", actual.ctag),
            });
        }

        if let Some(ref expected_hash) = expected.expected_hash
            && actual.kind == EntryKind::File
        {
            if let Some(ref live_hash) = actual.hash {
                if live_hash != expected_hash {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "expected content hash {}, found {}",
                            expected_hash.value, live_hash.value
                        ),
                    });
                }
            } else if let Some(bytes) = actual_data
                && self
                    .capabilities
                    .supported_hashes
                    .contains(&expected_hash.alg)
            {
                let live_hash = compute_bytes_hash(bytes, expected_hash.alg);
                if live_hash != *expected_hash {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "expected content hash {}, found {}",
                            expected_hash.value, live_hash.value
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    fn has_case_colliding_sibling(
        &self,
        dir: &DirNode,
        nfc_seg: &str,
        exclude_raw_key: Option<&str>,
    ) -> bool {
        if self.capabilities.is_case_sensitive() {
            return false;
        }
        let Ok(target_rel) = RelPath::from_segments([nfc_seg]) else {
            return false;
        };
        let target_folded = self.capabilities.case_fold(&target_rel);

        dir.children.keys().any(|raw_key| {
            if Some(raw_key.as_str()) == exclude_raw_key {
                return false;
            }
            let Ok(existing_rel) = RelPath::from_segments([raw_key.as_str()]) else {
                return false;
            };
            existing_rel != target_rel
                && self.capabilities.case_fold(&existing_rel) == target_folded
        })
    }
}

#[async_trait]
impl StorageEndpoint for MemoryEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.capabilities.clone()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            return Ok(RootInfo {
                fingerprint: format!("{}:unmounted", self.fingerprint),
                root_id: None,
            });
        }
        Ok(RootInfo {
            fingerprint: self.fingerprint.clone(),
            root_id: self.root_id.clone(),
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn scan_with_options(
        &self,
        cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let mut guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            if self.capabilities.supports_delta_scan {
                return Ok(ScanResult::Delta(DeltaBatch {
                    items: Vec::new(),
                    issues: Vec::new(),
                    new_cursor: guard.delta_seq.to_string(),
                    is_full_reset: true,
                }));
            }
            guard.last_scan_dir_count = 0;
            return Ok(ScanResult::Full {
                snapshot: EndpointSnapshot::default(),
                new_cursor: None,
            });
        }

        if self.capabilities.supports_delta_scan {
            match cursor {
                None => {
                    let (items, issues) = self.build_full_delta_items_locked(&mut guard);
                    return Ok(ScanResult::Delta(DeltaBatch {
                        items,
                        issues,
                        new_cursor: guard.delta_seq.to_string(),
                        is_full_reset: true,
                    }));
                }
                Some(cursor_str) => {
                    let Ok(parsed) = cursor_str.parse::<u64>() else {
                        return Err(StorageError::CursorExpired);
                    };
                    if parsed < guard.min_valid_cursor || parsed > guard.delta_seq {
                        return Err(StorageError::CursorExpired);
                    }

                    // Collect active permission-denied directory barriers so incremental delta
                    // scans preserve I10 guarantees identically to full scans.
                    let mut denied_item_ids = BTreeSet::new();
                    let mut denied_parent_ids = BTreeSet::new();
                    let mut issues = Vec::new();
                    if !guard.faults.permission_denied_dirs.is_empty() {
                        collect_denied_barriers(
                            &guard.root,
                            None,
                            &guard.faults.permission_denied_dirs,
                            &mut denied_item_ids,
                            &mut denied_parent_ids,
                            &mut issues,
                        );
                    }

                    // Deduplicate per item_id keeping the LAST state returned across the feed,
                    // suppressing any entries inside active permission-denied directories.
                    let mut last_idx_by_id: HashMap<String, usize> = HashMap::new();
                    let matching: Vec<&DeltaItem> = guard
                        .delta_log
                        .iter()
                        .filter(|(seq, _)| *seq > parsed)
                        .map(|(_, item)| item)
                        .filter(|item| {
                            !denied_item_ids.contains(&item.item_id)
                                && !item
                                    .parent_id
                                    .as_deref()
                                    .is_some_and(|pid| denied_parent_ids.contains(pid))
                        })
                        .collect();
                    for (idx, item) in matching.iter().enumerate() {
                        last_idx_by_id.insert(item.item_id.clone(), idx);
                    }
                    let mut items = Vec::with_capacity(last_idx_by_id.len());
                    for (idx, item) in matching.iter().enumerate() {
                        if last_idx_by_id.get(&item.item_id) == Some(&idx) {
                            items.push((*item).clone());
                        }
                    }

                    return Ok(ScanResult::Delta(DeltaBatch {
                        items,
                        issues,
                        new_cursor: guard.delta_seq.to_string(),
                        is_full_reset: false,
                    }));
                }
            }
        }

        let snapshot = self.build_full_snapshot_locked(&mut guard, options.prune_rules.as_deref());
        options.record_discovered(snapshot.entries.len());
        Ok(ScanResult::Full {
            snapshot,
            new_cursor: None,
        })
    }

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        if !self.capabilities.supports_delta_scan {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "enumerate_subtree_by_id".to_owned(),
            });
        }
        let guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;

        let Some((dir_node, rel_prefix)) = find_dir_by_id(&guard.root, None, item_id) else {
            return Err(StorageError::Permanent(format!(
                "directory item_id '{item_id}' not found"
            )));
        };

        if let Some(ref rel_path) = rel_prefix
            && guard.is_denied_dir_or_descendant(rel_path)
        {
            return Err(StorageError::PermissionDenied(format!(
                "directory '{rel_path}' is unreadable"
            )));
        }

        let mut items = Vec::new();
        let mut issues = Vec::new();
        let mut ignored_exceptions = HashMap::new();
        scan_delta_recursive(
            dir_node,
            rel_prefix.as_ref(),
            &guard.faults.permission_denied_dirs,
            self.emit_file_ids,
            &mut items,
            &mut issues,
            &mut ignored_exceptions,
        );
        Ok(items)
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let mut guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            return Ok(None);
        }
        if guard.is_under_denied_dir(path) {
            return Err(StorageError::PermissionDenied(format!(
                "ancestor directory of '{path}' is unreadable"
            )));
        }

        let Some(raw_segments) = resolve_existing_path_locked(&mut guard, path)? else {
            return Ok(None);
        };
        let node = get_node_by_raw_path(&guard.root, &raw_segments)?;
        Ok(Some(node.to_file_entry(path.clone(), self.emit_file_ids)))
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        let mut guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            return Ok(None);
        }
        if guard.is_denied_dir_or_descendant(path) {
            return Err(StorageError::PermissionDenied(format!(
                "directory '{path}' is unreadable"
            )));
        }

        let Some(raw_segments) = resolve_existing_path_locked(&mut guard, path)? else {
            return Ok(None);
        };
        let node = get_node_by_raw_path(&guard.root, &raw_segments)?;
        let Node::Directory(dir) = node else {
            return Ok(None);
        };

        let mut children = Vec::with_capacity(dir.children.len());
        let mut seen_nfc: HashMap<RelPath, String> = HashMap::with_capacity(dir.children.len());
        for (raw_name, child) in &dir.children {
            let child_seg = RelPath::from_segments([raw_name.as_str()]).map_err(|err| {
                StorageError::Permanent(format!(
                    "invalid child name '{raw_name}' in '{path}': {err}"
                ))
            })?;
            let child_rel = path.join_path(&child_seg);
            if let Some(prev) = seen_nfc.insert(child_rel.clone(), raw_name.clone()) {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{child_rel}' between '{prev}' and '{raw_name}'"
                )));
            }
            children.push(child.to_file_entry(child_rel, self.emit_file_ids));
        }
        Ok(Some(children))
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        let guard = self.lock_state()?;
        if guard.faults.root_unavailable {
            return Err(StorageError::RootUnavailable(format!(
                "endpoint '{}' root is unavailable",
                self.id
            )));
        }
        if guard.faults.unmounted_root {
            return Ok(Vec::new());
        }

        let mut children = Vec::with_capacity(guard.root.children.len());
        let mut seen_nfc: HashMap<RelPath, String> =
            HashMap::with_capacity(guard.root.children.len());
        for (raw_name, child) in &guard.root.children {
            let child_rel = RelPath::from_segments([raw_name.as_str()]).map_err(|err| {
                StorageError::Permanent(format!("invalid root child name '{raw_name}': {err}"))
            })?;
            if let Some(prev) = seen_nfc.insert(child_rel.clone(), raw_name.clone()) {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{child_rel}' between '{prev}' and '{raw_name}'"
                )));
            }
            children.push(child.to_file_entry(child_rel, self.emit_file_ids));
        }
        Ok(children)
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;
        if guard.is_under_denied_dir(path) {
            return Err(StorageError::PermissionDenied(format!(
                "ancestor directory of '{path}' is unreadable"
            )));
        }

        let Some(raw_segments) = resolve_existing_path_locked(&mut guard, path)? else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        let data = match get_node_by_raw_path(&guard.root, &raw_segments)? {
            Node::File(f) => f.data.clone(),
            other => {
                return Err(StorageError::Permanent(format!(
                    "cannot read_stream non-file entry '{path}' ({:?})",
                    other.kind()
                )));
            }
        };

        let offset_usize = usize::try_from(offset).map_err(|_| {
            StorageError::Permanent(format!("read offset {offset} exceeds addressable size"))
        })?;
        if offset_usize > data.len() {
            return Err(StorageError::Permanent(format!(
                "read offset {offset} exceeds file length {}",
                data.len()
            )));
        }

        let trap = guard.faults.source_mutations.remove(path);
        let reader = MemoryReadStream {
            data: data.slice(offset_usize..),
            pos: 0,
            bytes_delivered: 0,
            trap,
            raw_segments,
            state: Arc::clone(&self.state),
            mtime_granularity_ms: self.capabilities.mtime_granularity_ms,
            supports_delta_scan: self.capabilities.supports_delta_scan,
            emit_file_ids: self.emit_file_ids,
        };
        Ok(Box::pin(reader))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        mut resume_ctx: Option<ResumeContext>,
        mut on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        validate_raw_segment(op_id)?;
        let atomic = self.capabilities.supports_atomic_rename;
        let temp_name = temp_file_name(&self.job8, op_id);

        // Phase 1: Initial validation, op-index faults, parent resolution & pre-write precondition.
        let (op_index, crash_after, parent_raw, initial_target_raw, mut buf) = {
            let mut guard = self.lock_state()?;
            self.ensure_root_available(&guard)?;

            let op_index = guard.next_op_index();
            if guard.faults.fail_on_op_indices.contains(&op_index) {
                return Err(StorageError::Transient(format!(
                    "injected failure on op index {op_index}"
                )));
            }
            let crash_after = guard.faults.crash_after_ack_indices.contains(&op_index);

            if guard.is_denied_dir_or_descendant(path) {
                return Err(StorageError::PermissionDenied(format!(
                    "cannot write inside unreadable directory for '{path}'"
                )));
            }

            let Some(parent_raw) = resolve_parent_dir_locked(&mut guard, path)? else {
                return Err(StorageError::Permanent(format!(
                    "parent directory does not exist for '{path}'"
                )));
            };

            let (existing_raw, existing_entry, case_collision) = {
                let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
                let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
                if matches.len() > 1 {
                    return Err(StorageError::Permanent(format!(
                        "NFC normalization collision at '{path}': {matches:?}"
                    )));
                }
                let existing_raw = matches.into_iter().next();
                let existing_entry = existing_raw.as_ref().and_then(|rk| {
                    dir.children
                        .get(rk)
                        .map(|n| n.to_file_entry(path.clone(), self.emit_file_ids))
                });
                let case_collision =
                    self.has_case_colliding_sibling(dir, path.file_name(), existing_raw.as_deref());
                (existing_raw, existing_entry, case_collision)
            };

            if let Some(ref entry) = existing_entry
                && entry.kind == EntryKind::Directory
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "cannot overwrite a directory with a file".to_owned(),
                });
            }

            if let Some(exp) = expected_target {
                let actual_data = existing_raw
                    .as_deref()
                    .and_then(|raw| {
                        get_dir_by_raw_path(&guard.root, &parent_raw)
                            .ok()?
                            .children
                            .get(raw)
                    })
                    .and_then(Node::file_data);
                self.verify_expected_state(
                    path,
                    exp,
                    existing_entry.as_ref(),
                    case_collision,
                    actual_data,
                )?;
            } else if existing_raw.is_none()
                && !self.capabilities.is_case_sensitive()
                && case_collision
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "case-colliding sibling exists at target".to_owned(),
                });
            }

            // Auto-mint a resumable session context on resumable/delta endpoints when none was passed
            // so Run 1 invokes `on_checkpoint` and enables cross-run `resumed_from_op_id` adoption (I4d).
            if resume_ctx.is_none() && self.capabilities.supports_delta_scan {
                let session_url = guard.alloc_session_url(&self.id);
                let expires = guard.now_ms().saturating_add(3_600_000);
                resume_ctx = Some(ResumeContext {
                    upload_session_url: session_url,
                    bytes_transferred: 0,
                    session_expires_ms: expires,
                });
            }

            // If resuming, load previously transferred prefix bytes by upload_session_url first
            // (supporting cross-run adoption with a brand-new op_id), falling back to temp_name.
            // Fail fast if a non-zero resume offset has no matching persisted prefix.
            let initial_buf = if let Some(ref ctx) = resume_ctx {
                if ctx.bytes_transferred > 0 {
                    let session_key = ctx.upload_session_url.expose_secret();
                    if let Some(saved) = guard.resumable_sessions.0.get(session_key) {
                        if saved.data.len() as u64 == ctx.bytes_transferred {
                            saved.data.clone()
                        } else {
                            return Err(StorageError::PreconditionFailed {
                                path: path.clone(),
                                reason: format!(
                                    "resumable upload session offset mismatch: expected {} bytes, stored {} bytes",
                                    ctx.bytes_transferred,
                                    saved.data.len()
                                ),
                            });
                        }
                    } else if atomic {
                        let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
                        match dir.children.get(&temp_name) {
                            Some(Node::File(f)) if f.data.len() as u64 == ctx.bytes_transferred => {
                                f.data.to_vec()
                            }
                            _ => {
                                return Err(StorageError::PreconditionFailed {
                                    path: path.clone(),
                                    reason: format!(
                                        "resumable upload session not found for offset {} bytes",
                                        ctx.bytes_transferred
                                    ),
                                });
                            }
                        }
                    } else {
                        return Err(StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: format!(
                                "resumable upload session not found for offset {} bytes",
                                ctx.bytes_transferred
                            ),
                        });
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            let target_raw = existing_raw.unwrap_or_else(|| path.file_name().to_owned());
            (op_index, crash_after, parent_raw, target_raw, initial_buf)
        };

        let session_key_opt: Option<String> = resume_ctx
            .as_ref()
            .map(|ctx| ctx.upload_session_url.expose_secret().to_owned());

        // Phase 2: Stream incoming bytes (no mutex held across .await).
        let mut streaming_hasher = if verify == VerifyPolicy::SizeOnly {
            None
        } else {
            self.capabilities.preferred_hash.map(ContentHasher::new)
        };
        if let Some(ref mut hasher) = streaming_hasher
            && !buf.is_empty()
        {
            hasher.update(&buf);
        }

        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        let mut stream_bytes_read: u64 = 0;

        loop {
            // Check fail_after_bytes == 0 immediately before reading/committing.
            let fail_limit = {
                let guard = self.lock_state()?;
                guard.faults.fail_after_bytes
            };

            if fail_limit == Some(0) {
                {
                    let mut guard = self.lock_state()?;
                    guard.faults.fail_after_bytes = None;
                    let partial_name = if atomic {
                        temp_name.clone()
                    } else {
                        initial_target_raw.clone()
                    };
                    self.write_partial_node_locked(
                        &mut guard,
                        &parent_raw,
                        &partial_name,
                        Bytes::from(buf.clone()),
                        self.capabilities.supports_delta_scan,
                    )?;
                    if let Some(ref key) = session_key_opt
                        && !buf.is_empty()
                    {
                        let temp_loc = if atomic {
                            Some((parent_raw.clone(), temp_name.clone()))
                        } else {
                            None
                        };
                        guard.record_session_progress(key, buf, temp_loc);
                    }
                }
                return Err(StorageError::Transient(
                    "injected failure after 0 bytes".to_owned(),
                ));
            }

            let n = stream.read(&mut chunk).await.map_err(|err| {
                StorageError::Transient(format!("failed reading source stream for '{path}': {err}"))
            })?;
            if n == 0 {
                break;
            }

            if let Some(limit) = fail_limit
                && stream_bytes_read.saturating_add(n as u64) >= limit
            {
                let allowed = usize::try_from(limit.saturating_sub(stream_bytes_read))
                    .unwrap_or(0)
                    .min(n);
                buf.extend_from_slice(&chunk[..allowed]);

                // Persist partial bytes BEFORE invoking `on_checkpoint` so recovery/adoption
                // always observes durable bytes matching the checkpointed offset.
                {
                    let mut guard = self.lock_state()?;
                    guard.faults.fail_after_bytes = None;
                    let partial_name = if atomic {
                        temp_name.clone()
                    } else {
                        initial_target_raw.clone()
                    };
                    self.write_partial_node_locked(
                        &mut guard,
                        &parent_raw,
                        &partial_name,
                        Bytes::from(buf.clone()),
                        self.capabilities.supports_delta_scan,
                    )?;
                    if let Some(ref key) = session_key_opt {
                        let temp_loc = if atomic {
                            Some((parent_raw.clone(), temp_name.clone()))
                        } else {
                            None
                        };
                        guard.record_session_progress(key, buf.clone(), temp_loc);
                    }
                }

                if let Some(ref mut ctx) = resume_ctx {
                    ctx.bytes_transferred = buf.len() as u64;
                    ctx.session_expires_ms = ctx.session_expires_ms.saturating_add(60_000);
                    on_checkpoint.call(ctx.clone()).await?;
                }

                return Err(StorageError::Transient(format!(
                    "injected failure after {limit} bytes"
                )));
            }

            let slice = &chunk[..n];
            buf.extend_from_slice(slice);
            stream_bytes_read = stream_bytes_read.saturating_add(n as u64);
            if let Some(ref mut hasher) = streaming_hasher {
                hasher.update(slice);
            }

            if let Some(ref mut ctx) = resume_ctx {
                if let Some(ref key) = session_key_opt {
                    let mut guard = self.lock_state()?;
                    guard.record_session_progress(key, buf.clone(), None);
                }
                ctx.bytes_transferred = buf.len() as u64;
                ctx.session_expires_ms = ctx.session_expires_ms.saturating_add(60_000);
                on_checkpoint.call(ctx.clone()).await?;
            }
        }

        let bytes_written = buf.len() as u64;
        if bytes_written != total_size {
            let mut guard = self.lock_state()?;
            if let Some(ref key) = session_key_opt {
                guard.remove_session_and_temps(key, self.capabilities.supports_delta_scan);
            }
            if atomic {
                remove_child_if_present(&mut guard.root, &parent_raw, &temp_name);
            }
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!("{bytes_written} bytes"),
            });
        }

        let data = Bytes::from(buf);

        // Phase 3: Stage temp file (when atomic) and fire any armed concurrent target mutation
        // strictly before `before_commit`, content verification, and final commit.
        // Non-atomic endpoints do NOT overwrite the target until Phase 6 so `before_commit` aborts
        // (I12a), hash mismatches, and concurrent target races never leave uncommitted bytes behind.
        {
            let mut guard = self.lock_state()?;
            if atomic {
                self.write_partial_node_locked(
                    &mut guard,
                    &parent_raw,
                    &temp_name,
                    data.clone(),
                    false,
                )?;
            }
            self.fire_target_mutation_if_armed(&mut guard, path)?;
        }

        // Phase 4: Invoke PreCommitHook (strictly AFTER EOF and BEFORE atomic rename).
        let source_hash = match before_commit.run().await {
            Ok(hash) => hash,
            Err(err) => {
                if let Ok(mut guard) = self.lock_state() {
                    if let Some(ref key) = session_key_opt {
                        guard.remove_session_and_temps(key, self.capabilities.supports_delta_scan);
                    }
                    if atomic {
                        remove_child_if_present(&mut guard.root, &parent_raw, &temp_name);
                    }
                }
                return Err(err);
            }
        };

        // Phase 5: Content verification according to VerifyPolicy.
        let verified_hash = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => {
                if let Some(expected_hash) = source_hash {
                    let computed = match streaming_hasher {
                        Some(h) if self.capabilities.preferred_hash == Some(expected_hash.alg) => {
                            h.finalize()
                        }
                        _ => compute_bytes_hash(&data, expected_hash.alg),
                    };
                    if computed != expected_hash {
                        let mut guard = self.lock_state()?;
                        if let Some(ref key) = session_key_opt {
                            guard.remove_session_and_temps(
                                key,
                                self.capabilities.supports_delta_scan,
                            );
                        }
                        if atomic {
                            remove_child_if_present(&mut guard.root, &parent_raw, &temp_name);
                        }
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected_hash.value,
                            actual: computed.value,
                        });
                    }
                    Some(computed)
                } else {
                    streaming_hasher.map(ContentHasher::finalize)
                }
            }
            VerifyPolicy::VerifyReadBack => {
                // Re-read the uncommitted temp file when atomic, or hash the staged payload
                // prior to target mutation when non-atomic.
                let readback_bytes = if atomic {
                    let guard = self.lock_state()?;
                    let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
                    match dir.children.get(&temp_name) {
                        Some(Node::File(f)) => f.data.clone(),
                        _ => {
                            return Err(StorageError::Permanent(format!(
                                "staged temp file missing before VerifyReadBack commit for '{path}'"
                            )));
                        }
                    }
                } else {
                    data.clone()
                };
                let alg = source_hash
                    .as_ref()
                    .map(|h| h.alg)
                    .or(self.capabilities.preferred_hash)
                    .unwrap_or(HashAlgorithm::Blake3);
                let computed = compute_bytes_hash(&readback_bytes, alg);
                if let Some(expected_hash) = source_hash
                    && computed != expected_hash
                {
                    let mut guard = self.lock_state()?;
                    if let Some(ref key) = session_key_opt {
                        guard.remove_session_and_temps(key, self.capabilities.supports_delta_scan);
                    }
                    if atomic {
                        remove_child_if_present(&mut guard.root, &parent_raw, &temp_name);
                    }
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: expected_hash.value,
                        actual: computed.value,
                    });
                }
                Some(computed)
            }
        };

        // Phase 6: Final precondition check + atomic commit (and optional crash_after_write_before_ack).
        let entry = {
            let mut guard = self.lock_state()?;
            self.ensure_root_available(&guard)?;

            let cleanup_staged = |g: &mut InnerState, final_parent: Option<&[String]>| {
                if let Some(ref key) = session_key_opt {
                    g.remove_session_and_temps(key, self.capabilities.supports_delta_scan);
                }
                if atomic {
                    remove_child_if_present(&mut g.root, &parent_raw, &temp_name);
                    if let Some(fp) = final_parent
                        && fp != parent_raw.as_slice()
                    {
                        remove_child_if_present(&mut g.root, fp, &temp_name);
                    }
                }
            };

            let Some(final_parent_raw) = resolve_parent_dir_locked(&mut guard, path)? else {
                cleanup_staged(&mut guard, None);
                return Err(StorageError::Permanent(format!(
                    "parent directory vanished before commit for '{path}'"
                )));
            };

            let (existing_raw, existing_entry, existing_raw_fid, case_collision) = {
                let dir = get_dir_by_raw_path(&guard.root, &final_parent_raw)?;
                let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
                if matches.len() > 1 {
                    cleanup_staged(&mut guard, Some(&final_parent_raw));
                    return Err(StorageError::Permanent(format!(
                        "NFC normalization collision at '{path}': {matches:?}"
                    )));
                }
                let existing_raw = matches.into_iter().next();
                let (existing_entry, existing_raw_fid) = existing_raw
                    .as_ref()
                    .and_then(|rk| dir.children.get(rk))
                    .map_or((None, None), |n| {
                        (
                            Some(n.to_file_entry(path.clone(), self.emit_file_ids)),
                            n.file_id().map(ToOwned::to_owned),
                        )
                    });
                let case_collision =
                    self.has_case_colliding_sibling(dir, path.file_name(), existing_raw.as_deref());
                (
                    existing_raw,
                    existing_entry,
                    existing_raw_fid,
                    case_collision,
                )
            };

            if let Some(ref existing) = existing_entry
                && existing.kind == EntryKind::Directory
            {
                cleanup_staged(&mut guard, Some(&final_parent_raw));
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "target became a directory before commit".to_owned(),
                });
            }

            if let Some(exp) = expected_target {
                let actual_data = existing_raw
                    .as_deref()
                    .and_then(|raw| {
                        get_dir_by_raw_path(&guard.root, &final_parent_raw)
                            .ok()?
                            .children
                            .get(raw)
                    })
                    .and_then(Node::file_data);
                if let Err(err) = self.verify_expected_state(
                    path,
                    exp,
                    existing_entry.as_ref(),
                    case_collision,
                    actual_data,
                ) {
                    cleanup_staged(&mut guard, Some(&final_parent_raw));
                    return Err(err);
                }
            } else if existing_raw.is_none()
                && !self.capabilities.is_case_sensitive()
                && case_collision
            {
                cleanup_staged(&mut guard, Some(&final_parent_raw));
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "case-colliding sibling appeared before commit".to_owned(),
                });
            }

            let stored_mtime = if self.capabilities.preserves_mtime {
                self.quantize_mtime(mtime_ms)
            } else {
                let now = guard.now_ms();
                self.quantize_mtime(now)
            };

            let target_raw_name = existing_raw.unwrap_or_else(|| path.file_name().to_owned());
            // Delta-capable cloud endpoints (e.g. OneDrive) preserve `item_id` when overwriting
            // file content in place; POSIX/NTFS atomic rename replaces with a fresh inode/file_id.
            let preserve_existing_id = (!atomic)
                || (self.capabilities.supports_delta_scan
                    && existing_entry
                        .as_ref()
                        .is_some_and(|e| e.kind == EntryKind::File));
            let new_fid = if preserve_existing_id {
                existing_raw_fid
                    .clone()
                    .unwrap_or_else(|| guard.alloc_file_id())
            } else {
                guard.alloc_file_id()
            };
            let committed_etag = guard.alloc_etag();
            let content_tag = guard.alloc_ctag();
            let parent_id = {
                let dir = get_dir_by_raw_path(&guard.root, &final_parent_raw)?;
                dir.file_id.clone()
            };

            cleanup_staged(&mut guard, Some(&final_parent_raw));

            let committed = Node::File(FileNode {
                file_id: Some(new_fid.clone()),
                mtime_ms: stored_mtime,
                etag: Some(committed_etag),
                ctag: Some(content_tag),
                data,
                unix_mode: Some(0o644),
            });
            let mut receipt_entry = committed.to_file_entry(path.clone(), self.emit_file_ids);
            receipt_entry.hash.clone_from(&verified_hash);
            let mut remote_meta = committed.to_remote_metadata(self.emit_file_ids);
            remote_meta.hash.clone_from(&verified_hash);

            let dir = get_dir_mut_by_raw_path(&mut guard.root, &final_parent_raw)?;
            dir.children.insert(target_raw_name.clone(), committed);

            if target_raw_name == path.file_name() {
                guard.raw_name_exceptions.remove(path);
            } else {
                guard
                    .raw_name_exceptions
                    .insert(path.clone(), target_raw_name.clone());
            }

            if self.capabilities.supports_delta_scan {
                if let Some(old_fid) = existing_raw_fid
                    && old_fid != new_fid
                {
                    guard.record_delta(DeltaItem {
                        item_id: old_fid,
                        parent_id: parent_id.clone(),
                        name: target_raw_name.clone(),
                        deleted: true,
                        metadata: None,
                    });
                }
                guard.record_delta(DeltaItem {
                    item_id: new_fid,
                    parent_id,
                    name: target_raw_name,
                    deleted: false,
                    metadata: Some(remote_meta),
                });
            }

            receipt_entry
        };

        if crash_after {
            return Err(StorageError::Transient(format!(
                "injected crash after write before ack on op index {op_index}"
            )));
        }

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;

        let op_index = guard.next_op_index();
        if guard.faults.fail_on_op_indices.contains(&op_index) {
            return Err(StorageError::Transient(format!(
                "injected failure on op index {op_index}"
            )));
        }
        let crash_after = guard.faults.crash_after_ack_indices.contains(&op_index);

        if guard.is_under_denied_dir(path) {
            return Err(StorageError::PermissionDenied(format!(
                "cannot create directory inside unreadable ancestor for '{path}'"
            )));
        }

        let now = self.quantize_mtime(guard.now_ms());
        let mut raw_prefix: Vec<String> = Vec::new();
        let mut rel_prefix: Option<RelPath> = None;

        for seg in path.segments() {
            let step_rel = match rel_prefix {
                None => RelPath::from_segments([seg]).map_err(|e| {
                    StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
                })?,
                Some(ref prev) => {
                    let seg_rel = RelPath::from_segments([seg]).map_err(|e| {
                        StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
                    })?;
                    prev.join_path(&seg_rel)
                }
            };

            let (matches, case_collision, parent_id) = {
                let dir = get_dir_by_raw_path(&guard.root, &raw_prefix)?;
                let matches = find_nfc_matches(dir, seg, !guard.has_non_nfc_raw_names);
                let case_collision =
                    self.has_case_colliding_sibling(dir, seg, matches.first().map(String::as_str));
                (matches, case_collision, dir.file_id.clone())
            };

            if matches.len() > 1 {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{step_rel}': {matches:?}"
                )));
            }

            if let Some(existing_raw) = matches.into_iter().next() {
                let is_dir = {
                    let dir = get_dir_by_raw_path(&guard.root, &raw_prefix)?;
                    matches!(dir.children.get(&existing_raw), Some(Node::Directory(_)))
                };
                if !is_dir {
                    return Err(StorageError::PreconditionFailed {
                        path: step_rel,
                        reason: "path component already exists and is not a directory".to_owned(),
                    });
                }
                if existing_raw == seg {
                    guard.raw_name_exceptions.remove(&step_rel);
                } else {
                    guard
                        .raw_name_exceptions
                        .insert(step_rel.clone(), existing_raw.clone());
                }
                raw_prefix.push(existing_raw);
            } else {
                if guard.is_denied_dir_or_descendant(&step_rel) {
                    return Err(StorageError::PermissionDenied(format!(
                        "cannot create directory '{step_rel}': permission denied"
                    )));
                }
                if !self.capabilities.is_case_sensitive() && case_collision {
                    return Err(StorageError::PreconditionFailed {
                        path: step_rel,
                        reason: "case-colliding sibling exists when creating directory".to_owned(),
                    });
                }
                let fid = guard.alloc_file_id();
                let etag = guard.alloc_etag();
                let new_dir = Node::Directory(DirNode {
                    file_id: Some(fid.clone()),
                    mtime_ms: now,
                    etag: Some(etag),
                    children: BTreeMap::new(),
                });
                let meta = new_dir.to_remote_metadata(self.emit_file_ids);
                {
                    let dir = get_dir_mut_by_raw_path(&mut guard.root, &raw_prefix)?;
                    dir.children.insert(seg.to_owned(), new_dir);
                }
                guard.raw_name_exceptions.remove(&step_rel);
                if self.capabilities.supports_delta_scan {
                    guard.record_delta(DeltaItem {
                        item_id: fid,
                        parent_id,
                        name: seg.to_owned(),
                        deleted: false,
                        metadata: Some(meta),
                    });
                }
                raw_prefix.push(seg.to_owned());
            }

            rel_prefix = Some(step_rel);
        }

        if crash_after {
            return Err(StorageError::Transient(format!(
                "injected crash after write before ack on op index {op_index}"
            )));
        }

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if !self.capabilities.supports_symlinks {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "create_symlink".to_owned(),
            });
        }

        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;

        let op_index = guard.next_op_index();
        if guard.faults.fail_on_op_indices.contains(&op_index) {
            return Err(StorageError::Transient(format!(
                "injected failure on op index {op_index}"
            )));
        }
        let crash_after = guard.faults.crash_after_ack_indices.contains(&op_index);

        if guard.is_denied_dir_or_descendant(path) {
            return Err(StorageError::PermissionDenied(format!(
                "cannot create symlink inside unreadable directory for '{path}'"
            )));
        }

        self.fire_target_mutation_if_armed(&mut guard, path)?;

        let Some(parent_raw) = resolve_parent_dir_locked(&mut guard, path)? else {
            return Err(StorageError::Permanent(format!(
                "parent directory does not exist for symlink '{path}'"
            )));
        };

        let (existing_raw, existing_entry, case_collision, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
            let matches = find_nfc_matches(dir, path.file_name(), !guard.has_non_nfc_raw_names);
            if matches.len() > 1 {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{path}': {matches:?}"
                )));
            }
            let existing_raw = matches.into_iter().next();
            let existing_entry = existing_raw.as_ref().and_then(|rk| {
                dir.children
                    .get(rk)
                    .map(|n| n.to_file_entry(path.clone(), self.emit_file_ids))
            });
            let case_collision =
                self.has_case_colliding_sibling(dir, path.file_name(), existing_raw.as_deref());
            (
                existing_raw,
                existing_entry,
                case_collision,
                dir.file_id.clone(),
            )
        };

        if let Some(ref existing) = existing_entry
            && existing.kind == EntryKind::Directory
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "cannot replace a directory with a symlink".to_owned(),
            });
        }

        let existing_data = existing_raw
            .as_deref()
            .and_then(|raw| {
                get_dir_by_raw_path(&guard.root, &parent_raw)
                    .ok()?
                    .children
                    .get(raw)
            })
            .and_then(Node::file_data);
        self.verify_expected_state(
            path,
            expected_target,
            existing_entry.as_ref(),
            case_collision,
            existing_data,
        )?;

        let target_raw = existing_raw.unwrap_or_else(|| path.file_name().to_owned());
        let now = self.quantize_mtime(guard.now_ms());
        let fid = guard.alloc_file_id();
        let etag = guard.alloc_etag();

        let node = Node::Symlink(SymlinkNode {
            file_id: Some(fid.clone()),
            mtime_ms: now,
            etag: Some(etag),
            target: target.to_owned(),
            unix_mode: Some(0o777),
        });
        let entry = node.to_file_entry(path.clone(), self.emit_file_ids);
        let meta = node.to_remote_metadata(self.emit_file_ids);

        let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_raw)?;
        let replaced_node = dir.children.insert(target_raw.clone(), node);

        if target_raw == path.file_name() {
            guard.raw_name_exceptions.remove(path);
        } else {
            guard
                .raw_name_exceptions
                .insert(path.clone(), target_raw.clone());
        }

        if self.capabilities.supports_delta_scan {
            if let Some(old_node) = replaced_node
                && let Some(old_id) = old_node.file_id()
                && old_id != fid
            {
                guard.record_delta(DeltaItem {
                    item_id: old_id.to_owned(),
                    parent_id: parent_id.clone(),
                    name: target_raw.clone(),
                    deleted: true,
                    metadata: None,
                });
            }
            guard.record_delta(DeltaItem {
                item_id: fid,
                parent_id,
                name: target_raw,
                deleted: false,
                metadata: Some(meta),
            });
        }

        if crash_after {
            return Err(StorageError::Transient(format!(
                "injected crash after write before ack on op index {op_index}"
            )));
        }

        Ok(entry)
    }

    #[allow(clippy::too_many_lines)]
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if !self.capabilities.supports_server_side_move {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged".to_owned(),
            });
        }

        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;

        let op_index = guard.next_op_index();
        if guard.faults.fail_on_op_indices.contains(&op_index) {
            return Err(StorageError::Transient(format!(
                "injected failure on op index {op_index}"
            )));
        }
        let crash_after = guard.faults.crash_after_ack_indices.contains(&op_index);

        if guard.is_denied_dir_or_descendant(from) || guard.is_denied_dir_or_descendant(to) {
            return Err(StorageError::PermissionDenied(format!(
                "cannot move between '{from}' and '{to}': unreadable directory barrier"
            )));
        }

        self.fire_target_mutation_if_armed(&mut guard, from)?;
        self.fire_target_mutation_if_armed(&mut guard, to)?;

        // Resolve source & verify expected_source.
        let src_raw = resolve_existing_path_locked(&mut guard, from)?;
        let src_entry = match src_raw.as_ref() {
            Some(segs) => {
                let node = get_node_by_raw_path(&guard.root, segs)?;
                Some(node.to_file_entry(from.clone(), self.emit_file_ids))
            }
            None => None,
        };
        let src_data = src_raw
            .as_deref()
            .and_then(|segs| get_node_by_raw_path(&guard.root, segs).ok())
            .and_then(Node::file_data);
        self.verify_expected_state(from, expected_source, src_entry.as_ref(), false, src_data)?;

        let Some(src_raw) = src_raw else {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "move source does not exist".to_owned(),
            });
        };
        let src_entry = src_entry.ok_or_else(|| StorageError::PreconditionFailed {
            path: from.clone(),
            reason: "move source does not exist".to_owned(),
        })?;

        if src_entry.kind == EntryKind::Directory {
            if !self.capabilities.supports_dir_move {
                return Err(StorageError::Unsupported {
                    endpoint: self.id.clone(),
                    op: "move_directory".to_owned(),
                });
            }
            if to.is_descendant_of(from) {
                return Err(StorageError::Permanent(format!(
                    "cannot move directory '{from}' into its own descendant '{to}'"
                )));
            }
        }

        // Case-only rename check when moving within the same directory on case-insensitive endpoints.
        let is_case_only = self.capabilities.is_case_only_rename(from, to);
        if is_case_only && !self.capabilities.supports_case_only_rename {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "case_only_rename".to_owned(),
            });
        }

        // Resolve target parent & verify expected_target.
        let Some(dst_parent_raw) = resolve_parent_dir_locked(&mut guard, to)? else {
            return Err(StorageError::Permanent(format!(
                "destination parent directory does not exist for '{to}'"
            )));
        };

        let same_parent = src_raw[..src_raw.len() - 1] == dst_parent_raw[..];
        let src_leaf = src_raw[src_raw.len() - 1].clone();

        let (dst_existing_raw, dst_existing_entry, dst_case_collision, dst_parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &dst_parent_raw)?;
            let matches = find_nfc_matches(dir, to.file_name(), !guard.has_non_nfc_raw_names);
            if matches.len() > 1 {
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at destination '{to}': {matches:?}"
                )));
            }
            let existing_raw = matches.into_iter().next();
            let existing_entry = existing_raw.as_ref().and_then(|rk| {
                dir.children
                    .get(rk)
                    .map(|n| n.to_file_entry(to.clone(), self.emit_file_ids))
            });
            // If this is a supported case-only rename of `from` onto itself in the same parent,
            // exclude `from`'s own raw key from the case-collision sibling check.
            let exclude_for_case = if is_case_only && same_parent {
                Some(src_leaf.as_str())
            } else {
                existing_raw.as_deref()
            };
            let case_collision =
                self.has_case_colliding_sibling(dir, to.file_name(), exclude_for_case);
            (
                existing_raw,
                existing_entry,
                case_collision,
                dir.file_id.clone(),
            )
        };

        let dst_data = dst_existing_raw
            .as_deref()
            .and_then(|raw| {
                get_dir_by_raw_path(&guard.root, &dst_parent_raw)
                    .ok()?
                    .children
                    .get(raw)
            })
            .and_then(Node::file_data);
        self.verify_expected_state(
            to,
            expected_target,
            dst_existing_entry.as_ref(),
            dst_case_collision,
            dst_data,
        )?;

        if let Some(ref dst_existing) = dst_existing_entry
            && from != to
        {
            if dst_existing.kind == EntryKind::Directory {
                return Err(StorageError::PreconditionFailed {
                    path: to.clone(),
                    reason: "cannot overwrite an existing directory via move".to_owned(),
                });
            }
            if src_entry.kind == EntryKind::Directory {
                return Err(StorageError::PreconditionFailed {
                    path: to.clone(),
                    reason: "cannot replace a non-directory entry with a directory via move"
                        .to_owned(),
                });
            }
        }

        // Perform the move atomically, preserving file_id (I5) and subtree raw names.
        if from == to {
            if crash_after {
                return Err(StorageError::Transient(format!(
                    "injected crash after write before ack on op index {op_index}"
                )));
            }
            return Ok(src_entry);
        }

        let src_parent_raw = src_raw[..src_raw.len() - 1].to_vec();
        let mut moved_node = {
            let src_dir = get_dir_mut_by_raw_path(&mut guard.root, &src_parent_raw)?;
            src_dir
                .children
                .remove(&src_leaf)
                .ok_or_else(|| StorageError::PreconditionFailed {
                    path: from.clone(),
                    reason: "move source vanished".to_owned(),
                })?
        };

        let new_etag = guard.alloc_etag();
        match &mut moved_node {
            Node::File(f) => f.etag = Some(new_etag),
            Node::Directory(d) => d.etag = Some(new_etag),
            Node::Symlink(s) => s.etag = Some(new_etag),
        }

        // Preserve existing target raw name when overwriting an NFD sibling to avoid duplicates;
        // otherwise use canonical NFC target basename.
        let dst_raw_leaf = dst_existing_raw.unwrap_or_else(|| to.file_name().to_owned());
        let moved_entry = moved_node.to_file_entry(to.clone(), self.emit_file_ids);
        let moved_fid = moved_node.file_id().map(ToOwned::to_owned);
        let moved_meta = moved_node.to_remote_metadata(self.emit_file_ids);

        let replaced_dst = {
            let dst_dir = get_dir_mut_by_raw_path(&mut guard.root, &dst_parent_raw)?;
            dst_dir.children.insert(dst_raw_leaf.clone(), moved_node)
        };

        guard.evict_exceptions_under(from);
        guard.evict_exceptions_under(to);
        if dst_raw_leaf != to.file_name() {
            guard
                .raw_name_exceptions
                .insert(to.clone(), dst_raw_leaf.clone());
        }

        if self.capabilities.supports_delta_scan {
            if let Some(old_dst) = replaced_dst
                && let Some(old_id) = old_dst.file_id()
                && moved_fid.as_deref() != Some(old_id)
            {
                guard.record_delta(DeltaItem {
                    item_id: old_id.to_owned(),
                    parent_id: dst_parent_id.clone(),
                    name: dst_raw_leaf.clone(),
                    deleted: true,
                    metadata: None,
                });
            }
            if let Some(item_id) = moved_fid {
                guard.record_delta(DeltaItem {
                    item_id,
                    parent_id: dst_parent_id,
                    name: dst_raw_leaf,
                    deleted: false,
                    metadata: Some(moved_meta),
                });
            }
        }

        if crash_after {
            return Err(StorageError::Transient(format!(
                "injected crash after write before ack on op index {op_index}"
            )));
        }

        Ok(moved_entry)
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;

        let op_index = guard.next_op_index();
        if guard.faults.fail_on_op_indices.contains(&op_index) {
            return Err(StorageError::Transient(format!(
                "injected failure on op index {op_index}"
            )));
        }
        let crash_after = guard.faults.crash_after_ack_indices.contains(&op_index);

        if guard.is_denied_dir_or_descendant(path) {
            return Err(StorageError::PermissionDenied(format!(
                "cannot delete '{path}': unreadable directory barrier"
            )));
        }

        self.fire_target_mutation_if_armed(&mut guard, path)?;

        let raw_segs = resolve_existing_path_locked(&mut guard, path)?;
        let actual_entry = match raw_segs.as_ref() {
            Some(segs) => {
                let node = get_node_by_raw_path(&guard.root, segs)?;
                Some(node.to_file_entry(path.clone(), self.emit_file_ids))
            }
            None => None,
        };

        let actual_data = raw_segs
            .as_deref()
            .and_then(|segs| get_node_by_raw_path(&guard.root, segs).ok())
            .and_then(Node::file_data);
        self.verify_expected_state(path, expected, actual_entry.as_ref(), false, actual_data)?;

        let Some(raw_segs) = raw_segs else {
            // `expected.exists == false` and entry is already absent: idempotent success.
            if crash_after {
                return Err(StorageError::Transient(format!(
                    "injected crash after write before ack on op index {op_index}"
                )));
            }
            return Ok(());
        };

        // Refuse to delete a non-empty directory (protects I10 ancestor/descendant safety).
        if let Node::Directory(dir) = get_node_by_raw_path(&guard.root, &raw_segs)?
            && !dir.children.is_empty()
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "cannot delete non-empty directory".to_owned(),
            });
        }

        let parent_raw = &raw_segs[..raw_segs.len() - 1];
        let leaf = &raw_segs[raw_segs.len() - 1];
        let (removed, parent_id) = {
            let parent_dir = get_dir_mut_by_raw_path(&mut guard.root, parent_raw)?;
            let parent_id = parent_dir.file_id.clone();
            let removed = parent_dir.children.remove(leaf);
            (removed, parent_id)
        };

        guard.evict_exceptions_under(path);

        if self.capabilities.supports_delta_scan
            && let Some(removed_node) = removed
            && let Some(item_id) = removed_node.file_id()
        {
            guard.record_delta(DeltaItem {
                item_id: item_id.to_owned(),
                parent_id,
                name: leaf.clone(),
                deleted: true,
                metadata: None,
            });
        }

        if crash_after {
            return Err(StorageError::Transient(format!(
                "injected crash after write before ack on op index {op_index}"
            )));
        }

        Ok(())
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;
        guard.cleanup_temp_files_calls = guard.cleanup_temp_files_calls.saturating_add(1);

        let mut removed = 0usize;
        let mut removed_deltas = Vec::new();
        cleanup_temps_recursive(
            &mut guard.root,
            &self.job8,
            op_id_filter,
            &mut removed,
            &mut removed_deltas,
        );
        if self.capabilities.supports_delta_scan {
            for delta_item in removed_deltas {
                guard.record_delta(delta_item);
            }
        }
        Ok(removed)
    }

    async fn cleanup_temp_file(
        &self,
        target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        if op_id.is_empty() || op_id == "." || op_id == ".." || op_id.contains(['/', '\\', '\0']) {
            return Err(StorageError::Permanent(format!(
                "invalid temp op_id '{op_id}'"
            )));
        }
        let temp_name = temp_file_name(&self.job8, op_id);
        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;
        guard.cleanup_temp_file_calls = guard.cleanup_temp_file_calls.saturating_add(1);
        if guard.is_under_denied_dir(target_path) {
            return Err(StorageError::PermissionDenied(format!(
                "ancestor directory of '{target_path}' is unreadable"
            )));
        }

        let parent_raw = match target_path.parent() {
            Some(parent) => {
                let Some(raw_segs) = resolve_existing_path_locked(&mut guard, &parent)? else {
                    return Ok(false);
                };
                match get_node_by_raw_path(&guard.root, &raw_segs)? {
                    Node::Directory(_) => raw_segs,
                    Node::Symlink(_) => {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to traverse symlink parent '{parent}' for temp cleanup of '{target_path}'"
                        )));
                    }
                    Node::File(_) => return Ok(false),
                }
            }
            None => Vec::new(),
        };

        let removed_delta = {
            let dir = get_dir_mut_by_raw_path(&mut guard.root, &parent_raw)?;
            let parent_id = dir.file_id.clone();
            match dir.children.get(&temp_name) {
                None => return Ok(false),
                Some(Node::Symlink(_) | Node::Directory(_)) => {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to remove non-regular or symlink temp file '{temp_name}' for '{target_path}'"
                    )));
                }
                Some(Node::File(_)) => dir.children.remove(&temp_name).and_then(|node| {
                    node.file_id().map(|id| DeltaItem {
                        item_id: id.to_owned(),
                        parent_id,
                        name: temp_name.clone(),
                        deleted: true,
                        metadata: None,
                    })
                }),
            }
        };
        if self.capabilities.supports_delta_scan
            && let Some(delta_item) = removed_delta
        {
            guard.record_delta(delta_item);
        }
        Ok(true)
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        if !self.capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_hash({alg:?})"),
            });
        }

        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;
        if guard.is_under_denied_dir(path) {
            return Err(StorageError::PermissionDenied(format!(
                "ancestor directory of '{path}' is unreadable"
            )));
        }

        let Some(raw_segs) = resolve_existing_path_locked(&mut guard, path)? else {
            return Err(StorageError::Permanent(format!("file not found: '{path}'")));
        };
        let data = match get_node_by_raw_path(&guard.root, &raw_segs)? {
            Node::File(f) => f.data.clone(),
            other => {
                return Err(StorageError::Permanent(format!(
                    "cannot hash non-file entry '{path}' ({:?})",
                    other.kind()
                )));
            }
        };
        drop(guard);

        Ok(compute_bytes_hash(&data, alg))
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        validate_raw_segment(op_id)?;
        if !self.capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_temp_hash({alg:?})"),
            });
        }

        let mut guard = self.lock_state()?;
        self.ensure_root_available(&guard)?;
        if guard.is_under_denied_dir(path) {
            return Err(StorageError::PermissionDenied(format!(
                "ancestor directory of '{path}' is unreadable"
            )));
        }

        let Some(parent_raw) = resolve_parent_dir_locked(&mut guard, path)? else {
            return Err(StorageError::Permanent(format!(
                "parent directory not found for temp file of '{path}'"
            )));
        };
        let temp_name = temp_file_name(&self.job8, op_id);
        let dir = get_dir_by_raw_path(&guard.root, &parent_raw)?;
        let data = match dir.children.get(&temp_name) {
            Some(Node::File(f)) => f.data.clone(),
            _ => {
                return Err(StorageError::Permanent(format!(
                    "temp file '{temp_name}' not found for '{path}'"
                )));
            }
        };
        drop(guard);

        Ok(compute_bytes_hash(&data, alg))
    }
}

impl MemoryEndpoint {
    fn write_partial_node_locked(
        &self,
        guard: &mut InnerState,
        parent_raw: &[String],
        child_raw_name: &str,
        data: Bytes,
        record_delta: bool,
    ) -> Result<(), StorageError> {
        let now = self.quantize_mtime(guard.now_ms());
        let fid = guard.alloc_file_id();
        let etag = guard.alloc_etag();
        let ctag = guard.alloc_ctag();
        let (effective_fid, parent_id, meta) = {
            let dir = get_dir_mut_by_raw_path(&mut guard.root, parent_raw)?;
            let parent_id = dir.file_id.clone();
            let preserved_fid = match dir.children.get(child_raw_name) {
                Some(Node::File(existing)) => existing.file_id.clone(),
                _ => None,
            };
            let effective_fid = preserved_fid.unwrap_or(fid);
            let node = Node::File(FileNode {
                file_id: Some(effective_fid.clone()),
                mtime_ms: now,
                etag: Some(etag),
                ctag: Some(ctag),
                data,
                unix_mode: Some(0o644),
            });
            let meta = node.to_remote_metadata(self.emit_file_ids);
            dir.children.insert(child_raw_name.to_owned(), node);
            (effective_fid, parent_id, meta)
        };
        if record_delta {
            guard.record_delta(DeltaItem {
                item_id: effective_fid,
                parent_id,
                name: child_raw_name.to_owned(),
                deleted: false,
                metadata: Some(meta),
            });
        }
        Ok(())
    }
}

/// Streaming reader returned by [`MemoryEndpoint::read_stream`], supporting deterministic
/// mid-read source mutation injection (**I12**).
struct MemoryReadStream {
    data: Bytes,
    pos: usize,
    bytes_delivered: u64,
    trap: Option<SourceMutationTrap>,
    raw_segments: Vec<String>,
    state: Arc<Mutex<InnerState>>,
    mtime_granularity_ms: u64,
    supports_delta_scan: bool,
    emit_file_ids: bool,
}

impl MemoryReadStream {
    fn fire_trap(&mut self, trap: SourceMutationTrap) {
        if let Ok(mut guard) = self.state.lock() {
            let parent_raw = &self.raw_segments[..self.raw_segments.len() - 1];
            let leaf = &self.raw_segments[self.raw_segments.len() - 1];
            let updated_etag = guard.alloc_etag();
            let content_tag = guard.alloc_ctag();
            let now = guard.now_ms();
            let gran = i64::try_from(self.mtime_granularity_ms.max(1)).unwrap_or(1);

            let delta_update = if let Ok(dir) = get_dir_mut_by_raw_path(&mut guard.root, parent_raw)
            {
                let parent_id = dir.file_id.clone();
                if let Some(node) = dir.children.get_mut(leaf) {
                    if let Node::File(f) = node {
                        f.data = trap.replacement;
                        let next_mtime = f.mtime_ms.saturating_add(gran).max(now);
                        f.mtime_ms = if gran <= 1 {
                            next_mtime
                        } else {
                            next_mtime.div_euclid(gran).saturating_mul(gran)
                        };
                        f.etag = Some(updated_etag);
                        f.ctag = Some(content_tag);
                    }
                    if self.supports_delta_scan {
                        node.file_id().map(|item_id| DeltaItem {
                            item_id: item_id.to_owned(),
                            parent_id,
                            name: leaf.clone(),
                            deleted: false,
                            metadata: Some(node.to_remote_metadata(self.emit_file_ids)),
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(delta_item) = delta_update {
                guard.record_delta(delta_item);
            }
        }
    }
}

impl AsyncRead for MemoryReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // If trap triggers at 0 bytes, fire immediately on first read.
        if let Some(ref trap) = self.trap
            && trap.after_bytes == 0
            && let Some(t) = self.trap.take()
        {
            self.fire_trap(t);
        }

        let remaining = self.data.len().saturating_sub(self.pos);
        if remaining == 0 {
            if let Some(t) = self.trap.take() {
                self.fire_trap(t);
            }
            return Poll::Ready(Ok(()));
        }

        let mut to_copy = remaining.min(buf.remaining());
        if let Some(ref trap) = self.trap {
            let until_trap = trap.after_bytes.saturating_sub(self.bytes_delivered);
            if until_trap > 0 {
                let cap = usize::try_from(until_trap).unwrap_or(usize::MAX);
                to_copy = to_copy.min(cap);
            }
        }

        let end = self.pos + to_copy;
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        self.bytes_delivered = self.bytes_delivered.saturating_add(to_copy as u64);

        if let Some(ref trap) = self.trap
            && (self.bytes_delivered >= trap.after_bytes || self.pos >= self.data.len())
            && let Some(t) = self.trap.take()
        {
            self.fire_trap(t);
        }

        Poll::Ready(Ok(()))
    }
}

// -----------------------------------------------------------------------------
// Free Raw-Name Tree & NFC Resolution Helpers
// -----------------------------------------------------------------------------

fn nfc_normalize(s: &str) -> String {
    s.nfc().collect()
}

fn validate_raw_segment(seg: &str) -> Result<(), StorageError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
        return Err(StorageError::Permanent(format!(
            "invalid raw path segment: '{seg}'"
        )));
    }
    Ok(())
}

/// Resolves every raw child key whose NFC form equals `nfc_seg`.
///
/// When `exact_only` is `true` the endpoint has never seen a non-canonical-NFC raw basename
/// (see [`InnerState::has_non_nfc_raw_names`]), so a byte-exact lookup is complete and correct:
/// every raw key is already its own NFC form, and distinct NFC strings never normalize equal.
/// Otherwise falls back to the full-scan NFC-equivalence check.
fn find_nfc_matches(dir: &DirNode, nfc_seg: &str, exact_only: bool) -> Vec<String> {
    if exact_only {
        if dir.children.contains_key(nfc_seg) {
            return vec![nfc_seg.to_owned()];
        }
        return Vec::new();
    }
    dir.children
        .keys()
        .filter(|raw_key| nfc_normalize(raw_key) == nfc_seg)
        .cloned()
        .collect()
}

fn get_dir_by_raw_path<'a>(
    root: &'a DirNode,
    raw_segments: &[String],
) -> Result<&'a DirNode, StorageError> {
    let mut cur = root;
    for seg in raw_segments {
        match cur.children.get(seg) {
            Some(Node::Directory(d)) => cur = d,
            Some(other) => {
                return Err(StorageError::Permanent(format!(
                    "expected directory at raw segment '{seg}', found {:?}",
                    other.kind()
                )));
            }
            None => {
                return Err(StorageError::Permanent(format!(
                    "directory segment '{seg}' not found"
                )));
            }
        }
    }
    Ok(cur)
}

fn get_dir_mut_by_raw_path<'a>(
    root: &'a mut DirNode,
    raw_segments: &[String],
) -> Result<&'a mut DirNode, StorageError> {
    let mut cur = root;
    for seg in raw_segments {
        match cur.children.get_mut(seg) {
            Some(Node::Directory(d)) => cur = d,
            Some(other) => {
                return Err(StorageError::Permanent(format!(
                    "expected directory at raw segment '{seg}', found {:?}",
                    other.kind()
                )));
            }
            None => {
                return Err(StorageError::Permanent(format!(
                    "directory segment '{seg}' not found"
                )));
            }
        }
    }
    Ok(cur)
}

fn get_node_by_raw_path<'a>(
    root: &'a DirNode,
    raw_segments: &[String],
) -> Result<&'a Node, StorageError> {
    if raw_segments.is_empty() {
        return Err(StorageError::Permanent("empty raw path".to_owned()));
    }
    let dir = get_dir_by_raw_path(root, &raw_segments[..raw_segments.len() - 1])?;
    let leaf = &raw_segments[raw_segments.len() - 1];
    dir.children
        .get(leaf)
        .ok_or_else(|| StorageError::Permanent(format!("entry '{leaf}' not found")))
}

fn remove_child_if_present(root: &mut DirNode, parent_raw: &[String], child_raw: &str) {
    if let Ok(dir) = get_dir_mut_by_raw_path(root, parent_raw) {
        dir.children.remove(child_raw);
    }
}

fn remove_child_returning_delta(
    root: &mut DirNode,
    parent_raw: &[String],
    child_raw: &str,
) -> Option<DeltaItem> {
    let dir = get_dir_mut_by_raw_path(root, parent_raw).ok()?;
    let parent_id = dir.file_id.clone();
    let removed = dir.children.remove(child_raw)?;
    let item_id = removed.file_id()?.to_owned();
    Some(DeltaItem {
        item_id,
        parent_id,
        name: child_raw.to_owned(),
        deleted: true,
        metadata: None,
    })
}

/// Resolves an existing NFC [`RelPath`] to its exact raw segment chain using the sparse
/// `raw_name_exceptions` map + exact case-sensitive NFC sibling verification.
///
/// Fails closed with [`StorageError::Permanent`] if `> 1` NFC-equivalent siblings exist at
/// any segment along the path. Never matches a case-only alias (e.g. `CAFÉ.txt` for `Café.txt`).
fn resolve_existing_path_locked(
    guard: &mut InnerState,
    path: &RelPath,
) -> Result<Option<Vec<String>>, StorageError> {
    let segments: Vec<&str> = path.segments().collect();
    let mut raw_chain: Vec<String> = Vec::with_capacity(segments.len());
    let mut rel_prefix: Option<RelPath> = None;

    for (idx, seg) in segments.iter().enumerate() {
        let step_rel = match rel_prefix {
            None => RelPath::from_segments([*seg]).map_err(|e| {
                StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
            })?,
            Some(ref prev) => {
                let seg_rel = RelPath::from_segments([*seg]).map_err(|e| {
                    StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
                })?;
                prev.join_path(&seg_rel)
            }
        };

        let cached_raw = guard.raw_name_exceptions.get(&step_rel).cloned();
        let (matches, is_dir_if_single) = {
            let dir = get_dir_by_raw_path(&guard.root, &raw_chain)?;
            let matches = find_nfc_matches(dir, seg, !guard.has_non_nfc_raw_names);
            let is_dir = matches.len() == 1
                && matches!(dir.children.get(&matches[0]), Some(Node::Directory(_)));
            (matches, is_dir)
        };

        if matches.len() > 1 {
            return Err(StorageError::Permanent(format!(
                "NFC normalization collision at '{step_rel}': multiple siblings {matches:?}"
            )));
        }

        let Some(matched_raw) = matches.into_iter().next() else {
            // Evict any stale cache entry for this absent path and its descendants.
            guard.evict_exceptions_under(&step_rel);
            return Ok(None);
        };

        // Keep sparse exception map strictly storing ONLY `raw != NFC`.
        if matched_raw != *seg {
            guard
                .raw_name_exceptions
                .insert(step_rel.clone(), matched_raw.clone());
        } else if cached_raw.is_some() {
            guard.raw_name_exceptions.remove(&step_rel);
        }

        let is_last = idx + 1 == segments.len();
        if !is_last && !is_dir_if_single {
            guard
                .raw_name_exceptions
                .retain(|k, _| !k.is_descendant_of(&step_rel));
            return Ok(None);
        }

        raw_chain.push(matched_raw);
        rel_prefix = Some(step_rel);
    }

    Ok(Some(raw_chain))
}

/// Resolves the parent directory of `path` to its raw segment chain (`Some(vec![])` for root-level entries).
fn resolve_parent_dir_locked(
    guard: &mut InnerState,
    path: &RelPath,
) -> Result<Option<Vec<String>>, StorageError> {
    let Some(parent) = path.parent() else {
        return Ok(Some(Vec::new()));
    };
    let Some(raw_segs) = resolve_existing_path_locked(guard, &parent)? else {
        return Ok(None);
    };
    match get_node_by_raw_path(&guard.root, &raw_segs)? {
        Node::Directory(_) => Ok(Some(raw_segs)),
        _ => Ok(None),
    }
}

fn ensure_parent_dir_for_rel(
    guard: &mut InnerState,
    parent: Option<&RelPath>,
    mtime_ms: i64,
    record_delta: bool,
    emit_file_ids: bool,
) -> Result<Vec<String>, StorageError> {
    let Some(parent) = parent else {
        return Ok(Vec::new());
    };
    let mut raw_chain = Vec::new();
    let mut rel_prefix: Option<RelPath> = None;

    for seg in parent.segments() {
        let step_rel = match rel_prefix {
            None => RelPath::from_segments([seg]).map_err(|e| {
                StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
            })?,
            Some(ref prev) => {
                let seg_rel = RelPath::from_segments([seg]).map_err(|e| {
                    StorageError::Permanent(format!("invalid path segment '{seg}': {e}"))
                })?;
                prev.join_path(&seg_rel)
            }
        };

        let (matches, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &raw_chain)?;
            (
                find_nfc_matches(dir, seg, !guard.has_non_nfc_raw_names),
                dir.file_id.clone(),
            )
        };
        if matches.len() > 1 {
            return Err(StorageError::Permanent(format!(
                "NFC normalization collision at '{step_rel}': {matches:?}"
            )));
        }

        if let Some(existing_raw) = matches.into_iter().next() {
            let is_dir = {
                let dir = get_dir_by_raw_path(&guard.root, &raw_chain)?;
                matches!(dir.children.get(&existing_raw), Some(Node::Directory(_)))
            };
            if !is_dir {
                return Err(StorageError::Permanent(format!(
                    "parent component '{step_rel}' exists and is not a directory"
                )));
            }
            raw_chain.push(existing_raw);
        } else {
            let fid = guard.alloc_file_id();
            let etag = guard.alloc_etag();
            let new_dir = Node::Directory(DirNode {
                file_id: Some(fid.clone()),
                mtime_ms,
                etag: Some(etag),
                children: BTreeMap::new(),
            });
            let meta = new_dir.to_remote_metadata(emit_file_ids);
            let dir = get_dir_mut_by_raw_path(&mut guard.root, &raw_chain)?;
            dir.children.insert(seg.to_owned(), new_dir);
            if record_delta {
                guard.record_delta(DeltaItem {
                    item_id: fid,
                    parent_id,
                    name: seg.to_owned(),
                    deleted: false,
                    metadata: Some(meta),
                });
            }
            raw_chain.push(seg.to_owned());
        }
        rel_prefix = Some(step_rel);
    }

    Ok(raw_chain)
}

fn ensure_raw_dir_chain(
    guard: &mut InnerState,
    raw_segments: &[&str],
    mtime_ms: i64,
    record_delta: bool,
    emit_file_ids: bool,
) -> Result<(), StorageError> {
    let mut chain = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        let (exists, parent_id) = {
            let dir = get_dir_by_raw_path(&guard.root, &chain)?;
            let exists = match dir.children.get(*seg) {
                Some(Node::Directory(_)) => true,
                Some(other) => {
                    return Err(StorageError::Permanent(format!(
                        "raw segment '{seg}' exists and is {:?}",
                        other.kind()
                    )));
                }
                None => false,
            };
            (exists, dir.file_id.clone())
        };
        if !exists {
            let fid = guard.alloc_file_id();
            let etag = guard.alloc_etag();
            let new_dir = Node::Directory(DirNode {
                file_id: Some(fid.clone()),
                mtime_ms,
                etag: Some(etag),
                children: BTreeMap::new(),
            });
            let meta = new_dir.to_remote_metadata(emit_file_ids);
            let dir = get_dir_mut_by_raw_path(&mut guard.root, &chain)?;
            dir.children.insert((*seg).to_owned(), new_dir);
            if record_delta {
                guard.record_delta(DeltaItem {
                    item_id: fid,
                    parent_id,
                    name: (*seg).to_owned(),
                    deleted: false,
                    metadata: Some(meta),
                });
            }
        }
        chain.push((*seg).to_owned());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_recursive(
    dir: &DirNode,
    parent_rel: Option<&RelPath>,
    denied_dirs: &BTreeSet<RelPath>,
    emit_file_ids: bool,
    prune_rules: Option<&CompiledFilterRules>,
    dir_count: &mut usize,
    snapshot: &mut EndpointSnapshot,
    exceptions: &mut HashMap<RelPath, String>,
) {
    *dir_count += 1;
    // Group raw children by their NFC-normalized segment name to detect normalization collisions.
    let mut groups: BTreeMap<String, Vec<(&String, &Node)>> = BTreeMap::new();
    for (raw_name, node) in &dir.children {
        let nfc_name = nfc_normalize(raw_name);
        groups.entry(nfc_name).or_default().push((raw_name, node));
    }

    for (nfc_name, siblings) in groups {
        let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
            for (raw_name, _) in siblings {
                snapshot.issues.push(ScanIssue::InvalidLocalPath {
                    raw_path: match parent_rel {
                        Some(p) => format!("{p}/{raw_name}"),
                        None => raw_name.clone(),
                    },
                    reason: "segment could not be converted to RelPath".to_owned(),
                });
            }
            continue;
        };

        let child_rel = match parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };

        if siblings.len() > 1 {
            let raw_names: Vec<String> = siblings.iter().map(|(r, _)| (*r).clone()).collect();
            snapshot.issues.push(ScanIssue::NormalizationCollision {
                normalized_path: child_rel,
                raw_names,
            });
            // Omit ALL colliding entries (and their subtrees) from snapshot.entries.
            continue;
        }

        let (raw_name, node) = siblings[0];
        if *raw_name != nfc_name {
            exceptions.insert(child_rel.clone(), raw_name.clone());
        }

        snapshot.entries.insert(
            child_rel.clone(),
            node.to_file_entry(child_rel.clone(), emit_file_ids),
        );

        if let Node::Directory(sub_dir) = node {
            // Prune before the unreadable-directory check: a pruned directory is never
            // opened, so it cannot raise a `PermissionDenied` barrier.
            if !should_descend(prune_rules, &child_rel, snapshot) {
                continue;
            }
            if denied_dirs.contains(&child_rel) {
                snapshot.issues.push(ScanIssue::PermissionDenied {
                    path: child_rel.clone(),
                    is_directory: true,
                    message: format!("permission denied reading directory '{child_rel}'"),
                });
                continue;
            }
            scan_dir_recursive(
                sub_dir,
                Some(&child_rel),
                denied_dirs,
                emit_file_ids,
                prune_rules,
                dir_count,
                snapshot,
                exceptions,
            );
        }
    }
}

fn scan_delta_recursive(
    dir: &DirNode,
    parent_rel: Option<&RelPath>,
    denied_dirs: &BTreeSet<RelPath>,
    emit_file_ids: bool,
    items: &mut Vec<DeltaItem>,
    issues: &mut Vec<ScanIssue>,
    exceptions: &mut HashMap<RelPath, String>,
) {
    let mut groups: BTreeMap<String, Vec<(&String, &Node)>> = BTreeMap::new();
    for (raw_name, node) in &dir.children {
        let nfc_name = nfc_normalize(raw_name);
        groups.entry(nfc_name).or_default().push((raw_name, node));
    }

    for (nfc_name, siblings) in groups {
        let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
            for (raw_name, _) in siblings {
                issues.push(ScanIssue::InvalidLocalPath {
                    raw_path: match parent_rel {
                        Some(p) => format!("{p}/{raw_name}"),
                        None => raw_name.clone(),
                    },
                    reason: "segment could not be converted to RelPath".to_owned(),
                });
            }
            continue;
        };
        let child_rel = match parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };

        if siblings.len() > 1 {
            let raw_names: Vec<String> = siblings.iter().map(|(r, _)| (*r).clone()).collect();
            issues.push(ScanIssue::NormalizationCollision {
                normalized_path: child_rel,
                raw_names,
            });
            continue;
        }

        let (raw_name, node) = siblings[0];
        if *raw_name != nfc_name {
            exceptions.insert(child_rel.clone(), raw_name.clone());
        }

        if let Some(item_id) = node.file_id() {
            items.push(DeltaItem {
                item_id: item_id.to_owned(),
                parent_id: dir.file_id.clone(),
                name: raw_name.clone(),
                deleted: false,
                metadata: Some(node.to_remote_metadata(emit_file_ids)),
            });
        }

        if let Node::Directory(sub_dir) = node {
            if denied_dirs.contains(&child_rel) {
                issues.push(ScanIssue::PermissionDenied {
                    path: child_rel.clone(),
                    is_directory: true,
                    message: format!("permission denied reading directory '{child_rel}'"),
                });
                continue;
            }
            scan_delta_recursive(
                sub_dir,
                Some(&child_rel),
                denied_dirs,
                emit_file_ids,
                items,
                issues,
                exceptions,
            );
        }
    }
}

fn find_dir_by_id<'a>(
    dir: &'a DirNode,
    current_rel: Option<RelPath>,
    target_id: &str,
) -> Option<(&'a DirNode, Option<RelPath>)> {
    if dir.file_id.as_deref() == Some(target_id) {
        return Some((dir, current_rel));
    }
    for (raw_name, node) in &dir.children {
        if let Node::Directory(sub) = node {
            let child_rel =
                RelPath::from_segments([raw_name.as_str()])
                    .ok()
                    .map(|seg| match current_rel {
                        Some(ref p) => p.join_path(&seg),
                        None => seg,
                    });
            if let Some(found) = find_dir_by_id(sub, child_rel, target_id) {
                return Some(found);
            }
        }
    }
    None
}

fn collect_subtree_ids(
    dir: &DirNode,
    denied_item_ids: &mut BTreeSet<String>,
    denied_parent_ids: &mut BTreeSet<String>,
) {
    if let Some(id) = dir.file_id.as_deref() {
        denied_parent_ids.insert(id.to_owned());
    }
    for node in dir.children.values() {
        if let Some(id) = node.file_id() {
            denied_item_ids.insert(id.to_owned());
        }
        if let Node::Directory(sub) = node {
            collect_subtree_ids(sub, denied_item_ids, denied_parent_ids);
        }
    }
}

fn collect_denied_barriers(
    dir: &DirNode,
    parent_rel: Option<&RelPath>,
    denied_dirs: &BTreeSet<RelPath>,
    denied_item_ids: &mut BTreeSet<String>,
    denied_parent_ids: &mut BTreeSet<String>,
    issues: &mut Vec<ScanIssue>,
) {
    for (raw_name, node) in &dir.children {
        let Node::Directory(sub_dir) = node else {
            continue;
        };
        let nfc_name = nfc_normalize(raw_name);
        let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
            continue;
        };
        let child_rel = match parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };
        if denied_dirs.contains(&child_rel) {
            issues.push(ScanIssue::PermissionDenied {
                path: child_rel.clone(),
                is_directory: true,
                message: format!("permission denied reading directory '{child_rel}'"),
            });
            collect_subtree_ids(sub_dir, denied_item_ids, denied_parent_ids);
            continue;
        }
        collect_denied_barriers(
            sub_dir,
            Some(&child_rel),
            denied_dirs,
            denied_item_ids,
            denied_parent_ids,
            issues,
        );
    }
}

fn cleanup_temps_recursive(
    dir: &mut DirNode,
    job8: &str,
    op_id_filter: Option<&str>,
    removed: &mut usize,
    removed_deltas: &mut Vec<DeltaItem>,
) {
    let parent_id = dir.file_id.clone();
    let keys_to_remove: Vec<String> = dir
        .children
        .iter()
        .filter_map(|(name, node)| {
            if matches!(node, Node::File(_)) && is_matching_temp_file(name, job8, op_id_filter) {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();

    for key in keys_to_remove {
        if let Some(node) = dir.children.remove(&key) {
            *removed += 1;
            if let Some(item_id) = node.file_id() {
                removed_deltas.push(DeltaItem {
                    item_id: item_id.to_owned(),
                    parent_id: parent_id.clone(),
                    name: key,
                    deleted: true,
                    metadata: None,
                });
            }
        }
    }

    for node in dir.children.values_mut() {
        if let Node::Directory(sub_dir) = node {
            cleanup_temps_recursive(sub_dir, job8, op_id_filter, removed, removed_deltas);
        }
    }
}
