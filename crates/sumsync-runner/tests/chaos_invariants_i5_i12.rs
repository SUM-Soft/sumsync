//! Deterministic `proptest` adversarial invariant suites on [`MemoryEndpoint`] + in-memory
//! [`StateStore`] covering mandatory CI gate invariants **I5–I8** and **I10–I12**
//! (`docs/SPEC.md` §10, Issue #45).
//!
//! - **I5** — Rename efficiency (zero-byte `Move` ops for clean file/folder renames with stable
//!   `file_id`) & ambiguity safety (ambiguous duplicates without `file_id`, 0-byte empty files,
//!   renamed+edited files, and folders with independently modified/created/deleted/excluded/
//!   unreadable descendants on target NEVER trigger unsafe renames).
//! - **I6** — Cross-OS case safety runner E2E matrix (`linux_ext4` -> `windows_ntfs` /
//!   `onedrive_business` / `fat32_usb` (`UnicodeSimple`) and `macos_apfs` / `smb_nas`
//!   (`UnicodeFull`)): colliding pairs emit `PlanIssueKind::CaseCollision` and never overwrite,
//!   while distinct 1-to-1 names (`Straße.txt` + `STRASSE.txt`, `Maße.txt` + `Masse.txt`) do NOT
//!   emit false `CaseCollision` under `UnicodeSimple`.
//! - **I7** — FAT32 2000ms mtime rounding produces zero spurious re-sync loops; mismatched hash
//!   algorithms (`Blake3` vs `QuickXor`) with equal size + mtime NEVER silently report `Equal`.
//! - **I8** — Unmounted root circuit breaker (`simulate_unmounted_root`) triggers
//!   `SafetyViolation::PossibleUnmountedRoot`, blocks even under `--force-delete-override`, and
//!   performs **0 deletes** across randomized baselines.
//! - **I10** — Ancestor/descendant (`dir/` deleted on A vs `dir/new.txt` created/modified on B)
//!   and `PermissionDenied` directory subtree barriers NEVER delete surviving descendants.
//! - **I11** — Type conflicts (`File <-> Dir`, `ReplaceSubtree` + `action_group_id`), case-only
//!   renames on case-insensitive targets, and Linux NFC/NFD normalization collisions never violate
//!   5-stage execution ordering, fail unsafely mid-run, or lose data.
//! - **I12** — Source mid-read mutation (`mutate_source_during_read`) aborts target commit without
//!   corrupting target or updating baseline; split-brain Process A pause test verifies Layer-1
//!   `OsJobLock` blocks Process B while A is alive and stale Process A aborts with
//!   `RunnerError::LeaseLost` before mutating SQLite or endpoints after a simulated crash and
//!   fencing-token advance.

#[allow(dead_code)]
mod common;

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use sumsync_model::{
    Action, CompareMethod, ConflictKind, ConflictPolicy, ContentHash, EndpointCapabilities,
    EntryKind, ExecutionEvent, ExpectedEntryState, FileEntry, FilterRules, HashAlgorithm,
    JobConfig, PlanIssueKind, RelPath, RootInfo, SafetyPolicy, SafetyViolation, Side,
    SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{EventEmitter, OsJobLock, RunnerError, SyncOptions, sync_endpoints};
use sumsync_state::{BaselineMutation, RunStatus, StateError, SyncRunCounters};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, compute_bytes_hash,
};
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use common::{
    ChaosHarness, DEFAULT_BASE_NOW_MS, VisibleEntry, arb_side, chaos_proptest_config,
    delete_subtree_on, is_temp_path, read_all_bytes, rp, run_async, versioned_files,
};

// =============================================================================
// Shared Helpers & Specialized Endpoint Wrappers (I5, I7, I11, I12)
// =============================================================================

fn permissive_safety() -> SafetyPolicy {
    SafetyPolicy {
        max_delete_percent: None,
        max_delete_count: None,
        block_if_root_empty: false,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite: false,
    }
}

fn non_empty_payload() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1..=96)
}

fn collect_events() -> (EventEmitter, Arc<Mutex<Vec<ExecutionEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let emitter = EventEmitter::from_callback(move |ev| {
        sink.lock().expect("lock events").push(ev);
    });
    (emitter, events)
}

/// Validates mandatory 5-stage dependency-safe execution ordering (`docs/specs/engine.md` §6.7)
/// across all actions in a [`sumsync_model::DiffPlan`].
#[allow(clippy::too_many_lines)]
fn assert_5_stage_action_ordering(actions: &[Action]) {
    let stage1_group_ids: BTreeSet<&str> = actions
        .iter()
        .filter_map(|a| match a {
            Action::ReplaceSubtree {
                action_group_id, ..
            } => Some(action_group_id.as_str()),
            Action::Delete {
                pre_replace: true,
                action_group_id: Some(gid),
                ..
            } => Some(gid.as_str()),
            _ => None,
        })
        .collect();

    let mut max_stage = 0u8;
    let mut prev_dir_delete_depth: Option<usize> = None;
    let mut seen_create_dirs: Vec<(Side, RelPath)> = Vec::new();

    for (idx, action) in actions.iter().enumerate() {
        let stage = match action {
            Action::ReplaceSubtree {
                descendants_deepest_first,
                action_group_id,
                ..
            } => {
                // Descendants inside ReplaceSubtree MUST be sorted deepest-first.
                for win in descendants_deepest_first.windows(2) {
                    assert!(
                        win[0].0.depth() >= win[1].0.depth(),
                        "ReplaceSubtree descendants not sorted deepest-first: {:?} before {:?}",
                        win[0].0,
                        win[1].0
                    );
                }
                // Grouped replacement Copy/CreateSymlink MUST immediately follow ReplaceSubtree.
                let next = actions.get(idx + 1).unwrap_or_else(|| {
                    panic!(
                        "ReplaceSubtree (group '{action_group_id}') missing immediately following replacement op"
                    )
                });
                assert!(
                    matches!(next, Action::Copy { .. } | Action::CreateSymlink { .. })
                        && next.action_group_id() == Some(action_group_id.as_str()),
                    "ReplaceSubtree (group '{action_group_id}') must be immediately followed by Copy/CreateSymlink with same action_group_id, got {next:?}"
                );
                1
            }
            Action::Delete {
                pre_replace: true, ..
            } => 1,
            Action::Copy {
                action_group_id: Some(gid),
                ..
            }
            | Action::CreateSymlink {
                action_group_id: Some(gid),
                ..
            } if stage1_group_ids.contains(gid.as_str()) => 1,
            Action::CreateDir { side, path, .. } => {
                // Any descendant dir must never precede a planned ancestor CreateDir on the same side.
                for (prev_side, prev_dir) in &seen_create_dirs {
                    if prev_side == side {
                        assert!(
                            !prev_dir.is_descendant_of(path),
                            "Stage 2 CreateDir order violation: child '{prev_dir}' emitted before ancestor '{path}' on {side:?}"
                        );
                    }
                }
                seen_create_dirs.push((*side, path.clone()));
                2
            }
            Action::Move { .. } => 2,
            Action::Copy { .. } | Action::CreateSymlink { .. } => 3,
            Action::Delete {
                kind: EntryKind::File | EntryKind::Symlink,
                pre_replace: false,
                ..
            } => 4,
            Action::Delete {
                kind: EntryKind::Directory,
                pre_replace: false,
                path,
                ..
            } => {
                let d = path.depth();
                if let Some(prev) = prev_dir_delete_depth {
                    assert!(
                        prev >= d,
                        "Stage 5 directory delete order violation: depth {prev} before deeper depth {d} at '{path}'"
                    );
                }
                prev_dir_delete_depth = Some(d);
                5
            }
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => 6,
        };

        assert!(
            stage >= max_stage,
            "5-stage ordering violated at action #{idx}: stage {stage} after stage {max_stage} ({action:?})"
        );
        max_stage = stage;
    }
}

/// Thin [`StorageEndpoint`] wrapper around [`MemoryEndpoint`] that counts `read_stream`,
/// `write_stream`, `move_entry_if_unchanged`, and `compute_hash` invocations + byte volume (I5).
struct CountingEndpoint {
    inner: Arc<MemoryEndpoint>,
    read_calls: AtomicUsize,
    write_calls: AtomicUsize,
    bytes_written: AtomicU64,
    move_calls: AtomicUsize,
    hash_calls: AtomicUsize,
}

impl CountingEndpoint {
    fn new(inner: Arc<MemoryEndpoint>) -> Self {
        Self {
            inner,
            read_calls: AtomicUsize::new(0),
            write_calls: AtomicUsize::new(0),
            bytes_written: AtomicU64::new(0),
            move_calls: AtomicUsize::new(0),
            hash_calls: AtomicUsize::new(0),
        }
    }

    fn reset_counts(&self) {
        self.read_calls.store(0, Ordering::Release);
        self.write_calls.store(0, Ordering::Release);
        self.bytes_written.store(0, Ordering::Release);
        self.move_calls.store(0, Ordering::Release);
        self.hash_calls.store(0, Ordering::Release);
    }

    fn read_calls(&self) -> usize {
        self.read_calls.load(Ordering::Acquire)
    }

    fn write_calls(&self) -> usize {
        self.write_calls.load(Ordering::Acquire)
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Acquire)
    }

    fn move_calls(&self) -> usize {
        self.move_calls.load(Ordering::Acquire)
    }
}

impl fmt::Debug for CountingEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingEndpoint")
            .field("id", &self.inner.id())
            .field("read_calls", &self.read_calls())
            .field("write_calls", &self.write_calls())
            .field("bytes_written", &self.bytes_written())
            .field("move_calls", &self.move_calls())
            .field("hash_calls", &self.hash_calls.load(Ordering::Acquire))
            .finish()
    }
}

#[async_trait]
impl StorageEndpoint for CountingEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.inner.scan(cursor).await
    }

    async fn enumerate_subtree_by_id(
        &self,
        item_id: &str,
    ) -> Result<Vec<sumsync_model::DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.inner.stat(path).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.read_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        self.write_calls.fetch_add(1, Ordering::AcqRel);
        let receipt = self
            .inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await?;
        self.bytes_written
            .fetch_add(receipt.bytes_written, Ordering::AcqRel);
        Ok(receipt)
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.move_calls.fetch_add(1, Ordering::AcqRel);
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.hash_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

/// Wrapper over [`MemoryEndpoint`] that pre-populates `FileEntry.hash` with `scan_hash_alg`
/// during `scan()` and `stat()` and tracks `compute_hash` invocations (Invariant I7).
struct PreHashedMemoryEndpoint {
    inner: Arc<MemoryEndpoint>,
    scan_hash_alg: HashAlgorithm,
    requested_hashes: Mutex<Vec<(RelPath, HashAlgorithm)>>,
}

impl PreHashedMemoryEndpoint {
    fn new(inner: Arc<MemoryEndpoint>, scan_hash_alg: HashAlgorithm) -> Self {
        Self {
            inner,
            scan_hash_alg,
            requested_hashes: Mutex::new(Vec::new()),
        }
    }

    fn requested_hashes(&self) -> Vec<(RelPath, HashAlgorithm)> {
        self.requested_hashes
            .lock()
            .expect("lock requested_hashes")
            .clone()
    }
}

impl fmt::Debug for PreHashedMemoryEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreHashedMemoryEndpoint")
            .field("id", &self.inner.id())
            .field("scan_hash_alg", &self.scan_hash_alg)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl StorageEndpoint for PreHashedMemoryEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        match self.inner.scan(cursor).await? {
            ScanResult::Full {
                mut snapshot,
                new_cursor,
            } => {
                for (path, entry) in &mut snapshot.entries {
                    if entry.kind == EntryKind::File {
                        let bytes = read_all_bytes(self.inner.as_ref(), path).await;
                        entry.hash = Some(compute_bytes_hash(&bytes, self.scan_hash_alg));
                    }
                }
                Ok(ScanResult::Full {
                    snapshot,
                    new_cursor,
                })
            }
            ScanResult::Delta(mut batch) => {
                // Reconstruct path lookup from inner snapshot so we attach exact hashes per item_id.
                let snap = self.inner.snapshot()?;
                let mut hash_by_id: HashMap<String, ContentHash> = HashMap::new();
                for (path, entry) in &snap.entries {
                    if entry.kind == EntryKind::File {
                        if let Some(ref fid) = entry.file_id {
                            let bytes = read_all_bytes(self.inner.as_ref(), path).await;
                            hash_by_id.insert(
                                fid.clone(),
                                compute_bytes_hash(&bytes, self.scan_hash_alg),
                            );
                        }
                    }
                }
                for item in &mut batch.items {
                    if let Some(ref mut meta) = item.metadata {
                        if meta.kind == EntryKind::File {
                            if let Some(h) = hash_by_id.get(&item.item_id) {
                                meta.hash = Some(h.clone());
                            }
                        }
                    }
                }
                Ok(ScanResult::Delta(batch))
            }
        }
    }

    async fn enumerate_subtree_by_id(
        &self,
        item_id: &str,
    ) -> Result<Vec<sumsync_model::DeltaItem>, StorageError> {
        let mut items = self.inner.enumerate_subtree_by_id(item_id).await?;
        let snap = self.inner.snapshot()?;
        let mut hash_by_id: HashMap<String, ContentHash> = HashMap::new();
        for (path, entry) in &snap.entries {
            if entry.kind == EntryKind::File {
                if let Some(ref fid) = entry.file_id {
                    let bytes = read_all_bytes(self.inner.as_ref(), path).await;
                    hash_by_id.insert(fid.clone(), compute_bytes_hash(&bytes, self.scan_hash_alg));
                }
            }
        }
        for item in &mut items {
            if let Some(ref mut meta) = item.metadata {
                if meta.kind == EntryKind::File {
                    if let Some(h) = hash_by_id.get(&item.item_id) {
                        meta.hash = Some(h.clone());
                    }
                }
            }
        }
        Ok(items)
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let mut entry = self.inner.stat(path).await?;
        if let Some(ref mut e) = entry {
            if e.kind == EntryKind::File {
                let bytes = read_all_bytes(self.inner.as_ref(), path).await;
                e.hash = Some(compute_bytes_hash(&bytes, self.scan_hash_alg));
            }
        }
        Ok(entry)
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.requested_hashes
            .lock()
            .expect("lock requested_hashes")
            .push((path.clone(), alg));
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

/// RAII temporary directory used solely for Layer-1 OS lock files (`locks_dir_override`)
/// paired with `StateStore::open_in_memory()` in Invariant I12 split-brain tests.
struct TempLocksDir {
    path: PathBuf,
}

impl TempLocksDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("sumsync-i12-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp locks dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempLocksDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Deterministic split-brain pause hook location for Process A (Invariant I12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitBrainPausePoint {
    /// Pause immediately after `scan()` finishes (after `verify_fencing_token` + `start_sync_run`,
    /// before planning commits cursors/journal/endpoints). Fires for ALL workloads.
    AfterScan,
    /// Pause on the 1st `source.stat()` call (after journal `InProgress`, strictly before target
    /// versioning or `write_stream`). Fires for `CopyNew` and `OverwriteExisting`.
    BeforeCopySourceStat,
    /// Pause on the 2nd `source.stat()` call (inside `PreCommitHook::before_commit` after EOF,
    /// strictly before target atomic rename commit). Fires for `CopyNew` and `OverwriteExisting`.
    InsideBeforeCommitPostStat,
}

/// Deterministic pauseable [`StorageEndpoint`] wrapper used to freeze Process A at an exact
/// post-fencing point and assert zero endpoint mutations after stale resumption (I12).
struct PauseableEndpoint {
    inner: Arc<MemoryEndpoint>,
    pause_point: SplitBrainPausePoint,
    paused_tx: Mutex<Option<oneshot::Sender<()>>>,
    resume: Arc<Notify>,
    armed: AtomicBool,
    stat_calls: AtomicUsize,
    track_post_resume_mutations: AtomicBool,
    post_resume_mutating_ops: AtomicUsize,
}

impl PauseableEndpoint {
    fn new(
        inner: Arc<MemoryEndpoint>,
        pause_point: SplitBrainPausePoint,
        paused_tx: oneshot::Sender<()>,
        resume: Arc<Notify>,
    ) -> Self {
        Self {
            inner,
            pause_point,
            paused_tx: Mutex::new(Some(paused_tx)),
            resume,
            armed: AtomicBool::new(true),
            stat_calls: AtomicUsize::new(0),
            track_post_resume_mutations: AtomicBool::new(false),
            post_resume_mutating_ops: AtomicUsize::new(0),
        }
    }

    fn start_tracking_post_resume_mutations(&self) {
        self.post_resume_mutating_ops.store(0, Ordering::Release);
        self.track_post_resume_mutations
            .store(true, Ordering::Release);
    }

    fn post_resume_mutating_ops(&self) -> usize {
        self.post_resume_mutating_ops.load(Ordering::Acquire)
    }

    fn note_mutation(&self) {
        if self.track_post_resume_mutations.load(Ordering::Acquire) {
            self.post_resume_mutating_ops.fetch_add(1, Ordering::AcqRel);
        }
    }

    async fn trigger_pause(&self) {
        if self
            .armed
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if let Some(tx) = self.paused_tx.lock().expect("lock paused_tx").take() {
                let _ = tx.send(());
            }
            self.resume.notified().await;
        }
    }
}

impl fmt::Debug for PauseableEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PauseableEndpoint")
            .field("id", &self.inner.id())
            .field("pause_point", &self.pause_point)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl StorageEndpoint for PauseableEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.inner.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.inner.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        let res = self.inner.scan(cursor).await;
        if self.pause_point == SplitBrainPausePoint::AfterScan {
            self.trigger_pause().await;
        }
        res
    }

    async fn enumerate_subtree_by_id(
        &self,
        item_id: &str,
    ) -> Result<Vec<sumsync_model::DeltaItem>, StorageError> {
        self.inner.enumerate_subtree_by_id(item_id).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let call_num = self.stat_calls.fetch_add(1, Ordering::AcqRel) + 1;
        if (self.pause_point == SplitBrainPausePoint::BeforeCopySourceStat && call_num == 1)
            || (self.pause_point == SplitBrainPausePoint::InsideBeforeCommitPostStat
                && call_num == 2)
        {
            self.trigger_pause().await;
        }
        self.inner.stat(path).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.inner.read_stream(path, offset).await
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        self.note_mutation();
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.note_mutation();
        self.inner.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.note_mutation();
        self.inner
            .create_symlink(path, target, expected_target)
            .await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.note_mutation();
        self.inner
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.note_mutation();
        self.inner.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.inner.compute_temp_hash(op_id, path, alg).await
    }
}

// =============================================================================
// Invariant I5 — Rename Efficiency & Ambiguity Safety
// =============================================================================

#[derive(Debug, Clone)]
enum I5CleanRenameKind {
    SingleFileSameDir,
    SingleFileCrossDir,
    CleanFolder {
        file_payloads: Vec<Vec<u8>>,
        nested_payloads: Vec<Vec<u8>>,
    },
    FileRenamePlusEdit {
        new_payload: Vec<u8>,
    },
}

fn arb_i5_clean_rename() -> impl Strategy<Value = I5CleanRenameKind> {
    prop_oneof![
        2 => Just(I5CleanRenameKind::SingleFileSameDir),
        2 => Just(I5CleanRenameKind::SingleFileCrossDir),
        4 => (
            prop::collection::vec(non_empty_payload(), 1..=5),
            prop::collection::vec(non_empty_payload(), 0..=3),
        ).prop_map(|(file_payloads, nested_payloads)| I5CleanRenameKind::CleanFolder {
            file_payloads,
            nested_payloads,
        }),
        2 => non_empty_payload().prop_map(|new_payload| I5CleanRenameKind::FileRenamePlusEdit { new_payload }),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(40))]

    /// **Invariant I5(a):** Renaming a file or clean folder of `N` files with stable `file_id`
    /// generates zero-byte `Move` ops (`0` bytes read/written, `0` copies, `0` deletes); renaming
    /// AND editing a file NEVER promotes to a standalone `Move` that drops the edit.
    #[test]
    fn proptest_i5a_clean_file_and_folder_rename_emits_zero_byte_moves(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror)],
        compare in prop_oneof![
            Just(CompareMethod::HashIfAvailable),
            Just(CompareMethod::ContentHashAlways),
            Just(CompareMethod::TimeAndSize),
        ],
        target_preset_idx in 0usize..5,
        rename_side_pref in arb_side(),
        base_payload in non_empty_payload(),
        sibling_payload in non_empty_payload(),
        scenario in arb_i5_clean_rename(),
    ) {
        run_async(async move {
            let right_caps = match target_preset_idx {
                0 => EndpointCapabilities::linux_ext4(),
                1 => EndpointCapabilities::windows_ntfs(),
                2 => EndpointCapabilities::onedrive_business(),
                3 => EndpointCapabilities::macos_apfs(),
                _ => EndpointCapabilities::smb_nas(),
            };
            // `smb_nas` advertises no server-side hashes, so keep `ContentHashAlways` on hash-capable presets.
            let effective_compare = if right_caps.supported_hashes.is_empty()
                && compare == CompareMethod::ContentHashAlways
            {
                CompareMethod::HashIfAvailable
            } else {
                compare
            };
            let rename_side = match mode {
                SyncMode::Mirror => Side::Left,
                SyncMode::TwoWay | SyncMode::Update => rename_side_pref,
            };
            let config = JobConfig {
                mode,
                compare_method: effective_compare,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i5a-clean-rename",
                config,
                EndpointCapabilities::linux_ext4(),
                right_caps,
            );
            let t0 = harness.clock.now();

            // Seed untouched sibling file + scenario entries on Left, then sync baseline.
            harness
                .left
                .seed_file(&rp("keep.txt"), sibling_payload.clone(), t0)
                .expect("seed keep.txt");

            match &scenario {
                I5CleanRenameKind::SingleFileSameDir
                | I5CleanRenameKind::SingleFileCrossDir
                | I5CleanRenameKind::FileRenamePlusEdit { .. } => {
                    harness
                        .left
                        .seed_file(&rp("src/orig.bin"), base_payload.clone(), t0)
                        .expect("seed src/orig.bin");
                    harness
                        .left
                        .create_dir_all(&rp("dst"))
                        .await
                        .expect("create dst");
                }
                I5CleanRenameKind::CleanFolder {
                    file_payloads,
                    nested_payloads,
                } => {
                    for (i, p) in file_payloads.iter().enumerate() {
                        harness
                            .left
                            .seed_file(&rp(&format!("folder_old/f{i}.bin")), p.clone(), t0)
                            .expect("seed folder file");
                    }
                    for (i, p) in nested_payloads.iter().enumerate() {
                        harness
                            .left
                            .seed_file(&rp(&format!("folder_old/sub/n{i}.bin")), p.clone(), t0)
                            .expect("seed nested file");
                    }
                }
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial baseline sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let left_wrap = Arc::new(CountingEndpoint::new(Arc::clone(&harness.left)));
            let right_wrap = Arc::new(CountingEndpoint::new(Arc::clone(&harness.right)));
            let source_ep = Arc::clone(harness.endpoint(rename_side));
            let target_side = rename_side.other();
            let (src_wrap, dst_wrap) = match rename_side {
                Side::Left => (&left_wrap, &right_wrap),
                Side::Right => (&right_wrap, &left_wrap),
            };

            let t2 = harness.clock.tick(6_000);
            match &scenario {
                I5CleanRenameKind::SingleFileSameDir => {
                    let st = source_ep
                        .stat(&rp("src/orig.bin"))
                        .await
                        .expect("stat")
                        .expect("orig exists");
                    source_ep
                        .move_entry_if_unchanged(
                            &rp("src/orig.bin"),
                            &rp("src/renamed.bin"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("move file same dir");
                }
                I5CleanRenameKind::SingleFileCrossDir => {
                    let st = source_ep
                        .stat(&rp("src/orig.bin"))
                        .await
                        .expect("stat")
                        .expect("orig exists");
                    source_ep
                        .move_entry_if_unchanged(
                            &rp("src/orig.bin"),
                            &rp("dst/moved.bin"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("move file cross dir");
                }
                I5CleanRenameKind::CleanFolder { .. } => {
                    let st = source_ep
                        .stat(&rp("folder_old"))
                        .await
                        .expect("stat")
                        .expect("folder_old exists");
                    source_ep
                        .move_entry_if_unchanged(
                            &rp("folder_old"),
                            &rp("folder_new"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("move folder");
                }
                I5CleanRenameKind::FileRenamePlusEdit { new_payload } => {
                    // Rename preserving file_id, then edit content IN PLACE preserving the SAME
                    // file_id so Step 3's primary file_id rename+edit safety guard (§6.5.2) is
                    // genuinely exercised on every preset!
                    let st = source_ep
                        .stat(&rp("src/orig.bin"))
                        .await
                        .expect("stat")
                        .expect("orig exists");
                    assert!(
                        st.file_id.is_some(),
                        "I5a FileRenamePlusEdit requires stable source file_id"
                    );
                    source_ep
                        .move_entry_if_unchanged(
                            &rp("src/orig.bin"),
                            &rp("src/edited.bin"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("move before edit");
                    let mut modified = new_payload.clone();
                    if modified == base_payload {
                        modified.push(0xAA);
                    }
                    let edited_entry = source_ep
                        .edit_file_in_place(&rp("src/edited.bin"), modified, t2)
                        .expect("edit renamed file in place");
                    assert_eq!(
                        edited_entry.file_id, st.file_id,
                        "I5a: in-place edit must preserve file_id so Step 3 rename+edit guard executes"
                    );
                }
            }

            left_wrap.reset_counts();
            right_wrap.reset_counts();

            let t3 = harness.clock.tick(6_000);
            let outcome = harness
                .sync_with_endpoints(
                    Arc::clone(&left_wrap) as Arc<dyn StorageEndpoint>,
                    Arc::clone(&right_wrap) as Arc<dyn StorageEndpoint>,
                    harness.options_at(t3),
                )
                .await
                .expect("I5a sync failed");
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            match &scenario {
                I5CleanRenameKind::SingleFileSameDir => {
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move { side, from, to, kind: EntryKind::File, .. }
                                if *side == target_side && *from == rp("src/orig.bin") && *to == rp("src/renamed.bin")
                        )),
                        "I5 violated: expected zero-byte File Move, got {:?}",
                        outcome.plan.actions
                    );
                    assert_eq!(src_wrap.read_calls(), 0, "I5 violated: clean file rename read source bytes");
                    assert_eq!(dst_wrap.write_calls(), 0, "I5 violated: clean file rename wrote target bytes");
                    assert_eq!(dst_wrap.bytes_written(), 0);
                    assert_eq!(dst_wrap.move_calls(), 1);
                    assert_eq!(outcome.run.counters.files_copied, 0);
                    assert_eq!(outcome.run.counters.files_deleted, 0);
                }
                I5CleanRenameKind::SingleFileCrossDir => {
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move { side, from, to, kind: EntryKind::File, .. }
                                if *side == target_side && *from == rp("src/orig.bin") && *to == rp("dst/moved.bin")
                        )),
                        "I5 violated: expected cross-dir File Move, got {:?}",
                        outcome.plan.actions
                    );
                    assert_eq!(src_wrap.read_calls(), 0);
                    assert_eq!(dst_wrap.write_calls(), 0);
                    assert_eq!(dst_wrap.bytes_written(), 0);
                    assert_eq!(outcome.run.counters.files_copied, 0);
                    assert_eq!(outcome.run.counters.files_deleted, 0);
                }
                I5CleanRenameKind::CleanFolder { .. } => {
                    // Single atomic directory Move, zero byte transfers, zero file copies/deletes!
                    let dir_moves: Vec<&Action> = outcome
                        .plan
                        .actions
                        .iter()
                        .filter(|a| {
                            matches!(
                                a,
                                Action::Move { side, from, to, kind: EntryKind::Directory, .. }
                                    if *side == target_side && *from == rp("folder_old") && *to == rp("folder_new")
                            )
                        })
                        .collect();
                    assert_eq!(
                        dir_moves.len(),
                        1,
                        "I5 violated: expected 1 clean Directory Move, got actions {:?}",
                        outcome.plan.actions
                    );
                    assert!(
                        !outcome
                            .plan
                            .actions
                            .iter()
                            .any(|a| matches!(a, Action::Copy { .. } | Action::Delete { .. })),
                        "I5 violated: clean folder rename must not emit Copy or Delete ops: {:?}",
                        outcome.plan.actions
                    );
                    assert_eq!(src_wrap.read_calls(), 0, "I5 violated: clean folder rename read bytes");
                    assert_eq!(dst_wrap.write_calls(), 0, "I5 violated: clean folder rename wrote bytes");
                    assert_eq!(dst_wrap.bytes_written(), 0);
                    assert_eq!(dst_wrap.move_calls(), 1);
                    assert_eq!(outcome.run.counters.files_copied, 0);
                    assert_eq!(outcome.run.counters.files_deleted, 0);
                }
                I5CleanRenameKind::FileRenamePlusEdit { .. } => {
                    // Must NOT promote to a standalone Move (without Copy) that loses edits.
                    let standalone_move = outcome.plan.actions.iter().any(|a| {
                        matches!(
                            a,
                            Action::Move { from, to, action_group_id: None, .. }
                                if *from == rp("src/orig.bin") && *to == rp("src/edited.bin")
                        )
                    });
                    assert!(
                        !standalone_move,
                        "I5 violated: renamed+edited file promoted to standalone Move: {:?}",
                        outcome.plan.actions
                    );
                }
            }

            // Parity, baseline integrity, zero temp remnants, and I1 idempotency.
            assert_eq!(harness.left_visible().await, harness.right_visible().await);
            harness.assert_no_temp_remnants();
            harness.assert_baseline_matches_live_hashes().await;
            let t4 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t4).await;
        });
    }

    /// **Invariant I5(b):** Ambiguous identical duplicates without `file_id` (and 0-byte empty
    /// files without `file_id`) MUST NEVER trigger unsafe `Action::Move` ops, while a strictly
    /// 1-to-1 unique non-empty hash match without `file_id` may safely promote to a zero-byte Move.
    #[test]
    fn proptest_i5b_ambiguous_duplicates_and_empty_files_without_file_id_never_unsafe_rename(
        dup_payload in non_empty_payload(),
        unique_seed in non_empty_payload(),
        dup_count in 2usize..=4usize,
        delete_count in 1usize..=3usize,
        create_count in 1usize..=3usize,
        include_unique_file in any::<bool>(),
        include_empty_file in any::<bool>(),
        pre_populate_scan_hashes in any::<bool>(),
        use_fat32 in any::<bool>(),
        compare in prop_oneof![
            Just(CompareMethod::HashIfAvailable),
            Just(CompareMethod::ContentHashAlways),
        ],
    ) {
        run_async(async move {
            // Ensure ambiguity on the duplicate group: either >= 2 deletes or >= 2 creates.
            let del_n = delete_count.min(dup_count);
            let cre_n = if del_n == 1 { create_count.max(2) } else { create_count };

            // Ensure `unique_payload` is strictly distinct from `dup_payload` and non-empty.
            let mut unique_payload = unique_seed;
            if unique_payload == dup_payload {
                unique_payload.push(0x5A);
            }

            let config = JobConfig {
                mode: SyncMode::TwoWay,
                compare_method: compare,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let (left_caps, right_caps) = if use_fat32 {
                (
                    EndpointCapabilities::fat32_usb(),
                    EndpointCapabilities::linux_ext4(),
                )
            } else {
                (
                    EndpointCapabilities::linux_ext4(),
                    EndpointCapabilities::linux_ext4(),
                )
            };

            let mut harness = ChaosHarness::new("i5b-ambiguous-dups", config, left_caps, right_caps);
            // Force volatile file_ids (`file_id: None`) on Left so primary file_id matching is
            // unavailable and secondary strict hash-only fallback (Pass 3.2C) is exercised.
            let left_volatile = Arc::new(
                MemoryEndpoint::new("left", harness.left.capabilities())
                    .with_job_id(&harness.job.job_id)
                    .with_volatile_file_ids(true),
            );
            harness.left = left_volatile;

            let t0 = harness.clock.now();
            for i in 0..dup_count {
                harness
                    .left
                    .seed_file(&rp(&format!("dup_old_{i}.bin")), dup_payload.clone(), t0)
                    .expect("seed dup");
            }
            if include_unique_file {
                harness
                    .left
                    .seed_file(&rp("uniq_old.bin"), unique_payload.clone(), t0)
                    .expect("seed unique");
            }
            if include_empty_file {
                harness
                    .left
                    .seed_file(&rp("empty_old.txt"), Vec::new(), t0)
                    .expect("seed empty");
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            // Mutate Left: delete `del_n` duplicates and create `cre_n` identical duplicates.
            let t2 = harness.clock.tick(6_000);
            for i in 0..del_n {
                delete_subtree_on(&harness.left, &rp(&format!("dup_old_{i}.bin"))).await;
            }
            for j in 0..cre_n {
                harness
                    .left
                    .seed_file(&rp(&format!("dup_new_{j}.bin")), dup_payload.clone(), t2)
                    .expect("create dup");
            }
            if include_unique_file {
                delete_subtree_on(&harness.left, &rp("uniq_old.bin")).await;
                harness
                    .left
                    .seed_file(&rp("uniq_new.bin"), unique_payload.clone(), t2)
                    .expect("recreate unique");
            }
            if include_empty_file {
                delete_subtree_on(&harness.left, &rp("empty_old.txt")).await;
                harness
                    .left
                    .seed_file(&rp("empty_new.txt"), Vec::new(), t2)
                    .expect("recreate empty");
            }

            // When `pre_populate_scan_hashes` is true, newly created files on Left carry their
            // Blake3 hashes from scan(), genuinely activating Pass 3.2C secondary hash fallback.
            let t3 = harness.clock.tick(6_000);
            let outcome = if pre_populate_scan_hashes {
                let left_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&harness.left),
                    HashAlgorithm::Blake3,
                ));
                harness
                    .sync_with_endpoints(
                        left_pre as Arc<dyn StorageEndpoint>,
                        Arc::clone(&harness.right) as Arc<dyn StorageEndpoint>,
                        harness.options_at(t3),
                    )
                    .await
                    .expect("I5b pre-hashed sync failed")
            } else {
                harness.sync_at(t3).await.expect("I5b sync failed")
            };
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            // Assert NO ambiguous duplicate path and NO 0-byte empty file ever triggered Action::Move.
            for action in &outcome.plan.actions {
                if let Action::Move { from, to, .. } = action {
                    assert!(
                        !from.as_str().starts_with("dup_old_")
                            && !to.as_str().starts_with("dup_new_"),
                        "I5 violated: ambiguous duplicate without file_id triggered unsafe Move {from} -> {to}"
                    );
                    assert!(
                        *from != rp("empty_old.txt") && *to != rp("empty_new.txt"),
                        "I5 violated: 0-byte empty file without file_id triggered unsafe Move {from} -> {to}"
                    );
                }
            }

            // Contrast: when scan hashes are present (Pass 3.2C active), the strictly 1-to-1
            // unique non-empty file MUST promote to a zero-byte Move!
            if include_unique_file && pre_populate_scan_hashes {
                assert!(
                    outcome.plan.actions.iter().any(|a| matches!(
                        a,
                        Action::Move { side: Side::Right, from, to, kind: EntryKind::File, .. }
                            if *from == rp("uniq_old.bin") && *to == rp("uniq_new.bin")
                    )),
                    "I5: expected unique non-empty fallback Move for uniq_old.bin -> uniq_new.bin, got {:?}",
                    outcome.plan.actions
                );
            }

            assert_eq!(harness.left_visible().await, harness.right_visible().await);
            harness.assert_no_temp_remnants();
            harness.assert_baseline_matches_live_hashes().await;
            let t4 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t4).await;
        });
    }
}

#[derive(Debug, Clone)]
enum TargetFolderPerturbation {
    ModifyExistingFile { idx: usize, payload: Vec<u8> },
    CreateNewFile { payload: Vec<u8> },
    DeleteExistingFile { idx: usize },
    TypeChangeFileToDir { idx: usize, child_payload: Vec<u8> },
    ExcludedSiblingOnTarget { payload: Vec<u8> },
    UnreadableSubdirOnTarget,
}

fn arb_target_folder_perturbation() -> impl Strategy<Value = TargetFolderPerturbation> {
    prop_oneof![
        3 => (0usize..3, non_empty_payload()).prop_map(|(idx, payload)| TargetFolderPerturbation::ModifyExistingFile { idx, payload }),
        3 => non_empty_payload().prop_map(|payload| TargetFolderPerturbation::CreateNewFile { payload }),
        2 => (0usize..3).prop_map(|idx| TargetFolderPerturbation::DeleteExistingFile { idx }),
        2 => (0usize..3, non_empty_payload()).prop_map(|(idx, child_payload)| TargetFolderPerturbation::TypeChangeFileToDir { idx, child_payload }),
        2 => non_empty_payload().prop_map(|payload| TargetFolderPerturbation::ExcludedSiblingOnTarget { payload }),
        2 => Just(TargetFolderPerturbation::UnreadableSubdirOnTarget),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(40))]

    /// **Invariant I5(c):** Folders with independently modified, created, deleted, type-changed,
    /// excluded, or unreadable descendants on target MUST veto atomic directory `Move` and NEVER
    /// lose target's independent data.
    #[test]
    fn proptest_i5c_folder_with_target_perturbations_vetoes_atomic_dir_move(
        file_payloads in prop::collection::vec(non_empty_payload(), 2..=4),
        secret_payload in non_empty_payload(),
        perturbation in arb_target_folder_perturbation(),
        conflict_policy in prop_oneof![
            Just(ConflictPolicy::MarkForReview),
            Just(ConflictPolicy::KeepBothRename),
        ],
        use_mirror in any::<bool>(),
    ) {
        run_async(async move {
            let mode = match &perturbation {
                TargetFolderPerturbation::ExcludedSiblingOnTarget { .. }
                | TargetFolderPerturbation::UnreadableSubdirOnTarget
                    if use_mirror =>
                {
                    SyncMode::Mirror
                }
                _ => SyncMode::TwoWay,
            };

            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy,
                versioning: VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                },
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                filters: FilterRules {
                    exclude_globs: vec!["*.ignored".to_owned()],
                    ..FilterRules::default()
                },
                safety: permissive_safety(),
            };

            let mut harness = ChaosHarness::new(
                "i5c-dir-move-veto",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            );

            let t0 = harness.clock.now();
            for (i, payload) in file_payloads.iter().enumerate() {
                harness
                    .left
                    .seed_file(&rp(&format!("dir_old/f{i}.bin")), payload.clone(), t0)
                    .expect("seed file");
            }
            if matches!(perturbation, TargetFolderPerturbation::UnreadableSubdirOnTarget) {
                harness
                    .left
                    .seed_file(&rp("dir_old/secret/private.txt"), secret_payload.clone(), t0)
                    .expect("seed secret file");
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("baseline sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            // Source (Left) cleanly renames `dir_old -> dir_new` preserving file_id.
            let old_dir_entry = harness
                .left
                .stat(&rp("dir_old"))
                .await
                .expect("stat dir_old")
                .expect("dir_old exists");
            harness
                .left
                .move_entry_if_unchanged(
                    &rp("dir_old"),
                    &rp("dir_new"),
                    &ExpectedEntryState::from_entry(&old_dir_entry),
                    &ExpectedEntryState::absent(),
                )
                .await
                .expect("rename dir_old -> dir_new on Left");

            // Target (Right) applies an independent perturbation inside `dir_old`.
            let t2 = harness.clock.tick(6_000);
            let mut expected_preserved_bytes: Vec<Vec<u8>> = Vec::new();
            match &perturbation {
                TargetFolderPerturbation::ModifyExistingFile { idx, payload } => {
                    let target_idx = idx % file_payloads.len();
                    let mut edited = payload.clone();
                    if edited == file_payloads[target_idx] {
                        edited.push(0xFE);
                    }
                    harness
                        .right
                        .seed_file(&rp(&format!("dir_old/f{target_idx}.bin")), edited.clone(), t2)
                        .expect("modify target file");
                    expected_preserved_bytes.push(edited);
                }
                TargetFolderPerturbation::CreateNewFile { payload } => {
                    harness
                        .right
                        .seed_file(&rp("dir_old/extra_target.bin"), payload.clone(), t2)
                        .expect("create extra file on target");
                    expected_preserved_bytes.push(payload.clone());
                }
                TargetFolderPerturbation::DeleteExistingFile { idx } => {
                    let target_idx = idx % file_payloads.len();
                    delete_subtree_on(&harness.right, &rp(&format!("dir_old/f{target_idx}.bin")))
                        .await;
                }
                TargetFolderPerturbation::TypeChangeFileToDir { idx, child_payload } => {
                    let target_idx = idx % file_payloads.len();
                    let p = rp(&format!("dir_old/f{target_idx}.bin"));
                    delete_subtree_on(&harness.right, &p).await;
                    harness.right.create_dir_all(&p).await.expect("mkdir");
                    harness
                        .right
                        .seed_file(&p.join("inside.txt").expect("join"), child_payload.clone(), t2)
                        .expect("seed child");
                    expected_preserved_bytes.push(child_payload.clone());
                }
                TargetFolderPerturbation::ExcludedSiblingOnTarget { payload } => {
                    harness
                        .right
                        .seed_file(&rp("dir_old/keep.ignored"), payload.clone(), t2)
                        .expect("seed excluded file");
                }
                TargetFolderPerturbation::UnreadableSubdirOnTarget => {
                    harness
                        .right
                        .simulate_permission_denied_dir(rp("dir_old/secret"));
                }
            }

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I5c sync failed");
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            // CRITICAL I5 ASSERTION: Atomic directory Move of `dir_old -> dir_new` MUST BE VETOED!
            let unsafe_dir_move = outcome.plan.actions.iter().any(|a| {
                matches!(
                    a,
                    Action::Move {
                        side: Side::Right,
                        from,
                        to,
                        kind: EntryKind::Directory,
                        ..
                    } if *from == rp("dir_old") && *to == rp("dir_new")
                )
            });
            assert!(
                !unsafe_dir_move,
                "I5 violated: atomic directory Move was NOT vetoed under {perturbation:?}; actions={:?}",
                outcome.plan.actions
            );

            // Verify zero data loss for all target-side independent payloads.
            let preserved = harness.all_preserved_file_bytes().await;
            for bytes in &expected_preserved_bytes {
                assert!(
                    preserved.contains(bytes),
                    "I5 violated: target perturbation bytes lost under {perturbation:?}"
                );
            }

            match &perturbation {
                TargetFolderPerturbation::CreateNewFile { payload } => {
                    // `dir_old/extra_target.bin` MUST NOT have been silently relocated into `dir_new/`.
                    let r_vis = harness.right_visible().await;
                    assert_eq!(
                        r_vis.get(&rp("dir_old/extra_target.bin")),
                        Some(&VisibleEntry::File(payload.clone())),
                        "I5 violated: target-created file moved or lost from dir_old"
                    );
                    assert!(
                        !r_vis.contains_key(&rp("dir_new/extra_target.bin")),
                        "I5 violated: target-created file leaked into dir_new"
                    );
                }
                TargetFolderPerturbation::ExcludedSiblingOnTarget { payload } => {
                    let r_vis = harness.right_visible().await;
                    assert_eq!(
                        r_vis.get(&rp("dir_old/keep.ignored")),
                        Some(&VisibleEntry::File(payload.clone())),
                        "I5 violated: excluded sibling inside dir_old was moved or deleted"
                    );
                    assert!(
                        r_vis.contains_key(&rp("dir_old")),
                        "I5 violated: dir_old deleted despite excluded sibling"
                    );
                }
                TargetFolderPerturbation::UnreadableSubdirOnTarget => {
                    harness
                        .right
                        .clear_permission_denied_dir(&rp("dir_old/secret"));
                    let r_vis = harness.right_visible().await;
                    assert_eq!(
                        r_vis.get(&rp("dir_old/secret/private.txt")),
                        Some(&VisibleEntry::File(secret_payload)),
                        "I5/I10 violated: unreadable subdir child was moved or deleted"
                    );
                }
                _ => {}
            }

            harness.assert_no_temp_remnants();
        });
    }
}

// =============================================================================
// Invariant I6 — Cross-OS Case Safety (Runner E2E Matrix)
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum I6TargetPreset {
    WindowsNtfs,
    OneDriveBusiness,
    Fat32Usb,
    MacosApfs,
    SmbNas,
}

impl I6TargetPreset {
    fn build(self) -> EndpointCapabilities {
        match self {
            Self::WindowsNtfs => EndpointCapabilities::windows_ntfs(),
            Self::OneDriveBusiness => EndpointCapabilities::onedrive_business(),
            Self::Fat32Usb => EndpointCapabilities::fat32_usb(),
            Self::MacosApfs => EndpointCapabilities::macos_apfs(),
            Self::SmbNas => EndpointCapabilities::smb_nas(),
        }
    }

    const fn is_unicode_full(self) -> bool {
        matches!(self, Self::MacosApfs | Self::SmbNas)
    }
}

fn arb_i6_target_preset() -> impl Strategy<Value = I6TargetPreset> {
    prop_oneof![
        Just(I6TargetPreset::WindowsNtfs),
        Just(I6TargetPreset::OneDriveBusiness),
        Just(I6TargetPreset::Fat32Usb),
        Just(I6TargetPreset::MacosApfs),
        Just(I6TargetPreset::SmbNas),
    ]
}

const UNIVERSAL_COLLISION_PAIRS: &[(&str, &str)] = &[
    ("Readme.md", "readme.md"),
    ("Café.txt", "CAFÉ.txt"),
    ("Report.PDF", "report.pdf"),
    ("Übung.txt", "übung.txt"),
    ("Docs/alpha.txt", "docs/beta.txt"),
];

const SIMPLE_DISTINCT_FULL_COLLIDING_PAIRS: &[(&str, &str)] = &[
    ("Straße.txt", "STRASSE.txt"),
    ("Maße.txt", "Masse.txt"),
    ("groß.dat", "GROSS.dat"),
    ("ﬁle.txt", "file.txt"),
];

fn prefix_path(prefix: &str, name: &str) -> RelPath {
    if prefix.is_empty() {
        rp(name)
    } else {
        rp(&format!("{prefix}/{name}"))
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I6:** Full Runner E2E matrix (`linux_ext4` -> `windows_ntfs` /
    /// `onedrive_business` / `fat32_usb` (`UnicodeSimple`) and `macos_apfs` / `smb_nas`
    /// (`UnicodeFull`)). Verifies:
    /// 1. Colliding pairs (`Readme.md`+`readme.md`, `Café.txt`+`CAFÉ.txt`, etc.) emit
    ///    `PlanIssueKind::CaseCollision` and NEVER overwrite existing target files or write
    ///    colliding siblings, while non-colliding siblings still sync cleanly.
    /// 2. Distinct 1-to-1 names (`Straße.txt`+`STRASSE.txt`, `Maße.txt`+`Masse.txt`, etc.)
    ///    do NOT emit false `CaseCollision` under `UnicodeSimple` (both sync + satisfy I1),
    ///    while properly emitting `CaseCollision` under `UnicodeFull`.
    #[test]
    fn proptest_i6_cross_os_case_safety_runner_e2e_matrix(
        preset in arb_i6_target_preset(),
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        prefix_idx in 0usize..3,
        univ_pair_idx in 0..UNIVERSAL_COLLISION_PAIRS.len(),
        simple_pair_idx in 0..SIMPLE_DISTINCT_FULL_COLLIDING_PAIRS.len(),
        pre_seed_first_to_baseline in any::<bool>(),
        p_a in non_empty_payload(),
        p_b_seed in non_empty_payload(),
        p_s1 in non_empty_payload(),
        p_s2_seed in non_empty_payload(),
        p_sibling in non_empty_payload(),
    ) {
        run_async(async move {
            let prefix = ["", "proj", "deep/sub"][prefix_idx];
            let mut p_b = p_b_seed;
            if p_b == p_a {
                p_b.push(0x11);
            }
            let mut p_s2 = p_s2_seed;
            if p_s2 == p_s1 {
                p_s2.push(0x22);
            }

            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                },
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            // -----------------------------------------------------------------
            // Sub-case A: Universal case collisions (`Readme.md` + `readme.md`, `Café.txt` + `CAFÉ.txt`, ...)
            // -----------------------------------------------------------------
            {
                let (name_a, name_b) = UNIVERSAL_COLLISION_PAIRS[univ_pair_idx];
                let path_a = prefix_path(prefix, name_a);
                let path_b = prefix_path(prefix, name_b);
                let safe_sibling = prefix_path(prefix, "safe_sibling.txt");

                let mut h = ChaosHarness::new(
                    "i6-universal-collision",
                    config.clone(),
                    EndpointCapabilities::linux_ext4(),
                    preset.build(),
                );
                let t0 = h.clock.now();
                h.left.seed_file(&path_a, p_a.clone(), t0).expect("seed path_a");
                h.left
                    .seed_file(&safe_sibling, p_sibling.clone(), t0)
                    .expect("seed safe_sibling");

                if pre_seed_first_to_baseline {
                    // Sync `path_a` cleanly first, THEN add colliding sibling `path_b` on Linux.
                    let t1 = h.clock.tick(4_000);
                    let r1 = h.sync_at(t1).await.expect("pre-seed sync");
                    assert_eq!(r1.run.status, RunStatus::Completed);
                    assert_eq!(
                        h.right_visible().await.get(&path_a),
                        Some(&VisibleEntry::File(p_a.clone()))
                    );
                }

                let t2 = h.clock.tick(4_000);
                h.left.seed_file(&path_b, p_b.clone(), t2).expect("seed colliding path_b");

                let t3 = h.clock.tick(4_000);
                let out = h.sync_at(t3).await.expect("I6 universal collision sync");
                assert_eq!(out.run.status, RunStatus::Completed);

                let has_case_collision = out.plan.issues.iter().any(|iss| {
                    matches!(
                        &iss.kind,
                        PlanIssueKind::CaseCollision {
                            target_side: Side::Right,
                            ..
                        }
                    )
                });
                assert!(
                    has_case_collision,
                    "I6 violated on {preset:?}: expected CaseCollision for ({path_a}, {path_b}), got issues {:?}",
                    out.plan.issues
                );

                let r_vis = h.right_visible().await;
                if pre_seed_first_to_baseline {
                    // Existing `path_a` on target MUST retain exact original bytes `p_a`, and `path_b` must NOT exist.
                    assert_eq!(
                        r_vis.get(&path_a),
                        Some(&VisibleEntry::File(p_a.clone())),
                        "I6 violated on {preset:?}: existing {path_a} was overwritten or removed by colliding {path_b}"
                    );
                    assert!(
                        !r_vis.contains_key(&path_b),
                        "I6 violated on {preset:?}: colliding {path_b} written alongside {path_a}"
                    );
                } else {
                    // Neither colliding file may be written on target.
                    assert!(
                        !r_vis.contains_key(&path_a) && !r_vis.contains_key(&path_b),
                        "I6 violated on {preset:?}: colliding files ({path_a}, {path_b}) leaked to target: {r_vis:?}"
                    );
                }

                // Non-colliding sibling MUST still sync cleanly!
                assert_eq!(
                    r_vis.get(&safe_sibling),
                    Some(&VisibleEntry::File(p_sibling.clone())),
                    "I6: non-colliding sibling failed to sync on {preset:?}"
                );
                h.assert_no_temp_remnants();
            }

            // -----------------------------------------------------------------
            // Sub-case B: 1-to-1 Simple vs. Full Unicode (`Straße.txt` + `STRASSE.txt`, `Maße.txt` + `Masse.txt`, ...)
            // -----------------------------------------------------------------
            {
                let (name_1, name_2) = SIMPLE_DISTINCT_FULL_COLLIDING_PAIRS[simple_pair_idx];
                let path_1 = prefix_path(prefix, name_1);
                let path_2 = prefix_path(prefix, name_2);
                let safe_sibling = prefix_path(prefix, "other_ok.txt");

                let mut h = ChaosHarness::new(
                    "i6-simple-vs-full",
                    config,
                    EndpointCapabilities::linux_ext4(),
                    preset.build(),
                );
                let t0 = h.clock.now();
                h.left.seed_file(&path_1, p_s1.clone(), t0).expect("seed path_1");
                h.left.seed_file(&path_2, p_s2.clone(), t0).expect("seed path_2");
                h.left
                    .seed_file(&safe_sibling, p_sibling.clone(), t0)
                    .expect("seed safe_sibling");

                let t1 = h.clock.tick(4_000);
                let out = h.sync_at(t1).await.expect("I6 simple-vs-full sync");
                assert_eq!(out.run.status, RunStatus::Completed);

                let case_collisions: Vec<_> = out
                    .plan
                    .issues
                    .iter()
                    .filter(|iss| matches!(iss.kind, PlanIssueKind::CaseCollision { .. }))
                    .collect();

                let r_vis = h.right_visible().await;
                if preset.is_unicode_full() {
                    // `macos_apfs` / `smb_nas` (`UnicodeFull`) MUST detect collision and refuse overwrite.
                    assert!(
                        !case_collisions.is_empty(),
                        "I6 violated on {preset:?} (UnicodeFull): expected CaseCollision for ({path_1}, {path_2}), got {:?}",
                        out.plan.issues
                    );
                    assert!(
                        !r_vis.contains_key(&path_1) && !r_vis.contains_key(&path_2),
                        "I6 violated on {preset:?} (UnicodeFull): colliding pair leaked to target"
                    );
                    assert_eq!(
                        r_vis.get(&safe_sibling),
                        Some(&VisibleEntry::File(p_sibling))
                    );
                } else {
                    // `windows_ntfs` / `onedrive_business` / `fat32_usb` (`UnicodeSimple`):
                    // MUST NOT emit false CaseCollision; both distinct files sync cleanly + I1 holds!
                    assert!(
                        case_collisions.is_empty(),
                        "I6 violated on {preset:?} (UnicodeSimple): false CaseCollision for ({path_1}, {path_2}): {case_collisions:?}"
                    );
                    assert_eq!(
                        r_vis.get(&path_1),
                        Some(&VisibleEntry::File(p_s1.clone())),
                        "I6 violated on {preset:?}: missing {path_1}"
                    );
                    assert_eq!(
                        r_vis.get(&path_2),
                        Some(&VisibleEntry::File(p_s2.clone())),
                        "I6 violated on {preset:?}: missing {path_2}"
                    );
                    assert_eq!(
                        r_vis.get(&safe_sibling),
                        Some(&VisibleEntry::File(p_sibling.clone()))
                    );
                    h.assert_baseline_matches_live_hashes().await;
                    let t2 = h.clock.tick(4_000);
                    h.assert_idempotent_i1(t2).await;
                }
                h.assert_no_temp_remnants();
            }

            // -----------------------------------------------------------------
            // Sub-case C: Cross-side concurrent creation in TwoWay (`Left` creates name_1,
            // `Right` creates name_2) — ensures `UnicodeSimple` allows ß/SS cross-side sync
            // while both modes block true cross-side case collisions without overwriting Right!
            // -----------------------------------------------------------------
            if mode == SyncMode::TwoWay {
                let (name_1, name_2) = SIMPLE_DISTINCT_FULL_COLLIDING_PAIRS[simple_pair_idx];
                let path_1 = prefix_path(prefix, name_1);
                let path_2 = prefix_path(prefix, name_2);

                let mut h = ChaosHarness::new(
                    "i6-cross-side-simple-vs-full",
                    JobConfig {
                        mode: SyncMode::TwoWay,
                        compare_method: CompareMethod::HashIfAvailable,
                        conflict_policy: ConflictPolicy::MarkForReview,
                        versioning: VersioningPolicy::PermanentDelete,
                        symlink_policy: SymlinkPolicy::Skip,
                        verify_policy: VerifyPolicy::StreamHash,
                        safety: permissive_safety(),
                        ..JobConfig::default()
                    },
                    EndpointCapabilities::linux_ext4(),
                    preset.build(),
                );
                let t0 = h.clock.now();
                h.left.seed_file(&path_1, p_s1.clone(), t0).expect("seed left");
                h.right.seed_file(&path_2, p_s2.clone(), t0).expect("seed right");

                let t1 = h.clock.tick(4_000);
                let out = h.sync_at(t1).await.expect("I6 cross-side sync");
                assert_eq!(out.run.status, RunStatus::Completed);

                let case_collisions: Vec<_> = out
                    .plan
                    .issues
                    .iter()
                    .filter(|iss| matches!(iss.kind, PlanIssueKind::CaseCollision { .. }))
                    .collect();
                let r_vis = h.right_visible().await;

                if preset.is_unicode_full() {
                    assert!(
                        !case_collisions.is_empty(),
                        "I6 violated on {preset:?} (UnicodeFull): cross-side ({path_1}, {path_2}) missed CaseCollision"
                    );
                    // Right's original file MUST remain intact and un-overwritten!
                    assert_eq!(
                        r_vis.get(&path_2),
                        Some(&VisibleEntry::File(p_s2)),
                        "I6 violated on {preset:?}: cross-side collision overwrote Right's {path_2}"
                    );
                    assert!(!r_vis.contains_key(&path_1));
                } else {
                    assert!(
                        case_collisions.is_empty(),
                        "I6 violated on {preset:?} (UnicodeSimple): false cross-side CaseCollision for ({path_1}, {path_2})"
                    );
                    assert_eq!(h.left_visible().await, r_vis);
                    assert_eq!(r_vis.get(&path_1), Some(&VisibleEntry::File(p_s1)));
                    assert_eq!(r_vis.get(&path_2), Some(&VisibleEntry::File(p_s2)));
                    let t2 = h.clock.tick(4_000);
                    h.assert_idempotent_i1(t2).await;
                }
                h.assert_no_temp_remnants();
            }
        });
    }
}

// =============================================================================
// Invariant I7 — FAT32 Granularity & Hash Strictness
// =============================================================================

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I7(a):** Randomized unaligned millisecond mtimes (rounded to 2000ms on
    /// `fat32_usb`) plus clock skew produce ZERO spurious re-sync loops across `TwoWay`, `Mirror`,
    /// and `Update` and all `CompareMethod`s, while same-size content edits within the 2000ms
    /// window are still accurately detected under `HashIfAvailable`/`ContentHashAlways`.
    #[test]
    fn proptest_i7a_fat32_2000ms_mtime_rounding_zero_spurious_resync_loops(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        compare in prop_oneof![
            Just(CompareMethod::HashIfAvailable),
            Just(CompareMethod::TimeAndSize),
            Just(CompareMethod::ContentHashAlways),
        ],
        files in prop::collection::vec((non_empty_payload(), 0i64..2_000i64), 1..=6),
        clock_skew_ms in -1_500i64..=1_500i64,
        edit_jitter_ms in 1i64..1_999i64,
    ) {
        run_async(async move {
            let config = JobConfig {
                mode,
                compare_method: compare,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i7a-fat32-granularity",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::fat32_usb(),
            );
            harness.right.inject_clock_skew_ms(clock_skew_ms);

            // Seed files on Linux with arbitrary unaligned millisecond timestamps (+0..1999 ms).
            let t0 = harness.clock.now();
            for (idx, (payload, jitter_ms)) in files.iter().enumerate() {
                let ts = t0 + i64::try_from(idx).unwrap_or(0) * 4_000 + *jitter_ms;
                harness
                    .left
                    .seed_file(&rp(&format!("usb/f{idx}.bin")), payload.clone(), ts)
                    .expect("seed unaligned mtime file");
            }

            // Sync #1: copies all files to FAT32 (which quantizes stored mtimes to 2000ms multiples).
            let t1 = harness.clock.tick(30_000);
            let run1 = harness.sync_at(t1).await.expect("FAT32 sync #1");
            assert_eq!(run1.run.status, RunStatus::Completed);
            assert_eq!(harness.left_visible().await, harness.right_visible().await);

            // Verify FAT32 actually quantized mtimes to 2000ms boundaries.
            let right_snap = harness.right.snapshot().expect("right snapshot");
            for (path, entry) in &right_snap.entries {
                if entry.kind == EntryKind::File {
                    assert_eq!(
                        entry.mtime_ms.rem_euclid(2_000),
                        0,
                        "expected FAT32 quantized 2000ms mtime at {path}, got {}",
                        entry.mtime_ms
                    );
                }
            }

            // Immediately plan & execute Sync #2: MUST produce 0 actions and 0 copies/moves/deletes!
            let t2 = harness.clock.tick(2_000);
            harness.assert_idempotent_i1(t2).await;
            let run2 = harness.sync_at(t2).await.expect("FAT32 sync #2");
            assert_eq!(run2.run.status, RunStatus::Completed);
            assert_eq!(run2.actions_executed, 0, "I7 violated: spurious re-sync loop on FAT32");
            assert_eq!(run2.run.counters.files_copied, 0);
            assert_eq!(run2.run.counters.files_moved, 0);
            assert_eq!(run2.run.counters.files_deleted, 0);

            // Also verify a same-size content edit on Left within <2000ms mtime delta is NOT
            // masked by FAT32 mtime tolerance under ContentHashAlways / HashIfAvailable.
            if matches!(compare, CompareMethod::ContentHashAlways | CompareMethod::HashIfAvailable)
                && mode != SyncMode::Update
            {
                let p0 = rp("usb/f0.bin");
                let mut mutated = files[0].0.clone();
                mutated[0] ^= 0xFF;
                let prev_left_mtime = harness
                    .left
                    .stat(&p0)
                    .await
                    .expect("stat")
                    .expect("f0 exists")
                    .mtime_ms;
                // Only +edit_jitter_ms (< 2000ms) newer, SAME size, DIFFERENT bytes!
                harness
                    .left
                    .seed_file(&p0, mutated.clone(), prev_left_mtime + edit_jitter_ms)
                    .expect("seed same-size sub-2s edit");

                let t3 = harness.clock.tick(6_000);
                let run3 = harness.sync_at(t3).await.expect("FAT32 sync #3 after edit");
                assert_eq!(run3.run.status, RunStatus::Completed);
                assert_eq!(
                    harness.right_visible().await.get(&p0),
                    Some(&VisibleEntry::File(mutated)),
                    "I7 violated: same-size content change within 2000ms window was missed under {compare:?}"
                );

                // And immediately after propagating that edit, still zero spurious loops!
                let t4 = harness.clock.tick(2_000);
                harness.assert_idempotent_i1(t4).await;
            }

            // In TwoWay mode, also test FAT32-originated edit syncing back to Linux ext4 -> 0 loops!
            if mode == SyncMode::TwoWay {
                let p_fat = rp("usb/from_fat32.bin");
                let fat_ts = harness.clock.tick(6_000) + edit_jitter_ms;
                harness
                    .right
                    .seed_file(&p_fat, files[0].0.clone(), fat_ts)
                    .expect("seed on fat32");
                let t5 = harness.clock.tick(4_000);
                let run_back = harness.sync_at(t5).await.expect("FAT32 -> ext4 sync");
                assert_eq!(run_back.run.status, RunStatus::Completed);
                assert_eq!(
                    harness.left_visible().await.get(&p_fat),
                    Some(&VisibleEntry::File(files[0].0.clone()))
                );
                let t6 = harness.clock.tick(2_000);
                harness.assert_idempotent_i1(t6).await;
            }
        });
    }

    /// **Invariant I7(b):** Mismatched hash algorithms (`Blake3` vs `QuickXor`) with equal size
    /// and equal `mtime_ms` NEVER silently report `Equal`:
    /// 1. When NO common hash exists (`[Blake3]` vs `[QuickXor]`), emits `PlanIssueKind::HashUnavailable`
    ///    and never marks entries equal or updates baseline.
    /// 2. When a common hash exists (`linux_ext4` pre-hashed `Blake3` vs `onedrive_business`
    ///    pre-hashed `QuickXor`), the runner two-pass loop computes `QuickXor` on Left and detects
    ///    true differences vs true equality without ever falling back to size+mtime.
    /// 3. When persisted baseline holds a `Blake3` hash and a live side provides a `QuickXor` hash
    ///    (with equal size+mtime and changed `etag`), the engine NEVER silently reports `Equal`.
    #[test]
    fn proptest_i7b_mismatched_hash_algorithms_with_equal_size_and_mtime_never_report_equal(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        compare in prop_oneof![
            Just(CompareMethod::HashIfAvailable),
            Just(CompareMethod::ContentHashAlways),
        ],
        bytes_left in non_empty_payload(),
        same_content in any::<bool>(),
        flip_pos in 0usize..96usize,
    ) {
        run_async(async move {
            let mut bytes_right = bytes_left.clone();
            if !same_content {
                let idx = flip_pos % bytes_right.len();
                bytes_right[idx] ^= 0x55;
            }
            assert_eq!(bytes_left.len(), bytes_right.len());

            let config = JobConfig {
                mode,
                compare_method: compare,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let shared_mtime = DEFAULT_BASE_NOW_MS;
            let p = rp("equal_meta.bin");

            // -----------------------------------------------------------------
            // Regime 1: Disjoint hash capabilities (`[Blake3]` vs `[QuickXor]`, NO common hash)
            // -----------------------------------------------------------------
            {
                let mut left_caps = EndpointCapabilities::linux_ext4();
                left_caps.preferred_hash = Some(HashAlgorithm::Blake3);
                left_caps.supported_hashes = vec![HashAlgorithm::Blake3];

                let mut right_caps = EndpointCapabilities::linux_ext4();
                right_caps.preferred_hash = Some(HashAlgorithm::QuickXor);
                right_caps.supported_hashes = vec![HashAlgorithm::QuickXor];

                let h = ChaosHarness::new("i7b-disjoint-hashes", config.clone(), left_caps, right_caps);
                h.left
                    .seed_file(&p, bytes_left.clone(), shared_mtime)
                    .expect("seed left");
                h.right
                    .seed_file(&p, bytes_right.clone(), shared_mtime)
                    .expect("seed right");

                let left_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.left),
                    HashAlgorithm::Blake3,
                ));
                let right_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.right),
                    HashAlgorithm::QuickXor,
                ));

                let out = h
                    .sync_with_endpoints(
                        Arc::clone(&left_pre) as Arc<dyn StorageEndpoint>,
                        Arc::clone(&right_pre) as Arc<dyn StorageEndpoint>,
                        h.options_at(shared_mtime + 2_000),
                    )
                    .await
                    .expect("I7b regime 1 sync");

                // MUST NEVER silently report Equal / RecordBaselineOnly!
                assert!(
                    !out.plan
                        .actions
                        .iter()
                        .any(|a| matches!(a, Action::RecordBaselineOnly { path } if *path == p)),
                    "I7 violated: mismatched Blake3 vs QuickXor with equal size+mtime silently reported Equal! actions={:?}",
                    out.plan.actions
                );
                assert!(
                    out.plan.issues.iter().any(|iss| matches!(
                        &iss.kind,
                        PlanIssueKind::HashUnavailable { path, .. } if *path == p
                    )),
                    "I7 violated: expected PlanIssueKind::HashUnavailable for disjoint Blake3 vs QuickXor, got {:?}",
                    out.plan.issues
                );
                assert!(
                    !h.baseline().contains_key(&p),
                    "I7 violated: baseline recorded for incomparable Blake3 vs QuickXor files"
                );
                assert_eq!(h.left_visible().await.get(&p), Some(&VisibleEntry::File(bytes_left.clone())));
                assert_eq!(h.right_visible().await.get(&p), Some(&VisibleEntry::File(bytes_right.clone())));
            }

            // -----------------------------------------------------------------
            // Regime 2: Common hash exists (`linux_ext4` pre-hashed `Blake3` vs `onedrive_business`
            // pre-hashed `QuickXor`) -> two-pass loop MUST compute `QuickXor` on Left!
            // -----------------------------------------------------------------
            {
                let h = ChaosHarness::new(
                    "i7b-common-quickxor",
                    config.clone(),
                    EndpointCapabilities::linux_ext4(),
                    EndpointCapabilities::onedrive_business(),
                );
                h.left
                    .seed_file(&p, bytes_left.clone(), shared_mtime)
                    .expect("seed left");
                h.right
                    .seed_file(&p, bytes_right.clone(), shared_mtime)
                    .expect("seed right");

                let left_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.left),
                    HashAlgorithm::Blake3,
                ));
                let right_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.right),
                    HashAlgorithm::QuickXor,
                ));

                let out = h
                    .sync_with_endpoints(
                        Arc::clone(&left_pre) as Arc<dyn StorageEndpoint>,
                        Arc::clone(&right_pre) as Arc<dyn StorageEndpoint>,
                        h.options_at(shared_mtime + 2_000),
                    )
                    .await
                    .expect("I7b regime 2 sync");
                assert_eq!(out.run.status, RunStatus::Completed);

                // Runner MUST have requested QuickXor on Left to resolve Blake3 vs QuickXor mismatch!
                assert!(
                    left_pre
                        .requested_hashes()
                        .iter()
                        .any(|(hp, alg)| *hp == p && *alg == HashAlgorithm::QuickXor),
                    "I7 violated: two-pass loop did not compute common QuickXor hash on Left: {:?}",
                    left_pre.requested_hashes()
                );

                if same_content {
                    assert!(
                        out.plan.conflicts.is_empty(),
                        "I7: identical bytes verified by QuickXor must not conflict"
                    );
                    let base = h.baseline();
                    let be = base.get(&p).expect("identical bytes should record baseline");
                    assert_eq!(
                        be.hash,
                        Some(compute_bytes_hash(&bytes_left, HashAlgorithm::QuickXor))
                    );
                } else {
                    // Different bytes with equal size + mtime MUST NEVER report Equal!
                    assert!(
                        !out.plan
                            .actions
                            .iter()
                            .any(|a| matches!(a, Action::RecordBaselineOnly { path } if *path == p)),
                        "I7 violated: different same-size/same-mtime files reported RecordBaselineOnly"
                    );
                    match mode {
                        SyncMode::TwoWay => {
                            assert!(
                                out.plan.conflicts.iter().any(|c| c.path == p && c.kind == ConflictKind::BothCreatedDifferent),
                                "I7 violated: TwoWay must detect BothCreatedDifferent conflict, got {:?}",
                                out.plan.conflicts
                            );
                        }
                        SyncMode::Mirror => {
                            assert_eq!(
                                h.right_visible().await.get(&p),
                                Some(&VisibleEntry::File(bytes_left.clone())),
                                "I7 violated: Mirror must overwrite differing same-size/same-mtime Right file"
                            );
                        }
                        SyncMode::Update => {
                            // Equal mtime in Update mode must NOT falsely record baseline or overwrite Right.
                            assert!(!h.baseline().contains_key(&p));
                            assert_eq!(
                                h.right_visible().await.get(&p),
                                Some(&VisibleEntry::File(bytes_right.clone()))
                            );
                        }
                    }
                }
            }

            // -----------------------------------------------------------------
            // Regime 3: Baseline holds `Blake3`, live Right only supports `QuickXor` and
            // reports `QuickXor` with equal size + equal mtime + changed etag -> MUST NOT report Equal!
            // -----------------------------------------------------------------
            {
                let mut left_caps = EndpointCapabilities::linux_ext4();
                left_caps.preferred_hash = Some(HashAlgorithm::Blake3);
                left_caps.supported_hashes = vec![HashAlgorithm::Blake3];

                let mut right_caps = EndpointCapabilities::linux_ext4();
                right_caps.preferred_hash = Some(HashAlgorithm::QuickXor);
                right_caps.supported_hashes = vec![HashAlgorithm::QuickXor];

                let h = ChaosHarness::new("i7b-baseline-vs-quickxor", config, left_caps, right_caps);
                h.left
                    .seed_file(&p, bytes_left.clone(), shared_mtime)
                    .expect("seed left");
                h.right
                    .seed_file(&p, bytes_left.clone(), shared_mtime)
                    .expect("seed right");

                // Manually persist a Blake3 baseline reflecting both endpoints at t0.
                let le = h.left.stat(&p).await.expect("stat left").expect("exists");
                let re_old = h.right.stat(&p).await.expect("stat right").expect("exists");
                {
                    let mut store = h.store.lock().expect("lock store");
                    let lease = store
                        .acquire_lease(&h.job.job_id, "seed-owner", 30_000, shared_mtime)
                        .expect("acquire seed lease");
                    let b = sumsync_model::BaselineEntry {
                        path: p.clone(),
                        kind: EntryKind::File,
                        size: bytes_left.len() as u64,
                        left_mtime_ms: le.mtime_ms,
                        right_mtime_ms: re_old.mtime_ms,
                        left_file_id: le.file_id.clone(),
                        right_file_id: re_old.file_id.clone(),
                        left_etag: le.etag.clone(),
                        right_etag: re_old.etag.clone(),
                        left_ctag: le.ctag.clone(),
                        right_ctag: re_old.ctag.clone(),
                        hash: Some(compute_bytes_hash(&bytes_left, HashAlgorithm::Blake3)),
                        symlink_target: None,
                        synced_at_ms: shared_mtime,
                    };
                    store
                        .apply_baseline_mutations(&lease, &[BaselineMutation::Upsert(b)])
                        .expect("seed baseline");
                    store.release_lease(&lease).expect("release seed lease");
                }

                // Rewrite Right at the EXACT SAME size and EXACT SAME mtime (rotating etag/file_id).
                h.right
                    .seed_file(&p, bytes_right.clone(), shared_mtime)
                    .expect("rewrite right with same size+mtime");

                let left_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.left),
                    HashAlgorithm::Blake3,
                ));
                let right_pre = Arc::new(PreHashedMemoryEndpoint::new(
                    Arc::clone(&h.right),
                    HashAlgorithm::QuickXor,
                ));

                let out = h
                    .sync_with_endpoints(
                        Arc::clone(&left_pre) as Arc<dyn StorageEndpoint>,
                        Arc::clone(&right_pre) as Arc<dyn StorageEndpoint>,
                        h.options_at(shared_mtime + 4_000),
                    )
                    .await
                    .expect("I7b regime 3 sync");

                assert!(
                    out.plan.issues.iter().any(|iss| matches!(
                        &iss.kind,
                        PlanIssueKind::HashUnavailable { path, .. } if *path == p
                    )),
                    "I7 violated: baseline Blake3 vs live QuickXor (equal size+mtime, rotated etag) did not emit HashUnavailable: {:?}",
                    out.plan.issues
                );
                assert!(
                    !out.plan
                        .actions
                        .iter()
                        .any(|a| matches!(a, Action::RecordBaselineOnly { path } | Action::RefreshFileIdOnly { path } if *path == p)),
                    "I7 violated: baseline Blake3 vs live QuickXor silently reported Equal: {:?}",
                    out.plan.actions
                );
            }
        });
    }
}

// =============================================================================
// Invariant I8 — Unmounted Root Circuit Breaker
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum UnmountTarget {
    Left,
    Right,
    Both,
}

#[derive(Debug, Clone, Copy)]
enum I8PresetPair {
    Ext4SmbNas,
    Ext4Fat32,
    Ext4OneDrive,
    Ext4Ext4,
}

impl I8PresetPair {
    fn build(self) -> (EndpointCapabilities, EndpointCapabilities) {
        match self {
            Self::Ext4SmbNas => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::smb_nas(),
            ),
            Self::Ext4Fat32 => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::fat32_usb(),
            ),
            Self::Ext4OneDrive => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::onedrive_business(),
            ),
            Self::Ext4Ext4 => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            ),
        }
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I8:** Simulating an unmounted NAS/USB/cloud root (`simulate_unmounted_root`,
    /// 0 live entries vs non-empty baseline) MUST trigger `SafetyViolation::PossibleUnmountedRoot`,
    /// emit `ExecutionEvent::SafetyBlocked`, block even when `--force-delete-override` is passed,
    /// perform **0 deletes** (and 0 endpoint mutations), leave baseline untouched, and converge
    /// cleanly to I1 once remounted.
    #[test]
    fn proptest_i8_unmounted_root_circuit_breaker_blocks_with_zero_deletes(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        presets in prop_oneof![
            Just(I8PresetPair::Ext4SmbNas),
            Just(I8PresetPair::Ext4Fat32),
            Just(I8PresetPair::Ext4OneDrive),
            Just(I8PresetPair::Ext4Ext4),
        ],
        unmount in prop_oneof![
            Just(UnmountTarget::Left),
            Just(UnmountTarget::Right),
            Just(UnmountTarget::Both),
        ],
        payloads in prop::collection::vec(non_empty_payload(), 1..=6),
        try_force_delete_override in any::<bool>(),
        non_interactive in any::<bool>(),
    ) {
        run_async(async move {
            let (left_caps, right_caps) = presets.build();
            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: SafetyPolicy {
                    max_delete_percent: None,
                    max_delete_count: None,
                    block_if_root_empty: true,
                    allow_unattended_deletes: true,
                    allow_non_atomic_overwrite: false,
                },
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new("i8-unmounted-root", config, left_caps, right_caps);
            let t0 = harness.clock.now();
            for (idx, payload) in payloads.iter().enumerate() {
                let path = if idx % 2 == 0 {
                    rp(&format!("file_{idx}.dat"))
                } else {
                    rp(&format!("nested/file_{idx}.dat"))
                };
                harness.left.seed_file(&path, payload.clone(), t0).expect("seed");
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial baseline sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let pre_baseline = harness.baseline();
            let expected_baseline_count = pre_baseline.len();
            assert!(expected_baseline_count >= 1);

            let pre_left_vis = harness.left_visible().await;
            let pre_right_vis = harness.right_visible().await;

            // Simulate unmounted root(s).
            match unmount {
                UnmountTarget::Left => harness.left.simulate_unmounted_root(),
                UnmountTarget::Right => harness.right.simulate_unmounted_root(),
                UnmountTarget::Both => {
                    harness.left.simulate_unmounted_root();
                    harness.right.simulate_unmounted_root();
                }
            }

            harness.left.reset_op_counter();
            harness.right.reset_op_counter();

            // Verify `--non-interactive + --confirm-empty-root` is rejected upfront with InvalidFlags.
            let t_flag = harness.clock.tick(2_000);
            let invalid_opts = SyncOptions {
                non_interactive: true,
                confirm_empty_root: true,
                now_ms_override: Some(t_flag),
                ..SyncOptions::default()
            };
            assert!(
                matches!(
                    harness.sync_with_options(invalid_opts).await,
                    Err(RunnerError::InvalidFlags(_))
                ),
                "I8 violated: non_interactive + confirm_empty_root must return InvalidFlags"
            );

            // Attempt sync (optionally with interactive `--force-delete-override`, which MUST NOT
            // bypass `PossibleUnmountedRoot` per docs/specs/engine.md §6.6).
            let (emitter, events) = collect_events();
            let t2 = harness.clock.tick(4_000);
            let opts = SyncOptions {
                non_interactive,
                force_delete_override: !non_interactive && try_force_delete_override,
                confirm_empty_root: false,
                now_ms_override: Some(t2),
                emitter,
                ..SyncOptions::default()
            };

            let err = harness
                .sync_with_options(opts)
                .await
                .expect_err("I8 violated: sync MUST block when root is unmounted");

            match err {
                RunnerError::SafetyBlocked { violations, .. } => {
                    let check_side = |s: Side| {
                        assert!(
                            violations.iter().any(|v| matches!(
                                v,
                                SafetyViolation::PossibleUnmountedRoot {
                                    empty_side,
                                    baseline_count,
                                } if *empty_side == s && *baseline_count == expected_baseline_count
                            )),
                            "I8 violated: missing PossibleUnmountedRoot for {s:?} (baseline={expected_baseline_count}) in {violations:?}"
                        );
                    };
                    match unmount {
                        UnmountTarget::Left => check_side(Side::Left),
                        UnmountTarget::Right => check_side(Side::Right),
                        UnmountTarget::Both => {
                            check_side(Side::Left);
                            check_side(Side::Right);
                        }
                    }
                }
                other => panic!("I8 violated: expected RunnerError::SafetyBlocked, got {other:?}"),
            }

            // ExecutionEvent::SafetyBlocked MUST have been emitted.
            assert!(
                events
                    .lock()
                    .expect("lock events")
                    .iter()
                    .any(|ev| matches!(ev, ExecutionEvent::SafetyBlocked { .. })),
                "I8 violated: ExecutionEvent::SafetyBlocked was not emitted"
            );

            // ZERO mutating ops and ZERO deletes performed on either endpoint!
            assert_eq!(harness.left.op_count(), 0, "I8 violated: Left was mutated while unmounted");
            assert_eq!(harness.right.op_count(), 0, "I8 violated: Right was mutated while unmounted");
            assert_eq!(harness.baseline(), pre_baseline, "I8 violated: baseline mutated when blocked");

            // Latest persisted `sync_runs` row MUST record Aborted status and 0 deleted files.
            let latest_run = harness
                .store
                .lock()
                .expect("lock store")
                .list_sync_runs(&harness.job.job_id, Some(1))
                .expect("list_sync_runs")
                .into_iter()
                .next()
                .expect("blocked run must be persisted");
            assert_eq!(latest_run.status, RunStatus::Aborted);
            assert_eq!(latest_run.counters.files_deleted, 0);

            // Restore mountpoint and verify 100% intact data + immediate I1 idempotency!
            harness.left.restore_mounted_root();
            harness.right.restore_mounted_root();
            assert_eq!(harness.left_visible().await, pre_left_vis);
            assert_eq!(harness.right_visible().await, pre_right_vis);

            let t3 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t3).await;
        });
    }
}

// =============================================================================
// Invariant I10 — Ancestor/Descendant & Unreadable-Dir Subtree Safety
// =============================================================================

#[derive(Debug, Clone)]
enum SideBMutation {
    CreateNew {
        nested: bool,
        payload: Vec<u8>,
    },
    ModifyExisting {
        nested: bool,
        payload: Vec<u8>,
    },
    CreateAndModify {
        new_payload: Vec<u8>,
        mod_payload: Vec<u8>,
    },
}

fn arb_side_b_mutation() -> impl Strategy<Value = SideBMutation> {
    prop_oneof![
        3 => (any::<bool>(), non_empty_payload())
            .prop_map(|(nested, payload)| SideBMutation::CreateNew { nested, payload }),
        3 => (any::<bool>(), non_empty_payload())
            .prop_map(|(nested, payload)| SideBMutation::ModifyExisting { nested, payload }),
        3 => (non_empty_payload(), non_empty_payload())
            .prop_map(|(new_payload, mod_payload)| SideBMutation::CreateAndModify { new_payload, mod_payload }),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I10(a):** Deleting `dir/` on side `A` while creating `dir/new.txt` (or
    /// `dir/sub/new.txt`) and/or modifying `dir/existing.txt` on side `B` NEVER deletes
    /// `dir/new.txt` or loses `B`'s modified bytes, and never deletes non-empty ancestor `dir/`.
    #[test]
    fn proptest_i10a_ancestor_delete_vs_descendant_create_or_modify_never_deletes_descendant(
        delete_side in arb_side(),
        base_top in non_empty_payload(),
        base_nested in non_empty_payload(),
        base_unmodified in non_empty_payload(),
        side_b_mut in arb_side_b_mutation(),
        conflict_policy in prop_oneof![
            Just(ConflictPolicy::MarkForReview),
            Just(ConflictPolicy::KeepBothRename),
            Just(ConflictPolicy::PreferLeft),
            Just(ConflictPolicy::PreferRight),
            Just(ConflictPolicy::PreferNewerMtime),
        ],
        use_versioning in any::<bool>(),
    ) {
        run_async(async move {
            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };
            let config = JobConfig {
                mode: SyncMode::TwoWay,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i10a-ancestor-descendant",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            );
            let t0 = harness.clock.now();
            harness
                .left
                .seed_file(&rp("dir/existing.txt"), base_top.clone(), t0)
                .expect("seed existing");
            harness
                .left
                .seed_file(&rp("dir/unmodified.txt"), base_unmodified.clone(), t0)
                .expect("seed unmodified");
            harness
                .left
                .seed_file(&rp("dir/sub/deep.txt"), base_nested.clone(), t0)
                .expect("seed deep");

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("baseline sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let survive_side = delete_side.other();
            // Side A deletes the entire `dir/` subtree.
            delete_subtree_on(harness.endpoint(delete_side), &rp("dir")).await;

            // Side B creates and/or modifies descendants inside `dir/`.
            let t2 = harness.clock.tick(6_000);
            let mut created_entry: Option<(RelPath, Vec<u8>)> = None;
            let mut modified_entry: Option<(RelPath, Vec<u8>)> = None;

            match &side_b_mut {
                SideBMutation::CreateNew { nested, payload } => {
                    let p = if *nested {
                        rp("dir/sub/new.txt")
                    } else {
                        rp("dir/new.txt")
                    };
                    harness
                        .endpoint(survive_side)
                        .seed_file(&p, payload.clone(), t2)
                        .expect("create new on B");
                    created_entry = Some((p, payload.clone()));
                }
                SideBMutation::ModifyExisting { nested, payload } => {
                    let (p, orig) = if *nested {
                        (rp("dir/sub/deep.txt"), &base_nested)
                    } else {
                        (rp("dir/existing.txt"), &base_top)
                    };
                    let mut edited = payload.clone();
                    if edited == *orig {
                        edited.push(0xCC);
                    }
                    harness
                        .endpoint(survive_side)
                        .seed_file(&p, edited.clone(), t2)
                        .expect("modify existing on B");
                    modified_entry = Some((p, edited));
                }
                SideBMutation::CreateAndModify {
                    new_payload,
                    mod_payload,
                } => {
                    let p_new = rp("dir/sub/new.txt");
                    harness
                        .endpoint(survive_side)
                        .seed_file(&p_new, new_payload.clone(), t2)
                        .expect("create new on B");
                    created_entry = Some((p_new, new_payload.clone()));

                    let p_mod = rp("dir/existing.txt");
                    let mut edited = mod_payload.clone();
                    if edited == base_top {
                        edited.push(0xDD);
                    }
                    harness
                        .endpoint(survive_side)
                        .seed_file(&p_mod, edited.clone(), t2)
                        .expect("modify existing on B");
                    modified_entry = Some((p_mod, edited));
                }
            }

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I10a sync failed");
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            let vis_a = match delete_side {
                Side::Left => harness.left_visible().await,
                Side::Right => harness.right_visible().await,
            };
            let vis_b = match survive_side {
                Side::Left => harness.left_visible().await,
                Side::Right => harness.right_visible().await,
            };

            // 1. Newly created `dir/new.txt` / `dir/sub/new.txt` on side B MUST NEVER be deleted,
            //    and MUST exist on BOTH B and A with exact bytes!
            if let Some((ref new_path, ref new_bytes)) = created_entry {
                assert_eq!(
                    vis_b.get(new_path),
                    Some(&VisibleEntry::File(new_bytes.clone())),
                    "I10 violated: newly created {new_path} on {survive_side:?} was deleted!"
                );
                assert_eq!(
                    vis_a.get(new_path),
                    Some(&VisibleEntry::File(new_bytes.clone())),
                    "I10 violated: newly created {new_path} was not propagated to {delete_side:?}!"
                );
                assert!(
                    vis_b.contains_key(&rp("dir")) && vis_a.contains_key(&rp("dir")),
                    "I10 violated: ancestor dir/ missing despite surviving {new_path}"
                );
            }

            // 2. Modified existing file on side B (`ModifyDelete`):
            if let Some((ref mod_path, ref mod_bytes)) = modified_entry {
                let delete_side_explicitly_wins = matches!(
                    (conflict_policy, delete_side),
                    (ConflictPolicy::PreferLeft, Side::Left)
                        | (ConflictPolicy::PreferRight, Side::Right)
                );

                if !delete_side_explicitly_wins {
                    // Under MarkForReview / KeepBothRename / PreferNewerMtime / PreferB:
                    // `mod_path` MUST survive intact on side B and ancestor `dir/` MUST NOT be deleted!
                    assert_eq!(
                        vis_b.get(mod_path),
                        Some(&VisibleEntry::File(mod_bytes.clone())),
                        "I10 violated: modified {mod_path} deleted on {survive_side:?} under {conflict_policy:?}"
                    );
                    assert!(
                        vis_b.contains_key(&rp("dir")),
                        "I10 violated: ancestor dir/ deleted on {survive_side:?} despite surviving {mod_path}"
                    );
                    if matches!(
                        conflict_policy,
                        ConflictPolicy::MarkForReview | ConflictPolicy::PreferNewerMtime
                    ) {
                        assert!(
                            outcome.plan.conflicts.iter().any(|c| {
                                c.path == *mod_path
                                    && c.kind
                                        == ConflictKind::ModifyDelete {
                                            modified_side: survive_side,
                                        }
                            }),
                            "I10: expected ModifyDelete conflict for {mod_path}, got {:?}",
                            outcome.plan.conflicts
                        );
                    }
                } else if use_versioning {
                    // Even when delete_side explicitly wins via PreferLeft/PreferRight, MoveToTrashFolder
                    // preserves exact modified bytes in `.sumsync-versions`.
                    let preserved = harness.all_preserved_file_bytes().await;
                    assert!(
                        preserved.contains(mod_bytes),
                        "I10/I2 violated: PreferDeleteSide + MoveToTrashFolder lost modified bytes"
                    );
                }
            }

            // 3. Unmodified baseline sibling `dir/unmodified.txt` deleted on A SHOULD be deleted on B.
            assert!(
                !vis_b.contains_key(&rp("dir/unmodified.txt")),
                "I10: unmodified sibling dir/unmodified.txt should propagate deletion cleanly"
            );

            harness.assert_no_temp_remnants();
            harness.assert_baseline_matches_live_hashes().await;

            // Also verify Mirror (excluded surviving descendant) & Update (never deletes Right)
            // preserve ancestor `dir/` and its surviving children when Left deletes `dir/`.
            for extra_mode in [SyncMode::Mirror, SyncMode::Update] {
                let extra_cfg = JobConfig {
                    mode: extra_mode,
                    compare_method: CompareMethod::HashIfAvailable,
                    conflict_policy: ConflictPolicy::MarkForReview,
                    versioning: VersioningPolicy::PermanentDelete,
                    symlink_policy: SymlinkPolicy::Skip,
                    verify_policy: VerifyPolicy::StreamHash,
                    filters: FilterRules {
                        exclude_globs: vec!["*.keep".to_owned()],
                        ..FilterRules::default()
                    },
                    safety: permissive_safety(),
                };
                let mut h2 = ChaosHarness::new(
                    "i10a-mirror-update-ancestor",
                    extra_cfg,
                    EndpointCapabilities::linux_ext4(),
                    EndpointCapabilities::linux_ext4(),
                );
                let s0 = h2.clock.now();
                h2.left
                    .seed_file(&rp("dir/base.txt"), base_top.clone(), s0)
                    .expect("seed base");
                let s1 = h2.clock.tick(4_000);
                h2.sync_at(s1).await.expect("baseline sync");

                let s2 = h2.clock.tick(6_000);
                delete_subtree_on(&h2.left, &rp("dir")).await;
                let survivor_path = if extra_mode == SyncMode::Mirror {
                    rp("dir/local.keep")
                } else {
                    rp("dir/new.txt")
                };
                h2.right
                    .seed_file(&survivor_path, base_nested.clone(), s2)
                    .expect("seed right survivor");

                let s3 = h2.clock.tick(6_000);
                let out2 = h2.sync_at(s3).await.expect("Mirror/Update ancestor sync");
                assert_eq!(out2.run.status, RunStatus::Completed);
                assert_5_stage_action_ordering(&out2.plan.actions);
                let rv2 = h2.right_visible().await;
                assert_eq!(
                    rv2.get(&survivor_path),
                    Some(&VisibleEntry::File(base_nested.clone())),
                    "I10 violated in {extra_mode:?}: surviving {survivor_path} deleted"
                );
                assert!(
                    rv2.contains_key(&rp("dir")),
                    "I10 violated in {extra_mode:?}: non-empty ancestor dir/ deleted"
                );
            }
        });
    }

    /// **Invariant I10(b):** Injecting `PermissionDenied` on arbitrary directory subtrees during
    /// scan MUST emit `PlanIssueKind::SubtreeScanIncomplete`, NEVER delete or mutate any
    /// descendant under an unreadable directory on EITHER side (even under `Mirror` +
    /// `PermanentDelete`!), preserve baseline rows under unreadable dirs, still sync unrelated
    /// siblings, and converge cleanly to I1 once permissions are restored.
    #[test]
    fn proptest_i10b_permission_denied_directory_barrier_never_deletes_descendants(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        use_versioning in any::<bool>(),
        preset_idx in 0usize..4,
        deny_mask in 1u8..=7u8, // bit0: "priv", bit1: "priv/deep", bit2: "team/locked"
        deny_side_kind in 0u8..3u8, // 0: Left, 1: Right, 2: Both
        mutate_outside in any::<bool>(),
        mutate_inside_opposite_readable_side in any::<bool>(),
        delete_denied_dir_on_readable_side in any::<bool>(),
        p_priv1 in non_empty_payload(),
        p_priv2 in non_empty_payload(),
        p_team in non_empty_payload(),
        p_open in non_empty_payload(),
        p_extra in non_empty_payload(),
    ) {
        run_async(async move {
            let right_caps = match preset_idx {
                0 => EndpointCapabilities::linux_ext4(),
                1 => EndpointCapabilities::windows_ntfs(),
                2 => EndpointCapabilities::onedrive_business(),
                _ => EndpointCapabilities::smb_nas(),
            };
            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };
            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i10b-perm-denied-barrier",
                config,
                EndpointCapabilities::linux_ext4(),
                right_caps,
            );

            let t0 = harness.clock.now();
            harness.left.seed_file(&rp("priv/a.txt"), p_priv1.clone(), t0).expect("seed priv/a");
            harness.left.seed_file(&rp("priv/deep/b.txt"), p_priv2.clone(), t0).expect("seed priv/deep/b");
            harness.left.seed_file(&rp("team/locked/c.txt"), p_team.clone(), t0).expect("seed team/locked/c");
            harness.left.seed_file(&rp("open/pub.txt"), p_open.clone(), t0).expect("seed open/pub");

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("baseline sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let candidate_dirs = [rp("priv"), rp("priv/deep"), rp("team/locked")];
            let mut denied_dirs: Vec<RelPath> = Vec::new();
            for (bit, dir) in candidate_dirs.iter().enumerate() {
                if (deny_mask & (1u8 << bit)) != 0 {
                    denied_dirs.push(dir.clone());
                }
            }
            assert_ne!(denied_dirs.len(), 0);

            let t2 = harness.clock.tick(6_000);
            // Optionally modify OR delete the soon-to-be-denied subtree on the opposite readable side!
            if deny_side_kind != 2 {
                let readable_side = if deny_side_kind == 0 { Side::Right } else { Side::Left };
                let target_dir = &denied_dirs[0];
                if delete_denied_dir_on_readable_side {
                    delete_subtree_on(harness.endpoint(readable_side), target_dir).await;
                } else if mutate_inside_opposite_readable_side {
                    let edit_path = target_dir.join("readable_side_new.txt").expect("join");
                    harness
                        .endpoint(readable_side)
                        .seed_file(&edit_path, p_extra.clone(), t2)
                        .expect("seed inside subtree on readable side");
                }
            }

            // Snapshot exact pre-barrier trees & baseline entries under denied_dirs.
            let pre_left_vis = harness.left_visible().await;
            let pre_right_vis = harness.right_visible().await;
            let pre_baseline = harness.baseline();

            // Inject `PermissionDenied` directory barrier(s).
            for d in &denied_dirs {
                match deny_side_kind {
                    0 => harness.left.simulate_permission_denied_dir(d.clone()),
                    1 => harness.right.simulate_permission_denied_dir(d.clone()),
                    _ => {
                        harness.left.simulate_permission_denied_dir(d.clone());
                        harness.right.simulate_permission_denied_dir(d.clone());
                    }
                }
            }

            // Optionally perform a mutation completely outside the unreadable subtrees.
            let mut open_new_payload = p_extra.clone();
            if open_new_payload == p_open {
                open_new_payload.push(0x77);
            }
            if mutate_outside {
                harness
                    .left
                    .seed_file(&rp("open/fresh.txt"), open_new_payload.clone(), t2)
                    .expect("seed open/fresh");
            }

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I10b sync failed");
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            // Must emit `SubtreeScanIncomplete`.
            assert!(
                outcome
                    .plan
                    .issues
                    .iter()
                    .any(|iss| matches!(iss.kind, PlanIssueKind::SubtreeScanIncomplete { .. })),
                "I10 violated: expected SubtreeScanIncomplete issue, got {:?}",
                outcome.plan.issues
            );

            // ZERO actions may touch any path equal to or descendant of any denied directory!
            let is_under_denied = |p: &RelPath| {
                denied_dirs
                    .iter()
                    .any(|d| p == d || p.is_descendant_of(d))
            };
            for action in &outcome.plan.actions {
                assert!(
                    !is_under_denied(action.primary_path()),
                    "I10 violated: action {action:?} touched protected unreadable subtree"
                );
                if let Action::Move { from, .. } = action {
                    assert!(
                        !is_under_denied(from),
                        "I10 violated: Move source {from} inside unreadable subtree"
                    );
                }
            }

            // Clear barriers to inspect actual stored contents on BOTH endpoints.
            for d in &denied_dirs {
                harness.left.clear_permission_denied_dir(d);
                harness.right.clear_permission_denied_dir(d);
            }

            let post_left_vis = harness.left_visible().await;
            let post_right_vis = harness.right_visible().await;
            let post_baseline = harness.baseline();

            // Every entry inside any denied subtree MUST be 100% preserved on Left, Right, and Baseline!
            for (path, val) in &pre_left_vis {
                if is_under_denied(path) {
                    assert_eq!(
                        post_left_vis.get(path),
                        Some(val),
                        "I10 violated: Left entry '{path}' under unreadable dir was altered or deleted"
                    );
                }
            }
            for (path, val) in &pre_right_vis {
                if is_under_denied(path) {
                    assert_eq!(
                        post_right_vis.get(path),
                        Some(val),
                        "I10 violated: Right entry '{path}' under unreadable dir was altered or deleted"
                    );
                }
            }
            for (path, base_entry) in &pre_baseline {
                if is_under_denied(path) {
                    assert_eq!(
                        post_baseline.get(path),
                        Some(base_entry),
                        "I10 violated: baseline entry '{path}' under unreadable dir was mutated or forgotten"
                    );
                }
            }

            // Sibling mutations outside unreadable subtrees still synced cleanly!
            if mutate_outside {
                assert_eq!(
                    post_right_vis.get(&rp("open/fresh.txt")),
                    Some(&VisibleEntry::File(open_new_payload))
                );
            }

            // Once permissions are restored, follow-up sync converges cleanly to I1!
            let t4 = harness.clock.tick(6_000);
            let recovery = harness.sync_at(t4).await.expect("post-barrier recovery sync");
            assert_eq!(recovery.run.status, RunStatus::Completed);
            if recovery.plan.conflicts.is_empty() && recovery.plan.issues.is_empty() {
                let t5 = harness.clock.tick(4_000);
                harness.assert_idempotent_i1(t5).await;
            }
        });
    }
}

// =============================================================================
// Invariant I11 — Type Conflict (File <-> Dir), Case-Only Rename & NFC Collisions
// =============================================================================

#[derive(Debug, Clone)]
enum I11TypeScenario {
    UnilateralFileToDir {
        children: Vec<Vec<u8>>,
    },
    UnilateralDirToFile {
        replacement: Vec<u8>,
        descendants: Vec<Vec<u8>>,
        deep_child: Option<Vec<u8>>,
    },
    BothSidesTypeConflictFileVsDir {
        file_bytes: Vec<u8>,
        dir_child_bytes: Vec<u8>,
    },
    DirToFileVsDescendantEdit {
        replacement: Vec<u8>,
        descendant_edit: Vec<u8>,
    },
    /// `item/` is replaced by a file AND `item/orig.txt` was moved out to `escaped.txt`
    /// preserving `file_id` — Step 3 §6.5.4 MUST NOT promote a `Move` out of a directory
    /// scheduled for `ReplaceSubtree` (must degrade to `Copy` so Stage 1 never deletes the move source).
    ReplacedSubtreeWithEscapedMove {
        replacement: Vec<u8>,
    },
}

fn arb_i11_type_scenario() -> impl Strategy<Value = I11TypeScenario> {
    prop_oneof![
        3 => prop::collection::vec(non_empty_payload(), 0..=3)
            .prop_map(|children| I11TypeScenario::UnilateralFileToDir { children }),
        4 => (
            non_empty_payload(),
            prop::collection::vec(non_empty_payload(), 1..=3),
            proptest::option::of(non_empty_payload()),
        ).prop_map(|(replacement, descendants, deep_child)| I11TypeScenario::UnilateralDirToFile {
            replacement,
            descendants,
            deep_child,
        }),
        3 => (non_empty_payload(), non_empty_payload())
            .prop_map(|(file_bytes, dir_child_bytes)| I11TypeScenario::BothSidesTypeConflictFileVsDir {
                file_bytes,
                dir_child_bytes,
            }),
        3 => (non_empty_payload(), non_empty_payload())
            .prop_map(|(replacement, descendant_edit)| I11TypeScenario::DirToFileVsDescendantEdit {
                replacement,
                descendant_edit,
            }),
        2 => non_empty_payload()
            .prop_map(|replacement| I11TypeScenario::ReplacedSubtreeWithEscapedMove { replacement }),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I11(a):** Randomized `File -> Dir`, `Dir -> File` (`ReplaceSubtree` +
    /// `action_group_id`), simultaneous `File <-> Dir` conflicts, and `Dir -> File` vs.
    /// descendant edit never violate 5-stage ordering, fail unsafely mid-run, or lose data.
    #[test]
    fn proptest_i11a_file_dir_type_replacements_and_conflicts_preserve_ordering_and_data(
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        conflict_policy in prop_oneof![
            Just(ConflictPolicy::MarkForReview),
            Just(ConflictPolicy::KeepBothRename),
            Just(ConflictPolicy::PreferLeft),
            Just(ConflictPolicy::PreferRight),
            Just(ConflictPolicy::PreferNewerMtime),
        ],
        use_versioning in any::<bool>(),
        supports_dir_move in any::<bool>(),
        actor_side_pref in arb_side(),
        base_payload in non_empty_payload(),
        scenario in arb_i11_type_scenario(),
    ) {
        run_async(async move {
            let actor_side = match mode {
                SyncMode::Mirror | SyncMode::Update => Side::Left,
                SyncMode::TwoWay => actor_side_pref,
            };
            let target_side = actor_side.other();
            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };
            let mut right_caps = EndpointCapabilities::linux_ext4();
            right_caps.supports_dir_move = supports_dir_move;

            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i11a-type-conflicts",
                config,
                EndpointCapabilities::linux_ext4(),
                right_caps,
            );
            let t0 = harness.clock.now();
            let slot = rp("item");

            // Seed initial baseline matching scenario.
            match &scenario {
                I11TypeScenario::UnilateralFileToDir { .. } => {
                    harness.left.seed_file(&slot, base_payload.clone(), t0).expect("seed file");
                }
                I11TypeScenario::UnilateralDirToFile {
                    descendants,
                    deep_child,
                    ..
                } => {
                    for (i, d) in descendants.iter().enumerate() {
                        harness
                            .left
                            .seed_file(&rp(&format!("item/d{i}.txt")), d.clone(), t0)
                            .expect("seed desc");
                    }
                    if let Some(dc) = deep_child {
                        harness
                            .left
                            .seed_file(&rp("item/sub/deep.txt"), dc.clone(), t0)
                            .expect("seed deep");
                    }
                }
                I11TypeScenario::BothSidesTypeConflictFileVsDir { .. } => {
                    // Fresh root (no baseline for `item`) to trigger TypeMismatch on BothCreated.
                    harness
                        .left
                        .seed_file(&rp("anchor.txt"), b"anchor".to_vec(), t0)
                        .expect("seed anchor");
                }
                I11TypeScenario::DirToFileVsDescendantEdit { .. }
                | I11TypeScenario::ReplacedSubtreeWithEscapedMove { .. } => {
                    harness
                        .left
                        .seed_file(&rp("item/orig.txt"), base_payload.clone(), t0)
                        .expect("seed item/orig.txt");
                }
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let t2 = harness.clock.tick(6_000);
            match &scenario {
                I11TypeScenario::UnilateralFileToDir { children } => {
                    let ep = harness.endpoint(actor_side);
                    delete_subtree_on(ep, &slot).await;
                    ep.create_dir_all(&slot).await.expect("mkdir item");
                    for (i, bytes) in children.iter().enumerate() {
                        ep.seed_file(&rp(&format!("item/c{i}.txt")), bytes.clone(), t2)
                            .expect("seed new child");
                    }
                }
                I11TypeScenario::UnilateralDirToFile { replacement, .. } => {
                    let ep = harness.endpoint(actor_side);
                    delete_subtree_on(ep, &slot).await;
                    ep.seed_file(&slot, replacement.clone(), t2)
                        .expect("replace dir with file");
                }
                I11TypeScenario::BothSidesTypeConflictFileVsDir {
                    file_bytes,
                    dir_child_bytes,
                } => {
                    harness
                        .endpoint(actor_side)
                        .seed_file(&slot, file_bytes.clone(), t2)
                        .expect("seed file side");
                    harness
                        .endpoint(target_side)
                        .create_dir_all(&slot)
                        .await
                        .expect("mkdir other side");
                    harness
                        .endpoint(target_side)
                        .seed_file(&rp("item/child.txt"), dir_child_bytes.clone(), t2 + 2_000)
                        .expect("seed dir child");
                }
                I11TypeScenario::DirToFileVsDescendantEdit {
                    replacement,
                    descendant_edit,
                } => {
                    let ep_a = harness.endpoint(actor_side);
                    delete_subtree_on(ep_a, &slot).await;
                    ep_a.seed_file(&slot, replacement.clone(), t2)
                        .expect("replace dir with file on A");

                    let mut edited = descendant_edit.clone();
                    if edited == base_payload {
                        edited.push(0x99);
                    }
                    harness
                        .endpoint(target_side)
                        .seed_file(&rp("item/orig.txt"), edited, t2 + 2_000)
                        .expect("edit descendant on B");
                }
                I11TypeScenario::ReplacedSubtreeWithEscapedMove { replacement } => {
                    let ep = harness.endpoint(actor_side);
                    let orig = ep
                        .stat(&rp("item/orig.txt"))
                        .await
                        .expect("stat")
                        .expect("orig exists");
                    ep.move_entry_if_unchanged(
                        &rp("item/orig.txt"),
                        &rp("escaped.txt"),
                        &ExpectedEntryState::from_entry(&orig),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                    .expect("move file out of item/");
                    delete_subtree_on(ep, &slot).await;
                    ep.seed_file(&slot, replacement.clone(), t2)
                        .expect("replace item/ with file");
                }
            }

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I11a sync failed");
            assert_eq!(
                outcome.run.status,
                RunStatus::Completed,
                "I11 violated: type conflict/replacement failed mid-run: {:?}",
                outcome.run.error_summary
            );

            // Mandatory 5-stage ordering MUST NEVER be violated.
            assert_5_stage_action_ordering(&outcome.plan.actions);
            harness.assert_no_temp_remnants();

            match &scenario {
                I11TypeScenario::UnilateralFileToDir { children } => {
                    if mode == SyncMode::Update {
                        assert!(
                            outcome
                                .plan
                                .issues
                                .iter()
                                .any(|iss| matches!(&iss.kind, PlanIssueKind::UpdateTypeConflict { path, .. } if *path == slot)),
                            "I11: Update mode must emit UpdateTypeConflict on File -> Dir"
                        );
                        assert_eq!(
                            harness.right_visible().await.get(&slot),
                            Some(&VisibleEntry::File(base_payload.clone())),
                            "I11: Update mode must not destructively overwrite File with Dir"
                        );
                    } else {
                        // Stage 1 PreReplaceDelete + Stage 2 CreateDir sharing action_group_id.
                        let pre_del_gid = outcome.plan.actions.iter().find_map(|a| match a {
                            Action::Delete {
                                side,
                                path,
                                pre_replace: true,
                                action_group_id: Some(gid),
                                ..
                            } if *side == target_side && *path == slot => Some(gid.clone()),
                            _ => None,
                        });
                        assert!(
                            pre_del_gid.is_some(),
                            "I11: File -> Dir must emit grouped PreReplaceDelete, got {:?}",
                            outcome.plan.actions
                        );
                        assert!(
                            outcome.plan.actions.iter().any(|a| matches!(
                                a,
                                Action::CreateDir { side, path, action_group_id }
                                    if *side == target_side && *path == slot && action_group_id.as_deref() == pre_del_gid.as_deref()
                            )),
                            "I11: File -> Dir CreateDir must share action_group_id with PreReplaceDelete"
                        );
                        assert_eq!(harness.left_visible().await, harness.right_visible().await);
                        assert_eq!(
                            harness.right_visible().await.get(&slot),
                            Some(&VisibleEntry::Directory)
                        );
                        for (i, bytes) in children.iter().enumerate() {
                            assert_eq!(
                                harness.right_visible().await.get(&rp(&format!("item/c{i}.txt"))),
                                Some(&VisibleEntry::File(bytes.clone()))
                            );
                        }
                        if use_versioning {
                            let ver = versioned_files(harness.endpoint(target_side), harness.version_folder()).await;
                            assert!(
                                ver.values().any(|b| b == &base_payload),
                                "I11: replaced file bytes not preserved in .sumsync-versions"
                            );
                        }
                    }
                }
                I11TypeScenario::UnilateralDirToFile {
                    replacement,
                    descendants,
                    deep_child,
                } => {
                    if mode == SyncMode::Update {
                        assert!(
                            outcome
                                .plan
                                .issues
                                .iter()
                                .any(|iss| matches!(&iss.kind, PlanIssueKind::UpdateTypeConflict { path, .. } if *path == slot)),
                            "I11: Update mode must emit UpdateTypeConflict on Dir -> File"
                        );
                        assert_eq!(
                            harness.right_visible().await.get(&slot),
                            Some(&VisibleEntry::Directory)
                        );
                    } else {
                        // Must emit ReplaceSubtree + Copy sharing action_group_id, and NO separate Stage 4/5 deletes for absorbed descendants!
                        let repl_gid = outcome.plan.actions.iter().find_map(|a| match a {
                            Action::ReplaceSubtree {
                                target_side: ts,
                                path,
                                action_group_id,
                                ..
                            } if *ts == target_side && *path == slot => Some(action_group_id.clone()),
                            _ => None,
                        });
                        assert!(
                            repl_gid.is_some(),
                            "I11: Dir -> File must emit ReplaceSubtree, got {:?}",
                            outcome.plan.actions
                        );
                        assert!(
                            !outcome.plan.actions.iter().any(|a| matches!(
                                a,
                                Action::Delete { pre_replace: false, path, .. }
                                    if *path == slot || path.is_descendant_of(&slot)
                            )),
                            "I11: absorbed descendants must not also emit separate Stage 4/5 Delete ops: {:?}",
                            outcome.plan.actions
                        );
                        assert_eq!(harness.left_visible().await, harness.right_visible().await);
                        assert_eq!(
                            harness.right_visible().await.get(&slot),
                            Some(&VisibleEntry::File(replacement.clone()))
                        );
                        if use_versioning {
                            let ver = versioned_files(harness.endpoint(target_side), harness.version_folder()).await;
                            let ver_set: BTreeSet<&Vec<u8>> = ver.values().collect();
                            for d in descendants {
                                assert!(ver_set.contains(d), "I11: replaced subtree file missing from .sumsync-versions");
                            }
                            if let Some(dc) = deep_child {
                                assert!(ver_set.contains(dc), "I11: replaced deep file missing from .sumsync-versions");
                            }
                        }
                    }
                }
                I11TypeScenario::BothSidesTypeConflictFileVsDir {
                    file_bytes,
                    dir_child_bytes,
                } => {
                    if mode == SyncMode::Update {
                        assert!(
                            outcome
                                .plan
                                .issues
                                .iter()
                                .any(|iss| matches!(&iss.kind, PlanIssueKind::UpdateTypeConflict { path, .. } if *path == slot))
                        );
                    } else if mode == SyncMode::TwoWay && use_versioning {
                        // Under TwoWay + MoveToTrashFolder, BOTH sides' bytes MUST survive somewhere!
                        let preserved = harness.all_preserved_file_bytes().await;
                        assert!(preserved.contains(file_bytes), "I11: file side bytes lost");
                        assert!(preserved.contains(dir_child_bytes), "I11: dir child bytes lost");
                    }
                }
                I11TypeScenario::DirToFileVsDescendantEdit {
                    replacement,
                    descendant_edit,
                } => {
                    let mut edited = descendant_edit.clone();
                    if edited == base_payload {
                        edited.push(0x99);
                    }
                    if mode == SyncMode::TwoWay {
                        // MUST NEVER emit an unguarded ReplaceSubtree that silently wipes the modified descendant!
                        if matches!(
                            conflict_policy,
                            ConflictPolicy::MarkForReview | ConflictPolicy::PreferNewerMtime
                        ) {
                            assert!(
                                !outcome.plan.actions.iter().any(|a| matches!(a, Action::ReplaceSubtree { path, .. } if *path == slot)),
                                "I11 violated: unsafe ReplaceSubtree wiped independently modified descendant!"
                            );
                            let vis_b = match target_side {
                                Side::Left => harness.left_visible().await,
                                Side::Right => harness.right_visible().await,
                            };
                            assert_eq!(
                                vis_b.get(&rp("item/orig.txt")),
                                Some(&VisibleEntry::File(edited.clone())),
                                "I11 violated: modified descendant lost under {conflict_policy:?}"
                            );
                        }
                        if use_versioning {
                            let preserved = harness.all_preserved_file_bytes().await;
                            assert!(preserved.contains(replacement), "I11: replacement file lost");
                            assert!(preserved.contains(&edited), "I11: edited descendant lost");
                        }
                    }
                }
                I11TypeScenario::ReplacedSubtreeWithEscapedMove { replacement } => {
                    if mode == SyncMode::Update {
                        assert!(
                            outcome
                                .plan
                                .issues
                                .iter()
                                .any(|iss| matches!(&iss.kind, PlanIssueKind::UpdateTypeConflict { path, .. } if *path == slot))
                        );
                    } else {
                        // Step 3 §6.5.4: MUST NOT promote a Move whose `from` lies inside a
                        // directory scheduled for `ReplaceSubtree`!
                        assert!(
                            !outcome.plan.actions.iter().any(|a| matches!(
                                a,
                                Action::Move { from, .. } if from.is_descendant_of(&slot)
                            )),
                            "I5/I11 violated: promoted Move out of replaced subtree! actions={:?}",
                            outcome.plan.actions
                        );
                        assert_eq!(harness.left_visible().await, harness.right_visible().await);
                        let vis_t = match target_side {
                            Side::Left => harness.left_visible().await,
                            Side::Right => harness.right_visible().await,
                        };
                        assert_eq!(vis_t.get(&slot), Some(&VisibleEntry::File(replacement.clone())));
                        assert_eq!(
                            vis_t.get(&rp("escaped.txt")),
                            Some(&VisibleEntry::File(base_payload.clone()))
                        );
                    }
                }
            }

            // Whenever zero unresolved conflicts and zero issues remain, verify baseline + I1!
            if outcome.plan.conflicts.is_empty() && outcome.plan.issues.is_empty() {
                harness.assert_baseline_matches_live_hashes().await;
                let t4 = harness.clock.tick(4_000);
                harness.assert_idempotent_i1(t4).await;
            }
        });
    }
}

#[derive(Debug, Clone)]
enum CaseOnlyRenameScenario {
    FileCaseRename {
        nested: bool,
    },
    FileCaseRenamePlusEdit {
        new_payload: Vec<u8>,
    },
    DirCaseRename {
        child_payloads: Vec<Vec<u8>>,
        edit_first_child: bool,
    },
    CaseFoldSwap {
        payload_b: Vec<u8>,
    },
    /// `Straße.txt -> STRASSE.txt`: normal rename (`case_only == false`) on `UnicodeSimple`
    /// targets (`windows_ntfs`/`onedrive_business`/`fat32_usb`), and `case_only == true` 2-step
    /// rename on `UnicodeFull` targets (`macos_apfs`/`smb_nas`).
    SharpSRename,
}

fn arb_case_only_rename_scenario() -> impl Strategy<Value = CaseOnlyRenameScenario> {
    prop_oneof![
        3 => any::<bool>().prop_map(|nested| CaseOnlyRenameScenario::FileCaseRename { nested }),
        3 => non_empty_payload().prop_map(|new_payload| CaseOnlyRenameScenario::FileCaseRenamePlusEdit { new_payload }),
        3 => (prop::collection::vec(non_empty_payload(), 1..=3), any::<bool>())
            .prop_map(|(child_payloads, edit_first_child)| CaseOnlyRenameScenario::DirCaseRename {
                child_payloads,
                edit_first_child,
            }),
        2 => non_empty_payload().prop_map(|payload_b| CaseOnlyRenameScenario::CaseFoldSwap { payload_b }),
        2 => Just(CaseOnlyRenameScenario::SharpSRename),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I11(b):** Case-only file renames, case-only directory renames, case-only
    /// rename+edit (`Move { case_only: true }` + `Copy`), and case-fold swaps on ALL
    /// case-insensitive targets (`windows_ntfs`, `fat32_usb`, `onedrive_business`, `macos_apfs`,
    /// `smb_nas`) emit zero false `CaseCollision`s, preserve exact target casing and data, leave
    /// zero `.sumsync.case.*`/`.sumsync.swap.*` remnants, and satisfy I1.
    #[test]
    fn proptest_i11b_case_only_renames_on_case_insensitive_targets(
        preset in arb_i6_target_preset(),
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror)],
        use_versioning in any::<bool>(),
        base_payload in non_empty_payload(),
        scenario in arb_case_only_rename_scenario(),
    ) {
        run_async(async move {
            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };
            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i11b-case-only-renames",
                config,
                EndpointCapabilities::linux_ext4(),
                preset.build(),
            );
            let t0 = harness.clock.now();

            match &scenario {
                CaseOnlyRenameScenario::FileCaseRename { nested } => {
                    let p = if *nested { rp("sub/alpha.txt") } else { rp("café.txt") };
                    harness.left.seed_file(&p, base_payload.clone(), t0).expect("seed");
                }
                CaseOnlyRenameScenario::FileCaseRenamePlusEdit { .. } => {
                    harness.left.seed_file(&rp("notes.txt"), base_payload.clone(), t0).expect("seed");
                }
                CaseOnlyRenameScenario::DirCaseRename { child_payloads, .. } => {
                    for (i, bytes) in child_payloads.iter().enumerate() {
                        harness
                            .left
                            .seed_file(&rp(&format!("docs/p{i}.txt")), bytes.clone(), t0)
                            .expect("seed dir child");
                    }
                }
                CaseOnlyRenameScenario::CaseFoldSwap { payload_b } => {
                    let mut pb = payload_b.clone();
                    if pb == base_payload {
                        pb.push(0x42);
                    }
                    harness.left.seed_file(&rp("alpha.txt"), base_payload.clone(), t0).expect("seed alpha");
                    harness.left.seed_file(&rp("beta.txt"), pb, t0).expect("seed beta");
                }
                CaseOnlyRenameScenario::SharpSRename => {
                    harness
                        .left
                        .seed_file(&rp("Straße.txt"), base_payload.clone(), t0)
                        .expect("seed Straße.txt");
                }
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            let t2 = harness.clock.tick(6_000);
            match &scenario {
                CaseOnlyRenameScenario::FileCaseRename { nested } => {
                    let (from, to) = if *nested {
                        (rp("sub/alpha.txt"), rp("sub/Alpha.TXT"))
                    } else {
                        (rp("café.txt"), rp("CAFÉ.txt"))
                    };
                    let st = harness.left.stat(&from).await.expect("stat").expect("exists");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &from,
                            &to,
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("case-only file move");
                }
                CaseOnlyRenameScenario::FileCaseRenamePlusEdit { new_payload } => {
                    let st = harness.left.stat(&rp("notes.txt")).await.expect("stat").expect("exists");
                    assert!(
                        st.file_id.is_some(),
                        "I11b FileCaseRenamePlusEdit requires stable source file_id"
                    );
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("notes.txt"),
                            &rp("Notes.TXT"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("case-only move before edit");
                    let mut edited = new_payload.clone();
                    if edited == base_payload {
                        edited.push(0xAB);
                    }
                    let edited_entry = harness
                        .left
                        .edit_file_in_place(&rp("Notes.TXT"), edited, t2)
                        .expect("edit after case rename in place");
                    assert_eq!(
                        edited_entry.file_id, st.file_id,
                        "I11b: in-place edit must preserve file_id so grouped Move(case_only: true) + Copy executes"
                    );
                }
                CaseOnlyRenameScenario::DirCaseRename {
                    child_payloads,
                    edit_first_child,
                } => {
                    let st = harness.left.stat(&rp("docs")).await.expect("stat").expect("exists");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("docs"),
                            &rp("Docs"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("case-only dir move");
                    if *edit_first_child {
                        let mut edited = child_payloads[0].clone();
                        edited.push(0xEE);
                        harness
                            .left
                            .edit_file_in_place(&rp("Docs/p0.txt"), edited, t2)
                            .expect("edit child inside case-renamed dir in place");
                    }
                }
                CaseOnlyRenameScenario::CaseFoldSwap { .. } => {
                    // Swap `alpha.txt -> BETA.txt` and `beta.txt -> ALPHA.txt` on Linux preserving file_ids!
                    let sa = harness.left.stat(&rp("alpha.txt")).await.expect("stat").expect("a");
                    let sb = harness.left.stat(&rp("beta.txt")).await.expect("stat").expect("b");
                    let tmp = rp("swap_staging_tmp_user");
                    let moved_a = harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("alpha.txt"),
                            &tmp,
                            &ExpectedEntryState::from_entry(&sa),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("evacuate alpha");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("beta.txt"),
                            &rp("ALPHA.txt"),
                            &ExpectedEntryState::from_entry(&sb),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("beta -> ALPHA");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &tmp,
                            &rp("BETA.txt"),
                            &ExpectedEntryState::from_entry(&moved_a),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("tmp -> BETA");
                }
                CaseOnlyRenameScenario::SharpSRename => {
                    let st = harness
                        .left
                        .stat(&rp("Straße.txt"))
                        .await
                        .expect("stat")
                        .expect("exists");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("Straße.txt"),
                            &rp("STRASSE.txt"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("rename Straße -> STRASSE");
                }
            }

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I11b sync failed");
            assert_eq!(
                outcome.run.status,
                RunStatus::Completed,
                "I11b failed on {preset:?}: {:?}",
                outcome.run.error_summary
            );
            assert_5_stage_action_ordering(&outcome.plan.actions);

            // ZERO false CaseCollision issues!
            assert!(
                !outcome
                    .plan
                    .issues
                    .iter()
                    .any(|iss| matches!(iss.kind, PlanIssueKind::CaseCollision { .. })),
                "I11b violated on {preset:?}: false CaseCollision on {scenario:?}: {:?}",
                outcome.plan.issues
            );

            // Exact visible tree parity (including exact target casing!) & zero temp remnants.
            let left_vis = harness.left_visible().await;
            let right_vis = harness.right_visible().await;
            assert_eq!(
                left_vis, right_vis,
                "I11b violated on {preset:?}: target casing/content diverged for {scenario:?}"
            );
            harness.assert_no_temp_remnants();
            harness.assert_baseline_matches_live_hashes().await;

            // Assert exact planned Move / compound action_group_id shapes for every I11b scenario!
            match &scenario {
                CaseOnlyRenameScenario::FileCaseRename { nested } => {
                    let (from, to) = if *nested {
                        (rp("sub/alpha.txt"), rp("sub/Alpha.TXT"))
                    } else {
                        (rp("café.txt"), rp("CAFÉ.txt"))
                    };
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move {
                                side: Side::Right,
                                from: mf,
                                to: mt,
                                kind: EntryKind::File,
                                case_only: true,
                                ..
                            } if *mf == from && *mt == to
                        )),
                        "I11b violated on {preset:?}: expected case_only File Move {from} -> {to}, got {:?}",
                        outcome.plan.actions
                    );
                }
                CaseOnlyRenameScenario::FileCaseRenamePlusEdit { .. } => {
                    let move_gid = outcome.plan.actions.iter().find_map(|a| match a {
                        Action::Move {
                            side: Side::Right,
                            from,
                            to,
                            kind: EntryKind::File,
                            case_only: true,
                            action_group_id: Some(gid),
                            ..
                        } if *from == rp("notes.txt") && *to == rp("Notes.TXT") => Some(gid.as_str()),
                        _ => None,
                    });
                    assert!(
                        move_gid.is_some(),
                        "I11b violated on {preset:?}: FileCaseRenamePlusEdit must emit grouped Move(case_only: true), got {:?}",
                        outcome.plan.actions
                    );
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Copy {
                                from: Side::Left,
                                to: Side::Right,
                                path,
                                action_group_id,
                                ..
                            } if *path == rp("Notes.TXT") && action_group_id.as_deref() == move_gid
                        )),
                        "I11b violated on {preset:?}: FileCaseRenamePlusEdit must pair Move with Copy sharing action_group_id {move_gid:?}, got {:?}",
                        outcome.plan.actions
                    );
                }
                CaseOnlyRenameScenario::DirCaseRename { child_payloads, .. } => {
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move {
                                side: Side::Right,
                                from,
                                to,
                                kind: EntryKind::Directory,
                                case_only: true,
                                ..
                            } if *from == rp("docs") && *to == rp("Docs")
                        )),
                        "I11b violated on {preset:?}: DirCaseRename must emit case_only Directory Move docs -> Docs, got {:?}",
                        outcome.plan.actions
                    );
                    let base = harness.baseline();
                    assert!(base.contains_key(&rp("Docs")));
                    assert!(!base.contains_key(&rp("docs")));
                    for i in 0..child_payloads.len() {
                        assert!(base.contains_key(&rp(&format!("Docs/p{i}.txt"))));
                        assert!(!base.contains_key(&rp(&format!("docs/p{i}.txt"))));
                    }
                }
                CaseOnlyRenameScenario::CaseFoldSwap { .. } => {
                    let swap_moves = outcome
                        .plan
                        .actions
                        .iter()
                        .filter(|a| {
                            matches!(
                                a,
                                Action::Move {
                                    side: Side::Right,
                                    from,
                                    to,
                                    action_group_id: Some(_),
                                    ..
                                } if from.as_str().contains(".sumsync.swap.")
                                    || to.as_str().contains(".sumsync.swap.")
                            )
                        })
                        .count();
                    assert!(
                        swap_moves >= 4,
                        "I11b violated on {preset:?}: CaseFoldSwap must emit >= 4 grouped .sumsync.swap.* Moves, got {:?}",
                        outcome.plan.actions
                    );
                }
                CaseOnlyRenameScenario::SharpSRename => {
                    // Verify `case_only == preset.is_unicode_full()` per docs/specs/engine.md §6.5.1!
                    let expected_case_only = preset.is_unicode_full();
                    assert!(
                        outcome.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move {
                                side: Side::Right,
                                from,
                                to,
                                case_only,
                                ..
                            } if *from == rp("Straße.txt")
                                && *to == rp("STRASSE.txt")
                                && *case_only == expected_case_only
                        )),
                        "I11b violated on {preset:?}: expected Straße->STRASSE Move with case_only={expected_case_only}, got {:?}",
                        outcome.plan.actions
                    );
                }
            }

            let t4 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t4).await;
        });
    }

    /// **Invariant I11(b) — Volatile-`file_id` Case-Insensitive Source:** Case-only file/folder
    /// renames originating on `fat32_usb` (`file_id == None`, case-insensitive) targeting a
    /// case-insensitive endpoint (`windows_ntfs` / `onedrive_business` / `macos_apfs` / `smb_nas`)
    /// match via exact single-path case-insensitive correspondence (`docs/specs/engine.md` §6.5.1)
    /// without emitting false `CaseCollision` or losing data.
    #[test]
    fn proptest_i11b_case_only_rename_from_volatile_case_insensitive_source(
        preset in arb_i6_target_preset(),
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror)],
        rename_dir in any::<bool>(),
        payload in non_empty_payload(),
    ) {
        run_async(async move {
            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i11b-fat32-case-only",
                config,
                EndpointCapabilities::fat32_usb(),
                preset.build(),
            );
            // Explicitly enable volatile `file_id: None` on FAT32 source.
            harness.left = Arc::new(
                MemoryEndpoint::fat32_usb("left").with_job_id(&harness.job.job_id),
            );

            let t0 = harness.clock.now();
            if rename_dir {
                harness
                    .left
                    .seed_file(&rp("notes/item.txt"), payload.clone(), t0)
                    .expect("seed dir child");
            } else {
                harness
                    .left
                    .seed_file(&rp("report.txt"), payload.clone(), t0)
                    .expect("seed file");
            }

            let t1 = harness.clock.tick(4_000);
            let init = harness.sync_at(t1).await.expect("initial sync");
            assert_eq!(init.run.status, RunStatus::Completed);

            // Perform a 2-step case-only rename on FAT32 source (which has `supports_case_only_rename = false`).
            let (from, to) = if rename_dir {
                (rp("notes"), rp("Notes"))
            } else {
                (rp("report.txt"), rp("Report.TXT"))
            };
            let tmp = rp("user_case_stage_tmp");
            let st = harness.left.stat(&from).await.expect("stat").expect("exists");
            let moved = harness
                .left
                .move_entry_if_unchanged(
                    &from,
                    &tmp,
                    &ExpectedEntryState::from_entry(&st),
                    &ExpectedEntryState::absent(),
                )
                .await
                .expect("stage 1 on fat32");
            harness
                .left
                .move_entry_if_unchanged(
                    &tmp,
                    &to,
                    &ExpectedEntryState::from_entry(&moved),
                    &ExpectedEntryState::absent(),
                )
                .await
                .expect("stage 2 on fat32");

            let t2 = harness.clock.tick(6_000);
            let out = harness.sync_at(t2).await.expect("I11b volatile case-only sync");
            assert_eq!(out.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&out.plan.actions);
            assert!(
                !out.plan
                    .issues
                    .iter()
                    .any(|iss| matches!(iss.kind, PlanIssueKind::CaseCollision { .. })),
                "I11b violated on {preset:?}: false CaseCollision from FAT32 source: {:?}",
                out.plan.issues
            );
            assert!(
                out.plan.actions.iter().any(|a| matches!(
                    a,
                    Action::Move {
                        side: Side::Right,
                        from: mf,
                        to: mt,
                        case_only: true,
                        ..
                    } if *mf == from && *mt == to
                )),
                "I11b violated on {preset:?}: expected case_only Move {from} -> {to}, got {:?}",
                out.plan.actions
            );
            assert_eq!(harness.left_visible().await, harness.right_visible().await);
            harness.assert_no_temp_remnants();
            let t3 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t3).await;
        });
    }
}

/// Composable Unicode (NFC, NFD) filename pairs for Linux normalization collision testing (I11c).
const NFC_NFD_PAIRS: &[(&str, &str)] = &[
    ("caf\u{00e9}.txt", "cafe\u{0301}.txt"),
    ("na\u{00ef}ve.md", "nai\u{0308}ve.md"),
    ("r\u{00e9}sum\u{00e9}.bin", "re\u{0301}sume\u{0301}.bin"),
    ("\u{00fc}ber.dat", "u\u{0308}ber.dat"),
    ("\u{00e5}land.txt", "a\u{030a}land.txt"),
    ("\u{00f1}o\u{00f1}o.txt", "n\u{0303}o\u{00f1}o.txt"),
];

proptest! {
    #![proptest_config(chaos_proptest_config(40))]

    /// **Invariant I11(c):** Linux NFC/NFD normalization collisions (`simulate_normalization_collision`)
    /// emit `PlanIssueKind::NormalizationCollision`, fail closed without crashing mid-run, preserve
    /// BOTH raw NFC & NFD files untouched on Linux, never delete or overwrite a pre-existing
    /// baseline file at that normalized path on target, and allow unrelated siblings to sync cleanly.
    #[test]
    fn proptest_i11c_linux_nfc_nfd_normalization_collisions_fail_closed_without_data_loss(
        pair_idx in 0..NFC_NFD_PAIRS.len(),
        nested in any::<bool>(),
        pre_existing_baseline in any::<bool>(),
        delete_parent_on_opposite_side in any::<bool>(),
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        target_preset_idx in 0usize..6,
        nfc_bytes in non_empty_payload(),
        nfd_bytes_seed in non_empty_payload(),
        base_bytes in non_empty_payload(),
        sibling_bytes in non_empty_payload(),
    ) {
        run_async(async move {
            let mut nfd_bytes = nfd_bytes_seed;
            if nfd_bytes == nfc_bytes {
                nfd_bytes.push(0x33);
            }

            let right_caps = match target_preset_idx {
                0 => EndpointCapabilities::linux_ext4(),
                1 => EndpointCapabilities::windows_ntfs(),
                2 => EndpointCapabilities::macos_apfs(),
                3 => EndpointCapabilities::fat32_usb(),
                4 => EndpointCapabilities::onedrive_business(),
                _ => EndpointCapabilities::smb_nas(),
            };

            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning: VersioningPolicy::PermanentDelete,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new(
                "i11c-nfc-nfd-collision",
                config,
                EndpointCapabilities::linux_ext4(),
                right_caps,
            );

            let (nfc_name, nfd_name) = NFC_NFD_PAIRS[pair_idx];
            let parent = nested.then(|| rp("unicode_dir"));
            let norm_path = match &parent {
                Some(p) => p.join(nfc_name).expect("join nfc"),
                None => rp(nfc_name),
            };
            let sibling_path = match &parent {
                Some(p) => p.join("ok_sibling.txt").expect("join sibling"),
                None => rp("ok_sibling.txt"),
            };

            let t0 = harness.clock.now();
            if pre_existing_baseline {
                harness
                    .left
                    .seed_file(&norm_path, base_bytes.clone(), t0)
                    .expect("seed pre-existing nfc file");
                let t1 = harness.clock.tick(4_000);
                let init = harness.sync_at(t1).await.expect("initial baseline sync");
                assert_eq!(init.run.status, RunStatus::Completed);
            }

            // Inject raw NFC + NFD sibling collision on Linux Left alongside a healthy sibling.
            let t2 = harness.clock.tick(6_000);
            harness
                .left
                .simulate_normalization_collision_with_bytes(
                    parent.as_ref(),
                    nfc_name,
                    nfc_bytes.clone(),
                    nfd_name,
                    nfd_bytes.clone(),
                )
                .expect("simulate_normalization_collision_with_bytes");
            let deleted_parent_on_right =
                nested && pre_existing_baseline && mode == SyncMode::TwoWay && delete_parent_on_opposite_side;
            if deleted_parent_on_right {
                // Opposite side deletes the parent dir while Left has an NFC/NFD collision inside it:
                // Step 2 MUST preserve `unicode_dir` on Left so neither raw colliding file is lost!
                delete_subtree_on(&harness.right, &rp("unicode_dir")).await;
            } else {
                harness
                    .left
                    .seed_file(&sibling_path, sibling_bytes.clone(), t2)
                    .expect("seed healthy sibling");
            }

            let pre_baseline_entry = harness.baseline().get(&norm_path).cloned();

            let t3 = harness.clock.tick(6_000);
            let outcome = harness.sync_at(t3).await.expect("I11c sync must not crash");
            assert_eq!(outcome.run.status, RunStatus::Completed);
            assert_5_stage_action_ordering(&outcome.plan.actions);

            // Must emit `PlanIssueKind::NormalizationCollision` for `norm_path`.
            assert!(
                outcome.plan.issues.iter().any(|iss| matches!(
                    &iss.kind,
                    PlanIssueKind::NormalizationCollision {
                        side: Side::Left,
                        normalized_path,
                        ..
                    } if *normalized_path == norm_path
                )),
                "I11c violated: expected NormalizationCollision for {norm_path}, got {:?}",
                outcome.plan.issues
            );

            // BOTH raw NFC & NFD files on Linux Left MUST still retain their EXACT original bytes!
            let raw_nfc_segs: Vec<&str> = match &parent {
                Some(_) => vec!["unicode_dir", nfc_name],
                None => vec![nfc_name],
            };
            let raw_nfd_segs: Vec<&str> = match &parent {
                Some(_) => vec!["unicode_dir", nfd_name],
                None => vec![nfd_name],
            };
            assert_eq!(
                harness
                    .left
                    .read_raw_bytes(&raw_nfc_segs)
                    .expect("read raw nfc")
                    .as_deref(),
                Some(nfc_bytes.as_slice()),
                "I11c violated: raw NFC file bytes on Left were altered or lost"
            );
            assert_eq!(
                harness
                    .left
                    .read_raw_bytes(&raw_nfd_segs)
                    .expect("read raw nfd")
                    .as_deref(),
                Some(nfd_bytes.as_slice()),
                "I11c violated: raw NFD file bytes on Left were altered or lost"
            );

            // Target & baseline for `norm_path` MUST NOT be corrupted or deleted!
            let r_vis = harness.right_visible().await;
            if pre_existing_baseline {
                if deleted_parent_on_right {
                    // Left's `unicode_dir` MUST survive despite Right deleting it!
                    assert!(
                        harness.left_visible().await.contains_key(&rp("unicode_dir")),
                        "I11c violated: parent dir with NFC/NFD collision was deleted on Left"
                    );
                } else {
                    assert_eq!(
                        r_vis.get(&norm_path),
                        Some(&VisibleEntry::File(base_bytes)),
                        "I11c violated: pre-existing target file at {norm_path} was deleted or overwritten"
                    );
                }
                assert_eq!(
                    harness.baseline().get(&norm_path),
                    pre_baseline_entry.as_ref(),
                    "I11c violated: pre-existing baseline at {norm_path} was modified"
                );
            } else {
                assert!(
                    !r_vis.contains_key(&norm_path),
                    "I11c violated: colliding path {norm_path} leaked onto target"
                );
                assert!(!harness.baseline().contains_key(&norm_path));
            }

            // Healthy sibling MUST still sync cleanly!
            if !deleted_parent_on_right {
                assert_eq!(
                    r_vis.get(&sibling_path),
                    Some(&VisibleEntry::File(sibling_bytes))
                );
            }
            harness.assert_no_temp_remnants();
        });
    }
}

// =============================================================================
// Invariant I12 — Source Mid-Read Mutation & Split-Brain Lock Exclusion
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum I12TargetPreset {
    LinuxExt4,
    WindowsNtfs,
    Fat32Usb,
    OneDriveBusiness,
    NonAtomicWebDav,
}

impl I12TargetPreset {
    fn build(self) -> EndpointCapabilities {
        match self {
            Self::LinuxExt4 => EndpointCapabilities::linux_ext4(),
            Self::WindowsNtfs => EndpointCapabilities::windows_ntfs(),
            Self::Fat32Usb => EndpointCapabilities::fat32_usb(),
            Self::OneDriveBusiness => EndpointCapabilities::onedrive_business(),
            Self::NonAtomicWebDav => EndpointCapabilities::non_atomic_webdav(),
        }
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I12(a):** Mutating source mid-read (`mutate_source_during_read`) aborts target
    /// commit via `PreCommitHook`, emits `ExecutionEvent::SkippedConcurrentModification`, never
    /// corrupts target or updates baseline, leaves zero temp remnants, still syncs innocent
    /// sibling files, and converges cleanly to I1 on retry.
    #[test]
    fn proptest_i12a_source_mid_read_mutation_aborts_commit_without_corruption(
        preset in prop_oneof![
            Just(I12TargetPreset::LinuxExt4),
            Just(I12TargetPreset::WindowsNtfs),
            Just(I12TargetPreset::Fat32Usb),
            Just(I12TargetPreset::OneDriveBusiness),
            Just(I12TargetPreset::NonAtomicWebDav),
        ],
        mode in prop_oneof![Just(SyncMode::TwoWay), Just(SyncMode::Mirror), Just(SyncMode::Update)],
        source_side_pref in arb_side(),
        verify in prop_oneof![
            Just(VerifyPolicy::StreamHash),
            Just(VerifyPolicy::VerifyReadBack),
            Just(VerifyPolicy::SizeOnly),
        ],
        use_versioning in any::<bool>(),
        is_overwrite in any::<bool>(),
        same_size_mutation in any::<bool>(),
        old_bytes in non_empty_payload(),
        new_bytes_seed in non_empty_payload(),
        mutated_bytes_seed in non_empty_payload(),
        sibling_bytes in non_empty_payload(),
        after_bytes_raw in 0u64..128u64,
    ) {
        run_async(async move {
            let source_side = match mode {
                SyncMode::Mirror | SyncMode::Update => Side::Left,
                SyncMode::TwoWay => source_side_pref,
            };
            let target_side = source_side.other();

            // Ensure distinct payloads so corruption vs rollback is unambiguously detectable,
            // covering BOTH same-size (etag/mtime mutation) and different-size mid-read edits.
            let mut new_bytes = new_bytes_seed;
            if new_bytes == old_bytes {
                new_bytes.push(0xA1);
            }
            let mut mutated_bytes = if same_size_mutation {
                let mut same = new_bytes.clone();
                same[0] ^= 0xFF;
                if same == old_bytes {
                    let last = same.len() - 1;
                    same[last] ^= 0x55;
                }
                same
            } else {
                mutated_bytes_seed
            };
            if mutated_bytes == new_bytes || mutated_bytes == old_bytes {
                mutated_bytes.push(0xB2);
                mutated_bytes.push(0xC3);
            }

            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };

            let mut safety = permissive_safety();
            // On NonAtomicWebDav + PermanentDelete, opt in so overwrite actually executes and hits PreCommitHook.
            if matches!(preset, I12TargetPreset::NonAtomicWebDav) && !use_versioning {
                safety.allow_non_atomic_overwrite = true;
            }

            let config = JobConfig {
                mode,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: verify,
                safety,
                ..JobConfig::default()
            };

            let (left_caps, right_caps) = match source_side {
                Side::Left => (EndpointCapabilities::linux_ext4(), preset.build()),
                Side::Right => (preset.build(), EndpointCapabilities::linux_ext4()),
            };
            let mut harness = ChaosHarness::new("i12a-mid-read-mutation", config, left_caps, right_caps);
            let p = rp("changing.bin");
            let sib = rp("innocent.txt");

            let t0 = harness.clock.now();
            if is_overwrite {
                harness
                    .endpoint(source_side)
                    .seed_file(&p, old_bytes.clone(), t0)
                    .expect("seed baseline file");
                let t1 = harness.clock.tick(6_000);
                let init = harness.sync_at(t1).await.expect("initial sync");
                assert_eq!(init.run.status, RunStatus::Completed);
            }

            let pre_baseline_for_p = harness.baseline().get(&p).cloned();
            let t2 = harness.clock.tick(6_000);
            harness
                .endpoint(source_side)
                .seed_file(&p, new_bytes.clone(), t2)
                .expect("seed new version on source");
            harness
                .endpoint(source_side)
                .seed_file(&sib, sibling_bytes.clone(), t2)
                .expect("seed innocent sibling");

            let after_bytes = after_bytes_raw % ((new_bytes.len() as u64) + 1);
            harness
                .endpoint(source_side)
                .mutate_source_during_read(p.clone(), after_bytes, mutated_bytes.clone());

            let (emitter, events) = collect_events();
            let t3 = harness.clock.tick(6_000);
            let mut opts = harness.options_at(t3);
            opts.emitter = emitter;

            let out = harness
                .sync_with_options(opts)
                .await
                .expect("I12a sync must handle concurrent modification cleanly");
            assert_eq!(out.run.status, RunStatus::Completed);
            assert_eq!(
                out.actions_skipped_concurrent, 1,
                "I12a violated on {preset:?}: expected 1 skipped concurrent modification"
            );

            // Must emit `ExecutionEvent::SkippedConcurrentModification`.
            assert!(
                events.lock().expect("lock events").iter().any(|ev| matches!(
                    ev,
                    ExecutionEvent::SkippedConcurrentModification {
                        side,
                        path,
                        ..
                    } if *side == source_side && *path == p
                )),
                "I12a violated: missing SkippedConcurrentModification event for {p} on {source_side:?}"
            );

            // Target MUST NOT be corrupted!
            let target_vis = match target_side {
                Side::Left => harness.left_visible().await,
                Side::Right => harness.right_visible().await,
            };
            if is_overwrite {
                if !matches!(preset, I12TargetPreset::NonAtomicWebDav) || use_versioning {
                    assert_eq!(
                        target_vis.get(&p),
                        Some(&VisibleEntry::File(old_bytes.clone())),
                        "I12a violated on {preset:?}: target corrupted or not restored after mid-read source mutation"
                    );
                } else {
                    // On NonAtomicWebDav + PermanentDelete (explicitly opted-in non-atomic overwrite),
                    // target must never have been committed with baseline updated.
                    assert_eq!(
                        harness.baseline().get(&p),
                        pre_baseline_for_p.as_ref(),
                        "I12a violated: baseline updated after aborted non-atomic write"
                    );
                }
            } else {
                assert!(
                    !target_vis.contains_key(&p),
                    "I12a violated on {preset:?}: partial/aborted create committed to target!"
                );
            }

            // Baseline for `p` MUST NOT have been updated!
            assert_eq!(
                harness.baseline().get(&p),
                pre_baseline_for_p.as_ref(),
                "I12a violated: baseline updated for mid-read mutated file {p}"
            );

            // Innocent sibling MUST still have synced cleanly!
            assert_eq!(
                target_vis.get(&sib),
                Some(&VisibleEntry::File(sibling_bytes.clone()))
            );
            // Zero temp remnants on atomic endpoints (and cleaned up after abort).
            harness.assert_no_temp_remnants();

            // Follow-up retry sync (no further fault) converges to `mutated_bytes` and satisfies I1!
            let t4 = harness.clock.tick(6_000);
            let retry = harness.sync_at(t4).await.expect("I12a retry sync");
            assert_eq!(retry.run.status, RunStatus::Completed);
            assert_eq!(
                harness.right_visible().await.get(&p),
                Some(&VisibleEntry::File(mutated_bytes.clone()))
            );
            assert_eq!(
                harness.left_visible().await.get(&p),
                Some(&VisibleEntry::File(mutated_bytes))
            );
            harness.assert_no_temp_remnants();
            harness.assert_baseline_matches_live_hashes().await;

            let t5 = harness.clock.tick(4_000);
            harness.assert_idempotent_i1(t5).await;
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum SplitBrainWorkload {
    CopyNew,
    OverwriteExisting,
    DeleteExisting,
    MoveExisting,
    ReplaceSubtreeDirToFile,
}

#[derive(Debug, Clone, Copy)]
enum ProcessBMode {
    /// Process B acquires OS lock + SQLite lease (advancing `fencing_token`) and STILL holds it
    /// while stale Process A resumes.
    HoldsLeaseActive,
    /// Process B runs a complete `sync_endpoints` (advancing `fencing_token`, committing its own
    /// changes, and releasing `owner_id = NULL`) BEFORE stale Process A resumes.
    CompletesFullSyncAndReleases,
}

proptest! {
    #![proptest_config(chaos_proptest_config(32))]

    /// **Invariant I12(b) — Split-Brain Process A Pause Test:**
    /// 1. Process A acquires `OsJobLock` + SQLite `fencing_token = T_A`, passes
    ///    `verify_fencing_token`, and pauses deterministically mid-run.
    /// 2. While Process A is alive & paused (even if `now_ms` exceeds `lease_ttl_ms`), Process B
    ///    attempting `sync_endpoints` is IMMEDIATELY blocked by Layer-1 `OsJobLock` with
    ///    `RunnerError::JobAlreadyRunning`, leaving `fencing_token == T_A` and mutating nothing.
    /// 3. A simulated crash releases Process A's `OsJobLock`; Process B now advances
    ///    `fencing_token` to `T_B = T_A + 1` (either holding the lease active or completing a full
    ///    sync and releasing it).
    /// 4. Resuming stale Process A MUST abort with `RunnerError::LeaseLost { fencing_token: T_A }`,
    ///    emit `ExecutionEvent::LeaseLost` exactly once, and perform **ZERO** mutations to SQLite
    ///    or endpoints (visible trees, `.sumsync-versions`, `baseline_entries`, `job_locks`).
    #[test]
    fn proptest_i12b_split_brain_process_a_pause_os_lock_and_fencing_token_lease_lost(
        workload in prop_oneof![
            Just(SplitBrainWorkload::CopyNew),
            Just(SplitBrainWorkload::OverwriteExisting),
            Just(SplitBrainWorkload::DeleteExisting),
            Just(SplitBrainWorkload::MoveExisting),
            Just(SplitBrainWorkload::ReplaceSubtreeDirToFile),
        ],
        pause_point in prop_oneof![
            Just(SplitBrainPausePoint::AfterScan),
            Just(SplitBrainPausePoint::BeforeCopySourceStat),
            Just(SplitBrainPausePoint::InsideBeforeCommitPostStat),
        ],
        process_b_mode in prop_oneof![
            Just(ProcessBMode::HoldsLeaseActive),
            Just(ProcessBMode::CompletesFullSyncAndReleases),
        ],
        use_versioning in any::<bool>(),
        payload_init in non_empty_payload(),
        payload_a_seed in non_empty_payload(),
        payload_b_seed in non_empty_payload(),
    ) {
        run_async(async move {
            let mut payload_a = payload_a_seed;
            if payload_a == payload_init {
                payload_a.push(0xAA);
            }
            let mut payload_b = payload_b_seed;
            if payload_b == payload_a || payload_b == payload_init {
                payload_b.push(0xBB);
            }

            // `BeforeCopySourceStat` and `InsideBeforeCommitPostStat` hook `source.stat()` on
            // Copy actions; for Delete/Move/ReplaceSubtree (which do not run a Copy before their
            // first target mutation), pause at `AfterScan` strictly before any mutation begins.
            let effective_pause = match (workload, pause_point) {
                (
                    SplitBrainWorkload::CopyNew | SplitBrainWorkload::OverwriteExisting,
                    pp,
                ) => pp,
                (_, _) => SplitBrainPausePoint::AfterScan,
            };

            let versioning = if use_versioning {
                VersioningPolicy::MoveToTrashFolder {
                    folder_name: ".sumsync-versions".to_owned(),
                    retention_days: 30,
                }
            } else {
                VersioningPolicy::PermanentDelete
            };
            let config = JobConfig {
                mode: SyncMode::TwoWay,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                versioning,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy: VerifyPolicy::StreamHash,
                safety: permissive_safety(),
                ..JobConfig::default()
            };

            let locks_dir = TempLocksDir::new("split-brain");
            let mut harness = ChaosHarness::new(
                "i12b-split-brain",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            );

            // Establish baseline for workloads that need an existing file/dir.
            let t0 = harness.clock.now();
            match workload {
                SplitBrainWorkload::CopyNew => {
                    harness
                        .left
                        .seed_file(&rp("anchor.txt"), payload_init.clone(), t0)
                        .expect("seed anchor");
                }
                SplitBrainWorkload::OverwriteExisting
                | SplitBrainWorkload::DeleteExisting
                | SplitBrainWorkload::MoveExisting => {
                    harness
                        .left
                        .seed_file(&rp("target.bin"), payload_init.clone(), t0)
                        .expect("seed target");
                }
                SplitBrainWorkload::ReplaceSubtreeDirToFile => {
                    harness
                        .left
                        .seed_file(&rp("target/child.bin"), payload_init.clone(), t0)
                        .expect("seed dir child");
                }
            }

            let t1 = harness.clock.tick(4_000);
            let init_opts = SyncOptions {
                locks_dir_override: Some(locks_dir.path().to_path_buf()),
                now_ms_override: Some(t1),
                ..SyncOptions::default()
            };
            let init = harness.sync_with_options(init_opts).await.expect("initial sync");
            assert_eq!(init.run.status, RunStatus::Completed);
            let token_before_a = init.run.fencing_token;

            // Prepare Process A's workload on Left.
            let t2 = harness.clock.tick(6_000);
            match workload {
                SplitBrainWorkload::CopyNew => {
                    harness
                        .left
                        .seed_file(&rp("from_a.bin"), payload_a.clone(), t2)
                        .expect("seed from_a");
                }
                SplitBrainWorkload::OverwriteExisting => {
                    harness
                        .left
                        .seed_file(&rp("target.bin"), payload_a.clone(), t2)
                        .expect("overwrite target");
                }
                SplitBrainWorkload::DeleteExisting => {
                    delete_subtree_on(&harness.left, &rp("target.bin")).await;
                }
                SplitBrainWorkload::MoveExisting => {
                    let st = harness
                        .left
                        .stat(&rp("target.bin"))
                        .await
                        .expect("stat")
                        .expect("exists");
                    harness
                        .left
                        .move_entry_if_unchanged(
                            &rp("target.bin"),
                            &rp("moved_a.bin"),
                            &ExpectedEntryState::from_entry(&st),
                            &ExpectedEntryState::absent(),
                        )
                        .await
                        .expect("move target");
                }
                SplitBrainWorkload::ReplaceSubtreeDirToFile => {
                    delete_subtree_on(&harness.left, &rp("target")).await;
                    harness
                        .left
                        .seed_file(&rp("target"), payload_a.clone(), t2)
                        .expect("replace dir with file");
                }
            }

            // Acquire Process A's Layer-1 OS exclusive lock externally so we can simulate an
            // OS-level crash releasing A's lock independently while A's stale task remains paused.
            let os_lock_a = OsJobLock::acquire(locks_dir.path(), &harness.job.job_id)
                .expect("Process A acquires OsJobLock");

            let (paused_tx, paused_rx) = oneshot::channel();
            let resume_notify = Arc::new(Notify::new());

            // Wrap Left (source) with the deterministic pause hook AND wrap Right (target) with
            // an inert tracker so we verify zero post-resume mutating calls on BOTH sides.
            let left_wrap = Arc::new(PauseableEndpoint::new(
                Arc::clone(&harness.left),
                effective_pause,
                paused_tx,
                Arc::clone(&resume_notify),
            ));
            let (dummy_tx, _dummy_rx) = oneshot::channel();
            let right_wrap = Arc::new(PauseableEndpoint::new(
                Arc::clone(&harness.right),
                SplitBrainPausePoint::InsideBeforeCommitPostStat,
                dummy_tx,
                Arc::new(Notify::new()),
            ));
            // Disarm right_wrap so it only tracks post-resume mutations and never pauses.
            right_wrap.armed.store(false, Ordering::Release);

            let left_for_a = Arc::clone(&left_wrap) as Arc<dyn StorageEndpoint>;
            let right_for_a = Arc::clone(&right_wrap) as Arc<dyn StorageEndpoint>;

            let (emitter_a, events_a) = collect_events();
            let t_a = harness.clock.tick(6_000);
            let store_a = Arc::clone(&harness.store);
            let job_a = harness.job.clone();
            let opts_a = SyncOptions {
                locks_dir_override: None, // `os_lock_a` models Process A's Layer-1 OS lock.
                lease_ttl_ms: 60_000,
                now_ms_override: Some(t_a),
                emitter: emitter_a,
                ..SyncOptions::default()
            };

            // Launch Process A and wait deterministically (with fail-fast select) until it pauses
            // AFTER acquiring lease & passing `verify_fencing_token`.
            let mut handle_a = tokio::spawn(async move {
                sync_endpoints(store_a, &job_a, left_for_a, right_for_a, opts_a).await
            });

            tokio::select! {
                res = paused_rx => {
                    res.expect("Process A must reach deterministic pause point");
                }
                early = &mut handle_a => {
                    panic!(
                        "Process A exited before reaching pause point {effective_pause:?} on {workload:?}: {early:?}"
                    );
                }
            }

            // Confirm Process A holds fencing_token == token_before_a + 1.
            let token_a = {
                let guard = harness.store.lock().expect("lock store");
                let lock = guard
                    .get_job_lock(&harness.job.job_id)
                    .expect("get_job_lock")
                    .expect("lock row must exist");
                assert!(lock.owner_id.is_some());
                lock.fencing_token
            };
            assert_eq!(token_a, token_before_a + 1);

            // -----------------------------------------------------------------
            // Phase 1: While Process A is ALIVE and PAUSED (holding `os_lock_a`),
            // Process B MUST be immediately blocked by Layer-1 `OsJobLock` EVEN IF
            // `now_ms` is far past `lease_ttl_ms`!
            // -----------------------------------------------------------------
            let t_b_blocked = t_a + 600_000;
            let b_blocked_opts = SyncOptions {
                locks_dir_override: Some(locks_dir.path().to_path_buf()),
                now_ms_override: Some(t_b_blocked),
                ..SyncOptions::default()
            };
            let b_blocked_err = harness
                .sync_with_options(b_blocked_opts)
                .await
                .expect_err("I12 violated: Process B must be blocked by OsJobLock while A is alive");
            assert!(
                matches!(b_blocked_err, RunnerError::JobAlreadyRunning { .. }),
                "I12 violated: expected JobAlreadyRunning, got {b_blocked_err:?}"
            );
            // Fencing token MUST NOT have been incremented by blocked Process B!
            let token_still_a = harness
                .store
                .lock()
                .expect("lock store")
                .get_job_lock(&harness.job.job_id)
                .expect("get_job_lock")
                .expect("lock row")
                .fencing_token;
            assert_eq!(
                token_still_a, token_a,
                "I12 violated: blocked Process B advanced SQLite fencing_token"
            );

            // -----------------------------------------------------------------
            // Phase 2: Simulated crash releases Process A's OS lock -> Process B
            // acquires OS lock and advances `fencing_token` to `T_B = T_A + 1`.
            // -----------------------------------------------------------------
            drop(os_lock_a);

            let t_b_run = t_a + 10_000;
            let mut held_b_lock_and_lease = None;
            let mut process_b_run_id: Option<String> = None;

            match process_b_mode {
                ProcessBMode::HoldsLeaseActive => {
                    let os_lock_b = OsJobLock::acquire(locks_dir.path(), &harness.job.job_id)
                        .expect("Process B acquires OS lock after simulated A crash");
                    let lease_b = harness
                        .store
                        .lock()
                        .expect("lock store")
                        .acquire_lease(&harness.job.job_id, "process-b-owner", 60_000, t_b_run)
                        .expect("Process B supersedes SQLite lease");
                    assert_eq!(lease_b.fencing_token, token_a + 1);
                    // Process B also writes an independent file on Right so we verify A never corrupts it.
                    harness
                        .right
                        .seed_file(&rp("written_by_b.bin"), payload_b.clone(), t_b_run)
                        .expect("Process B writes independent file");
                    held_b_lock_and_lease = Some((os_lock_b, lease_b));
                }
                ProcessBMode::CompletesFullSyncAndReleases => {
                    harness
                        .right
                        .seed_file(&rp("written_by_b.bin"), payload_b.clone(), t_b_run)
                        .expect("Process B seeds independent file");
                    let b_opts = SyncOptions {
                        locks_dir_override: Some(locks_dir.path().to_path_buf()),
                        now_ms_override: Some(t_b_run + 2_000),
                        ..SyncOptions::default()
                    };
                    let b_out = harness
                        .sync_with_options(b_opts)
                        .await
                        .expect("Process B full sync succeeds after A's OS lock dropped");
                    assert_eq!(b_out.run.status, RunStatus::Completed);
                    assert_eq!(b_out.run.fencing_token, token_a + 1);
                    process_b_run_id = Some(b_out.run.run_id);
                }
            }

            let token_b = token_a + 1;

            // Snapshot complete endpoint & SQLite state right BEFORE stale Process A resumes!
            let post_b_left_vis = harness.left_visible().await;
            let post_b_right_vis = harness.right_visible().await;
            let post_b_left_ver = versioned_files(&harness.left, harness.version_folder()).await;
            let post_b_right_ver = versioned_files(&harness.right, harness.version_folder()).await;
            let post_b_baseline = harness.baseline();
            let post_b_run_record = process_b_run_id
                .as_deref()
                .map(|id| harness.run_record(id));

            // Also verify directly that any stale SQLite fenced mutation with `token_a` is rejected!
            {
                let stale_lease = sumsync_state::JobLease {
                    job_id: harness.job.job_id.clone(),
                    owner_id: "stale-a-direct".to_owned(),
                    fencing_token: token_a,
                    acquired_at_ms: t_a,
                    lease_ttl_ms: 60_000,
                };
                let mut guard = harness.store.lock().expect("lock store");
                assert!(matches!(
                    guard.verify_lease(&stale_lease),
                    Err(StateError::LeaseLost { fencing_token, .. }) if fencing_token == token_a
                ));
                assert!(matches!(
                    guard.apply_baseline_mutations(
                        &stale_lease,
                        &[BaselineMutation::Delete(rp("anchor.txt"))]
                    ),
                    Err(StateError::LeaseLost { fencing_token, .. }) if fencing_token == token_a
                ));
                assert!(matches!(
                    guard.update_sync_run(
                        &stale_lease,
                        "nonexistent-stale-run",
                        RunStatus::Completed,
                        SyncRunCounters::default(),
                        Some(t_b_run + 5_000),
                        None,
                    ),
                    Err(StateError::LeaseLost { fencing_token, .. }) if fencing_token == token_a
                ));
            }

            // -----------------------------------------------------------------
            // Phase 3: Resume stale Process A -> MUST abort with `RunnerError::LeaseLost`
            // without mutating SQLite or visible endpoints!
            // -----------------------------------------------------------------
            left_wrap.start_tracking_post_resume_mutations();
            right_wrap.start_tracking_post_resume_mutations();
            resume_notify.notify_one();

            let res_a = handle_a.await.expect("join Process A task");
            match res_a {
                Err(RunnerError::LeaseLost {
                    job_id,
                    fencing_token,
                }) => {
                    assert_eq!(job_id, harness.job.job_id);
                    assert_eq!(
                        fencing_token, token_a,
                        "I12 violated: LeaseLost reported wrong fencing_token"
                    );
                }
                other => {
                    panic!(
                        "I12 violated: stale Process A must abort with RunnerError::LeaseLost, got {other:?}"
                    );
                }
            }

            // `ExecutionEvent::LeaseLost` MUST be emitted exactly once for Process A!
            let lease_lost_events: Vec<_> = events_a
                .lock()
                .expect("lock events_a")
                .iter()
                .filter(|ev| {
                    matches!(
                        ev,
                        ExecutionEvent::LeaseLost {
                            job_id,
                            fencing_token,
                        } if *job_id == harness.job.job_id && *fencing_token == token_a
                    )
                })
                .cloned()
                .collect();
            assert_eq!(
                lease_lost_events.len(),
                1,
                "I12 violated: expected exactly 1 ExecutionEvent::LeaseLost, got {lease_lost_events:?}"
            );

            // ZERO post-resume endpoint mutations on BOTH Left and Right!
            assert_eq!(
                left_wrap.post_resume_mutating_ops(),
                0,
                "I12 violated: stale Process A issued mutating Left calls after resuming"
            );
            assert_eq!(
                right_wrap.post_resume_mutating_ops(),
                0,
                "I12 violated: stale Process A issued mutating Right calls after resuming"
            );

            // Visible trees, `.sumsync-versions`, `baseline_entries`, `job_locks`, and Process B's
            // run record MUST be 100% identical to the pre-resume post-B snapshot!
            assert_eq!(
                harness.left_visible().await,
                post_b_left_vis,
                "I12 violated: stale Process A mutated Left visible tree after LeaseLost"
            );
            assert_eq!(
                harness.right_visible().await,
                post_b_right_vis,
                "I12 violated: stale Process A mutated Right visible tree after LeaseLost"
            );
            assert_eq!(
                versioned_files(&harness.left, harness.version_folder()).await,
                post_b_left_ver,
                "I12 violated: stale Process A mutated Left .sumsync-versions after LeaseLost"
            );
            assert_eq!(
                versioned_files(&harness.right, harness.version_folder()).await,
                post_b_right_ver,
                "I12 violated: stale Process A mutated Right .sumsync-versions after LeaseLost"
            );
            assert_eq!(
                harness.baseline(),
                post_b_baseline,
                "I12 violated: stale Process A mutated SQLite baseline_entries after LeaseLost"
            );

            // SQLite `job_locks` MUST still reflect Process B's `fencing_token == token_b`!
            let lock_after = harness
                .store
                .lock()
                .expect("lock store")
                .get_job_lock(&harness.job.job_id)
                .expect("get_job_lock")
                .expect("lock row");
            assert_eq!(lock_after.fencing_token, token_b);
            if matches!(process_b_mode, ProcessBMode::HoldsLeaseActive) {
                assert_eq!(
                    lock_after.owner_id.as_deref(),
                    Some("process-b-owner"),
                    "I12 violated: stale Process A released Process B's active SQLite lease!"
                );
            }
            if let (Some(b_id), Some(expected_b_run)) = (&process_b_run_id, &post_b_run_record) {
                assert_eq!(&harness.run_record(b_id), expected_b_run);
            }

            // Clean up Process B's held lease if still active.
            if let Some((os_lock_b, lease_b)) = held_b_lock_and_lease {
                harness
                    .store
                    .lock()
                    .expect("lock store")
                    .release_lease(&lease_b)
                    .expect("release B lease");
                drop(os_lock_b);
            }

            // Ensure no visible paths contain temp prefixes, and verify a subsequent clean Process C
            // sync recovers any stale temp/in_progress rows from crashed Process A and converges to I1!
            let post_snap = harness.right.snapshot().expect("snapshot");
            let stray_non_tmp: Vec<_> = post_snap
                .entries
                .keys()
                .filter(|p| {
                    !is_temp_path(p)
                        && !post_b_right_vis.contains_key(*p)
                        && !post_b_right_ver.contains_key(*p)
                })
                .cloned()
                .collect();
            assert!(
                stray_non_tmp.is_empty()
                    || stray_non_tmp
                        .iter()
                        .all(|p| p.segments().next() == Some(harness.version_folder())),
                "I12 violated: unexpected stray non-temp entries after stale A abort: {stray_non_tmp:?}"
            );

            let t_c = t_b_run + 20_000;
            let c_opts = SyncOptions {
                locks_dir_override: Some(locks_dir.path().to_path_buf()),
                now_ms_override: Some(t_c),
                ..SyncOptions::default()
            };
            let c_out = harness
                .sync_with_options(c_opts)
                .await
                .expect("Process C post-split-brain recovery sync");
            assert_eq!(c_out.run.status, RunStatus::Completed);
            assert_eq!(c_out.run.fencing_token, token_b + 1);
            harness.assert_no_temp_remnants();
            if c_out.plan.conflicts.is_empty() && c_out.plan.issues.is_empty() {
                harness.assert_idempotent_i1(t_c + 4_000).await;
            }
        });
    }
}
