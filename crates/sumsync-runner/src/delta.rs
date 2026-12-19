//! DAG-clean `/delta` merge, `remote_item_index` maintenance, `enumerate_subtree_by_id`
//! backfill for newly moved-in folders, and `HTTP 410` (`CursorExpired`) recovery
//! (`docs/specs/onedrive.md` §5.2).
//!
//! # Architecture
//! - `sumsync-onedrive` performs ZERO SQLite operations and returns pathless
//!   [`DeltaBatch`] payloads.
//! - This module loads `remote_item_index` from `sumsync-state` (skipping the load and wiping
//!   the table on `is_full_reset`), merges the delta in memory while tracking out-of-scope
//!   ancestor chains, reconstructs `RelPath` top-down from `root_item_id`, omits entries whose
//!   parent chain no longer reaches `root_item_id` (treated as deleted from scope), invokes
//!   [`StorageEndpoint::enumerate_subtree_by_id`] for newly moved-in folders with zero SQLite
//!   locks held during HTTP I/O, and commits the updated `remote_item_index` +
//!   `endpoint_cursors.delta_cursor` in **one short SQLite transaction**.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sumsync_model::{
    CompiledFilterRules, DeltaBatch, DeltaItem, DirectoryPruneDecision, EndpointCapabilities,
    EndpointSnapshot, EntryKind, FileEntry, RelPath, RemoteItemMetadata, RootInfo, ScanIssue, Side,
};
use sumsync_state::{EndpointCursor, RemoteItemRecord, StateStore, UpsertRemoteItem};
use sumsync_storage::{ScanOptions, ScanResult, StorageEndpoint, StorageError};
use tokio_util::sync::CancellationToken;

use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::lock::LeaseMonitor;

/// In-memory representation of a single `remote_item_index` entry during delta merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRemoteItem {
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    /// Reconstructed path relative to `root_item_id`, or `None` when out-of-scope (including
    /// `root_item_id` itself and out-of-scope ancestor chains above/outside the sync root).
    pub rel_path: Option<RelPath>,
    pub metadata: RemoteItemMetadata,
}

impl IndexedRemoteItem {
    fn from_record(rec: &RemoteItemRecord) -> Self {
        Self {
            item_id: rec.item_id.clone(),
            parent_id: rec.parent_id.clone(),
            name: rec.name.clone(),
            rel_path: rec.rel_path.clone(),
            metadata: rec.metadata.clone(),
        }
    }

    fn to_upsert(&self) -> UpsertRemoteItem {
        UpsertRemoteItem {
            item_id: self.item_id.clone(),
            parent_id: self.parent_id.clone(),
            name: self.name.clone(),
            rel_path: self.rel_path.clone(),
            metadata: self.metadata.clone(),
        }
    }

    /// Returns `true` if this entry can be persisted in `sumsync-state`'s `remote_item_index`
    /// (which requires non-empty `item_id` and `name`).
    fn is_persistable(&self) -> bool {
        !self.item_id.is_empty() && !self.name.is_empty()
    }
}

/// Phase-1 result of merging a [`DeltaBatch`] into `remote_item_index` before invoking
/// [`StorageEndpoint::enumerate_subtree_by_id`] for any newly moved-in folders.
#[derive(Debug, Clone)]
pub struct PreparedDeltaMerge {
    is_full_reset: bool,
    new_cursor: String,
    initial_issues: Vec<ScanIssue>,
    root_item_id: String,
    prev_by_id: HashMap<String, IndexedRemoteItem>,
    working: HashMap<String, IndexedRemoteItem>,
    batch_active_ids: HashSet<String>,
    folders_to_enumerate: Vec<String>,
    folder_paths: HashMap<String, RelPath>,
}

impl PreparedDeltaMerge {
    /// Returns the sorted list of top-most newly moved-in folder `item_id`s whose children must
    /// be enumerated via [`StorageEndpoint::enumerate_subtree_by_id`].
    ///
    /// Always empty when `is_full_reset == true` because an initial full `/delta` already returns
    /// every item in the drive. Folders already covered by a `ScanIssue::PermissionDenied`
    /// directory barrier in the batch are also excluded.
    pub fn folders_to_enumerate(&self) -> &[String] {
        &self.folders_to_enumerate
    }

    /// Returns the tentative [`RelPath`] of a folder returned by [`Self::folders_to_enumerate`],
    /// used to emit an unreadable directory barrier (`ScanIssue::PermissionDenied`, Invariant I10)
    /// if `enumerate_subtree_by_id` fails with [`StorageError::PermissionDenied`].
    pub fn folder_rel_path(&self, folder_id: &str) -> Option<&RelPath> {
        self.folder_paths.get(folder_id)
    }

    /// Returns `true` if this merge came from a full reset (`cursor == None` or `HTTP 410`).
    pub const fn is_full_reset(&self) -> bool {
        self.is_full_reset
    }

    /// Completes Phase 2 of the delta merge after fetching descendants for every folder in
    /// [`Self::folders_to_enumerate`], reconstructing final `RelPath`s top-down from
    /// `root_item_id`, building the [`EndpointSnapshot`], and computing the minimal SQLite
    /// `upserts` + `deleted_item_ids` diff.
    pub fn finalize(self, enumerated_subtrees: Vec<(String, Vec<DeltaItem>)>) -> DeltaMergeResult {
        self.finalize_with_issues(enumerated_subtrees, Vec::new())
    }

    /// Completes Phase 2 of the delta merge while appending any non-fatal [`ScanIssue`]s observed
    /// during `enumerate_subtree_by_id` (such as [`ScanIssue::PermissionDenied`] unreadable
    /// directory barriers for Invariant I10).
    pub fn finalize_with_issues(
        self,
        enumerated_subtrees: Vec<(String, Vec<DeltaItem>)>,
        extra_issues: Vec<ScanIssue>,
    ) -> DeltaMergeResult {
        self.finalize_pruned(enumerated_subtrees, extra_issues, None)
    }

    /// Like [`Self::finalize_with_issues`], additionally pruning the resulting
    /// [`EndpointSnapshot`] with `prune_rules` (`docs/specs/runner.md` §8.7, issue #104).
    ///
    /// Pruning affects ONLY the snapshot: descendants of directories classified as pruned
    /// are not materialized, and user-excluded ones are recorded in
    /// `pruned_excluded_dirs`. The `remote_item_index` diff (`upserts` /
    /// `deleted_item_ids`) always covers every item so the index stays faithful to the
    /// delta cursor and a later filter change sees previously excluded items immediately.
    #[allow(clippy::too_many_lines)]
    pub fn finalize_pruned(
        mut self,
        enumerated_subtrees: Vec<(String, Vec<DeltaItem>)>,
        extra_issues: Vec<ScanIssue>,
        prune_rules: Option<&CompiledFilterRules>,
    ) -> DeltaMergeResult {
        let mut enumerated_folder_ids = Vec::with_capacity(enumerated_subtrees.len());

        for (folder_id, raw_children) in enumerated_subtrees {
            enumerated_folder_ids.push(folder_id.clone());

            let dedup_children = deduplicate_last(raw_children);
            let mut enumerated_active_ids: HashSet<String> =
                HashSet::with_capacity(dedup_children.len());
            let mut enumerated_deleted_ids: HashSet<String> = HashSet::new();

            for child in &dedup_children {
                if child.deleted || child.metadata.is_none() {
                    enumerated_deleted_ids.insert(child.item_id.clone());
                } else {
                    enumerated_active_ids.insert(child.item_id.clone());
                }
            }

            // Prune stale pre-enumeration descendants under `folder_id` that were NOT returned
            // by live `enumerate_subtree_by_id(folder_id)` and NOT actively updated in this delta
            // batch (prevents ghost files when a folder was modified while out of scope and later
            // moved back into scope).
            let stale_descendants: Vec<String> = self
                .working
                .keys()
                .filter(|id| {
                    **id != folder_id
                        && !enumerated_active_ids.contains(*id)
                        && !self.batch_active_ids.contains(*id)
                        && has_ancestor(&self.working, id, &folder_id)
                })
                .cloned()
                .collect();
            for stale_id in stale_descendants {
                self.working.remove(&stale_id);
            }

            for child in dedup_children {
                // Ignore any cyclic self-echo of `folder_id` inside its own subtree enumeration so
                // a malformed backend response can never delete or re-parent `folder_id` and drop
                // the enumerated subtree from scope.
                if child.item_id == folder_id {
                    continue;
                }
                if child.deleted || child.metadata.is_none() {
                    self.working.remove(&child.item_id);
                    continue;
                }
                let Some(meta) = child.metadata else {
                    continue;
                };
                self.working.insert(
                    child.item_id.clone(),
                    IndexedRemoteItem {
                        item_id: child.item_id,
                        parent_id: child.parent_id,
                        name: child.name,
                        rel_path: None,
                        metadata: meta,
                    },
                );
            }

            if !enumerated_deleted_ids.is_empty() {
                prune_descendants_of_deleted(&mut self.working, &enumerated_deleted_ids);
            }
        }

        let mut issues = self.initial_issues;
        issues.extend(extra_issues);
        let snapshot = reconstruct_index_and_snapshot(
            &self.root_item_id,
            &mut self.working,
            &mut issues,
            prune_rules,
        );

        let (upserts, deleted_item_ids) =
            compute_index_diff(self.is_full_reset, &self.prev_by_id, &self.working);

        DeltaMergeResult {
            snapshot,
            is_full_reset: self.is_full_reset,
            new_cursor: self.new_cursor,
            upserts,
            deleted_item_ids,
            enumerated_folder_ids,
        }
    }
}

/// Complete output of merging a [`DeltaBatch`] (and any enumerated subtrees) into
/// `remote_item_index`.
#[derive(Debug, Clone)]
pub struct DeltaMergeResult {
    pub snapshot: EndpointSnapshot,
    pub is_full_reset: bool,
    pub new_cursor: String,
    pub upserts: Vec<UpsertRemoteItem>,
    pub deleted_item_ids: Vec<String>,
    pub enumerated_folder_ids: Vec<String>,
}

/// Result of scanning a single endpoint (either `Full` or merged `Delta`).
#[derive(Debug, Clone)]
pub(crate) struct ScannedEndpoint {
    pub snapshot: EndpointSnapshot,
    /// `true` when `endpoint_cursors` (and `remote_item_index`) were already committed in one
    /// atomic SQLite transaction during the delta merge.
    pub cursor_committed: bool,
    /// Optional cursor returned by a `ScanResult::Full` scan.
    pub full_scan_cursor: Option<String>,
}

/// Phase 1 of the pure in-memory `/delta` merge (`docs/specs/onedrive.md` §5.2).
///
/// - When `batch.is_full_reset` is `true`, ignores `prev_records` (the caller wipes
///   `remote_item_index` atomically on commit).
/// - Deduplicates `batch.items` keeping the **last** occurrence per `item_id`.
/// - Replaces updated entries wholesale so missing `cTag` in `/delta` NEVER inherits a stale
///   `cTag` from `prev_records`.
/// - Tracks out-of-scope ancestor chains (`rel_path == None`) and prunes descendants of
///   explicitly deleted folders.
/// - Identifies top-most newly moved-in folders that need [`StorageEndpoint::enumerate_subtree_by_id`].
pub fn prepare_delta_merge(
    prev_records: &[RemoteItemRecord],
    root_item_id: &str,
    batch: DeltaBatch,
) -> PreparedDeltaMerge {
    let prev_by_id: HashMap<String, IndexedRemoteItem> = if batch.is_full_reset {
        HashMap::new()
    } else {
        prev_records
            .iter()
            .map(|rec| (rec.item_id.clone(), IndexedRemoteItem::from_record(rec)))
            .collect()
    };

    let mut working: HashMap<String, IndexedRemoteItem> = prev_by_id.clone();
    let dedup_items = deduplicate_last(batch.items);

    let mut explicitly_deleted_ids: HashSet<String> = HashSet::new();
    let mut batch_active_ids: HashSet<String> = HashSet::with_capacity(dedup_items.len());

    for item in dedup_items {
        if item.deleted || item.metadata.is_none() {
            working.remove(&item.item_id);
            explicitly_deleted_ids.insert(item.item_id);
        } else if let Some(meta) = item.metadata {
            batch_active_ids.insert(item.item_id.clone());
            working.insert(
                item.item_id.clone(),
                IndexedRemoteItem {
                    item_id: item.item_id,
                    parent_id: item.parent_id,
                    name: item.name,
                    rel_path: None,
                    metadata: meta,
                },
            );
        }
    }

    if !explicitly_deleted_ids.is_empty() {
        prune_descendants_of_deleted(&mut working, &explicitly_deleted_ids);
    }

    let (folders_to_enumerate, folder_paths) = if batch.is_full_reset {
        (Vec::new(), HashMap::new())
    } else {
        find_newly_in_scope_folders(root_item_id, &prev_by_id, &working, &batch.issues)
    };

    PreparedDeltaMerge {
        is_full_reset: batch.is_full_reset,
        new_cursor: batch.new_cursor,
        initial_issues: batch.issues,
        root_item_id: root_item_id.to_owned(),
        prev_by_id,
        working,
        batch_active_ids,
        folders_to_enumerate,
        folder_paths,
    }
}

/// Reconstructs an [`EndpointSnapshot`] from a full-reset [`DeltaBatch`] without SQLite state.
pub(crate) fn reconstruct_full_reset_snapshot(
    root_item_id: &str,
    batch: DeltaBatch,
    prune_rules: Option<&CompiledFilterRules>,
) -> EndpointSnapshot {
    debug_assert!(batch.is_full_reset);
    let prepared = prepare_delta_merge(&[], root_item_id, batch);
    prepared
        .finalize_pruned(Vec::new(), Vec::new(), prune_rules)
        .snapshot
}

/// Scans `endpoint` using persisted `endpoint_cursors` and `remote_item_index` under an active
/// [`LeaseMonitor`], performing ZERO SQLite write transactions during HTTP I/O:
///
/// 1. Briefly reads persisted `EndpointCursor` (dropping the SQLite lock before HTTP I/O).
/// 2. Calls `endpoint.scan_with_options(cursor, scan_options)` — on
///    [`StorageError::CursorExpired`] (`HTTP 410 Gone`), briefly clears `delta_cursor` in
///    SQLite and re-runs the scan with `cursor = None`.
/// 3. For [`ScanResult::Delta`]: loads `remote_item_index` (when `!is_full_reset`), runs
///    in-memory merge, invokes `endpoint.enumerate_subtree_by_id` for any newly moved-in folders
///    (with zero SQLite locks held), and commits updated `remote_item_index` +
///    `endpoint_cursors.delta_cursor` in **one short fenced SQLite transaction**.
///
/// `scan_options.prune_rules` prunes only the returned [`EndpointSnapshot`]; the committed
/// `remote_item_index` always stays complete (`docs/specs/runner.md` §8.7).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn scan_endpoint_with_state_fenced(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    side: Side,
    endpoint: &dyn StorageEndpoint,
    root: &RootInfo,
    caps: &EndpointCapabilities,
    scan_options: &ScanOptions,
    now_ms: i64,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<ScannedEndpoint, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let lease = lease_monitor.lease();
    let saved_cursor = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get_endpoint_cursor(&lease.job_id, side)?
    };

    let active_cursor = usable_delta_cursor(saved_cursor.as_ref(), root, caps);

    // Phase A: Network / endpoint scan (NO SQLite lock held).
    let scan_result = match endpoint
        .scan_with_options(active_cursor.as_deref(), scan_options)
        .await
    {
        Ok(res) => res,
        Err(StorageError::CursorExpired) if active_cursor.is_some() => {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            lease_monitor.verify(store, emitter)?;
            {
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .clear_delta_cursor(lease, side)
                    .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
            }
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            endpoint.scan_with_options(None, scan_options).await?
        }
        Err(err) => return Err(RunnerError::Storage(err)),
    };

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    match scan_result {
        ScanResult::Full {
            snapshot,
            new_cursor,
        } => Ok(ScannedEndpoint {
            snapshot,
            cursor_committed: false,
            full_scan_cursor: new_cursor,
        }),
        ScanResult::Delta(batch) => {
            // Unmounted / empty root (e.g. `MemoryEndpoint::simulate_unmounted_root`, Invariant I8):
            // `probe_root` returns `root_id: None` with an empty `DeltaBatch`. Return an empty
            // snapshot without overwriting persisted `remote_item_index` / `endpoint_cursors` so
            // `sumsync-engine`'s `PossibleUnmountedRoot` circuit breaker triggers cleanly.
            let Some(root_item_id) = root.root_id.as_deref().filter(|id| !id.trim().is_empty())
            else {
                if batch.items.is_empty() {
                    return Ok(ScannedEndpoint {
                        snapshot: EndpointSnapshot {
                            issues: batch.issues,
                            ..EndpointSnapshot::default()
                        },
                        cursor_committed: true,
                        full_scan_cursor: None,
                    });
                }
                return Err(RunnerError::Storage(StorageError::RootUnavailable(
                    format!(
                        "delta endpoint '{}' probe_root returned no root_item_id",
                        endpoint.id()
                    ),
                )));
            };

            // Short read lock to load `remote_item_index` only when incremental.
            let prev_records = if batch.is_full_reset {
                Vec::new()
            } else {
                let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard.load_remote_item_index(&lease.job_id, side)?
            };

            let prepared = prepare_delta_merge(&prev_records, root_item_id, batch);

            // Phase B: Backfill any newly moved-in folders via `enumerate_subtree_by_id`
            // strictly outside any SQLite lock/transaction. `PermissionDenied` emits an
            // unreadable directory barrier (Invariant I10) instead of failing the scan.
            let (enumerated, extra_issues) =
                enumerate_moved_in_folders(endpoint, &prepared, cancel).await?;

            let merged = prepared.finalize_pruned(
                enumerated,
                extra_issues,
                scan_options.prune_rules.as_deref(),
            );

            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            lease_monitor.verify(store, emitter)?;

            // Do NOT advance `delta_cursor` or overwrite `remote_item_index` when any
            // unreadable directory barrier (`ScanIssue::PermissionDenied { is_directory: true }`)
            // made this delta scan incomplete; otherwise items omitted under the barrier would
            // be permanently skipped once permissions are restored (Invariants I1 & I10).
            let has_incomplete_dir_barrier = merged.snapshot.issues.iter().any(|iss| {
                matches!(
                    iss,
                    ScanIssue::PermissionDenied {
                        is_directory: true,
                        ..
                    }
                )
            });

            if !has_incomplete_dir_barrier {
                let last_full_scan_ms = if merged.is_full_reset {
                    Some(now_ms)
                } else {
                    saved_cursor
                        .as_ref()
                        .and_then(|c| c.last_full_scan_ms)
                        .or(Some(now_ms))
                };
                let updated_cursor = EndpointCursor {
                    job_id: lease.job_id.clone(),
                    side,
                    delta_cursor: Some(merged.new_cursor),
                    root_item_id: Some(root_item_id.to_owned()),
                    root_fingerprint: Some(root.fingerprint.clone()),
                    last_full_scan_ms,
                };

                // Phase C: Commit updated `remote_item_index` + `endpoint_cursors.delta_cursor` in
                // ONE short fenced SQLite transaction.
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .commit_remote_index_delta(
                        lease,
                        side,
                        merged.is_full_reset,
                        &merged.upserts,
                        &merged.deleted_item_ids,
                        Some(&updated_cursor),
                    )
                    .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
            }

            Ok(ScannedEndpoint {
                snapshot: merged.snapshot,
                cursor_committed: true,
                full_scan_cursor: None,
            })
        }
    }
}

/// Read-only dry-run variant of [`scan_endpoint_with_state_fenced`] for `sumsync plan`:
/// loads persisted cursor and `remote_item_index` without acquiring write locks or mutating SQLite.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn scan_endpoint_with_state_readonly(
    store: &StateStore,
    job_id: &str,
    side: Side,
    endpoint: &dyn StorageEndpoint,
    root: &RootInfo,
    caps: &EndpointCapabilities,
    scan_options: &ScanOptions,
    cancel: &CancellationToken,
) -> Result<EndpointSnapshot, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let saved_cursor = store.get_endpoint_cursor(job_id, side)?;
    let active_cursor = usable_delta_cursor(saved_cursor.as_ref(), root, caps);

    let scan_result = match endpoint
        .scan_with_options(active_cursor.as_deref(), scan_options)
        .await
    {
        Ok(res) => res,
        Err(StorageError::CursorExpired) if active_cursor.is_some() => {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            endpoint.scan_with_options(None, scan_options).await?
        }
        Err(err) => return Err(RunnerError::Storage(err)),
    };

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    match scan_result {
        ScanResult::Full { snapshot, .. } => Ok(snapshot),
        ScanResult::Delta(batch) => {
            let Some(root_item_id) = root.root_id.as_deref().filter(|id| !id.trim().is_empty())
            else {
                if batch.items.is_empty() {
                    return Ok(EndpointSnapshot {
                        issues: batch.issues,
                        ..EndpointSnapshot::default()
                    });
                }
                return Err(RunnerError::Storage(StorageError::RootUnavailable(
                    format!(
                        "delta endpoint '{}' probe_root returned no root_item_id",
                        endpoint.id()
                    ),
                )));
            };
            let prev_records = if batch.is_full_reset {
                Vec::new()
            } else {
                store.load_remote_item_index(job_id, side)?
            };

            let prepared = prepare_delta_merge(&prev_records, root_item_id, batch);
            let (enumerated, extra_issues) =
                enumerate_moved_in_folders(endpoint, &prepared, cancel).await?;

            Ok(prepared
                .finalize_pruned(
                    enumerated,
                    extra_issues,
                    scan_options.prune_rules.as_deref(),
                )
                .snapshot)
        }
    }
}

fn usable_delta_cursor(
    saved: Option<&EndpointCursor>,
    root: &RootInfo,
    caps: &EndpointCapabilities,
) -> Option<String> {
    if !caps.supports_delta_scan {
        return None;
    }
    let saved = saved?;
    if saved.root_fingerprint.as_deref() != Some(root.fingerprint.as_str()) {
        return None;
    }
    if saved.root_item_id != root.root_id {
        return None;
    }
    saved
        .delta_cursor
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
}

async fn enumerate_moved_in_folders(
    endpoint: &dyn StorageEndpoint,
    prepared: &PreparedDeltaMerge,
    cancel: &CancellationToken,
) -> Result<(Vec<(String, Vec<DeltaItem>)>, Vec<ScanIssue>), RunnerError> {
    let mut enumerated = Vec::with_capacity(prepared.folders_to_enumerate().len());
    let mut extra_issues = Vec::new();
    for folder_id in prepared.folders_to_enumerate() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        match endpoint.enumerate_subtree_by_id(folder_id).await {
            Ok(children) => enumerated.push((folder_id.clone(), children)),
            Err(StorageError::PermissionDenied(message)) => {
                if let Some(rel_path) = prepared.folder_rel_path(folder_id) {
                    extra_issues.push(ScanIssue::PermissionDenied {
                        path: rel_path.clone(),
                        is_directory: true,
                        message,
                    });
                } else {
                    return Err(RunnerError::Storage(StorageError::PermissionDenied(
                        message,
                    )));
                }
            }
            Err(err) => return Err(RunnerError::Storage(err)),
        }
    }
    Ok((enumerated, extra_issues))
}

fn deduplicate_last(items: Vec<DeltaItem>) -> Vec<DeltaItem> {
    let mut slots: Vec<Option<DeltaItem>> = Vec::with_capacity(items.len());
    let mut last_idx: HashMap<String, usize> = HashMap::with_capacity(items.len());
    for item in items {
        let idx = slots.len();
        if let Some(prev) = last_idx.insert(item.item_id.clone(), idx) {
            slots[prev] = None;
        }
        slots.push(Some(item));
    }
    slots.into_iter().flatten().collect()
}

/// Returns `true` if walking `parent_id` pointers upward from `item_id` (strictly above `item_id`)
/// reaches `target_ancestor_id` without hitting a cycle.
fn has_ancestor(
    index: &HashMap<String, IndexedRemoteItem>,
    item_id: &str,
    target_ancestor_id: &str,
) -> bool {
    let mut visited: HashSet<&str> = HashSet::new();
    visited.insert(item_id);
    let mut cur = index
        .get(item_id)
        .and_then(|item| item.parent_id.as_deref());
    while let Some(pid) = cur {
        if pid == target_ancestor_id {
            return true;
        }
        if !visited.insert(pid) {
            return false;
        }
        cur = index.get(pid).and_then(|item| item.parent_id.as_deref());
    }
    false
}

/// Removes all items whose parent chain passes through any ID in `deleted_ids`.
fn prune_descendants_of_deleted(
    working: &mut HashMap<String, IndexedRemoteItem>,
    deleted_ids: &HashSet<String>,
) {
    let to_remove: Vec<String> = working
        .keys()
        .filter(|id| {
            let mut visited: HashSet<&str> = HashSet::new();
            visited.insert(id.as_str());
            let mut cur = working
                .get(id.as_str())
                .and_then(|item| item.parent_id.as_deref());
            while let Some(pid) = cur {
                if deleted_ids.contains(pid) {
                    return true;
                }
                if !visited.insert(pid) {
                    return false;
                }
                cur = working.get(pid).and_then(|item| item.parent_id.as_deref());
            }
            false
        })
        .cloned()
        .collect();

    for id in to_remove {
        working.remove(&id);
    }
}

/// Finds top-most directories that transitioned from out-of-scope (or absent) in `prev_by_id` to
/// in-scope under `root_item_id` in `working`, skipping any folder already covered by a
/// `ScanIssue::PermissionDenied` directory barrier in `existing_issues` (Invariant I10).
fn find_newly_in_scope_folders(
    root_item_id: &str,
    prev_by_id: &HashMap<String, IndexedRemoteItem>,
    working: &HashMap<String, IndexedRemoteItem>,
    existing_issues: &[ScanIssue],
) -> (Vec<String>, HashMap<String, RelPath>) {
    let denied_dirs: Vec<&RelPath> = existing_issues
        .iter()
        .filter_map(|issue| match issue {
            ScanIssue::PermissionDenied {
                path,
                is_directory: true,
                ..
            } => Some(path),
            _ => None,
        })
        .collect();

    let mut resolved: HashMap<String, Option<RelPath>> = HashMap::with_capacity(working.len());
    let mut visiting: HashSet<String> = HashSet::new();
    let mut scratch_issues: Vec<ScanIssue> = Vec::new();

    let mut candidate_dirs: HashMap<String, RelPath> = HashMap::new();
    for (item_id, item) in working {
        if item.metadata.kind != EntryKind::Directory {
            continue;
        }
        let Some(rel_path) = resolve_item_path(
            item_id,
            root_item_id,
            working,
            &mut resolved,
            &mut visiting,
            &mut scratch_issues,
            None,
        ) else {
            continue;
        };
        if denied_dirs
            .iter()
            .any(|denied| rel_path == **denied || rel_path.is_descendant_of(denied))
        {
            continue;
        }
        let was_in_scope_dir = prev_by_id.get(item_id).is_some_and(|prev| {
            prev.rel_path.is_some() && prev.metadata.kind == EntryKind::Directory
        });
        if !was_in_scope_dir {
            candidate_dirs.insert(item_id.clone(), rel_path);
        }
    }

    // Keep only top-most newly-in-scope folders: if an ancestor is also in `candidate_dirs`,
    // recursive `enumerate_subtree_by_id(ancestor)` will already enumerate this subfolder.
    let mut top_most: Vec<String> = candidate_dirs
        .keys()
        .filter(|dir_id| {
            let mut visited: HashSet<&str> = HashSet::new();
            visited.insert(dir_id.as_str());
            let mut cur = working
                .get(dir_id.as_str())
                .and_then(|item| item.parent_id.as_deref());
            while let Some(pid) = cur {
                if pid == root_item_id {
                    break;
                }
                if candidate_dirs.contains_key(pid) {
                    return false;
                }
                if !visited.insert(pid) {
                    break;
                }
                cur = working.get(pid).and_then(|item| item.parent_id.as_deref());
            }
            true
        })
        .cloned()
        .collect();

    top_most.sort();
    (top_most, candidate_dirs)
}

/// Reconstructs `rel_path` top-down from `root_item_id` for every item in `working`, updates
/// `item.rel_path` in place, detects NFC normalization collisions shallowest-first, and returns
/// the resulting [`EndpointSnapshot`].
///
/// `prune_rules` restricts only the snapshot: `item.rel_path` is always resolved for every
/// item so `remote_item_index` stays complete, while entries below a pruned directory are
/// not materialized and raise no `NormalizationCollision` / `InvalidLocalPath` issues
/// (mirroring `StorageEndpoint::scan_with_options`).
fn reconstruct_index_and_snapshot(
    root_item_id: &str,
    working: &mut HashMap<String, IndexedRemoteItem>,
    issues: &mut Vec<ScanIssue>,
    prune_rules: Option<&CompiledFilterRules>,
) -> EndpointSnapshot {
    let mut item_ids: Vec<String> = working.keys().cloned().collect();
    item_ids.sort();

    let mut resolved: HashMap<String, Option<RelPath>> = HashMap::with_capacity(working.len());
    let mut visiting: HashSet<String> = HashSet::new();

    for item_id in &item_ids {
        let _ = resolve_item_path(
            item_id,
            root_item_id,
            working,
            &mut resolved,
            &mut visiting,
            issues,
            prune_rules,
        );
    }

    for (item_id, item) in working.iter_mut() {
        item.rel_path = resolved.get(item_id).cloned().flatten();
    }

    let mut by_path: BTreeMap<RelPath, Vec<&IndexedRemoteItem>> = BTreeMap::new();
    for item_id in &item_ids {
        if let Some(item) = working.get(item_id) {
            if let Some(rel_path) = &item.rel_path {
                by_path.entry(rel_path.clone()).or_default().push(item);
            }
        }
    }

    // Process shallowest paths first so a colliding parent directory registers in
    // `collided_paths` BEFORE inspecting descendants (preventing spurious duplicate
    // `NormalizationCollision` issues for identically-named children inside collided dirs).
    let mut ordered_paths: Vec<(RelPath, Vec<&IndexedRemoteItem>)> = by_path.into_iter().collect();
    ordered_paths.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));

    let mut collided_paths: Vec<RelPath> = Vec::new();
    let mut pruned_roots: HashSet<RelPath> = HashSet::new();
    let mut pruned_excluded_dirs = BTreeSet::new();
    let mut entries = BTreeMap::new();
    for (rel_path, group) in ordered_paths {
        // Shallowest-first order guarantees a pruned directory is classified before any of
        // its descendants are visited.
        if !pruned_roots.is_empty()
            && rel_path
                .ancestors()
                .iter()
                .any(|anc| pruned_roots.contains(anc))
        {
            continue;
        }
        if collided_paths.iter().any(|c| rel_path.is_descendant_of(c)) {
            continue;
        }
        if group.len() > 1 {
            let mut raw_names: Vec<String> = group.iter().map(|it| it.name.clone()).collect();
            raw_names.sort();
            issues.push(ScanIssue::NormalizationCollision {
                normalized_path: rel_path.clone(),
                raw_names,
            });
            collided_paths.push(rel_path);
            continue;
        }
        let item = group[0];
        let meta = &item.metadata;
        if meta.kind == EntryKind::Directory {
            match prune_rules.map(|rules| rules.classify_directory_prune(&rel_path)) {
                None | Some(DirectoryPruneDecision::Traverse) => {}
                Some(DirectoryPruneDecision::PruneSystemExcluded) => {
                    pruned_roots.insert(rel_path.clone());
                }
                Some(DirectoryPruneDecision::PruneUserExcluded) => {
                    pruned_roots.insert(rel_path.clone());
                    pruned_excluded_dirs.insert(rel_path.clone());
                }
            }
        }
        entries.insert(
            rel_path.clone(),
            FileEntry {
                path: rel_path,
                kind: meta.kind,
                size: meta.size,
                mtime_ms: meta.mtime_ms,
                file_id: meta.file_id.clone(),
                etag: meta.etag.clone(),
                ctag: meta.ctag.clone(),
                hash: meta.hash.clone(),
                symlink_target: meta.symlink_target.clone(),
                unix_mode: meta.unix_mode,
            },
        );
    }

    EndpointSnapshot {
        entries,
        issues: std::mem::take(issues),
        pruned_excluded_dirs,
    }
}

fn resolve_item_path(
    item_id: &str,
    root_item_id: &str,
    working: &HashMap<String, IndexedRemoteItem>,
    resolved: &mut HashMap<String, Option<RelPath>>,
    visiting: &mut HashSet<String>,
    issues: &mut Vec<ScanIssue>,
    prune_rules: Option<&CompiledFilterRules>,
) -> Option<RelPath> {
    if item_id == root_item_id {
        return None;
    }
    if let Some(cached) = resolved.get(item_id) {
        return cached.clone();
    }
    if !visiting.insert(item_id.to_owned()) {
        resolved.insert(item_id.to_owned(), None);
        return None;
    }

    let result = (|| {
        let item = working.get(item_id)?;

        // Resolve the parent chain up to `root_item_id` FIRST so out-of-scope, ancestor, or
        // cyclic items (e.g. drive root above a subfolder sync root with an empty/special name)
        // are cleanly ignored without emitting spurious blocking `ScanIssue::InvalidLocalPath`.
        let parent_rel: Option<RelPath> = if item.parent_id.as_deref() == Some(root_item_id) {
            None
        } else {
            let parent_id = item.parent_id.as_deref()?;
            let parent_item = working.get(parent_id)?;
            if parent_item.metadata.kind != EntryKind::Directory {
                return None;
            }
            Some(resolve_item_path(
                parent_id,
                root_item_id,
                working,
                resolved,
                visiting,
                issues,
                prune_rules,
            )?)
        };

        let seg_rel = match RelPath::from_segments([item.name.as_str()]) {
            Ok(seg) => seg,
            Err(err) => {
                // An unrepresentable name below a pruned directory is never materialized, so
                // it must not block planning either (a full scan would not even list it).
                // The item stays out of scope (`rel_path == None`) either way.
                let inside_pruned_dir = parent_rel.as_ref().is_some_and(|p| {
                    prune_rules.is_some_and(|rules| {
                        rules.is_system_excluded(p)
                            || rules.is_user_excluded(p, EntryKind::Directory, None)
                    })
                });
                if inside_pruned_dir {
                    return None;
                }
                let raw_path = match &parent_rel {
                    Some(p) => format!("{p}/{}", item.name),
                    None => item.name.clone(),
                };
                issues.push(ScanIssue::InvalidLocalPath {
                    raw_path,
                    reason: err.to_string(),
                });
                return None;
            }
        };

        Some(match parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        })
    })();

    visiting.remove(item_id);
    resolved.insert(item_id.to_owned(), result.clone());
    result
}

fn compute_index_diff(
    is_full_reset: bool,
    prev_by_id: &HashMap<String, IndexedRemoteItem>,
    working: &HashMap<String, IndexedRemoteItem>,
) -> (Vec<UpsertRemoteItem>, Vec<String>) {
    if is_full_reset {
        let mut upserts: Vec<UpsertRemoteItem> = working
            .values()
            .filter(|item| item.is_persistable())
            .map(IndexedRemoteItem::to_upsert)
            .collect();
        upserts.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        return (upserts, Vec::new());
    }

    let mut upserts = Vec::new();
    for item in working.values() {
        if !item.is_persistable() {
            continue;
        }
        let unchanged = prev_by_id
            .get(&item.item_id)
            .is_some_and(|prev| prev == item);
        if !unchanged {
            upserts.push(item.to_upsert());
        }
    }
    upserts.sort_by(|a, b| a.item_id.cmp(&b.item_id));

    let mut deleted_item_ids: Vec<String> = prev_by_id
        .keys()
        .filter(|id| {
            !working
                .get(*id)
                .is_some_and(IndexedRemoteItem::is_persistable)
        })
        .cloned()
        .collect();
    deleted_item_ids.sort();

    (upserts, deleted_item_ids)
}
