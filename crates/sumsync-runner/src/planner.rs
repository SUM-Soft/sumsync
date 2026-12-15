//! Fresh endpoint scan and bounded two-pass hash comparison loop feeding `sumsync-engine`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use sumsync_engine::{BaselineMap, ConflictResolutionSpec, PlanInput, PlanOptions};
use sumsync_model::{
    CompiledFilterRules, DiffPlan, EndpointCapabilities, EndpointSnapshot, ExecutionEvent,
    HashAlgorithm, JobConfig, RelPath, RootInfo, ScanIssue, Side,
};
use sumsync_state::StateStore;
use sumsync_storage::{ScanResult, StorageEndpoint, StorageError};
use tokio_util::sync::CancellationToken;

use crate::delta::{
    reconstruct_full_reset_snapshot, scan_endpoint_with_state_fenced,
    scan_endpoint_with_state_readonly,
};
use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::lock::LeaseMonitor;

/// Complete output of fresh scanning + two-pass pure planning against two endpoints.
#[derive(Debug, Clone)]
pub struct PlanOutcome {
    pub diff_plan: DiffPlan,
    pub left_snapshot: EndpointSnapshot,
    pub right_snapshot: EndpointSnapshot,
    pub left_caps: EndpointCapabilities,
    pub right_caps: EndpointCapabilities,
    pub left_root: RootInfo,
    pub right_root: RootInfo,
    pub baseline: BaselineMap,
    pub plan_now_ms: i64,
    pub(crate) left_cursor_committed: bool,
    pub(crate) right_cursor_committed: bool,
    pub(crate) left_full_scan_cursor: Option<String>,
    pub(crate) right_full_scan_cursor: Option<String>,
}

/// Probes both endpoints, performs fresh full scans, and runs `sumsync_engine::plan` with
/// the mandatory two-pass hash comparison loop (`HashIfAvailable` / `ContentHashAlways`).
#[allow(clippy::too_many_arguments)]
pub async fn plan_endpoints(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    baseline: BaselineMap,
    config: &JobConfig,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<PlanOutcome, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Validate policy configuration upfront before touching endpoints.
    let compiled_filters = config.validate()?;

    // Probe roots first so dynamic capabilities (e.g. macOS APFS case-sensitivity probing)
    // and root availability/fingerprints are established before scanning.
    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let left_caps = left.capabilities();
    let right_caps = right.capabilities();

    let (left_scan, right_scan) = tokio::try_join!(left.scan(None), right.scan(None))?;
    let left_full_scan_cursor = match &left_scan {
        ScanResult::Full { new_cursor, .. } => new_cursor.clone(),
        ScanResult::Delta(_) => None,
    };
    let right_full_scan_cursor = match &right_scan {
        ScanResult::Full { new_cursor, .. } => new_cursor.clone(),
        ScanResult::Delta(_) => None,
    };
    let left_snapshot = snapshot_from_scan(left.id(), &left_root, left_scan)?;
    let right_snapshot = snapshot_from_scan(right.id(), &right_root, right_scan)?;

    run_two_pass_planning(
        left,
        right,
        left_snapshot,
        right_snapshot,
        left_caps,
        right_caps,
        left_root,
        right_root,
        baseline,
        config,
        &compiled_filters,
        plan_now_ms,
        options,
        cancel,
        emitter,
        false,
        false,
        left_full_scan_cursor,
        right_full_scan_cursor,
    )
    .await
}

/// State-backed, fenced variant of [`plan_endpoints`] used during `sync_endpoints` and conflict
/// resolution: uses persisted `endpoint_cursors` and `remote_item_index` for delta-capable
/// endpoints, retries `CursorExpired` (`HTTP 410`) with `scan(None)`, backfills newly moved-in
/// folders via `enumerate_subtree_by_id`, and commits each delta side in one short SQLite
/// transaction without holding DB locks across HTTP I/O (`docs/specs/onedrive.md` §5.2).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_endpoints_with_state_fenced(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    baseline: BaselineMap,
    config: &JobConfig,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<PlanOutcome, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let compiled_filters = config.validate()?;

    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let left_caps = left.capabilities();
    let right_caps = right.capabilities();

    let (left_scanned, right_scanned) = tokio::try_join!(
        scan_endpoint_with_state_fenced(
            store,
            lease_monitor,
            Side::Left,
            left,
            &left_root,
            &left_caps,
            plan_now_ms,
            cancel,
            emitter,
        ),
        scan_endpoint_with_state_fenced(
            store,
            lease_monitor,
            Side::Right,
            right,
            &right_root,
            &right_caps,
            plan_now_ms,
            cancel,
            emitter,
        ),
    )?;

    run_two_pass_planning(
        left,
        right,
        left_scanned.snapshot,
        right_scanned.snapshot,
        left_caps,
        right_caps,
        left_root,
        right_root,
        baseline,
        config,
        &compiled_filters,
        plan_now_ms,
        options,
        cancel,
        emitter,
        left_scanned.cursor_committed,
        right_scanned.cursor_committed,
        left_scanned.full_scan_cursor,
        right_scanned.full_scan_cursor,
    )
    .await
}

/// Read-only state-backed variant of [`plan_endpoints`] for `sumsync plan` dry-run previews:
/// merges incremental deltas against persisted `remote_item_index` in memory without mutating SQLite.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_endpoints_with_state_readonly(
    store: &StateStore,
    job_id: &str,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    baseline: BaselineMap,
    config: &JobConfig,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<PlanOutcome, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let compiled_filters = config.validate()?;

    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let left_caps = left.capabilities();
    let right_caps = right.capabilities();

    let (left_snapshot, right_snapshot) = tokio::try_join!(
        scan_endpoint_with_state_readonly(
            store,
            job_id,
            Side::Left,
            left,
            &left_root,
            &left_caps,
            cancel,
        ),
        scan_endpoint_with_state_readonly(
            store,
            job_id,
            Side::Right,
            right,
            &right_root,
            &right_caps,
            cancel,
        ),
    )?;

    run_two_pass_planning(
        left,
        right,
        left_snapshot,
        right_snapshot,
        left_caps,
        right_caps,
        left_root,
        right_root,
        baseline,
        config,
        &compiled_filters,
        plan_now_ms,
        options,
        cancel,
        emitter,
        false,
        false,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_two_pass_planning(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    mut left_snapshot: EndpointSnapshot,
    mut right_snapshot: EndpointSnapshot,
    left_caps: EndpointCapabilities,
    right_caps: EndpointCapabilities,
    left_root: RootInfo,
    right_root: RootInfo,
    baseline: BaselineMap,
    config: &JobConfig,
    compiled_filters: &CompiledFilterRules,
    plan_now_ms: i64,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
    left_cursor_committed: bool,
    right_cursor_committed: bool,
    left_full_scan_cursor: Option<String>,
    right_full_scan_cursor: Option<String>,
) -> Result<PlanOutcome, RunnerError> {
    // Report only planner-visible entries: hard system-excluded paths (`.sumsync-versions`
    // snapshots, reserved temp prefixes; `docs/specs/engine.md` §6.1) are never counted so
    // SumSync's own artifacts cannot inflate the scan counts shown by the CLI.
    emitter.emit(ExecutionEvent::ScanProgress {
        side: Side::Left,
        entries_scanned: count_visible_entries(&left_snapshot, compiled_filters),
    });
    emitter.emit(ExecutionEvent::ScanProgress {
        side: Side::Right,
        entries_scanned: count_visible_entries(&right_snapshot, compiled_filters),
    });

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Two-pass (or bounded multi-pass if ReplaceSubtree unblocks follow-up hashes) pure loop.
    let mut attempted_hashes: HashSet<(Side, RelPath, HashAlgorithm)> = HashSet::new();
    let mut diff_plan = sumsync_engine::plan(&PlanInput {
        left: &left_snapshot,
        right: &right_snapshot,
        baseline: &baseline,
        left_caps: &left_caps,
        right_caps: &right_caps,
        config,
        plan_now_ms,
        options,
    })?;

    while !diff_plan.hash_requests.is_empty() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let mut made_progress = false;
        let requests = std::mem::take(&mut diff_plan.hash_requests);

        for (side, rel_path, alg) in requests {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            if !attempted_hashes.insert((side, rel_path.clone(), alg)) {
                continue;
            }
            made_progress = true;

            let endpoint: &dyn StorageEndpoint = match side {
                Side::Left => left,
                Side::Right => right,
            };
            let snapshot = match side {
                Side::Left => &mut left_snapshot,
                Side::Right => &mut right_snapshot,
            };

            match endpoint.compute_hash(&rel_path, alg).await {
                Ok(content_hash) => {
                    if let Some(entry) = snapshot.entries.get_mut(&rel_path) {
                        entry.hash = Some(content_hash);
                    }
                }
                Err(StorageError::PermissionDenied(message)) => {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel_path,
                        is_directory: false,
                        message,
                    });
                }
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        if !made_progress {
            return Err(RunnerError::HashResolutionFailed(
                "planner continued requesting hashes that were already attempted".to_owned(),
            ));
        }

        diff_plan = sumsync_engine::plan(&PlanInput {
            left: &left_snapshot,
            right: &right_snapshot,
            baseline: &baseline,
            left_caps: &left_caps,
            right_caps: &right_caps,
            config,
            plan_now_ms,
            options,
        })?;
    }

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    Ok(PlanOutcome {
        diff_plan,
        left_snapshot,
        right_snapshot,
        left_caps,
        right_caps,
        left_root,
        right_root,
        baseline,
        plan_now_ms,
        left_cursor_committed,
        right_cursor_committed,
        left_full_scan_cursor,
        right_full_scan_cursor,
    })
}

/// Runs `sumsync_engine::plan_conflict_resolution` against already-scanned snapshots with a
/// bounded hash-resolution loop in case the chosen resolution strategy requires any additional
/// content hashes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_conflict_resolution_from_outcome(
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    outcome: &mut PlanOutcome,
    config: &JobConfig,
    options: PlanOptions,
    resolution: &ConflictResolutionSpec,
    cancel: &CancellationToken,
) -> Result<DiffPlan, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let mut attempted_hashes: HashSet<(Side, RelPath, HashAlgorithm)> = HashSet::new();
    let mut diff_plan = sumsync_engine::plan_conflict_resolution(
        &PlanInput {
            left: &outcome.left_snapshot,
            right: &outcome.right_snapshot,
            baseline: &outcome.baseline,
            left_caps: &outcome.left_caps,
            right_caps: &outcome.right_caps,
            config,
            plan_now_ms: outcome.plan_now_ms,
            options,
        },
        resolution,
    )?;

    while !diff_plan.hash_requests.is_empty() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let mut made_progress = false;
        let requests = std::mem::take(&mut diff_plan.hash_requests);

        for (side, rel_path, alg) in requests {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            if !attempted_hashes.insert((side, rel_path.clone(), alg)) {
                continue;
            }
            made_progress = true;

            let endpoint: &dyn StorageEndpoint = match side {
                Side::Left => left,
                Side::Right => right,
            };
            let snapshot = match side {
                Side::Left => &mut outcome.left_snapshot,
                Side::Right => &mut outcome.right_snapshot,
            };

            match endpoint.compute_hash(&rel_path, alg).await {
                Ok(content_hash) => {
                    if let Some(entry) = snapshot.entries.get_mut(&rel_path) {
                        entry.hash = Some(content_hash);
                    }
                }
                Err(StorageError::PermissionDenied(message)) => {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel_path,
                        is_directory: false,
                        message,
                    });
                }
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        if !made_progress {
            return Err(RunnerError::HashResolutionFailed(
                "conflict resolution planner continued requesting hashes that were already attempted"
                    .to_owned(),
            ));
        }

        diff_plan = sumsync_engine::plan_conflict_resolution(
            &PlanInput {
                left: &outcome.left_snapshot,
                right: &outcome.right_snapshot,
                baseline: &outcome.baseline,
                left_caps: &outcome.left_caps,
                right_caps: &outcome.right_caps,
                config,
                plan_now_ms: outcome.plan_now_ms,
                options,
            },
            resolution,
        )?;
    }

    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    Ok(diff_plan)
}

/// Converts a full scan (or full-reset [`DeltaBatch`]) into a normalized [`EndpointSnapshot`],
/// reconstructing `RelPath` top-down from `root.root_id` (`docs/specs/onedrive.md`).
pub(crate) fn snapshot_from_scan(
    endpoint_id: &str,
    root: &RootInfo,
    scan_result: ScanResult,
) -> Result<EndpointSnapshot, RunnerError> {
    match scan_result {
        ScanResult::Full { snapshot, .. } => Ok(snapshot),
        ScanResult::Delta(batch) if batch.is_full_reset => {
            let Some(root_id) = root.root_id.as_deref().filter(|id| !id.trim().is_empty()) else {
                if batch.items.is_empty() {
                    return Ok(EndpointSnapshot {
                        entries: std::collections::BTreeMap::new(),
                        issues: batch.issues,
                    });
                }
                return Err(RunnerError::Storage(StorageError::RootUnavailable(
                    format!("delta endpoint '{endpoint_id}' probe_root returned no root_item_id"),
                )));
            };
            Ok(reconstruct_full_reset_snapshot(root_id, batch))
        }
        ScanResult::Delta(_) => Err(RunnerError::UnsupportedEndpoint(format!(
            "incremental delta scan from '{endpoint_id}' requires remote_item_index merge"
        ))),
    }
}

/// Counts snapshot entries visible to the planner: entries whose path contains no hard
/// system exclusion (`.sumsync-versions` snapshots or reserved temp prefixes;
/// `docs/specs/engine.md` §6.1). SumSync's own artifacts must never inflate the
/// `ScanProgress` counts reported by the CLI.
fn count_visible_entries(
    snapshot: &EndpointSnapshot,
    compiled_filters: &CompiledFilterRules,
) -> usize {
    snapshot
        .entries
        .keys()
        .filter(|path| !compiled_filters.is_system_excluded(path))
        .count()
}

#[cfg(test)]
mod tests {
    use sumsync_model::{DeltaBatch, DeltaItem, EntryKind, FileEntry, RemoteItemMetadata};

    use super::*;

    fn meta(kind: EntryKind, size: u64, file_id: &str) -> RemoteItemMetadata {
        RemoteItemMetadata {
            kind,
            size,
            mtime_ms: 1_700_000_000_000,
            file_id: Some(file_id.to_owned()),
            etag: Some(format!("etag-{file_id}")),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_from_full_reset_delta_reconstructs_tree_dedups_and_isolates_collisions() {
        let root = RootInfo {
            fingerprint: "od-fp".to_owned(),
            root_id: Some("root-0".to_owned()),
        };
        let batch = DeltaBatch {
            items: vec![
                // Root folder item itself (must be ignored).
                DeltaItem {
                    item_id: "root-0".to_owned(),
                    parent_id: None,
                    name: "root".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "root-0")),
                },
                // Valid directory + nested file.
                DeltaItem {
                    item_id: "dir-1".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "docs".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "dir-1")),
                },
                DeltaItem {
                    item_id: "file-1".to_owned(),
                    parent_id: Some("dir-1".to_owned()),
                    name: "guide.md".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 42, "file-1")),
                },
                // Item deleted later in the same feed (last occurrence wins).
                DeltaItem {
                    item_id: "file-gone".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "gone.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 10, "file-gone")),
                },
                DeltaItem {
                    item_id: "file-gone".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "gone.txt".to_owned(),
                    deleted: true,
                    metadata: None,
                },
                // Out-of-scope orphan & drive-root ancestor with invalid/empty names (must NOT emit InvalidLocalPath).
                DeltaItem {
                    item_id: "drive-root".to_owned(),
                    parent_id: None,
                    name: String::new(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "drive-root")),
                },
                DeltaItem {
                    item_id: "orphan".to_owned(),
                    parent_id: Some("external-parent".to_owned()),
                    name: "..".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 5, "orphan")),
                },
                DeltaItem {
                    item_id: "cyc-a".to_owned(),
                    parent_id: Some("cyc-b".to_owned()),
                    name: String::new(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "cyc-a")),
                },
                DeltaItem {
                    item_id: "cyc-b".to_owned(),
                    parent_id: Some("cyc-a".to_owned()),
                    name: "b".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "cyc-b")),
                },
                // In-scope nested item with an invalid segment (MUST emit InvalidLocalPath with full `docs/..`).
                DeltaItem {
                    item_id: "bad-nested".to_owned(),
                    parent_id: Some("dir-1".to_owned()),
                    name: "..".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 1, "bad-nested")),
                },
                // NFC/NFD collision on parent directories BOTH containing an identically-named
                // child `child.txt`: MUST emit ONLY ONE NormalizationCollision (for `café`), NOT
                // a spurious collision for `café/child.txt`, and omit both dirs and children.
                DeltaItem {
                    item_id: "nfc-dir".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "caf\u{00e9}".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "nfc-dir")),
                },
                DeltaItem {
                    item_id: "nfd-dir".to_owned(),
                    parent_id: Some("root-0".to_owned()),
                    name: "cafe\u{0301}".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::Directory, 0, "nfd-dir")),
                },
                DeltaItem {
                    item_id: "under-nfc".to_owned(),
                    parent_id: Some("nfc-dir".to_owned()),
                    name: "child.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 7, "under-nfc")),
                },
                DeltaItem {
                    item_id: "under-nfd".to_owned(),
                    parent_id: Some("nfd-dir".to_owned()),
                    name: "child.txt".to_owned(),
                    deleted: false,
                    metadata: Some(meta(EntryKind::File, 9, "under-nfd")),
                },
            ],
            issues: Vec::new(),
            new_cursor: "10".to_owned(),
            is_full_reset: true,
        };

        let snap = snapshot_from_scan("od", &root, ScanResult::Delta(batch))
            .expect("full-reset delta reconstruct");
        assert!(snap.entries.contains_key(&RelPath::new("docs").unwrap()));
        assert!(
            snap.entries
                .contains_key(&RelPath::new("docs/guide.md").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("gone.txt").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("caf\u{00e9}").unwrap())
        );
        assert!(
            !snap
                .entries
                .contains_key(&RelPath::new("caf\u{00e9}/child.txt").unwrap())
        );

        let norm_issues: Vec<&ScanIssue> = snap
            .issues
            .iter()
            .filter(|iss| matches!(iss, ScanIssue::NormalizationCollision { .. }))
            .collect();
        assert_eq!(
            norm_issues.len(),
            1,
            "expected exactly 1 NormalizationCollision (for parent dir only), got {norm_issues:?}"
        );
        assert!(matches!(
            norm_issues[0],
            ScanIssue::NormalizationCollision { normalized_path, .. }
                if *normalized_path == RelPath::new("caf\u{00e9}").unwrap()
        ));

        let invalid_issues: Vec<&ScanIssue> = snap
            .issues
            .iter()
            .filter(|iss| matches!(iss, ScanIssue::InvalidLocalPath { .. }))
            .collect();
        assert_eq!(
            invalid_issues.len(),
            1,
            "out-of-scope/cyclic invalid names must not emit InvalidLocalPath; got {invalid_issues:?}"
        );
        assert!(matches!(
            invalid_issues[0],
            ScanIssue::InvalidLocalPath { raw_path, .. } if raw_path == "docs/.."
        ));
    }

    #[test]
    fn snapshot_from_incremental_delta_still_returns_unsupported() {
        let root = RootInfo {
            fingerprint: "od-fp".to_owned(),
            root_id: Some("root-0".to_owned()),
        };
        let batch = DeltaBatch {
            items: Vec::new(),
            issues: Vec::new(),
            new_cursor: "11".to_owned(),
            is_full_reset: false,
        };
        assert!(matches!(
            snapshot_from_scan("od", &root, ScanResult::Delta(batch)),
            Err(RunnerError::UnsupportedEndpoint(_))
        ));
    }

    #[test]
    fn count_visible_entries_excludes_hard_system_excluded_paths() {
        let compiled = JobConfig::default()
            .validate()
            .expect("default config validates");

        let mut entries = std::collections::BTreeMap::new();
        for (path, kind) in [
            ("docs", EntryKind::Directory),
            ("docs/guide.md", EntryKind::File),
            (".sumsync-versions", EntryKind::Directory),
            (
                ".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/old.txt",
                EntryKind::File,
            ),
            (".sumsync.tmp.12345678.op-1", EntryKind::File),
            (".sumsync.swap.job-op", EntryKind::File),
        ] {
            let rel = RelPath::new(path).expect("valid test RelPath");
            entries.insert(
                rel.clone(),
                FileEntry {
                    path: rel,
                    kind,
                    size: 0,
                    mtime_ms: 1_700_000_000_000,
                    file_id: None,
                    etag: None,
                    ctag: None,
                    hash: None,
                    symlink_target: None,
                    unix_mode: None,
                },
            );
        }
        let snapshot = EndpointSnapshot {
            entries,
            issues: Vec::new(),
        };

        // Only `docs` and `docs/guide.md` are planner-visible; the version trash tree and
        // reserved temp prefixes must never inflate the ScanProgress counts.
        assert_eq!(count_visible_entries(&snapshot, &compiled), 2);
    }
}
