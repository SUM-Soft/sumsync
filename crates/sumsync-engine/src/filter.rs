//! Step 0 — Pre-filtering, non-overridable system exclusions, unreadable directory
//! subtree barriers, user filter rules, cross-side size boundary protection, and
//! symlink pre-handling (`docs/SPEC.md` §6.1).

use std::collections::{BTreeSet, HashMap};

use sumsync_model::{
    DecisionReason, EntryKind, PlanIssue, PlanIssueKind, RelPath, ScanIssue, Side, SymlinkPolicy,
};

use crate::state::{PathRecord, PlannerState};

/// Runs Step 0 and returns the ordered set of surviving paths eligible for Step 1 classification.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_prefilter(state: &mut PlannerState<'_>) -> Vec<RelPath> {
    let mut all_paths: BTreeSet<RelPath> = BTreeSet::new();
    for path in state.left.entries.keys() {
        all_paths.insert(path.clone());
    }
    for path in state.right.entries.keys() {
        all_paths.insert(path.clone());
    }
    for path in state.baseline.keys() {
        all_paths.insert(path.clone());
    }

    // Collect scan issues from both sides indexed by path so barrier/block matching runs in
    // O(N * depth) (and O(1) per path when no issues exist) rather than O(N * M).
    let mut dir_barriers: HashMap<RelPath, Vec<(Side, String)>> = HashMap::new();
    let mut file_perm_blocks: HashMap<RelPath, Vec<(Side, usize)>> = HashMap::new();
    let mut norm_collisions: HashMap<RelPath, Vec<(Side, usize)>> = HashMap::new();

    for side in [Side::Left, Side::Right] {
        let issues = &state.snapshot(side).issues;
        for issue in issues {
            match issue {
                ScanIssue::PermissionDenied {
                    path,
                    is_directory: true,
                    message,
                } => {
                    if !state.compiled_filters.is_system_excluded(path) {
                        all_paths.insert(path.clone());
                        dir_barriers
                            .entry(path.clone())
                            .or_default()
                            .push((side, message.clone()));
                    }
                }
                ScanIssue::PermissionDenied {
                    path,
                    is_directory: false,
                    message,
                } => {
                    if !state.compiled_filters.is_system_excluded(path) {
                        all_paths.insert(path.clone());
                        let idx = state.push_issue(PlanIssue::blocking_path(
                            PlanIssueKind::ScanPermissionDenied {
                                side,
                                path: path.clone(),
                                message: message.clone(),
                            },
                        ));
                        file_perm_blocks
                            .entry(path.clone())
                            .or_default()
                            .push((side, idx));
                    }
                }
                ScanIssue::NormalizationCollision {
                    normalized_path,
                    raw_names,
                } => {
                    if !state.compiled_filters.is_system_excluded(normalized_path) {
                        all_paths.insert(normalized_path.clone());
                        let idx = state.push_issue(PlanIssue::blocking_path(
                            PlanIssueKind::NormalizationCollision {
                                side,
                                normalized_path: normalized_path.clone(),
                                raw_names: raw_names.clone(),
                            },
                        ));
                        norm_collisions
                            .entry(normalized_path.clone())
                            .or_default()
                            .push((side, idx));
                    }
                }
                ScanIssue::InvalidLocalPath { raw_path, reason } => {
                    state.push_issue(PlanIssue::blocking_path(PlanIssueKind::InvalidLocalPath {
                        side,
                        raw_path: raw_path.clone(),
                        reason: reason.clone(),
                    }));
                }
            }
        }

        // Fail-closed guard for scan pruning (`docs/specs/engine.md` §6.1.5, issue #104): a
        // pruned directory hides its descendants, which is only safe while the planner also
        // excludes that whole subtree. Anything else (mismatched scan/plan filters, or a
        // pruned path missing from `entries` as a directory) becomes a subtree barrier so
        // hidden descendants are never mistaken for deletions.
        let snapshot = state.snapshot(side);
        for path in &snapshot.pruned_excluded_dirs {
            if state.compiled_filters.is_system_excluded(path) {
                continue;
            }
            let is_dir = snapshot
                .entries
                .get(path)
                .is_some_and(|e| e.kind == EntryKind::Directory);
            let message = if !is_dir {
                format!(
                    "'{path}' was reported as a pruned user-excluded directory, but the scan \
                     holds no directory entry for it"
                )
            } else if state
                .compiled_filters
                .is_user_excluded(path, EntryKind::Directory, None)
            {
                continue;
            } else {
                format!(
                    "directory '{path}' was pruned from the scan as user-excluded, but the \
                     planning filters do not exclude it"
                )
            };
            all_paths.insert(path.clone());
            dir_barriers
                .entry(path.clone())
                .or_default()
                .push((side, message));
        }
    }

    let has_any_scan_blocks =
        !dir_barriers.is_empty() || !file_perm_blocks.is_empty() || !norm_collisions.is_empty();
    let has_size_bounds =
        state.config.filters.min_size.is_some() || state.config.filters.max_size.is_some();

    let mut eligible = Vec::with_capacity(all_paths.len());

    for path in all_paths {
        // 1. Hard System Exclusions (non-overridable).
        if state.compiled_filters.is_system_excluded(&path) {
            let mut rec = PathRecord::new(path.clone(), DecisionReason::ExcludedBySystemRule);
            rec.excluded_by_system = true;
            state.records.insert(path, rec);
            continue;
        }

        // 2. Unreadable Subtree Barriers & Scan-Issue Path Blocks (`O(depth)` when present).
        if has_any_scan_blocks {
            let mut scan_blocked = false;
            let mut unreadable_ancestor = false;
            let mut blocked_issue_indices: Vec<usize> = Vec::new();
            let mut blocked_sides = [false, false];

            let mut probe_chain = path.ancestors();
            probe_chain.push(path.clone());

            if !dir_barriers.is_empty() {
                for cand in &probe_chain {
                    if let Some(entries) = dir_barriers.get(cand) {
                        for (side, message) in entries {
                            let idx = state.push_issue(PlanIssue::blocking_subtree(
                                PlanIssueKind::SubtreeScanIncomplete {
                                    side: *side,
                                    barrier_path: cand.clone(),
                                    affected_path: path.clone(),
                                    message: message.clone(),
                                },
                            ));
                            blocked_issue_indices.push(idx);
                            unreadable_ancestor = true;
                            scan_blocked = true;
                            blocked_sides[crate::state::side_index(*side)] = true;
                        }
                    }
                }
            }

            if !file_perm_blocks.is_empty() {
                for cand in &probe_chain {
                    if let Some(entries) = file_perm_blocks.get(cand) {
                        for (side, idx) in entries {
                            blocked_issue_indices.push(*idx);
                            scan_blocked = true;
                            blocked_sides[crate::state::side_index(*side)] = true;
                        }
                    }
                }
            }

            if !norm_collisions.is_empty() {
                for cand in &probe_chain {
                    if let Some(entries) = norm_collisions.get(cand) {
                        for (side, idx) in entries {
                            blocked_issue_indices.push(*idx);
                            scan_blocked = true;
                            blocked_sides[crate::state::side_index(*side)] = true;
                        }
                    }
                }
            }

            if scan_blocked {
                let reason = if unreadable_ancestor {
                    DecisionReason::BlockedByUnreadableAncestor
                } else {
                    DecisionReason::BlockedByPlanIssue
                };
                let mut rec = PathRecord::new(path.clone(), reason);
                for idx in blocked_issue_indices {
                    rec.add_issue_idx(idx);
                }
                if blocked_sides[0] {
                    rec.mark_scan_blocked(Side::Left);
                }
                if blocked_sides[1] {
                    rec.mark_scan_blocked(Side::Right);
                }
                state.records.insert(path, rec);
                continue;
            }
        }

        let left_entry = state.entry_on(Side::Left, &path);
        let right_entry = state.entry_on(Side::Right, &path);
        let base_entry = state.baseline_entry(&path);

        // 3. User FilterRules (globs), Symlink Pre-Handling, and cross-side size boundary protection.
        // Run symlink policy handling before size-boundary evaluation so skipped/unsupported
        // symlinks receive consistent symlink decisions rather than `SizeFilterBoundaryConflict`.
        if is_excluded_by_path_globs(&path, left_entry, right_entry, base_entry, state) {
            let mut rec = PathRecord::new(path.clone(), DecisionReason::ExcludedByUserFilter);
            rec.excluded_by_user_or_policy = true;
            state.records.insert(path, rec);
            continue;
        }

        if handle_symlink_prefilter(&path, left_entry, right_entry, base_entry, state) {
            continue;
        }

        if has_size_bounds {
            match evaluate_cross_side_size(left_entry, right_entry, base_entry, state) {
                SizeCheckOutcome::Included => {}
                SizeCheckOutcome::ExcludedAll => {
                    let mut rec =
                        PathRecord::new(path.clone(), DecisionReason::ExcludedByUserFilter);
                    rec.excluded_by_user_or_policy = true;
                    state.records.insert(path, rec);
                    continue;
                }
                SizeCheckOutcome::BoundaryConflict {
                    left_size,
                    right_size,
                } => {
                    let idx = state.push_issue(PlanIssue::blocking_path(
                        PlanIssueKind::SizeFilterBoundaryConflict {
                            path: path.clone(),
                            left_size,
                            right_size,
                        },
                    ));
                    let mut rec = PathRecord::new(
                        path.clone(),
                        DecisionReason::ExcludedBySizeBoundaryMismatch,
                    );
                    rec.excluded_by_user_or_policy = true;
                    rec.add_issue_idx(idx);
                    state.records.insert(path, rec);
                    continue;
                }
            }
        }

        eligible.push(path);
    }

    eligible
}

fn is_excluded_by_path_globs(
    path: &RelPath,
    left_entry: Option<&sumsync_model::FileEntry>,
    right_entry: Option<&sumsync_model::FileEntry>,
    base_entry: Option<&sumsync_model::BaselineEntry>,
    state: &PlannerState<'_>,
) -> bool {
    let kinds = [
        left_entry.map(|e| e.kind),
        right_entry.map(|e| e.kind),
        base_entry.map(|b| b.kind),
    ];

    // Canonical ancestor-aware user-exclusion evaluator shared with `sumsync-runner`
    // scan counting (`docs/specs/model.md` §3.3, issue #103): ancestor-directory excludes
    // plus self path/glob rules. `size: None` keeps this glob-only because cross-side size
    // boundary protection is evaluated jointly per `docs/specs/engine.md` §6.1.3 below.
    // Distinct kinds only, so the ancestor chain is never re-walked for duplicate kinds.
    let mut distinct_kinds: Vec<EntryKind> = Vec::with_capacity(kinds.len());
    for kind in kinds.into_iter().flatten() {
        if !distinct_kinds.contains(&kind) {
            distinct_kinds.push(kind);
        }
    }

    distinct_kinds
        .into_iter()
        .any(|kind| state.compiled_filters.is_user_excluded(path, kind, None))
}

enum SizeCheckOutcome {
    Included,
    ExcludedAll,
    BoundaryConflict {
        left_size: Option<u64>,
        right_size: Option<u64>,
    },
}

fn evaluate_cross_side_size(
    left_entry: Option<&sumsync_model::FileEntry>,
    right_entry: Option<&sumsync_model::FileEntry>,
    base_entry: Option<&sumsync_model::BaselineEntry>,
    state: &PlannerState<'_>,
) -> SizeCheckOutcome {
    let mut any_file_pass = false;
    let mut any_file_fail = false;

    let mut check_entry = |kind: EntryKind, size: u64| {
        // Only sides holding an actual `File` participate in the cross-side size rule
        // (`docs/SPEC.md` §6.1.3): a `Directory`/`Symlink` occupying the path on some side
        // is NOT a "present file", so it must neither pass nor force a boundary conflict.
        if kind == EntryKind::File {
            if state.compiled_filters.matches_size(size) {
                any_file_pass = true;
            } else {
                any_file_fail = true;
            }
        }
    };

    if let Some(e) = left_entry {
        check_entry(e.kind, e.size);
    }
    if let Some(e) = right_entry {
        check_entry(e.kind, e.size);
    }
    if let Some(b) = base_entry {
        check_entry(b.kind, b.size);
    }

    if !any_file_fail {
        SizeCheckOutcome::Included
    } else if !any_file_pass {
        // The file fails the bounds on EVERY side where it is present as a file ->
        // benign user-filter exclusion (`NoOp(ExcludedByUserFilter)`), never a conflict.
        SizeCheckOutcome::ExcludedAll
    } else {
        SizeCheckOutcome::BoundaryConflict {
            left_size: left_entry
                .filter(|e| e.kind == EntryKind::File)
                .map(|e| e.size),
            right_size: right_entry
                .filter(|e| e.kind == EntryKind::File)
                .map(|e| e.size),
        }
    }
}

/// Returns `true` if `path` was filtered/blocked by `SymlinkPolicy` and must skip Step 1.
fn handle_symlink_prefilter(
    path: &RelPath,
    left_entry: Option<&sumsync_model::FileEntry>,
    right_entry: Option<&sumsync_model::FileEntry>,
    base_entry: Option<&sumsync_model::BaselineEntry>,
    state: &mut PlannerState<'_>,
) -> bool {
    let left_is_sym = left_entry.is_some_and(|e| e.kind == EntryKind::Symlink);
    let right_is_sym = right_entry.is_some_and(|e| e.kind == EntryKind::Symlink);
    let base_is_sym = base_entry.is_some_and(|b| b.kind == EntryKind::Symlink);

    let any_sym = left_is_sym || right_is_sym || base_is_sym;
    if !any_sym {
        return false;
    }

    match state.config.symlink_policy {
        SymlinkPolicy::Skip => {
            let mut rec = PathRecord::new(path.clone(), DecisionReason::SymlinkSkippedByPolicy);
            rec.excluded_by_user_or_policy = true;
            state.records.insert(path.clone(), rec);
            true
        }
        SymlinkPolicy::Follow => {
            // Under `Follow`, endpoints dereference symlinks during scan. If a raw symlink
            // still appears on a live side (e.g. broken symlink), skip safely rather than copying.
            if left_is_sym || right_is_sym {
                let mut rec = PathRecord::new(path.clone(), DecisionReason::SymlinkSkippedByPolicy);
                rec.excluded_by_user_or_policy = true;
                state.records.insert(path.clone(), rec);
                true
            } else {
                false
            }
        }
        SymlinkPolicy::PreserveIfSupported => {
            let left_ok = state.left_caps.supports_symlinks;
            let right_ok = state.right_caps.supports_symlinks;
            if left_ok && right_ok {
                return false;
            }

            let mut rec = PathRecord::new(path.clone(), DecisionReason::BlockedByPlanIssue);
            rec.excluded_by_user_or_policy = true;
            if !left_ok {
                let idx = state.push_issue(PlanIssue::blocking_path(
                    PlanIssueKind::UnsupportedSymlink {
                        target_side: Side::Left,
                        path: path.clone(),
                    },
                ));
                rec.add_issue_idx(idx);
            }
            if !right_ok {
                let idx = state.push_issue(PlanIssue::blocking_path(
                    PlanIssueKind::UnsupportedSymlink {
                        target_side: Side::Right,
                        path: path.clone(),
                    },
                ));
                rec.add_issue_idx(idx);
            }
            state.records.insert(path.clone(), rec);
            true
        }
    }
}
