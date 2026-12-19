//! Step 2 — Ancestor/descendant resolution, compound `Directory -> File/Symlink`
//! (`ReplaceSubtree`) grouping & veto, `KeepBothRename` directory remapping,
//! parent directory/kind consistency, and non-empty ancestor preservation (`docs/SPEC.md` §6.4).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use sumsync_model::{
    Action, Conflict, ConflictKind, ConflictPolicy, DecisionReason, EntryKind, ExpectedEntryState,
    PlanIssue, PlanIssueKind, RelPath, Side, SyncMode,
};

use crate::state::{
    OpId, PathRecord, PendingConflictDirRename, PendingReplaceSubtree, PlannerState,
    SideClassification, descendants_in_map, descendants_in_set,
};

/// Runs Step 2 across all pending compound operations, ancestor preservation, and parent checks.
pub(crate) fn run_subtree_pass(state: &mut PlannerState<'_>) {
    finalize_conflict_dir_renames(state);
    finalize_replace_subtrees(state);
    preserve_non_empty_ancestors(state, true);
    if enforce_parent_consistency(state) {
        prune_orphaned_synthesized_dirs(state);
        preserve_non_empty_ancestors(state, false);
    }
}

/// Finalizes `KeepBothRename` loser-directory renames: either vetoes them when a
/// descendant has a scan/plan blocker, or remaps surviving descendants from `path/<rel>`
/// to `conflict_path/<rel>` so nothing tries to write into the winner's non-directory `path`.
fn finalize_conflict_dir_renames(state: &mut PlannerState<'_>) {
    let mut pending = std::mem::take(&mut state.pending_conflict_dir_renames);
    pending.sort_by(|a, b| {
        a.path
            .depth()
            .cmp(&b.path.depth())
            .then_with(|| a.path.cmp(&b.path))
    });

    for item in pending {
        if !state.ops.contains_key(&item.move_op_id) {
            continue;
        }

        if has_hard_blocker_descendant(state, &item.path)
            || hides_pruned_paths_under_length_limit(state, &item)
        {
            veto_conflict_dir_rename(state, item);
            continue;
        }

        // Accepted: cancel Step 1 ops at `item.path/<rel>` and emit remapped copies
        // `loser_side -> winner_side` at `item.conflict_path/<rel>` for non-excluded entries.
        let descendants: Vec<(RelPath, EntryKind, Option<String>)> =
            descendants_in_map(&state.snapshot(item.loser_side).entries, &item.path)
                .into_iter()
                .filter(|(p, _)| !state.compiled_filters.is_system_excluded(p))
                .map(|(p, e)| (p.clone(), e.kind, e.symlink_target.clone()))
                .collect();

        for (desc_path, kind, symlink_target) in descendants {
            let excluded_user = state
                .records
                .get(&desc_path)
                .is_some_and(|r| r.excluded_by_user_or_policy);

            cancel_ops_for_path(state, &desc_path);

            if excluded_user {
                // User-excluded entry stays inside the renamed loser directory on `loser_side`;
                // do not copy it to `winner_side`.
                continue;
            }

            let Some(rel) = desc_path.strip_prefix(&item.path) else {
                continue;
            };
            let remapped = item.conflict_path.join_path(&rel);
            let gid = Some(item.action_group_id.clone());

            let op_id = match kind {
                EntryKind::Directory => state.insert_op(Action::CreateDir {
                    side: item.winner_side,
                    path: remapped,
                    action_group_id: gid,
                }),
                EntryKind::File => state.insert_op(Action::Copy {
                    from: item.loser_side,
                    to: item.winner_side,
                    path: remapped,
                    expected_target: ExpectedEntryState::absent(),
                    action_group_id: gid,
                }),
                EntryKind::Symlink => state.insert_op(Action::CreateSymlink {
                    side: item.winner_side,
                    path: remapped,
                    target: symlink_target.unwrap_or_default(),
                    expected_target: ExpectedEntryState::absent(),
                    action_group_id: gid,
                }),
            };

            let rec = state.record_mut(&desc_path);
            rec.reason = DecisionReason::ConflictResolvedByPolicy(ConflictPolicy::KeepBothRename);
            rec.conflict = None;
            state.attach_op(&desc_path, op_id);
        }
    }
}

fn has_hard_blocker_descendant(state: &PlannerState<'_>, root: &RelPath) -> bool {
    descendants_in_map(&state.records, root)
        .into_iter()
        .any(|(_, rec)| {
            !rec.excluded_by_system
                && (rec.blocked_by_scan || rec.needs_hash || !rec.issue_indices.is_empty())
        })
}

/// Renaming a loser directory moves everything inside it, including the un-scanned
/// contents of pruned user-excluded directories (issue #104). Those hidden paths cannot be
/// validated against `max_path_len`, so the rename is vetoed on length-limited endpoints.
fn hides_pruned_paths_under_length_limit(
    state: &PlannerState<'_>,
    item: &PendingConflictDirRename,
) -> bool {
    state.caps(item.loser_side).max_path_len.is_some()
        && !descendants_in_set(
            &state.snapshot(item.loser_side).pruned_excluded_dirs,
            &item.path,
        )
        .is_empty()
}

fn veto_conflict_dir_rename(state: &mut PlannerState<'_>, item: PendingConflictDirRename) {
    let is_dms = matches!(
        item.original_conflict.kind,
        ConflictKind::DeleteModifySubtree { .. }
    );
    state.cancel_action_group(&item.action_group_id);
    let rec = state.record_mut(&item.path);
    rec.reason = DecisionReason::ConflictDetected(item.original_conflict.kind.clone());
    rec.conflict = Some(item.original_conflict);

    // For a vetoed `DeleteModifySubtree` dir rename, revert any non-conflicting directory
    // descendant (both baselined and unbaselined) back to `PreservedNonEmptyAncestor` so Step 2
    // `enforce_parent_consistency` cannot synthesize a phantom conflict on it.
    if is_dms {
        let dir_descs: Vec<RelPath> = descendants_in_map(&state.records, &item.path)
            .into_iter()
            .filter(|(p, r)| {
                !r.excluded_by_system
                    && state.detected_conflict(p).is_none()
                    && state
                        .entry_on(item.loser_side, p)
                        .is_some_and(|e| e.kind == EntryKind::Directory)
            })
            .map(|(p, _)| p.clone())
            .collect();
        for d in dir_descs {
            cancel_ops_for_path(state, &d);
            let rec = state.record_mut(&d);
            if rec.conflict.is_none()
                && !rec.blocked_by_scan
                && !rec.excluded_by_user_or_policy
                && rec.issue_indices.is_empty()
            {
                rec.reason = DecisionReason::PreservedNonEmptyAncestor;
            }
        }
    }
}

/// Finalizes all `Directory -> File/Symlink` (`ReplaceSubtree`) candidates shallowest-first.
fn finalize_replace_subtrees(state: &mut PlannerState<'_>) {
    let mut pending = std::mem::take(&mut state.pending_replaces);
    pending.sort_by(|a, b| {
        a.path
            .depth()
            .cmp(&b.path.depth())
            .then_with(|| a.path.cmp(&b.path))
    });

    for item in pending {
        if !state.ops.contains_key(&item.replace_op_id) {
            continue;
        }

        match check_replace_subtree_veto(state, &item) {
            ReplaceVeto::Allow => accept_replace_subtree(state, &item),
            ReplaceVeto::WaitForHash => veto_replace_subtree_wait_hash(state, &item),
            ReplaceVeto::Conflict => veto_replace_subtree_conflict(state, &item),
        }
    }
}

enum ReplaceVeto {
    Allow,
    WaitForHash,
    Conflict,
}

fn check_replace_subtree_veto(
    state: &PlannerState<'_>,
    item: &PendingReplaceSubtree,
) -> ReplaceVeto {
    let mut waiting_hash = false;

    for (p, rec) in descendants_in_map(&state.records, &item.path) {
        if rec.excluded_by_system {
            continue;
        }

        // Unreadable ancestor / scan barrier / blocking issue always vetoes ReplaceSubtree.
        if rec.blocked_by_scan || !rec.issue_indices.is_empty() {
            return ReplaceVeto::Conflict;
        }

        // Never destroy user-excluded files or skipped symlinks residing on `target_side`.
        if rec.excluded_by_user_or_policy && state.entry_on(item.target_side, p).is_some() {
            return ReplaceVeto::Conflict;
        }

        // Unresolved descendant conflict always vetoes ReplaceSubtree.
        if rec.conflict.is_some() {
            return ReplaceVeto::Conflict;
        }

        // Pending hash comparison on a descendant defers replacement until Pass 2.
        if rec.needs_hash {
            waiting_hash = true;
            continue;
        }

        // In TwoWay mode (when not resolving an explicit TypeMismatch preference policy),
        // any independent edit, create, or type-change on `target_side` vetoes ReplaceSubtree.
        if state.config.mode == SyncMode::TwoWay
            && item.origin_policy.is_none()
            && matches!(
                rec.side_change(item.target_side),
                Some(
                    SideClassification::Created
                        | SideClassification::Modified
                        | SideClassification::TypeChanged
                        | SideClassification::PendingHash { .. }
                        | SideClassification::UnknownHash
                )
            )
        {
            return ReplaceVeto::Conflict;
        }
    }

    if waiting_hash {
        ReplaceVeto::WaitForHash
    } else {
        ReplaceVeto::Allow
    }
}

fn veto_replace_subtree_wait_hash(state: &mut PlannerState<'_>, item: &PendingReplaceSubtree) {
    state.cancel_action_group(&item.action_group_id);
    let rec = state.record_mut(&item.path);
    rec.reason = DecisionReason::NeedsHashComparison;
    rec.needs_hash = true;

    // Cancel all descendant ops under `item.path` on Pass 1 so no premature Delete/Copy leaks
    // while awaiting Pass 2 hashes.
    let desc_paths: Vec<RelPath> = descendants_in_map(&state.records, &item.path)
        .into_iter()
        .filter(|(_, r)| !r.excluded_by_system)
        .map(|(p, _)| p.clone())
        .collect();
    for d in desc_paths {
        cancel_ops_for_path(state, &d);
        let rec = state.record_mut(&d);
        if !rec.blocked_by_scan && !rec.excluded_by_user_or_policy && rec.issue_indices.is_empty() {
            rec.reason = DecisionReason::NeedsHashComparison;
            rec.needs_hash = true;
        }
    }
}

fn veto_replace_subtree_conflict(state: &mut PlannerState<'_>, item: &PendingReplaceSubtree) {
    state.cancel_action_group(&item.action_group_id);
    let left = state.entry_on(Side::Left, &item.path).cloned();
    let right = state.entry_on(Side::Right, &item.path).cloned();
    let kind = ConflictKind::DeleteModifySubtree {
        deleted_side: item.source_side,
    };
    let rec = state.record_mut(&item.path);
    rec.reason = DecisionReason::ConflictDetected(kind.clone());
    rec.conflict = Some(Conflict {
        path: item.path.clone(),
        kind: kind.clone(),
        left,
        right,
    });

    // Cancel ALL descendant mutating ops under `item.path` so neither modified children (e.g.
    // under PreferLeft/PreferRight) nor unchanged siblings inside the conflicted directory are
    // destroyed before the user resolves `DeleteModifySubtree`.
    let desc_paths: Vec<RelPath> = descendants_in_map(&state.records, &item.path)
        .into_iter()
        .filter(|(_, r)| !r.excluded_by_system)
        .map(|(p, _)| p.clone())
        .collect();

    for d in desc_paths {
        let had_mutating_ops = state.records.get(&d).is_some_and(|r| {
            r.op_ids.iter().any(|id| {
                state.ops.get(id).is_some_and(|a| {
                    !matches!(
                        a,
                        Action::ForgetBaseline { .. }
                            | Action::RecordBaselineOnly { .. }
                            | Action::RefreshFileIdOnly { .. }
                    )
                })
            })
        });
        if !had_mutating_ops {
            continue;
        }

        let target_is_dir = state
            .entry_on(item.target_side, &d)
            .is_some_and(|e| e.kind == EntryKind::Directory);
        cancel_ops_for_path(state, &d);

        let d_left = state.entry_on(Side::Left, &d).cloned();
        let d_right = state.entry_on(Side::Right, &d).cloned();
        let rec = state.record_mut(&d);
        if rec.conflict.is_some()
            || rec.blocked_by_scan
            || rec.excluded_by_user_or_policy
            || !rec.issue_indices.is_empty()
        {
            continue;
        }
        if target_is_dir {
            rec.reason = DecisionReason::PreservedNonEmptyAncestor;
        } else {
            rec.reason = DecisionReason::ConflictDetected(kind.clone());
            rec.conflict = Some(Conflict {
                path: d,
                kind: kind.clone(),
                left: d_left,
                right: d_right,
            });
        }
    }
}

fn accept_replace_subtree(state: &mut PlannerState<'_>, item: &PendingReplaceSubtree) {
    state.mark_accepted_replace_root(item.target_side, item.path.clone());

    let mut descendants: Vec<(RelPath, EntryKind)> =
        descendants_in_map(&state.snapshot(item.target_side).entries, &item.path)
            .into_iter()
            .filter(|(p, _)| !state.compiled_filters.is_system_excluded(p))
            .map(|(p, e)| (p.clone(), e.kind))
            .collect();

    // Deepest path first, then lexicographical order for determinism.
    descendants.sort_by(|(pa, _), (pb, _)| {
        Reverse(pa.depth())
            .cmp(&Reverse(pb.depth()))
            .then_with(|| pa.cmp(pb))
    });

    // Absorb every target-side descendant's individual actions into `ReplaceSubtree`.
    for (desc_path, _) in &descendants {
        cancel_ops_for_path(state, desc_path);
        let rec = state.record_mut(desc_path);
        rec.reason = DecisionReason::ReplacedEntryKind;
        rec.conflict = None;
        state.attach_op(desc_path, item.replace_op_id);
    }

    if let Some(Action::ReplaceSubtree {
        descendants_deepest_first,
        ..
    }) = state.ops.get_mut(&item.replace_op_id)
    {
        *descendants_deepest_first = descendants;
    }
}

/// Ensures no planned write (`CreateDir`, `Copy`, `CreateSymlink`, `Move.to`) targets a path
/// whose ancestor will be a non-Directory (`File`/`Symlink`) OR an explicitly tracked absent
/// path (conflicted, blocked, excluded, or pending hash) on that side.
#[allow(clippy::too_many_lines)]
pub(crate) fn enforce_parent_consistency(state: &mut PlannerState<'_>) -> bool {
    let mut synthesized_anc_issues: BTreeMap<RelPath, usize> = BTreeMap::new();
    let mut any_cancelled = false;

    for side in [Side::Left, Side::Right] {
        let (dir_paths, non_dir_paths) = compute_post_plan_kind_sets(state, side);

        let blocked_writes: Vec<(OpId, RelPath, RelPath)> = state
            .ops
            .iter()
            .filter_map(|(&op_id, action)| {
                let target_path = write_target_path_on_side(action, side)?;
                let blocking_anc = target_path.ancestors().into_iter().find(|anc| {
                    non_dir_paths.contains(anc)
                        || (state.records.contains_key(anc) && !dir_paths.contains(anc))
                })?;
                Some((op_id, target_path.clone(), blocking_anc))
            })
            .collect();

        for (op_id, target_path, blocking_anc) in blocked_writes {
            if !state.ops.contains_key(&op_id) {
                continue;
            }
            state.cancel_op_or_group_collecting_paths(op_id);
            any_cancelled = true;

            let anc_conflict = state
                .records
                .get(&blocking_anc)
                .is_some_and(|r| r.conflict.is_some());
            let anc_needs_hash = state
                .records
                .get(&blocking_anc)
                .is_some_and(|r| r.needs_hash);
            let anc_issues: Vec<usize> = state
                .records
                .get(&blocking_anc)
                .map(|r| r.issue_indices.clone())
                .unwrap_or_default();

            let left = state.entry_on(Side::Left, &target_path).cloned();
            let right = state.entry_on(Side::Right, &target_path).cloned();
            let is_two_way = state.config.mode == SyncMode::TwoWay;

            if !anc_issues.is_empty() {
                let rec = state.record_mut(&target_path);
                rec.reason = DecisionReason::BlockedByPlanIssue;
                for idx in anc_issues {
                    rec.add_issue_idx(idx);
                }
            } else if anc_needs_hash {
                let rec = state.record_mut(&target_path);
                rec.reason = DecisionReason::NeedsHashComparison;
                rec.needs_hash = true;
            } else if anc_conflict || is_two_way {
                let rec = state.record_mut(&target_path);
                let kind = ConflictKind::DeleteModifySubtree { deleted_side: side };
                rec.reason = DecisionReason::ConflictDetected(kind.clone());
                rec.conflict = Some(Conflict {
                    path: target_path,
                    kind,
                    left,
                    right,
                });
            } else {
                // Mirror/Update mode where the ancestor on `side` is a non-Directory or
                // excluded entry: NEVER emit `BlockedByPlanIssue` without a real `PlanIssue`.
                let idx = if let Some(&existing) = synthesized_anc_issues.get(&blocking_anc) {
                    existing
                } else {
                    let left_kind = state
                        .entry_on(Side::Left, &blocking_anc)
                        .map_or(EntryKind::Directory, |e| e.kind);
                    let right_kind = state
                        .entry_on(Side::Right, &blocking_anc)
                        .map_or(EntryKind::Directory, |e| e.kind);
                    let new_idx = state.push_issue(PlanIssue::blocking_path(
                        PlanIssueKind::UpdateTypeConflict {
                            path: blocking_anc.clone(),
                            left_kind,
                            right_kind,
                        },
                    ));
                    synthesized_anc_issues.insert(blocking_anc.clone(), new_idx);
                    new_idx
                };
                let rec = state.record_mut(&target_path);
                rec.reason = DecisionReason::BlockedByPlanIssue;
                rec.add_issue_idx(idx);
            }
        }
    }

    any_cancelled
}

/// Computes `(post_plan_dirs, post_plan_non_dirs)` on `side` in stage order.
#[allow(clippy::too_many_lines)]
fn compute_post_plan_kind_sets(
    state: &PlannerState<'_>,
    side: Side,
) -> (BTreeSet<RelPath>, BTreeSet<RelPath>) {
    let mut dirs: BTreeSet<RelPath> = BTreeSet::new();
    let mut non_dirs: BTreeSet<RelPath> = BTreeSet::new();

    for (p, e) in &state.snapshot(side).entries {
        if state.compiled_filters.is_system_excluded(p) {
            continue;
        }
        if e.kind == EntryKind::Directory {
            dirs.insert(p.clone());
        } else {
            non_dirs.insert(p.clone());
        }
    }

    // Stage 1: ReplaceSubtree & PreReplaceDelete removals.
    for action in state.ops.values() {
        match action {
            Action::Delete {
                side: s,
                path,
                pre_replace: true,
                ..
            } if *s == side => {
                dirs.remove(path);
                non_dirs.remove(path);
            }
            Action::ReplaceSubtree {
                target_side: s,
                path,
                descendants_deepest_first,
                ..
            } if *s == side => {
                dirs.remove(path);
                non_dirs.remove(path);
                for (d, _) in descendants_deepest_first {
                    dirs.remove(d);
                    non_dirs.remove(d);
                }
            }
            _ => {}
        }
    }

    // Stage 2a: Simultaneous directory Move remapping.
    let dir_moves: Vec<(RelPath, RelPath)> = state
        .ops
        .values()
        .filter_map(|action| match action {
            Action::Move {
                side: s,
                from,
                to,
                kind: EntryKind::Directory,
                ..
            } if *s == side => Some((from.clone(), to.clone())),
            _ => None,
        })
        .collect();

    if !dir_moves.is_empty() {
        let mut removed_dirs = Vec::new();
        let mut added_dirs = Vec::new();
        let mut removed_non_dirs = Vec::new();
        let mut added_non_dirs = Vec::new();

        for (from_dir, to_dir) in &dir_moves {
            removed_dirs.push(from_dir.clone());
            added_dirs.push(to_dir.clone());
            for child in descendants_in_set(&dirs, from_dir) {
                if let Some(rel) = child.strip_prefix(from_dir) {
                    added_dirs.push(to_dir.join_path(&rel));
                }
                removed_dirs.push(child);
            }
            for child in descendants_in_set(&non_dirs, from_dir) {
                if let Some(rel) = child.strip_prefix(from_dir) {
                    added_non_dirs.push(to_dir.join_path(&rel));
                }
                removed_non_dirs.push(child);
            }
        }
        for p in removed_dirs {
            dirs.remove(&p);
        }
        for p in added_dirs {
            dirs.insert(p);
        }
        for p in removed_non_dirs {
            non_dirs.remove(&p);
        }
        for p in added_non_dirs {
            non_dirs.insert(p);
        }
    }

    // Stage 2b: Non-directory Moves.
    let leaf_moves: Vec<(RelPath, RelPath)> = state
        .ops
        .values()
        .filter_map(|action| match action {
            Action::Move {
                side: s,
                from,
                to,
                kind,
                ..
            } if *s == side && *kind != EntryKind::Directory => Some((from.clone(), to.clone())),
            _ => None,
        })
        .collect();
    for (from, _) in &leaf_moves {
        non_dirs.remove(from);
    }
    for (_, to) in leaf_moves {
        non_dirs.insert(to);
    }

    // Stage 2c & Stage 3: CreateDir, Copy, CreateSymlink.
    for action in state.ops.values() {
        match action {
            Action::CreateDir { side: s, path, .. } if *s == side => {
                dirs.insert(path.clone());
            }
            Action::CreateSymlink { side: s, path, .. } if *s == side => {
                non_dirs.insert(path.clone());
            }
            Action::Copy { to, path, .. } if *to == side => {
                non_dirs.insert(path.clone());
            }
            _ => {}
        }
    }

    // Stage 4 & Stage 5: Non-pre-replace Delete removals.
    for action in state.ops.values() {
        if let Action::Delete {
            side: s,
            path,
            pre_replace: false,
            ..
        } = action
        {
            if *s == side {
                dirs.remove(path);
                non_dirs.remove(path);
            }
        }
    }

    (dirs, non_dirs)
}

fn write_target_path_on_side(action: &Action, side: Side) -> Option<&RelPath> {
    match action {
        Action::CreateDir { side: s, path, .. } | Action::CreateSymlink { side: s, path, .. }
            if *s == side =>
        {
            Some(path)
        }
        Action::Copy { to, path, .. } if *to == side => Some(path),
        Action::Move { side: s, to, .. } if *s == side => Some(to),
        _ => None,
    }
}

/// Cancels `Delete { side, path: dir, kind: Directory, pre_replace: false }` whenever ANY
/// non-system-excluded descendant `d` survives on `side`.
///
/// When `emit_missing_opposite_dirs` is `true`, also emits `CreateDir` on `side.other()`
/// for any preserved directory that has a descendant being written onto `side.other()` while
/// the directory itself is absent on `side.other()`.
pub(crate) fn preserve_non_empty_ancestors(
    state: &mut PlannerState<'_>,
    emit_missing_opposite_dirs: bool,
) {
    for side in [Side::Left, Side::Right] {
        let surviving = compute_surviving_paths_on_side(state, side);
        let mut surviving_ancestors: BTreeSet<RelPath> = BTreeSet::new();
        for p in &surviving {
            for anc in p.ancestors() {
                surviving_ancestors.insert(anc);
            }
        }

        let doomed_dir_deletes: Vec<(OpId, RelPath)> = state
            .ops
            .iter()
            .filter_map(|(&op_id, action)| match action {
                Action::Delete {
                    side: s,
                    path,
                    kind: EntryKind::Directory,
                    pre_replace: false,
                    ..
                } if *s == side && surviving_ancestors.contains(path) => {
                    Some((op_id, path.clone()))
                }
                _ => None,
            })
            .collect();

        for (op_id, dir_path) in doomed_dir_deletes {
            state.remove_op(op_id);
            let rec = state.record_mut(&dir_path);
            rec.reason = DecisionReason::PreservedNonEmptyAncestor;
        }
    }

    if emit_missing_opposite_dirs {
        ensure_ancestors_for_writes(state);
    }
}

/// Computes the exact set of non-system-excluded paths that will survive on `side`
/// after executing all currently planned actions in actual 5-stage order.
#[allow(clippy::too_many_lines)]
pub(crate) fn compute_surviving_paths_on_side(
    state: &PlannerState<'_>,
    side: Side,
) -> BTreeSet<RelPath> {
    let mut surviving: BTreeSet<RelPath> = state
        .snapshot(side)
        .entries
        .keys()
        .filter(|p| !state.compiled_filters.is_system_excluded(p))
        .cloned()
        .collect();

    // Scan-blocked paths on `side` may still exist on disk even if omitted from `entries`.
    for (p, rec) in &state.records {
        if !rec.excluded_by_system && rec.is_scan_blocked_on(side) {
            surviving.insert(p.clone());
        }
    }

    // Stage 1: ReplaceSubtree & PreReplaceDelete removals.
    for action in state.ops.values() {
        match action {
            Action::Delete {
                side: s,
                path,
                pre_replace: true,
                ..
            } if *s == side => {
                surviving.remove(path);
            }
            Action::ReplaceSubtree {
                target_side: s,
                path,
                descendants_deepest_first,
                ..
            } if *s == side => {
                surviving.remove(path);
                for (d, _) in descendants_deepest_first {
                    surviving.remove(d);
                }
            }
            _ => {}
        }
    }

    // Stage 2a: Simultaneous directory Move remapping (snapshot/remove sources before inserting
    // remapped targets so chained exact-path directory moves never interfere).
    let dir_moves: Vec<(RelPath, RelPath)> = state
        .ops
        .values()
        .filter_map(|action| match action {
            Action::Move {
                side: s,
                from,
                to,
                kind: EntryKind::Directory,
                ..
            } if *s == side => Some((from.clone(), to.clone())),
            _ => None,
        })
        .collect();

    if !dir_moves.is_empty() {
        let mut to_remove: Vec<RelPath> = Vec::new();
        let mut to_insert: Vec<RelPath> = Vec::new();

        for (from_dir, to_dir) in &dir_moves {
            to_remove.push(from_dir.clone());
            to_insert.push(to_dir.clone());
            for child in descendants_in_set(&surviving, from_dir) {
                if let Some(rel) = child.strip_prefix(from_dir) {
                    to_insert.push(to_dir.join_path(&rel));
                }
                to_remove.push(child);
            }
        }
        for p in to_remove {
            surviving.remove(&p);
        }
        for p in to_insert {
            surviving.insert(p);
        }
    }

    // Stage 2b: Non-directory Moves (remove all `from`s, then insert all `to`s so chains/swaps
    // like `B -> C`, `A -> B` or `A <-> B` produce the exact post-Stage-2 set).
    let leaf_moves: Vec<(RelPath, RelPath)> = state
        .ops
        .values()
        .filter_map(|action| match action {
            Action::Move {
                side: s,
                from,
                to,
                kind,
                ..
            } if *s == side && *kind != EntryKind::Directory => Some((from.clone(), to.clone())),
            _ => None,
        })
        .collect();
    for (from, _) in &leaf_moves {
        surviving.remove(from);
    }
    for (_, to) in leaf_moves {
        surviving.insert(to);
    }

    // Stage 2c & Stage 3: CreateDir, Copy, CreateSymlink inserts.
    for action in state.ops.values() {
        match action {
            Action::CreateDir { side: s, path, .. }
            | Action::CreateSymlink { side: s, path, .. }
                if *s == side =>
            {
                surviving.insert(path.clone());
            }
            Action::Copy { to, path, .. } if *to == side => {
                surviving.insert(path.clone());
            }
            _ => {}
        }
    }

    // Stage 4 & Stage 5: Non-pre-replace Delete removals (including post-move RewriteDeletes!).
    for action in state.ops.values() {
        if let Action::Delete {
            side: s,
            path,
            pre_replace: false,
            ..
        } = action
        {
            if *s == side {
                surviving.remove(path);
            }
        }
    }

    surviving
}

/// If a preserved directory on `source_side` has a descendant being written onto `target_side`
/// (e.g., `Left` deleted `dir/` while `Right` created `dir/new.txt`), emit `CreateDir` for
/// `dir` on `target_side` so Stage 2 creates the directory before Stage 3 copies the child.
///
/// Only synthesizes ancestors for a `written_path` when its ENTIRE ancestor chain is unblocked
/// on `target_side`, and records every synthesized `OpId` in `state.synthesized_ancestor_dirs`
/// so later cancellations in Step 2 or Step 4 can prune any unneeded `CreateDir`.
fn ensure_ancestors_for_writes(state: &mut PlannerState<'_>) {
    for target_side in [Side::Left, Side::Right] {
        let source_side = target_side.other();
        let existing_creates: BTreeSet<RelPath> = state
            .ops
            .values()
            .filter_map(|action| match action {
                Action::CreateDir { side, path, .. } if *side == target_side => Some(path.clone()),
                Action::Move {
                    side,
                    to,
                    kind: EntryKind::Directory,
                    ..
                } if *side == target_side => Some(to.clone()),
                _ => None,
            })
            .collect();

        let mut needed_dirs: BTreeSet<RelPath> = BTreeSet::new();
        for action in state.ops.values() {
            let Some(written_path) = write_target_path_on_side(action, target_side) else {
                continue;
            };

            let mut missing_for_write: Vec<RelPath> = Vec::new();
            let mut chain_blocked = false;

            for anc in written_path.ancestors() {
                if existing_creates.contains(&anc) || needed_dirs.contains(&anc) {
                    continue;
                }
                if let Some(target_entry) = state.entry_on(target_side, &anc) {
                    if target_entry.kind == EntryKind::Directory
                        && !state.is_inside_accepted_replace(target_side, &anc)
                    {
                        continue;
                    }
                    // Non-directory (or directory being replaced by a File/Symlink) on
                    // `target_side` with no replacement CreateDir -> blocked!
                    chain_blocked = true;
                    break;
                }

                // Absent on `target_side` with no existing CreateDir/dir-Move:
                // check whether `anc` is a valid, unblocked Directory on `source_side`.
                let is_source_dir = state
                    .entry_on(source_side, &anc)
                    .is_some_and(|e| e.kind == EntryKind::Directory);
                let is_blocked_or_excluded = state.records.get(&anc).is_some_and(|r| {
                    r.blocked_by_scan
                        || r.excluded_by_system
                        || r.excluded_by_user_or_policy
                        || r.conflict.is_some()
                        || r.needs_hash
                        || !r.issue_indices.is_empty()
                });
                if is_source_dir && !is_blocked_or_excluded {
                    missing_for_write.push(anc);
                } else if state.records.contains_key(&anc) {
                    // Explicitly tracked ancestor that cannot become a directory on `target_side`
                    // (e.g., conflicted `ModifyDelete`, excluded, or pending hash): do not
                    // synthesize outer `CreateDir` ops for this blocked write!
                    chain_blocked = true;
                    break;
                }
            }

            if !chain_blocked {
                needed_dirs.extend(missing_for_write);
            }
        }

        for dir_path in needed_dirs {
            let op_id = state.insert_op(Action::CreateDir {
                side: target_side,
                path: dir_path.clone(),
                action_group_id: None,
            });
            state.synthesized_ancestor_dirs.insert(op_id);
            let rec = state.records.entry(dir_path.clone()).or_insert_with(|| {
                PathRecord::new(dir_path.clone(), DecisionReason::PreservedNonEmptyAncestor)
            });
            if rec.suppressed_out_of_scope {
                rec.reason = DecisionReason::PreservedNonEmptyAncestor;
            }
            state.attach_op(&dir_path, op_id);
        }
    }
}

/// Removes any Step-2 synthesized ancestor `CreateDir` op that no longer has any surviving
/// non-synthesized descendant write op on its target side (e.g., after Step 2 parent checks
/// or Step 4 filename/overwrite/case-collision cancellations removed all child writes).
pub(crate) fn prune_orphaned_synthesized_dirs(state: &mut PlannerState<'_>) -> bool {
    if state.synthesized_ancestor_dirs.is_empty() {
        return false;
    }

    let mut needed_ancestors: [HashSet<RelPath>; 2] = [HashSet::new(), HashSet::new()];
    for (&op_id, action) in &state.ops {
        if state.synthesized_ancestor_dirs.contains(&op_id) {
            continue;
        }
        for side in [Side::Left, Side::Right] {
            if let Some(written) = write_target_path_on_side(action, side) {
                let slot = &mut needed_ancestors[crate::state::side_index(side)];
                for anc in written.ancestors() {
                    slot.insert(anc);
                }
            }
        }
    }

    let obsolete: Vec<OpId> = state
        .synthesized_ancestor_dirs
        .iter()
        .copied()
        .filter(|op_id| match state.ops.get(op_id) {
            Some(Action::CreateDir { side, path, .. }) => {
                !needed_ancestors[crate::state::side_index(*side)].contains(path)
            }
            _ => true,
        })
        .collect();

    if obsolete.is_empty() {
        return false;
    }

    for op_id in obsolete {
        state.remove_op(op_id);
    }
    true
}

fn cancel_ops_for_path(state: &mut PlannerState<'_>, path: &RelPath) {
    let op_ids: Vec<OpId> = state
        .records
        .get(path)
        .map(|r| r.op_ids.clone())
        .unwrap_or_default();
    for op_id in op_ids {
        state.cancel_op_or_group_collecting_paths(op_id);
    }
}
