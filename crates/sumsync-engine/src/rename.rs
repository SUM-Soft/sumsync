//! Step 3 — Strict file, directory (with independent-edit veto), and case-only
//! move/rename detection pass (`docs/SPEC.md` §6.5).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sumsync_model::{
    Action, CompareOutcome, ContentHash, DecisionReason, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, PlanIssue, PlanIssueKind, RelPath, Side, SyncMode,
};

use crate::compare::{compare_entries, compare_with_baseline};
use crate::state::{OpId, PlannerState, SideClassification, descendants_in_map};

/// Runs Step 3 across both propagation directions (`Left -> Right` and `Right -> Left`).
pub(crate) fn run_rename_pass(state: &mut PlannerState<'_>) {
    for target_side in [Side::Right, Side::Left] {
        let source_side = target_side.other();
        if !state.caps(target_side).supports_server_side_move {
            continue;
        }
        if state.caps(target_side).supports_dir_move
            && detect_directory_moves(state, source_side, target_side)
        {
            crate::subtree::prune_orphaned_synthesized_dirs(state);
            crate::subtree::preserve_non_empty_ancestors(state, false);
        }
        if detect_file_and_symlink_moves(state, source_side, target_side) {
            crate::subtree::prune_orphaned_synthesized_dirs(state);
            crate::subtree::preserve_non_empty_ancestors(state, false);
        }
    }

    // Link every child op targeting a path inside a directory `Move`'s destination (`to`)
    // — including file/symlink moves promoted into `to` by `detect_file_and_symlink_moves` —
    // so cancelling the directory `Move` in Step 4 cascades cleanly to all descendants.
    link_directory_move_dependencies(state);
}

fn link_directory_move_dependencies(state: &mut PlannerState<'_>) {
    let dir_moves: Vec<(OpId, Side, RelPath)> = state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::Move {
                side,
                to,
                kind: EntryKind::Directory,
                ..
            } => Some((op_id, *side, to.clone())),
            _ => None,
        })
        .collect();

    for (move_op_id, move_side, to_dir) in dir_moves {
        let child_ops: Vec<OpId> = descendants_in_map(&state.records, &to_dir)
            .into_iter()
            .flat_map(|(_, rec)| rec.op_ids.iter().copied())
            .filter(|&id| {
                id != move_op_id
                    && state
                        .ops
                        .get(&id)
                        .and_then(action_mutated_side)
                        .is_some_and(|s| s == move_side)
            })
            .collect();
        for child_op_id in child_ops {
            state.add_op_dependency(move_op_id, child_op_id);
        }
    }
}

fn action_mutated_side(action: &Action) -> Option<Side> {
    match action {
        Action::CreateDir { side, .. }
        | Action::CreateSymlink { side, .. }
        | Action::Move { side, .. }
        | Action::Delete { side, .. } => Some(*side),
        Action::Copy { to, .. } => Some(*to),
        Action::ReplaceSubtree { target_side, .. } => Some(*target_side),
        Action::RecordBaselineOnly { .. }
        | Action::RefreshFileIdOnly { .. }
        | Action::ForgetBaseline { .. } => None,
    }
}

#[derive(Debug, Clone)]
struct DirDeleteCandidate {
    op_id: OpId,
    path: RelPath,
}

#[derive(Debug, Clone)]
struct DirCreateCandidate {
    op_id: OpId,
    path: RelPath,
}

#[allow(clippy::too_many_lines)]
fn detect_directory_moves(
    state: &mut PlannerState<'_>,
    source_side: Side,
    target_side: Side,
) -> bool {
    let dir_deletes: Vec<DirDeleteCandidate> = state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::Delete {
                side,
                path,
                kind: EntryKind::Directory,
                pre_replace: false,
                action_group_id: None,
                ..
            } if *side == target_side && !state.is_inside_accepted_replace(target_side, path) => {
                Some(DirDeleteCandidate {
                    op_id,
                    path: path.clone(),
                })
            }
            _ => None,
        })
        .collect();

    let dir_creates: Vec<DirCreateCandidate> = state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::CreateDir {
                side,
                path,
                action_group_id: None,
            } if *side == target_side
                && state.entry_on(target_side, path).is_none()
                && state
                    .entry_on(source_side, path)
                    .is_some_and(|e| e.kind == EntryKind::Directory) =>
            {
                Some(DirCreateCandidate {
                    op_id,
                    path: path.clone(),
                })
            }
            _ => None,
        })
        .collect();

    if dir_deletes.is_empty() || dir_creates.is_empty() {
        return false;
    }

    let mut pairs: Vec<(DirDeleteCandidate, DirCreateCandidate)> = Vec::new();
    let mut matched_del_ops: BTreeSet<OpId> = BTreeSet::new();
    let mut matched_create_ops: BTreeSet<OpId> = BTreeSet::new();

    // Tier 1: Primary deterministic `file_id` match (1-to-1 unique, same EntryKind).
    let mut dels_by_fid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, del) in dir_deletes.iter().enumerate() {
        if let Some(fid) = state
            .baseline_entry(&del.path)
            .filter(|b| b.kind == EntryKind::Directory)
            .and_then(|b| b.file_id_on(source_side))
        {
            dels_by_fid.entry(fid.to_owned()).or_default().push(idx);
        }
    }
    let mut creates_by_fid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, cr) in dir_creates.iter().enumerate() {
        if let Some(fid) = state
            .entry_on(source_side, &cr.path)
            .and_then(|e| e.file_id.as_deref())
        {
            creates_by_fid.entry(fid.to_owned()).or_default().push(idx);
        }
    }

    for (fid, del_idxs) in &dels_by_fid {
        let Some(cr_idxs) = creates_by_fid.get(fid) else {
            continue;
        };
        if del_idxs.len() == 1 && cr_idxs.len() == 1 {
            let del = &dir_deletes[del_idxs[0]];
            let cr = &dir_creates[cr_idxs[0]];
            if del.path != cr.path
                && !cr.path.is_descendant_of(&del.path)
                && !del.path.is_descendant_of(&cr.path)
            {
                matched_del_ops.insert(del.op_id);
                matched_create_ops.insert(cr.op_id);
                pairs.push((del.clone(), cr.clone()));
            }
        }
    }

    // Tier 2: Case-only directory rename via unique folded correspondence on case-insensitive source
    // (covers FAT32 / file_id-less endpoints per SPEC.md §6.5.1, including FAT32 -> Linux ext4).
    let source_caps = state.caps(source_side);
    if !source_caps.is_case_sensitive() {
        let mut dels_by_fold: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, del) in dir_deletes.iter().enumerate() {
            if !matched_del_ops.contains(&del.op_id) {
                dels_by_fold
                    .entry(source_caps.case_fold(&del.path))
                    .or_default()
                    .push(idx);
            }
        }
        let mut creates_by_fold: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, cr) in dir_creates.iter().enumerate() {
            if !matched_create_ops.contains(&cr.op_id) {
                creates_by_fold
                    .entry(source_caps.case_fold(&cr.path))
                    .or_default()
                    .push(idx);
            }
        }
        for (fold_key, del_idxs) in &dels_by_fold {
            let Some(cr_idxs) = creates_by_fold.get(fold_key) else {
                continue;
            };
            if del_idxs.len() == 1 && cr_idxs.len() == 1 {
                let del = &dir_deletes[del_idxs[0]];
                let cr = &dir_creates[cr_idxs[0]];
                if source_caps.is_case_only_rename(&del.path, &cr.path) {
                    matched_del_ops.insert(del.op_id);
                    matched_create_ops.insert(cr.op_id);
                    pairs.push((del.clone(), cr.clone()));
                }
            }
        }
    }

    // Process shallowest-first so outer directory moves absorb nested subdirectories cleanly.
    pairs.sort_by(|(da, _), (db, _)| {
        da.path
            .depth()
            .cmp(&db.path.depth())
            .then_with(|| da.path.cmp(&db.path))
    });

    // Pre-index newly created entries on `source_side` by `file_id` ONCE for this direction
    // (avoiding O(D * N) scans across snapshots when many directories move).
    let mut source_new_paths_by_fid: HashMap<String, Vec<RelPath>> = HashMap::new();
    for (p, entry) in &state.snapshot(source_side).entries {
        if state.entry_on(target_side, p).is_none()
            && !state.compiled_filters.is_system_excluded(p)
            && let Some(fid) = entry.file_id.as_deref()
        {
            source_new_paths_by_fid
                .entry(fid.to_owned())
                .or_default()
                .push(p.clone());
        }
    }

    let mut cancelled_any_delete = false;
    for (del, cr) in pairs {
        let del_intact = matches!(
            state.ops.get(&del.op_id),
            Some(Action::Delete { path, .. }) if path == &del.path
        );
        if !del_intact || !state.ops.contains_key(&cr.op_id) {
            continue;
        }
        if try_promote_directory_move(
            state,
            source_side,
            target_side,
            &del,
            &cr,
            &source_new_paths_by_fid,
        ) {
            cancelled_any_delete = true;
        }
    }
    cancelled_any_delete
}

enum DescendantMovePlan {
    AbsorbUnchanged {
        old_path: RelPath,
        new_path: RelPath,
    },
    /// Note for `sumsync-runner`: Stage 2's directory `Move` may rotate server `eTag` on cloud
    /// backends like OneDrive; runner should refresh `expected_target.etag` from Stage 2's receipt
    /// before executing this Stage 3 overwrite.
    RewriteOverwrite {
        old_path: RelPath,
        new_path: RelPath,
        old_target_entry: FileEntry,
    },
    RewriteDelete {
        old_path: RelPath,
        new_path: RelPath,
    },
    /// Leaf file/symlink moved/case-renamed inside a case-only moved directory (`docs -> Docs` +
    /// `docs/old.txt -> Docs/OLD.txt`): executes in Stage 2 after the parent directory `Move`.
    RewriteLeafMove {
        old_path: RelPath,
        remapped_from: RelPath,
        new_path: RelPath,
        old_target_entry: Box<FileEntry>,
        overwrite_source: Option<Box<FileEntry>>,
    },
}

enum DirMoveEvaluation {
    Promote(Vec<DescendantMovePlan>),
    DeferForHashes(Vec<(Side, RelPath, HashAlgorithm)>),
    Veto,
}

/// Returns `true` if the move was deferred (cancelling `Delete` ops so surviving ancestors
/// must be re-preserved).
#[allow(clippy::too_many_lines)]
fn try_promote_directory_move(
    state: &mut PlannerState<'_>,
    source_side: Side,
    target_side: Side,
    del: &DirDeleteCandidate,
    cr: &DirCreateCandidate,
    created_by_fid: &HashMap<String, Vec<RelPath>>,
) -> bool {
    let case_only = state
        .caps(target_side)
        .is_case_only_rename(&del.path, &cr.path);

    let eval = evaluate_directory_move_safety(
        state,
        source_side,
        target_side,
        &del.path,
        &cr.path,
        case_only,
        created_by_fid,
    );

    match eval {
        DirMoveEvaluation::Veto => false,
        DirMoveEvaluation::DeferForHashes(reqs) => {
            for (side, path, alg) in &reqs {
                state.request_hash(*side, path, *alg);
            }
            // Cancel the directory move and all non-system-excluded descendant ops under `old_dir`
            // and `new_dir` on Pass 1 in O(log N + k) so no partial/mutating actions leak before Pass 2.
            let mut affected_paths: Vec<RelPath> = vec![del.path.clone(), cr.path.clone()];
            affected_paths.extend(
                descendants_in_map(&state.records, &del.path)
                    .into_iter()
                    .filter(|(_, r)| !r.excluded_by_system)
                    .map(|(p, _)| p.clone()),
            );
            affected_paths.extend(
                descendants_in_map(&state.records, &cr.path)
                    .into_iter()
                    .filter(|(_, r)| !r.excluded_by_system)
                    .map(|(p, _)| p.clone()),
            );
            for p in affected_paths {
                cancel_ops_for_path(state, &p);
                let rec = state.record_mut(&p);
                rec.reason = DecisionReason::NeedsHashComparison;
                rec.needs_hash = true;
            }
            true
        }
        DirMoveEvaluation::Promote(desc_plans) => {
            let Some(old_target_entry) = state.entry_on(target_side, &del.path).cloned() else {
                return false;
            };

            state.remove_op(del.op_id);
            state.remove_op(cr.op_id);

            let move_op_id = state.insert_op(Action::Move {
                side: target_side,
                from: del.path.clone(),
                to: cr.path.clone(),
                kind: EntryKind::Directory,
                case_only,
                expected_source: ExpectedEntryState::from_entry(&old_target_entry),
                expected_target: ExpectedEntryState::absent(),
                action_group_id: None,
            });

            let move_reason = if case_only {
                DecisionReason::PromotedToCaseOnlyRename
            } else {
                DecisionReason::PromotedToDirMove
            };

            state.record_mut(&del.path).reason = move_reason.clone();
            state.attach_op(&del.path, move_op_id);

            state.record_mut(&cr.path).reason = move_reason.clone();
            state.attach_op(&cr.path, move_op_id);

            for plan in desc_plans {
                match plan {
                    DescendantMovePlan::AbsorbUnchanged { old_path, new_path } => {
                        cancel_ops_for_path(state, &old_path);
                        cancel_ops_for_path(state, &new_path);

                        state.record_mut(&old_path).reason = move_reason.clone();
                        state.attach_op(&old_path, move_op_id);

                        state.record_mut(&new_path).reason = move_reason.clone();
                        state.attach_op(&new_path, move_op_id);
                    }
                    DescendantMovePlan::RewriteOverwrite {
                        old_path,
                        new_path,
                        old_target_entry,
                    } => {
                        cancel_ops_for_path(state, &old_path);
                        state.record_mut(&old_path).reason = move_reason.clone();
                        state.attach_op(&old_path, move_op_id);

                        let expected = ExpectedEntryState::from_entry(&old_target_entry);
                        let new_op_ids: Vec<OpId> = state
                            .records
                            .get(&new_path)
                            .map(|r| r.op_ids.clone())
                            .unwrap_or_default();
                        for op_id in new_op_ids {
                            if let Some(
                                Action::Copy {
                                    expected_target, ..
                                }
                                | Action::CreateSymlink {
                                    expected_target, ..
                                },
                            ) = state.ops.get_mut(&op_id)
                            {
                                *expected_target = expected.clone();
                                state.add_op_dependency(move_op_id, op_id);
                            }
                        }
                    }
                    DescendantMovePlan::RewriteDelete { old_path, new_path } => {
                        let old_op_ids: Vec<OpId> = state
                            .records
                            .get(&old_path)
                            .map(|r| r.op_ids.clone())
                            .unwrap_or_default();
                        for op_id in old_op_ids {
                            if let Some(Action::Delete { path, .. }) = state.ops.get_mut(&op_id) {
                                *path = new_path.clone();
                                state.add_op_dependency(move_op_id, op_id);
                            }
                        }
                    }
                    DescendantMovePlan::RewriteLeafMove {
                        old_path,
                        remapped_from,
                        new_path,
                        old_target_entry,
                        overwrite_source,
                    } => {
                        cancel_ops_for_path(state, &old_path);
                        cancel_ops_for_path(state, &new_path);

                        let leaf_case_only = state
                            .caps(target_side)
                            .is_case_only_rename(&remapped_from, &new_path);
                        let leaf_reason = if leaf_case_only {
                            DecisionReason::PromotedToCaseOnlyRename
                        } else {
                            DecisionReason::PromotedToFileMove
                        };

                        if let Some(s_entry) = overwrite_source {
                            let gid = state.alloc_group_id();
                            let leaf_mv = state.insert_op(Action::Move {
                                side: target_side,
                                from: remapped_from,
                                to: new_path.clone(),
                                kind: old_target_entry.kind,
                                case_only: leaf_case_only,
                                expected_source: ExpectedEntryState::from_entry(&old_target_entry),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some(gid.clone()),
                            });
                            let overwrite_id = match s_entry.kind {
                                EntryKind::File => state.insert_op(Action::Copy {
                                    from: source_side,
                                    to: target_side,
                                    path: new_path.clone(),
                                    expected_target: ExpectedEntryState::from_entry(
                                        &old_target_entry,
                                    ),
                                    action_group_id: Some(gid),
                                }),
                                EntryKind::Symlink => state.insert_op(Action::CreateSymlink {
                                    side: target_side,
                                    path: new_path.clone(),
                                    target: s_entry.symlink_target.unwrap_or_default(),
                                    expected_target: ExpectedEntryState::from_entry(
                                        &old_target_entry,
                                    ),
                                    action_group_id: Some(gid),
                                }),
                                EntryKind::Directory => {
                                    unreachable!("RewriteLeafMove is never Directory")
                                }
                            };
                            state.add_op_dependency(move_op_id, leaf_mv);
                            state.add_op_dependency(move_op_id, overwrite_id);

                            state.record_mut(&old_path).reason = leaf_reason.clone();
                            state.attach_op(&old_path, move_op_id);
                            state.attach_op(&old_path, leaf_mv);

                            state.record_mut(&new_path).reason = leaf_reason;
                            state.attach_op(&new_path, leaf_mv);
                            state.attach_op(&new_path, overwrite_id);
                        } else {
                            let leaf_mv = state.insert_op(Action::Move {
                                side: target_side,
                                from: remapped_from,
                                to: new_path.clone(),
                                kind: old_target_entry.kind,
                                case_only: leaf_case_only,
                                expected_source: ExpectedEntryState::from_entry(&old_target_entry),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: None,
                            });
                            state.add_op_dependency(move_op_id, leaf_mv);

                            state.record_mut(&old_path).reason = leaf_reason.clone();
                            state.attach_op(&old_path, move_op_id);
                            state.attach_op(&old_path, leaf_mv);

                            state.record_mut(&new_path).reason = leaf_reason;
                            state.attach_op(&new_path, leaf_mv);
                        }
                    }
                }
            }
            false
        }
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_directory_move_safety(
    state: &PlannerState<'_>,
    source_side: Side,
    target_side: Side,
    old_dir: &RelPath,
    new_dir: &RelPath,
    case_only: bool,
    created_by_fid: &HashMap<String, Vec<RelPath>>,
) -> DirMoveEvaluation {
    // 1. Verify no descendant of `new_dir` already exists on `target_side` or has blockers/conflicts.
    for (p, rec) in descendants_in_map(&state.records, new_dir) {
        if rec.excluded_by_system {
            continue;
        }
        if state.entry_on(target_side, p).is_some()
            || rec.blocked_by_scan
            || rec.needs_hash
            || rec.conflict.is_some()
            || !rec.issue_indices.is_empty()
        {
            return DirMoveEvaluation::Veto;
        }
    }

    let source_caps = state.caps(source_side);
    let mut created_in_new_dir_by_source_fold: HashMap<String, Vec<&RelPath>> = HashMap::new();
    if !source_caps.is_case_sensitive() {
        for (p, _) in descendants_in_map(&state.snapshot(source_side).entries, new_dir) {
            if state.entry_on(target_side, p).is_none()
                && !state.compiled_filters.is_system_excluded(p)
            {
                created_in_new_dir_by_source_fold
                    .entry(source_caps.case_fold(p))
                    .or_default()
                    .push(p);
            }
        }
    }

    // 2. Inspect EVERY non-system-excluded record under `old_dir` in O(log N + k).
    let mut desc_plans = Vec::new();
    let mut pending_hashes: Vec<(Side, RelPath, HashAlgorithm)> = Vec::new();

    for (d, rec) in descendants_in_map(&state.records, old_dir) {
        if rec.excluded_by_system {
            continue;
        }

        // Zero conflicts, blockers, unreadable barriers, or excluded/skipped siblings allowed inside `old_dir`.
        if rec.blocked_by_scan
            || rec.excluded_by_user_or_policy
            || rec.needs_hash
            || rec.conflict.is_some()
            || !rec.issue_indices.is_empty()
        {
            return DirMoveEvaluation::Veto;
        }

        // Check independent edits/creates/deletes/type-changes on `target_side`.
        let t_entry = state.entry_on(target_side, d);
        let base_entry = state.baseline_entry(d);

        if state.config.mode == SyncMode::TwoWay {
            if base_entry.is_some() {
                if !matches!(
                    rec.side_change(target_side),
                    Some(SideClassification::Unchanged { .. })
                ) {
                    return DirMoveEvaluation::Veto;
                }
            } else if t_entry.is_some() {
                // Independently created on `target_side`!
                return DirMoveEvaluation::Veto;
            }
        }

        let Some(t_entry) = t_entry else {
            // Absent on target (e.g. already deleted on both sides -> ForgetBaseline).
            continue;
        };

        // In Mirror mode, veto if `target_side` has an independent entry not matching baseline
        // (unless we verify exact content match with `source_side` below).
        let Some(rel) = d.strip_prefix(old_dir) else {
            return DirMoveEvaluation::Veto;
        };
        let mapped = new_dir.join_path(&rel);

        // Must currently be scheduled for clean non-grouped Delete on `target_side`.
        let has_clean_delete = rec.op_ids.len() == 1
            && matches!(
                state.ops.get(&rec.op_ids[0]),
                Some(Action::Delete {
                    side,
                    pre_replace: false,
                    action_group_id: None,
                    ..
                }) if *side == target_side
            );
        if !has_clean_delete {
            return DirMoveEvaluation::Veto;
        }

        // In Mirror mode, ensure `d` on `target_side` was not independently created or modified
        // relative to baseline (if baseline exists; allow baseline-less initial Mirror only for
        // case-only directory renames so `docs/` -> `Docs/` never triggers a false CaseCollision).
        if state.config.mode == SyncMode::Mirror {
            if let Some(base) = base_entry {
                match compare_with_baseline(target_side, t_entry, base, &state.compare_ctx) {
                    CompareOutcome::Equal => {}
                    CompareOutcome::NeedsCommonHash { target_alg } if case_only => {
                        pending_hashes.push((target_side, d.clone(), target_alg));
                        continue;
                    }
                    _ => return DirMoveEvaluation::Veto,
                }
            } else if !case_only {
                // Extraneous file on Right that did not exist in baseline.
                return DirMoveEvaluation::Veto;
            }
        }

        if let Some(s_mapped) = state.entry_on(source_side, &mapped) {
            if s_mapped.kind != t_entry.kind {
                // Kind changed inside the moved directory -> veto atomic dir move.
                return DirMoveEvaluation::Veto;
            }

            // Verify `mapped` has a clean create op on `target_side`.
            if !has_clean_create_op(state, target_side, &mapped) {
                return DirMoveEvaluation::Veto;
            }

            match check_moved_entry_equality(
                state,
                source_side,
                target_side,
                d,
                &mapped,
                t_entry,
                s_mapped,
            ) {
                MoveEquality::Equal => {
                    desc_plans.push(DescendantMovePlan::AbsorbUnchanged {
                        old_path: d.clone(),
                        new_path: mapped,
                    });
                }
                MoveEquality::Different => {
                    // Source edited this file inside the moved directory while target did NOT touch it.
                    desc_plans.push(DescendantMovePlan::RewriteOverwrite {
                        old_path: d.clone(),
                        new_path: mapped,
                        old_target_entry: t_entry.clone(),
                    });
                }
                MoveEquality::NeedsHashes(reqs) => {
                    pending_hashes.extend(reqs);
                }
                MoveEquality::Unknown => {
                    return DirMoveEvaluation::Veto;
                }
            }
        } else {
            // `d` is absent at `mapped` on `source_side`: either deleted inside the moved dir,
            // moved out to another folder, or renamed to a different relative path inside `new_dir`.
            let moved_target: Option<&RelPath> = base_entry
                .filter(|b| b.kind == t_entry.kind)
                .and_then(|b| b.file_id_on(source_side))
                .and_then(|fid| created_by_fid.get(fid))
                .and_then(|paths| {
                    if paths.len() == 1 {
                        Some(&paths[0])
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if source_caps.is_case_sensitive() {
                        None
                    } else {
                        created_in_new_dir_by_source_fold
                            .get(&source_caps.case_fold(&mapped))
                            .and_then(|paths| {
                                if paths.len() == 1 {
                                    Some(paths[0])
                                } else {
                                    None
                                }
                            })
                            .filter(|&p| source_caps.is_case_only_rename(&mapped, p))
                    }
                });

            if let Some(target_p) = moved_target {
                if !case_only
                    || t_entry.kind == EntryKind::Directory
                    || !target_p.is_descendant_of(new_dir)
                {
                    // Veto atomic outer directory move so nested/moved-out renames execute cleanly
                    // without circular Stage 2 dependencies or lost child moves.
                    return DirMoveEvaluation::Veto;
                }

                // Inside a case-only parent directory move (`docs -> Docs`), restrict
                // `RewriteLeafMove` strictly to child renames that are themselves case-only on
                // `target_side` (so no sibling in `old_dir` can already occupy `target_p` on a
                // case-insensitive endpoint). For non-case-only child moves (e.g. `docs/a.txt ->
                // Docs/b.txt` where `docs/b.txt` may also exist), emit `RewriteDelete` on `mapped`
                // so Stage 3/4 handle the destination safely without `PreconditionFailed`.
                if !state
                    .caps(target_side)
                    .is_case_only_rename(&mapped, target_p)
                {
                    desc_plans.push(DescendantMovePlan::RewriteDelete {
                        old_path: d.clone(),
                        new_path: mapped,
                    });
                    continue;
                }

                // Case-only parent directory move (`docs -> Docs`) with a case-only child rename
                // inside `new_dir` (e.g. `docs/old.txt -> Docs/OLD.txt`): promote a follow-up Stage 2
                // leaf Move (`Docs/old.txt -> Docs/OLD.txt`) after the parent directory Move.
                let Some(s_target) = state.entry_on(source_side, target_p) else {
                    return DirMoveEvaluation::Veto;
                };
                if s_target.kind != t_entry.kind
                    || !has_clean_create_op(state, target_side, target_p)
                {
                    return DirMoveEvaluation::Veto;
                }

                match check_moved_entry_equality(
                    state,
                    source_side,
                    target_side,
                    d,
                    target_p,
                    t_entry,
                    s_target,
                ) {
                    MoveEquality::Equal => {
                        desc_plans.push(DescendantMovePlan::RewriteLeafMove {
                            old_path: d.clone(),
                            remapped_from: mapped,
                            new_path: target_p.clone(),
                            old_target_entry: Box::new(t_entry.clone()),
                            overwrite_source: None,
                        });
                    }
                    MoveEquality::Different => {
                        desc_plans.push(DescendantMovePlan::RewriteLeafMove {
                            old_path: d.clone(),
                            remapped_from: mapped,
                            new_path: target_p.clone(),
                            old_target_entry: Box::new(t_entry.clone()),
                            overwrite_source: Some(Box::new(s_target.clone())),
                        });
                    }
                    MoveEquality::NeedsHashes(reqs) => {
                        pending_hashes.extend(reqs);
                    }
                    MoveEquality::Unknown => {
                        return DirMoveEvaluation::Veto;
                    }
                }
            } else {
                desc_plans.push(DescendantMovePlan::RewriteDelete {
                    old_path: d.clone(),
                    new_path: mapped,
                });
            }
        }
    }

    if !pending_hashes.is_empty() {
        return DirMoveEvaluation::DeferForHashes(pending_hashes);
    }

    DirMoveEvaluation::Promote(desc_plans)
}

#[derive(Debug, Clone)]
struct LeafDeleteCandidate {
    op_id: OpId,
    path: RelPath,
    kind: EntryKind,
}

#[derive(Debug, Clone)]
struct LeafCreateCandidate {
    op_id: OpId,
    path: RelPath,
    kind: EntryKind,
}

#[allow(clippy::too_many_lines)]
fn detect_file_and_symlink_moves(
    state: &mut PlannerState<'_>,
    source_side: Side,
    target_side: Side,
) -> bool {
    let mut deletes = collect_leaf_deletes(state, target_side);
    let mut creates = collect_leaf_creates(state, source_side, target_side);
    if deletes.is_empty() || creates.is_empty() {
        return false;
    }

    let mut cancelled_any_delete = false;

    // Pass 3.2A: Primary deterministic `file_id` match (1-to-1 unique, same EntryKind).
    let mut used_dels: BTreeSet<OpId> = BTreeSet::new();
    let mut used_creates: BTreeSet<OpId> = BTreeSet::new();

    {
        let mut dels_by_fid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, del) in deletes.iter().enumerate() {
            if let Some(fid) = state
                .baseline_entry(&del.path)
                .filter(|b| b.kind == del.kind)
                .and_then(|b| b.file_id_on(source_side))
            {
                dels_by_fid.entry(fid.to_owned()).or_default().push(idx);
            }
        }
        let mut creates_by_fid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, cr) in creates.iter().enumerate() {
            if let Some(fid) = state
                .entry_on(source_side, &cr.path)
                .and_then(|e| e.file_id.as_deref())
            {
                creates_by_fid.entry(fid.to_owned()).or_default().push(idx);
            }
        }

        let mut primary_pairs: Vec<(LeafDeleteCandidate, LeafCreateCandidate)> = Vec::new();
        for (fid, del_idxs) in &dels_by_fid {
            let Some(cr_idxs) = creates_by_fid.get(fid) else {
                continue;
            };
            if del_idxs.len() == 1 && cr_idxs.len() == 1 {
                let del = &deletes[del_idxs[0]];
                let cr = &creates[cr_idxs[0]];
                if del.kind == cr.kind && del.path != cr.path {
                    primary_pairs.push((del.clone(), cr.clone()));
                }
            }
        }
        primary_pairs.sort_by(|a, b| a.0.path.cmp(&b.0.path));

        for (del, cr) in primary_pairs {
            match try_promote_leaf_move(state, source_side, target_side, &del, &cr) {
                LeafMoveOutcome::Degraded => {}
                LeafMoveOutcome::Promoted => {
                    used_dels.insert(del.op_id);
                    used_creates.insert(cr.op_id);
                }
                LeafMoveOutcome::CancelledDelete => {
                    used_dels.insert(del.op_id);
                    used_creates.insert(cr.op_id);
                    cancelled_any_delete = true;
                }
            }
        }
    }

    deletes.retain(|d| !used_dels.contains(&d.op_id) && state.ops.contains_key(&d.op_id));
    creates.retain(|c| !used_creates.contains(&c.op_id) && state.ops.contains_key(&c.op_id));
    if deletes.is_empty() || creates.is_empty() {
        return cancelled_any_delete;
    }

    // Pass 3.2B: Case-only file/symlink rename on case-insensitive source (when file_id unavailable,
    // including FAT32 -> Linux ext4). Match via `source_caps` and compute `case_only` from `target_caps`.
    let source_caps = state.caps(source_side);
    if !source_caps.is_case_sensitive() {
        let mut dels_by_fold: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, del) in deletes.iter().enumerate() {
            dels_by_fold
                .entry(source_caps.case_fold(&del.path))
                .or_default()
                .push(idx);
        }
        let mut creates_by_fold: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, cr) in creates.iter().enumerate() {
            creates_by_fold
                .entry(source_caps.case_fold(&cr.path))
                .or_default()
                .push(idx);
        }

        let mut ci_pairs: Vec<(LeafDeleteCandidate, LeafCreateCandidate)> = Vec::new();
        for (key, del_idxs) in &dels_by_fold {
            let Some(cr_idxs) = creates_by_fold.get(key) else {
                continue;
            };
            if del_idxs.len() == 1 && cr_idxs.len() == 1 {
                let del = &deletes[del_idxs[0]];
                let cr = &creates[cr_idxs[0]];
                if del.kind == cr.kind && source_caps.is_case_only_rename(&del.path, &cr.path) {
                    ci_pairs.push((del.clone(), cr.clone()));
                }
            }
        }
        ci_pairs.sort_by(|a, b| a.0.path.cmp(&b.0.path));

        for (del, cr) in ci_pairs {
            match try_promote_leaf_move(state, source_side, target_side, &del, &cr) {
                LeafMoveOutcome::Degraded => {}
                LeafMoveOutcome::Promoted => {
                    used_dels.insert(del.op_id);
                    used_creates.insert(cr.op_id);
                }
                LeafMoveOutcome::CancelledDelete => {
                    used_dels.insert(del.op_id);
                    used_creates.insert(cr.op_id);
                    cancelled_any_delete = true;
                }
            }
        }

        deletes.retain(|d| !used_dels.contains(&d.op_id) && state.ops.contains_key(&d.op_id));
        creates.retain(|c| !used_creates.contains(&c.op_id) && state.ops.contains_key(&c.op_id));
        if deletes.is_empty() || creates.is_empty() {
            return cancelled_any_delete;
        }
    }

    // Pass 3.2C: Secondary strict hash-only fallback when `file_id` is unavailable.
    // ONLY when: `kind == File`, `size > 0`, same `HashAlgorithm` matching `ContentHash`,
    // and strictly 1-to-1 unique across ALL remaining unmatched deletes/creates.
    let mut del_hash_groups: HashMap<ContentHash, Vec<usize>> = HashMap::new();
    for (idx, del) in deletes.iter().enumerate() {
        if del.kind != EntryKind::File {
            continue;
        }
        let Some(t_entry) = state.entry_on(target_side, &del.path) else {
            continue;
        };
        if t_entry.size == 0 {
            continue;
        }
        let effective_hash =
            effective_target_hash_for_fallback(state, target_side, &del.path, t_entry);
        if let Some(h) = effective_hash {
            del_hash_groups.entry(h.clone()).or_default().push(idx);
        }
    }

    let mut create_hash_groups: HashMap<ContentHash, Vec<usize>> = HashMap::new();
    for (idx, cr) in creates.iter().enumerate() {
        if cr.kind != EntryKind::File {
            continue;
        }
        let Some(s_entry) = state.entry_on(source_side, &cr.path) else {
            continue;
        };
        if s_entry.size == 0 {
            continue;
        }
        if let Some(h) = &s_entry.hash {
            create_hash_groups.entry(h.clone()).or_default().push(idx);
        }
    }

    let mut fallback_pairs: Vec<(LeafDeleteCandidate, LeafCreateCandidate)> = Vec::new();
    for (key, del_idxs) in &del_hash_groups {
        let Some(cr_idxs) = create_hash_groups.get(key) else {
            continue;
        };
        // Strictly 1-to-1 unique across ALL unmatched deletes/creates.
        if del_idxs.len() != 1 || cr_idxs.len() != 1 {
            continue;
        }
        let del = &deletes[del_idxs[0]];
        let cr = &creates[cr_idxs[0]];
        if del.path == cr.path {
            continue;
        }
        let Some(t_entry) = state.entry_on(target_side, &del.path) else {
            continue;
        };
        let Some(s_entry) = state.entry_on(source_side, &cr.path) else {
            continue;
        };
        if t_entry.size != s_entry.size {
            continue;
        }
        // Only activate fallback when `file_id` is unavailable on source/baseline.
        let base_fid = state
            .baseline_entry(&del.path)
            .and_then(|b| b.file_id_on(source_side));
        if base_fid.is_some() && s_entry.file_id.is_some() {
            continue;
        }
        fallback_pairs.push((del.clone(), cr.clone()));
    }

    fallback_pairs.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    for (del, cr) in fallback_pairs {
        promote_standalone_leaf_move(state, target_side, &del, &cr);
    }

    cancelled_any_delete
}

fn effective_target_hash_for_fallback<'a>(
    state: &'a PlannerState<'a>,
    target_side: Side,
    old_path: &RelPath,
    t_entry: &'a FileEntry,
) -> Option<&'a ContentHash> {
    if let Some(h) = &t_entry.hash {
        return Some(h);
    }
    // In TwoWay, `Delete(target_side, old_path)` guarantees `target_side` is `Unchanged` vs baseline.
    if state.config.mode == SyncMode::TwoWay {
        return state.baseline_entry(old_path).and_then(|b| b.hash.as_ref());
    }
    // In Mirror, trust `baseline.hash` ONLY if `target_side` matches `baseline`.
    if let Some(base) = state.baseline_entry(old_path)
        && compare_with_baseline(target_side, t_entry, base, &state.compare_ctx)
            == CompareOutcome::Equal
    {
        return base.hash.as_ref();
    }
    None
}

fn collect_leaf_deletes(state: &PlannerState<'_>, target_side: Side) -> Vec<LeafDeleteCandidate> {
    state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::Delete {
                side,
                path,
                kind: kind @ (EntryKind::File | EntryKind::Symlink),
                pre_replace: false,
                action_group_id: None,
                ..
            } if *side == target_side && !state.is_inside_accepted_replace(target_side, path) => {
                Some(LeafDeleteCandidate {
                    op_id,
                    path: path.clone(),
                    kind: *kind,
                })
            }
            _ => None,
        })
        .collect()
}

fn collect_leaf_creates(
    state: &PlannerState<'_>,
    source_side: Side,
    target_side: Side,
) -> Vec<LeafCreateCandidate> {
    state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::Copy {
                from,
                to,
                path,
                expected_target: ExpectedEntryState { exists: false, .. },
                action_group_id: None,
            } if *from == source_side
                && *to == target_side
                && state.entry_on(target_side, path).is_none() =>
            {
                Some(LeafCreateCandidate {
                    op_id,
                    path: path.clone(),
                    kind: EntryKind::File,
                })
            }
            Action::CreateSymlink {
                side,
                path,
                expected_target: ExpectedEntryState { exists: false, .. },
                action_group_id: None,
                ..
            } if *side == target_side && state.entry_on(target_side, path).is_none() => {
                Some(LeafCreateCandidate {
                    op_id,
                    path: path.clone(),
                    kind: EntryKind::Symlink,
                })
            }
            _ => None,
        })
        .collect()
}

enum LeafMoveOutcome {
    Degraded,
    Promoted,
    CancelledDelete,
}

/// Attempts to promote a matched `(del, cr)` pair.
fn try_promote_leaf_move(
    state: &mut PlannerState<'_>,
    source_side: Side,
    target_side: Side,
    del: &LeafDeleteCandidate,
    cr: &LeafCreateCandidate,
) -> LeafMoveOutcome {
    let Some(t_entry) = state.entry_on(target_side, &del.path).cloned() else {
        return LeafMoveOutcome::Degraded;
    };
    let Some(s_entry) = state.entry_on(source_side, &cr.path).cloned() else {
        return LeafMoveOutcome::Degraded;
    };

    let case_only = state
        .caps(target_side)
        .is_case_only_rename(&del.path, &cr.path);

    // In Mirror mode, verify `target_side` was not modified relative to `source_side` before moving.
    match check_moved_entry_equality(
        state,
        source_side,
        target_side,
        &del.path,
        &cr.path,
        &t_entry,
        &s_entry,
    ) {
        MoveEquality::Equal => {
            promote_standalone_leaf_move(state, target_side, del, cr);
            LeafMoveOutcome::Promoted
        }
        MoveEquality::Different => {
            if case_only {
                // Case-only rename + edit on a case-insensitive target: emit a grouped
                // `Move { case_only: true }` (Stage 2) + `Copy`/`CreateSymlink` (Stage 3)
                // under one `action_group_id` so edits are never lost and no CaseCollision occurs.
                promote_grouped_case_only_move_and_overwrite(
                    state,
                    source_side,
                    target_side,
                    del,
                    cr,
                    &t_entry,
                    &s_entry,
                );
                LeafMoveOutcome::Promoted
            } else {
                // Non-case-only rename + edit: degrade cleanly to Copy + Delete (never lose edits).
                LeafMoveOutcome::Degraded
            }
        }
        MoveEquality::NeedsHashes(reqs) => {
            for (side, path, alg) in reqs {
                state.request_hash(side, &path, alg);
            }
            state.remove_op(del.op_id);
            state.remove_op(cr.op_id);
            let old_rec = state.record_mut(&del.path);
            old_rec.reason = DecisionReason::NeedsHashComparison;
            old_rec.needs_hash = true;
            let new_rec = state.record_mut(&cr.path);
            new_rec.reason = DecisionReason::NeedsHashComparison;
            new_rec.needs_hash = true;
            LeafMoveOutcome::CancelledDelete
        }
        MoveEquality::Unknown => {
            if case_only {
                state.remove_op(del.op_id);
                state.remove_op(cr.op_id);
                let idx =
                    state.push_issue(PlanIssue::blocking_path(PlanIssueKind::HashUnavailable {
                        path: cr.path.clone(),
                        reason: "required content hash unavailable to verify case-only rename"
                            .to_owned(),
                    }));
                let old_rec = state.record_mut(&del.path);
                old_rec.reason = DecisionReason::BlockedByPlanIssue;
                old_rec.add_issue_idx(idx);
                let new_rec = state.record_mut(&cr.path);
                new_rec.reason = DecisionReason::BlockedByPlanIssue;
                new_rec.add_issue_idx(idx);
                LeafMoveOutcome::CancelledDelete
            } else {
                LeafMoveOutcome::Degraded
            }
        }
    }
}

fn promote_standalone_leaf_move(
    state: &mut PlannerState<'_>,
    target_side: Side,
    del: &LeafDeleteCandidate,
    cr: &LeafCreateCandidate,
) {
    let Some(t_entry) = state.entry_on(target_side, &del.path).cloned() else {
        return;
    };
    let case_only = state
        .caps(target_side)
        .is_case_only_rename(&del.path, &cr.path);

    state.remove_op(del.op_id);
    state.remove_op(cr.op_id);

    let move_op_id = state.insert_op(Action::Move {
        side: target_side,
        from: del.path.clone(),
        to: cr.path.clone(),
        kind: del.kind,
        case_only,
        expected_source: ExpectedEntryState::from_entry(&t_entry),
        expected_target: ExpectedEntryState::absent(),
        action_group_id: None,
    });

    let reason = if case_only {
        DecisionReason::PromotedToCaseOnlyRename
    } else {
        DecisionReason::PromotedToFileMove
    };

    state.record_mut(&del.path).reason = reason.clone();
    state.attach_op(&del.path, move_op_id);

    state.record_mut(&cr.path).reason = reason;
    state.attach_op(&cr.path, move_op_id);
}

/// Emits a grouped Stage 2 `Move { case_only: true }` + Stage 3 `Copy`/`CreateSymlink`
/// under a shared `action_group_id`.
///
/// Note for `sumsync-runner`: On backends like OneDrive where Stage 2 `PATCH` rotates `eTag`,
/// runner should refresh `expected_target.etag` on the grouped Stage 3 overwrite from Stage 2's
/// `move_entry_if_unchanged` `FileEntry` receipt.
fn promote_grouped_case_only_move_and_overwrite(
    state: &mut PlannerState<'_>,
    source_side: Side,
    target_side: Side,
    del: &LeafDeleteCandidate,
    cr: &LeafCreateCandidate,
    t_entry: &FileEntry,
    s_entry: &FileEntry,
) {
    state.remove_op(del.op_id);
    state.remove_op(cr.op_id);

    let gid = state.alloc_group_id();
    let move_op_id = state.insert_op(Action::Move {
        side: target_side,
        from: del.path.clone(),
        to: cr.path.clone(),
        kind: del.kind,
        case_only: true,
        expected_source: ExpectedEntryState::from_entry(t_entry),
        expected_target: ExpectedEntryState::absent(),
        action_group_id: Some(gid.clone()),
    });

    let overwrite_op_id = match s_entry.kind {
        EntryKind::File => state.insert_op(Action::Copy {
            from: source_side,
            to: target_side,
            path: cr.path.clone(),
            expected_target: ExpectedEntryState::from_entry(t_entry),
            action_group_id: Some(gid),
        }),
        EntryKind::Symlink => state.insert_op(Action::CreateSymlink {
            side: target_side,
            path: cr.path.clone(),
            target: s_entry.symlink_target.clone().unwrap_or_default(),
            expected_target: ExpectedEntryState::from_entry(t_entry),
            action_group_id: Some(gid),
        }),
        EntryKind::Directory => unreachable!("leaf candidate is never Directory"),
    };

    state.record_mut(&del.path).reason = DecisionReason::PromotedToCaseOnlyRename;
    state.attach_op(&del.path, move_op_id);

    state.record_mut(&cr.path).reason = DecisionReason::PromotedToCaseOnlyRename;
    state.attach_op(&cr.path, move_op_id);
    state.attach_op(&cr.path, overwrite_op_id);
}

enum MoveEquality {
    Equal,
    Different,
    NeedsHashes(Vec<(Side, RelPath, HashAlgorithm)>),
    Unknown,
}

fn check_moved_entry_equality(
    state: &PlannerState<'_>,
    source_side: Side,
    target_side: Side,
    old_path: &RelPath,
    new_path: &RelPath,
    t_entry: &FileEntry,
    s_entry: &FileEntry,
) -> MoveEquality {
    if t_entry.kind != s_entry.kind {
        return MoveEquality::Different;
    }

    match t_entry.kind {
        EntryKind::Directory => MoveEquality::Equal,
        EntryKind::Symlink => {
            if t_entry.symlink_target == s_entry.symlink_target {
                MoveEquality::Equal
            } else {
                MoveEquality::Different
            }
        }
        EntryKind::File => {
            if t_entry.size != s_entry.size {
                return MoveEquality::Different;
            }

            // When a baseline record exists and `target_side` is verified unchanged vs baseline,
            // compare `s_entry` against `baseline` first so local `mv` fast-paths cleanly without
            // re-hashing both sides — EXCEPT when `baseline.hash` is absent while either live
            // entry already carries a pre-fetched hash (fall through to `compare_entries` so
            // differing hashes or mismatched hash algorithms never silently report `Equal`).
            if let Some(base) = state.baseline_entry(old_path) {
                let live_hash_bypasses_empty_base =
                    base.hash.is_none() && (s_entry.hash.is_some() || t_entry.hash.is_some());
                let target_unchanged = !live_hash_bypasses_empty_base
                    && (state.config.mode == SyncMode::TwoWay
                        || compare_with_baseline(target_side, t_entry, base, &state.compare_ctx)
                            == CompareOutcome::Equal);
                if target_unchanged {
                    match compare_with_baseline(source_side, s_entry, base, &state.compare_ctx) {
                        CompareOutcome::Equal => return MoveEquality::Equal,
                        CompareOutcome::Different => {
                            // If `baseline.hash` was absent and only mtime differed, compare
                            // directly against `t_entry` so matching hashes still pass.
                            if base.hash.is_some() {
                                return MoveEquality::Different;
                            }
                        }
                        CompareOutcome::NeedsCommonHash { target_alg } => {
                            return MoveEquality::NeedsHashes(vec![(
                                source_side,
                                new_path.clone(),
                                target_alg,
                            )]);
                        }
                        CompareOutcome::UnknownHashUnavailable => {
                            // Fall through to direct `s_entry` vs `t_entry` comparison.
                        }
                    }
                }
            }

            match compare_entries(s_entry, t_entry, &state.compare_ctx, false) {
                CompareOutcome::Equal => MoveEquality::Equal,
                CompareOutcome::Different => MoveEquality::Different,
                CompareOutcome::NeedsCommonHash { target_alg } => {
                    let mut reqs = Vec::new();
                    if s_entry.hash.as_ref().map(|h| h.alg) != Some(target_alg) {
                        reqs.push((source_side, new_path.clone(), target_alg));
                    }
                    if t_entry.hash.as_ref().map(|h| h.alg) != Some(target_alg) {
                        reqs.push((target_side, old_path.clone(), target_alg));
                    }
                    MoveEquality::NeedsHashes(reqs)
                }
                CompareOutcome::UnknownHashUnavailable => MoveEquality::Unknown,
            }
        }
    }
}

fn has_clean_create_op(state: &PlannerState<'_>, target_side: Side, path: &RelPath) -> bool {
    state.records.get(path).is_some_and(|mr| {
        mr.op_ids.len() == 1
            && match state.ops.get(&mr.op_ids[0]) {
                Some(
                    Action::CreateDir {
                        side,
                        action_group_id: None,
                        ..
                    }
                    | Action::CreateSymlink {
                        side,
                        expected_target: ExpectedEntryState { exists: false, .. },
                        action_group_id: None,
                        ..
                    },
                ) => *side == target_side,
                Some(Action::Copy {
                    to,
                    expected_target: ExpectedEntryState { exists: false, .. },
                    action_group_id: None,
                    ..
                }) => *to == target_side,
                _ => false,
            }
    })
}

fn cancel_ops_for_path(state: &mut PlannerState<'_>, path: &RelPath) {
    let op_ids: Vec<OpId> = state
        .records
        .get(path)
        .map(|r| r.op_ids.clone())
        .unwrap_or_default();
    for op_id in op_ids {
        state.remove_op(op_id);
    }
}
