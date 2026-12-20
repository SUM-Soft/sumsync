//! Step 1 — Exhaustive per-path classification, state transition tables
//! (Tables 6.3a, 6.3b, 6.3c), and deterministic `ConflictPolicy` resolution
//! (`docs/SPEC.md` §6.3).

use sumsync_model::{
    Action, BaselineEntry, CompareMethod, CompareOutcome, Conflict, ConflictKind, ConflictPolicy,
    DecisionReason, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, PlanIssue,
    PlanIssueKind, RelPath, Side, SyncMode,
};

use crate::compare::{
    BaselineConvergeState, baseline_matches_converged_pair, compare_entries, compare_with_baseline,
    matches_baseline_fast_path,
};
use crate::state::{
    PathRecord, PendingConflictDirRename, PendingReplaceSubtree, PlannerState, SideClassification,
    descendants_in_map,
};
use crate::validate::validate_remote_path;

/// Runs Step 1 across all eligible paths returned by Step 0.
pub(crate) fn run_classify(state: &mut PlannerState<'_>, eligible_paths: &[RelPath]) {
    for path in eligible_paths {
        if state.is_resolution_mode() && !state.is_path_in_resolution_scope(path) {
            classify_out_of_scope_for_resolution(state, path);
            continue;
        }
        match state.config.mode {
            SyncMode::TwoWay => classify_two_way(state, path),
            SyncMode::Mirror => classify_mirror(state, path),
            SyncMode::Update => classify_update(state, path),
        }
    }
}

/// Classifies an eligible path that lies outside `ConflictResolutionSpec::selected_roots`:
/// - Unselected conflicts retain their detected `Conflict` record with zero mutating ops so
///   they remain visible in `DiffPlan::conflicts` and `run_audit_events`.
/// - Non-conflict paths suppress any pending ops (so unrelated files stay untouched) while
///   preserving accurate `unchanged_count` for truly `UnchangedBothSides` entries.
fn classify_out_of_scope_for_resolution(state: &mut PlannerState<'_>, path: &RelPath) {
    if let Some(detected) = state.detected_conflict(path).cloned() {
        let mut rec = PathRecord::new(
            path.clone(),
            DecisionReason::ConflictDetected(detected.kind.clone()),
        );
        rec.conflict = Some(detected);
        state.insert_record(rec);
        return;
    }

    let prev_replaces = state.pending_replaces.len();
    let prev_dir_renames = state.pending_conflict_dir_renames.len();

    match state.config.mode {
        SyncMode::TwoWay => classify_two_way(state, path),
        SyncMode::Mirror => classify_mirror(state, path),
        SyncMode::Update => classify_update(state, path),
    }

    state.pending_replaces.truncate(prev_replaces);
    state
        .pending_conflict_dir_renames
        .truncate(prev_dir_renames);

    let op_ids: Vec<usize> = state
        .records
        .get(path)
        .map(|r| r.op_ids.clone())
        .unwrap_or_default();
    let had_ops = !op_ids.is_empty();
    for op_id in op_ids {
        state.remove_op(op_id);
    }

    if let Some(rec) = state.records.get_mut(path)
        && (had_ops
            || (rec.reason != DecisionReason::UnchangedBothSides
                && rec.conflict.is_none()
                && rec.issue_indices.is_empty()))
    {
        rec.suppressed_out_of_scope = true;
    }
}

fn classify_two_way(state: &mut PlannerState<'_>, path: &RelPath) {
    let left_entry = state.entry_on(Side::Left, path);
    let right_entry = state.entry_on(Side::Right, path);
    let base_entry = state.baseline_entry(path);

    if let Some(base) = base_entry {
        classify_two_way_with_baseline(state, path, left_entry, right_entry, base);
    } else {
        classify_two_way_no_baseline(state, path, left_entry, right_entry);
    }
}

/// Table 6.3a — `TwoWay` Mode when `Baseline == Absent`.
fn classify_two_way_no_baseline(
    state: &mut PlannerState<'_>,
    path: &RelPath,
    left_entry: Option<&FileEntry>,
    right_entry: Option<&FileEntry>,
) {
    let mut rec = PathRecord::new(path.clone(), DecisionReason::UnchangedBothSides);
    rec.left_change = Some(if left_entry.is_some() {
        SideClassification::Created
    } else {
        SideClassification::Absent
    });
    rec.right_change = Some(if right_entry.is_some() {
        SideClassification::Created
    } else {
        SideClassification::Absent
    });

    match (left_entry, right_entry) {
        (None, None) => {}
        (Some(left), None) => {
            classify_no_baseline_single_side(state, &mut rec, path, Side::Left, left);
        }
        (None, Some(right)) => {
            classify_no_baseline_single_side(state, &mut rec, path, Side::Right, right);
        }
        (Some(left), Some(right)) => {
            if left.kind == right.kind {
                match compare_entries(left, right, &state.compare_ctx, false) {
                    CompareOutcome::Equal => {
                        let op_id =
                            state.insert_op(Action::RecordBaselineOnly { path: path.clone() });
                        rec.reason = DecisionReason::ConvergedIdentical;
                        rec.add_op_id_local(op_id);
                    }
                    CompareOutcome::Different => {
                        let conflict = Conflict {
                            path: path.clone(),
                            kind: ConflictKind::BothCreatedDifferent,
                            left: Some(left.clone()),
                            right: Some(right.clone()),
                        };
                        resolve_conflict(state, &mut rec, conflict);
                    }
                    CompareOutcome::NeedsCommonHash { target_alg } => {
                        request_missing_pair_hashes(state, path, left, right, target_alg);
                        rec.reason = DecisionReason::NeedsHashComparison;
                        rec.needs_hash = true;
                    }
                    CompareOutcome::UnknownHashUnavailable => {
                        record_hash_unavailable(
                            state,
                            &mut rec,
                            path,
                            "no common content hash algorithm available to compare both sides",
                        );
                    }
                }
            } else {
                let conflict = Conflict {
                    path: path.clone(),
                    kind: ConflictKind::TypeMismatch {
                        left_kind: left.kind,
                        right_kind: right.kind,
                    },
                    left: Some(left.clone()),
                    right: Some(right.clone()),
                };
                resolve_conflict(state, &mut rec, conflict);
            }
        }
    }

    state.insert_record(rec);
}

fn classify_no_baseline_single_side(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    path: &RelPath,
    present_side: Side,
    entry: &FileEntry,
) {
    let absent_side = present_side.other();
    if (state.is_standalone_selected_root(path)
        || state.effective_conflict_policy(path) != ConflictPolicy::PreferNewerMtime)
        && let Some(detected) = state.detected_conflict(path).cloned()
        && matches!(detected.kind, ConflictKind::DeleteModifySubtree { .. })
    {
        resolve_conflict(state, rec, detected);
        return;
    }
    if entry.kind == EntryKind::Directory
        && state.detected_conflict(path).is_none()
        && state.selected_ancestor_delete_modify_subtree_state(path) == Some((absent_side, false))
    {
        rec.reason = DecisionReason::PreservedNonEmptyAncestor;
        return;
    }
    let op_id = emit_propagate_create(state, present_side, absent_side, path, entry, None);
    rec.reason = DecisionReason::CreatedOnSource;
    rec.add_op_id_local(op_id);
}

/// Table 6.3b — `TwoWay` Mode when `Baseline == Present`.
#[allow(clippy::too_many_lines)]
fn classify_two_way_with_baseline(
    state: &mut PlannerState<'_>,
    path: &RelPath,
    left_entry: Option<&FileEntry>,
    right_entry: Option<&FileEntry>,
    base: &BaselineEntry,
) {
    let left_cls = classify_side_vs_baseline(Side::Left, left_entry, base, state);
    let right_cls = classify_side_vs_baseline(Side::Right, right_entry, base, state);

    let mut rec = PathRecord::new(path.clone(), DecisionReason::UnchangedBothSides);
    rec.left_change = Some(left_cls);
    rec.right_change = Some(right_cls);

    // Handle UnknownHash or PendingHash before any mutating transition (Table 6.3b last row).
    if matches!(left_cls, SideClassification::UnknownHash)
        || matches!(right_cls, SideClassification::UnknownHash)
    {
        record_hash_unavailable(
            state,
            &mut rec,
            path,
            "required content hash unavailable for baseline comparison",
        );
        state.insert_record(rec);
        return;
    }

    let mut pending_hash = false;
    if let SideClassification::PendingHash { target_alg } = left_cls {
        state.request_hash(Side::Left, path, target_alg);
        pending_hash = true;
    }
    if let SideClassification::PendingHash { target_alg } = right_cls {
        state.request_hash(Side::Right, path, target_alg);
        pending_hash = true;
    }
    if pending_hash {
        rec.reason = DecisionReason::NeedsHashComparison;
        rec.needs_hash = true;
        state.insert_record(rec);
        return;
    }

    match (left_cls, right_cls) {
        (
            SideClassification::Unchanged {
                file_id_churned: left_churn,
            },
            SideClassification::Unchanged {
                file_id_churned: right_churn,
            },
        ) => {
            if left_churn || right_churn {
                let op_id = state.insert_op(Action::RefreshFileIdOnly { path: path.clone() });
                rec.reason = DecisionReason::UnchangedFileIdRefreshed;
                rec.add_op_id_local(op_id);
            } else {
                rec.reason = DecisionReason::UnchangedBothSides;
            }
        }
        (SideClassification::Modified, SideClassification::Unchanged { .. }) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                let op_id = emit_propagate_overwrite(
                    state,
                    Side::Left,
                    Side::Right,
                    path,
                    left,
                    ExpectedEntryState::from_entry(right),
                    None,
                );
                rec.reason = DecisionReason::ModifiedOnSource;
                rec.add_op_id_local(op_id);
            }
        }
        (SideClassification::Unchanged { .. }, SideClassification::Modified) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                let op_id = emit_propagate_overwrite(
                    state,
                    Side::Right,
                    Side::Left,
                    path,
                    right,
                    ExpectedEntryState::from_entry(left),
                    None,
                );
                rec.reason = DecisionReason::ModifiedOnSource;
                rec.add_op_id_local(op_id);
            }
        }
        (SideClassification::TypeChanged, SideClassification::Unchanged { .. }) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                if let Some(detected) = state
                    .detected_conflict(path)
                    .filter(|c| matches!(c.kind, ConflictKind::DeleteModifySubtree { .. }))
                    .cloned()
                {
                    resolve_conflict(state, &mut rec, detected);
                } else {
                    emit_type_replacement(
                        state,
                        &mut rec,
                        Side::Left,
                        Side::Right,
                        path,
                        left,
                        right,
                        DecisionReason::ReplacedEntryKind,
                        None,
                    );
                }
            }
        }
        (SideClassification::Unchanged { .. }, SideClassification::TypeChanged) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                if let Some(detected) = state
                    .detected_conflict(path)
                    .filter(|c| matches!(c.kind, ConflictKind::DeleteModifySubtree { .. }))
                    .cloned()
                {
                    resolve_conflict(state, &mut rec, detected);
                } else {
                    emit_type_replacement(
                        state,
                        &mut rec,
                        Side::Right,
                        Side::Left,
                        path,
                        right,
                        left,
                        DecisionReason::ReplacedEntryKind,
                        None,
                    );
                }
            }
        }
        (SideClassification::Deleted, SideClassification::Unchanged { .. }) => {
            if let Some(right) = right_entry {
                if let Some(detected) = state
                    .detected_conflict(path)
                    .filter(|c| matches!(c.kind, ConflictKind::DeleteModifySubtree { .. }))
                    .cloned()
                {
                    resolve_conflict(state, &mut rec, detected);
                } else if let Some((Side::Left, anc_resolved)) =
                    state.selected_ancestor_delete_modify_subtree_state(path)
                {
                    if anc_resolved {
                        let conflict = Conflict {
                            path: path.clone(),
                            kind: ConflictKind::DeleteModifySubtree {
                                deleted_side: Side::Left,
                            },
                            left: None,
                            right: Some(right.clone()),
                        };
                        resolve_conflict(state, &mut rec, conflict);
                    } else {
                        // Ancestor fell back to MarkForReview (e.g., `--choose newer` or
                        // `!supports_dir_move` under `keep-both`): preserve baselined nested
                        // directory without emitting a phantom conflict.
                        rec.reason = DecisionReason::PreservedNonEmptyAncestor;
                    }
                } else {
                    let op_id = state.insert_op(Action::Delete {
                        side: Side::Right,
                        path: path.clone(),
                        kind: right.kind,
                        expected_target: ExpectedEntryState::from_entry(right),
                        pre_replace: false,
                        action_group_id: None,
                    });
                    rec.reason = DecisionReason::DeletedOnSource;
                    rec.add_op_id_local(op_id);
                }
            }
        }
        (SideClassification::Unchanged { .. }, SideClassification::Deleted) => {
            if let Some(left) = left_entry {
                if let Some(detected) = state
                    .detected_conflict(path)
                    .filter(|c| matches!(c.kind, ConflictKind::DeleteModifySubtree { .. }))
                    .cloned()
                {
                    resolve_conflict(state, &mut rec, detected);
                } else if let Some((Side::Right, anc_resolved)) =
                    state.selected_ancestor_delete_modify_subtree_state(path)
                {
                    if anc_resolved {
                        let conflict = Conflict {
                            path: path.clone(),
                            kind: ConflictKind::DeleteModifySubtree {
                                deleted_side: Side::Right,
                            },
                            left: Some(left.clone()),
                            right: None,
                        };
                        resolve_conflict(state, &mut rec, conflict);
                    } else {
                        // Ancestor fell back to MarkForReview: preserve baselined nested
                        // directory without emitting a phantom conflict.
                        rec.reason = DecisionReason::PreservedNonEmptyAncestor;
                    }
                } else {
                    let op_id = state.insert_op(Action::Delete {
                        side: Side::Left,
                        path: path.clone(),
                        kind: left.kind,
                        expected_target: ExpectedEntryState::from_entry(left),
                        pre_replace: false,
                        action_group_id: None,
                    });
                    rec.reason = DecisionReason::DeletedOnSource;
                    rec.add_op_id_local(op_id);
                }
            }
        }
        (SideClassification::Deleted, SideClassification::Deleted) => {
            let op_id = state.insert_op(Action::ForgetBaseline { path: path.clone() });
            rec.reason = DecisionReason::DeletedOnBothSides;
            rec.add_op_id_local(op_id);
        }
        (SideClassification::Modified, SideClassification::Modified) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                compare_and_resolve_both_changed(state, &mut rec, path, left, right);
            }
        }
        (SideClassification::TypeChanged, SideClassification::TypeChanged) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                if left.kind == right.kind {
                    compare_and_resolve_both_changed(state, &mut rec, path, left, right);
                } else {
                    let conflict = Conflict {
                        path: path.clone(),
                        kind: ConflictKind::TypeMismatch {
                            left_kind: left.kind,
                            right_kind: right.kind,
                        },
                        left: Some(left.clone()),
                        right: Some(right.clone()),
                    };
                    resolve_conflict(state, &mut rec, conflict);
                }
            }
        }
        (SideClassification::TypeChanged, SideClassification::Modified)
        | (SideClassification::Modified, SideClassification::TypeChanged) => {
            if let (Some(left), Some(right)) = (left_entry, right_entry) {
                let conflict = Conflict {
                    path: path.clone(),
                    kind: ConflictKind::TypeMismatch {
                        left_kind: left.kind,
                        right_kind: right.kind,
                    },
                    left: Some(left.clone()),
                    right: Some(right.clone()),
                };
                resolve_conflict(state, &mut rec, conflict);
            }
        }
        (
            SideClassification::Modified | SideClassification::TypeChanged,
            SideClassification::Deleted,
        ) => {
            let conflict = Conflict {
                path: path.clone(),
                kind: ConflictKind::ModifyDelete {
                    modified_side: Side::Left,
                },
                left: left_entry.cloned(),
                right: None,
            };
            resolve_conflict(state, &mut rec, conflict);
        }
        (
            SideClassification::Deleted,
            SideClassification::Modified | SideClassification::TypeChanged,
        ) => {
            let conflict = Conflict {
                path: path.clone(),
                kind: ConflictKind::ModifyDelete {
                    modified_side: Side::Right,
                },
                left: None,
                right: right_entry.cloned(),
            };
            resolve_conflict(state, &mut rec, conflict);
        }
        _ => {}
    }

    state.insert_record(rec);
}

fn compare_and_resolve_both_changed(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    path: &RelPath,
    left: &FileEntry,
    right: &FileEntry,
) {
    match compare_entries(left, right, &state.compare_ctx, false) {
        CompareOutcome::Equal => {
            let op_id = state.insert_op(Action::RecordBaselineOnly { path: path.clone() });
            rec.reason = DecisionReason::ConvergedIdentical;
            rec.add_op_id_local(op_id);
        }
        CompareOutcome::Different => {
            let conflict = Conflict {
                path: path.clone(),
                kind: ConflictKind::BothModified,
                left: Some(left.clone()),
                right: Some(right.clone()),
            };
            resolve_conflict(state, rec, conflict);
        }
        CompareOutcome::NeedsCommonHash { target_alg } => {
            request_missing_pair_hashes(state, path, left, right, target_alg);
            rec.reason = DecisionReason::NeedsHashComparison;
            rec.needs_hash = true;
        }
        CompareOutcome::UnknownHashUnavailable => {
            record_hash_unavailable(
                state,
                rec,
                path,
                "no common content hash algorithm available to compare both modified sides",
            );
        }
    }
}

fn classify_side_vs_baseline(
    side: Side,
    entry: Option<&FileEntry>,
    base: &BaselineEntry,
    state: &PlannerState<'_>,
) -> SideClassification {
    let Some(entry) = entry else {
        return SideClassification::Deleted;
    };
    if entry.kind != base.kind {
        return SideClassification::TypeChanged;
    }
    match compare_with_baseline(side, entry, base, &state.compare_ctx) {
        CompareOutcome::Equal => {
            let file_id_churned = entry.file_id.as_deref() != base.file_id_on(side);
            SideClassification::Unchanged { file_id_churned }
        }
        CompareOutcome::Different => SideClassification::Modified,
        CompareOutcome::NeedsCommonHash { target_alg } => {
            SideClassification::PendingHash { target_alg }
        }
        CompareOutcome::UnknownHashUnavailable => SideClassification::UnknownHash,
    }
}

/// Table 6.3c — `Mirror` Mode (`Left -> Right`, ignoring `Baseline` for deletions).
fn classify_mirror(state: &mut PlannerState<'_>, path: &RelPath) {
    let left_entry = state.entry_on(Side::Left, path);
    let right_entry = state.entry_on(Side::Right, path);
    let base_entry = state.baseline_entry(path);

    let mut rec = PathRecord::new(path.clone(), DecisionReason::UnchangedBothSides);

    // Mirror mode is strictly unidirectional (`Left -> Right`). During conflict resolution,
    // any non-`PreferLeft` strategy (`right`, `keep-both`, `newer`) MUST preserve `Mirror`
    // `DeleteModifySubtree` conflicts untouched rather than silently deleting on Right or
    // mutating Left, and preserve nested directories under an unresolved `DeleteModifySubtree`
    // ancestor without synthesizing phantom conflicts.
    if state.is_resolution_mode()
        && state.effective_conflict_policy(path) != ConflictPolicy::PreferLeft
    {
        if let Some(detected) = state.detected_conflict(path).cloned() {
            mark_for_review(&mut rec, detected);
            state.insert_record(rec);
            return;
        }
        if state
            .selected_ancestor_delete_modify_subtree_state(path)
            .is_some_and(|(_, anc_resolved)| !anc_resolved)
        {
            rec.reason = DecisionReason::PreservedNonEmptyAncestor;
            state.insert_record(rec);
            return;
        }
    }

    match (left_entry, right_entry) {
        (None, None) => {
            if base_entry.is_some() {
                let op_id = state.insert_op(Action::ForgetBaseline { path: path.clone() });
                rec.reason = DecisionReason::DeletedOnBothSides;
                rec.add_op_id_local(op_id);
            }
        }
        (Some(left), None) => {
            let op_id = emit_propagate_create(state, Side::Left, Side::Right, path, left, None);
            rec.reason = DecisionReason::MirrorLeftToRight;
            rec.add_op_id_local(op_id);
        }
        (None, Some(right)) => {
            let op_id = state.insert_op(Action::Delete {
                side: Side::Right,
                path: path.clone(),
                kind: right.kind,
                expected_target: ExpectedEntryState::from_entry(right),
                pre_replace: false,
                action_group_id: None,
            });
            rec.reason = DecisionReason::MirrorDeleteExtraneousRight;
            rec.add_op_id_local(op_id);
        }
        (Some(left), Some(right)) => {
            if left.kind != right.kind {
                emit_type_replacement(
                    state,
                    &mut rec,
                    Side::Left,
                    Side::Right,
                    path,
                    left,
                    right,
                    DecisionReason::ReplacedEntryKind,
                    None,
                );
            } else if fast_path_matches_both_sides(state, left, right, base_entry) {
                rec.reason = DecisionReason::UnchangedBothSides;
            } else {
                match compare_entries(left, right, &state.compare_ctx, false) {
                    CompareOutcome::Equal => {
                        record_converged_pair(state, &mut rec, path, left, right, base_entry);
                    }
                    CompareOutcome::Different => {
                        let op_id = emit_propagate_overwrite(
                            state,
                            Side::Left,
                            Side::Right,
                            path,
                            left,
                            ExpectedEntryState::from_entry(right),
                            None,
                        );
                        rec.reason = DecisionReason::MirrorLeftToRight;
                        rec.add_op_id_local(op_id);
                    }
                    CompareOutcome::NeedsCommonHash { target_alg } => {
                        request_missing_pair_hashes(state, path, left, right, target_alg);
                        rec.reason = DecisionReason::NeedsHashComparison;
                        rec.needs_hash = true;
                    }
                    CompareOutcome::UnknownHashUnavailable => {
                        record_hash_unavailable(
                            state,
                            &mut rec,
                            path,
                            "no common content hash algorithm available for Mirror comparison",
                        );
                    }
                }
            }
        }
    }

    state.insert_record(rec);
}

/// Table 6.3c — `Update` Mode (`Left -> Right`, strictly additive; never deletes on Right).
fn classify_update(state: &mut PlannerState<'_>, path: &RelPath) {
    let left_entry = state.entry_on(Side::Left, path);
    let right_entry = state.entry_on(Side::Right, path);
    let base_entry = state.baseline_entry(path);

    let mut rec = PathRecord::new(path.clone(), DecisionReason::UnchangedBothSides);

    match (left_entry, right_entry) {
        (None, None) => {
            if base_entry.is_some() {
                let op_id = state.insert_op(Action::ForgetBaseline { path: path.clone() });
                rec.reason = DecisionReason::DeletedOnBothSides;
                rec.add_op_id_local(op_id);
            }
        }
        (Some(left), None) => {
            let op_id = emit_propagate_create(state, Side::Left, Side::Right, path, left, None);
            rec.reason = DecisionReason::UpdateAdditiveCopy;
            rec.add_op_id_local(op_id);
        }
        (None, Some(_)) => {
            // Update mode NEVER emits `Delete` or `ReplaceSubtree`.
            rec.reason = DecisionReason::UpdateSkippedDestructive;
        }
        (Some(left), Some(right)) => {
            if left.kind != right.kind {
                let idx = state.push_issue(PlanIssue::blocking_path(
                    PlanIssueKind::UpdateTypeConflict {
                        path: path.clone(),
                        left_kind: left.kind,
                        right_kind: right.kind,
                    },
                ));
                rec.reason = DecisionReason::BlockedByPlanIssue;
                rec.add_issue_idx(idx);
            } else if fast_path_matches_both_sides(state, left, right, base_entry) {
                rec.reason = DecisionReason::UnchangedBothSides;
            } else {
                match compare_entries(left, right, &state.compare_ctx, false) {
                    CompareOutcome::Equal => {
                        record_converged_pair(state, &mut rec, path, left, right, base_entry);
                    }
                    CompareOutcome::Different => {
                        // Overwrite Right ONLY when Left is strictly newer beyond tolerance.
                        if state
                            .compare_ctx
                            .is_strictly_newer(left.mtime_ms, right.mtime_ms)
                        {
                            let op_id = emit_propagate_overwrite(
                                state,
                                Side::Left,
                                Side::Right,
                                path,
                                left,
                                ExpectedEntryState::from_entry(right),
                                None,
                            );
                            rec.reason = DecisionReason::UpdateAdditiveCopy;
                            rec.add_op_id_local(op_id);
                        } else {
                            rec.reason = DecisionReason::UpdateSkippedDestructive;
                        }
                    }
                    CompareOutcome::NeedsCommonHash { target_alg } => {
                        request_missing_pair_hashes(state, path, left, right, target_alg);
                        rec.reason = DecisionReason::NeedsHashComparison;
                        rec.needs_hash = true;
                    }
                    CompareOutcome::UnknownHashUnavailable => {
                        record_hash_unavailable(
                            state,
                            &mut rec,
                            path,
                            "no common content hash algorithm available for Update comparison",
                        );
                    }
                }
            }
        }
    }

    state.insert_record(rec);
}

fn fast_path_matches_both_sides(
    state: &PlannerState<'_>,
    left: &FileEntry,
    right: &FileEntry,
    base_entry: Option<&BaselineEntry>,
) -> bool {
    if state.compare_ctx.compare_method == CompareMethod::ContentHashAlways {
        return false;
    }
    let Some(base) = base_entry else {
        return false;
    };
    // Under `HashIfAvailable`, never bypass live hash comparison when `baseline.hash` is missing
    // but either side carries a pre-fetched content hash (prevents skipping differing content or
    // mismatched hash algorithms under Invariants I2 & I7).
    if state.compare_ctx.compare_method == CompareMethod::HashIfAvailable
        && base.hash.is_none()
        && (left.hash.is_some() || right.hash.is_some())
    {
        return false;
    }
    matches_baseline_fast_path(Side::Left, left, base, &state.compare_ctx)
        && matches_baseline_fast_path(Side::Right, right, base, &state.compare_ctx)
}

fn record_converged_pair(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    path: &RelPath,
    left: &FileEntry,
    right: &FileEntry,
    base_entry: Option<&BaselineEntry>,
) {
    if let Some(base) = base_entry {
        match baseline_matches_converged_pair(left, right, base, &state.compare_ctx) {
            BaselineConvergeState::UpToDate => {
                rec.reason = DecisionReason::UnchangedBothSides;
                return;
            }
            BaselineConvergeState::RefreshFileId => {
                let op_id = state.insert_op(Action::RefreshFileIdOnly { path: path.clone() });
                rec.reason = DecisionReason::UnchangedFileIdRefreshed;
                rec.add_op_id_local(op_id);
                return;
            }
            BaselineConvergeState::NeedsRecord => {}
        }
    }
    let op_id = state.insert_op(Action::RecordBaselineOnly { path: path.clone() });
    rec.reason = DecisionReason::ConvergedIdentical;
    rec.add_op_id_local(op_id);
}

fn request_missing_pair_hashes(
    state: &mut PlannerState<'_>,
    path: &RelPath,
    left: &FileEntry,
    right: &FileEntry,
    target_alg: HashAlgorithm,
) {
    if left.hash.as_ref().map(|h| h.alg) != Some(target_alg) {
        state.request_hash(Side::Left, path, target_alg);
    }
    if right.hash.as_ref().map(|h| h.alg) != Some(target_alg) {
        state.request_hash(Side::Right, path, target_alg);
    }
}

fn record_hash_unavailable(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    path: &RelPath,
    reason: &str,
) {
    let idx = state.push_issue(PlanIssue::blocking_path(PlanIssueKind::HashUnavailable {
        path: path.clone(),
        reason: reason.to_owned(),
    }));
    rec.reason = DecisionReason::BlockedByPlanIssue;
    rec.add_issue_idx(idx);
}

fn emit_propagate_create(
    state: &mut PlannerState<'_>,
    from: Side,
    to: Side,
    path: &RelPath,
    source: &FileEntry,
    action_group_id: Option<String>,
) -> usize {
    match source.kind {
        EntryKind::Directory => state.insert_op(Action::CreateDir {
            side: to,
            path: path.clone(),
            action_group_id,
        }),
        EntryKind::File => state.insert_op(Action::Copy {
            from,
            to,
            path: path.clone(),
            expected_target: ExpectedEntryState::absent(),
            action_group_id,
        }),
        EntryKind::Symlink => state.insert_op(Action::CreateSymlink {
            side: to,
            path: path.clone(),
            target: source.symlink_target.clone().unwrap_or_default(),
            expected_target: ExpectedEntryState::absent(),
            action_group_id,
        }),
    }
}

fn emit_propagate_overwrite(
    state: &mut PlannerState<'_>,
    from: Side,
    to: Side,
    path: &RelPath,
    source: &FileEntry,
    expected_target: ExpectedEntryState,
    action_group_id: Option<String>,
) -> usize {
    match source.kind {
        EntryKind::Directory => state.insert_op(Action::CreateDir {
            side: to,
            path: path.clone(),
            action_group_id,
        }),
        EntryKind::File => state.insert_op(Action::Copy {
            from,
            to,
            path: path.clone(),
            expected_target,
            action_group_id,
        }),
        EntryKind::Symlink => state.insert_op(Action::CreateSymlink {
            side: to,
            path: path.clone(),
            target: source.symlink_target.clone().unwrap_or_default(),
            expected_target,
            action_group_id,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_type_replacement(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    source_side: Side,
    target_side: Side,
    path: &RelPath,
    source: &FileEntry,
    target: &FileEntry,
    reason: DecisionReason,
    origin_policy: Option<ConflictPolicy>,
) {
    let gid = state.alloc_group_id();
    if target.kind == EntryKind::Directory {
        // Compound Directory -> File/Symlink: finalized in Step 2 (`subtree.rs`).
        let replace_op_id = state.insert_op(Action::ReplaceSubtree {
            target_side,
            path: path.clone(),
            descendants_deepest_first: Vec::new(),
            replacement_kind: source.kind,
            action_group_id: gid.clone(),
        });
        let follow_up_op_id = emit_propagate_create(
            state,
            source_side,
            target_side,
            path,
            source,
            Some(gid.clone()),
        );
        rec.reason = reason;
        rec.add_op_id_local(replace_op_id);
        rec.add_op_id_local(follow_up_op_id);
        state.pending_replaces.push(PendingReplaceSubtree {
            path: path.clone(),
            source_side,
            target_side,
            action_group_id: gid,
            replace_op_id,
            origin_policy,
        });
    } else {
        // File/Symlink -> Directory or File <-> Symlink: PreReplaceDelete + create/copy.
        let del_op_id = state.insert_op(Action::Delete {
            side: target_side,
            path: path.clone(),
            kind: target.kind,
            expected_target: ExpectedEntryState::from_entry(target),
            pre_replace: true,
            action_group_id: Some(gid.clone()),
        });
        let create_op_id =
            emit_propagate_create(state, source_side, target_side, path, source, Some(gid));
        rec.reason = reason;
        rec.add_op_id_local(del_op_id);
        rec.add_op_id_local(create_op_id);
    }
}

fn resolve_conflict(state: &mut PlannerState<'_>, rec: &mut PathRecord, conflict: Conflict) {
    let policy = state.effective_conflict_policy(&conflict.path);
    match policy {
        ConflictPolicy::MarkForReview => mark_for_review(rec, conflict),
        ConflictPolicy::PreferLeft => {
            resolve_prefer_side(state, rec, &conflict, Side::Left, policy);
        }
        ConflictPolicy::PreferRight => {
            resolve_prefer_side(state, rec, &conflict, Side::Right, policy);
        }
        ConflictPolicy::PreferNewerMtime => resolve_prefer_newer_mtime(state, rec, conflict),
        ConflictPolicy::KeepBothRename => resolve_keep_both_rename(state, rec, conflict),
    }
}

fn mark_for_review(rec: &mut PathRecord, conflict: Conflict) {
    rec.reason = DecisionReason::ConflictDetected(conflict.kind.clone());
    rec.conflict = Some(conflict);
}

fn resolve_prefer_side(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    conflict: &Conflict,
    winner_side: Side,
    policy: ConflictPolicy,
) {
    let loser_side = winner_side.other();
    let winner_entry = match winner_side {
        Side::Left => conflict.left.as_ref(),
        Side::Right => conflict.right.as_ref(),
    };
    let loser_entry = match loser_side {
        Side::Left => conflict.left.as_ref(),
        Side::Right => conflict.right.as_ref(),
    };
    let reason = DecisionReason::ConflictResolvedByPolicy(policy);

    match (winner_entry, loser_entry) {
        (Some(winner), Some(loser)) => {
            if winner.kind == loser.kind {
                let op_id = emit_propagate_overwrite(
                    state,
                    winner_side,
                    loser_side,
                    &conflict.path,
                    winner,
                    ExpectedEntryState::from_entry(loser),
                    None,
                );
                rec.reason = reason;
                rec.add_op_id_local(op_id);
            } else {
                emit_type_replacement(
                    state,
                    rec,
                    winner_side,
                    loser_side,
                    &conflict.path,
                    winner,
                    loser,
                    reason,
                    Some(policy),
                );
            }
        }
        (Some(winner), None) => {
            let op_id =
                emit_propagate_create(state, winner_side, loser_side, &conflict.path, winner, None);
            rec.reason = reason;
            rec.add_op_id_local(op_id);
        }
        (None, Some(loser)) => {
            let op_id = state.insert_op(Action::Delete {
                side: loser_side,
                path: conflict.path.clone(),
                kind: loser.kind,
                expected_target: ExpectedEntryState::from_entry(loser),
                pre_replace: false,
                action_group_id: None,
            });
            rec.reason = reason;
            rec.add_op_id_local(op_id);
        }
        (None, None) => {}
    }
}

fn resolve_prefer_newer_mtime(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    conflict: Conflict,
) {
    // ModifyDelete / DeleteModifySubtree have no mtime on the deleted side -> safe fallback.
    if matches!(
        conflict.kind,
        ConflictKind::ModifyDelete { .. } | ConflictKind::DeleteModifySubtree { .. }
    ) {
        mark_for_review(rec, conflict);
        return;
    }

    let (Some(left), Some(right)) = (&conflict.left, &conflict.right) else {
        mark_for_review(rec, conflict);
        return;
    };

    if state
        .compare_ctx
        .is_strictly_newer(left.mtime_ms, right.mtime_ms)
    {
        resolve_prefer_side(
            state,
            rec,
            &conflict,
            Side::Left,
            ConflictPolicy::PreferNewerMtime,
        );
    } else if state
        .compare_ctx
        .is_strictly_newer(right.mtime_ms, left.mtime_ms)
    {
        resolve_prefer_side(
            state,
            rec,
            &conflict,
            Side::Right,
            ConflictPolicy::PreferNewerMtime,
        );
    } else {
        // Tie within mtime_tolerance_ms -> fall back safely to MarkForReview.
        mark_for_review(rec, conflict);
    }
}

#[allow(clippy::too_many_lines)]
fn resolve_keep_both_rename(
    state: &mut PlannerState<'_>,
    rec: &mut PathRecord,
    conflict: Conflict,
) {
    // ModifyDelete / one-sided DeleteModifySubtree: preserve and re-propagate the surviving side.
    if let ConflictKind::ModifyDelete { modified_side } = conflict.kind {
        let modified_entry = match modified_side {
            Side::Left => conflict.left.as_ref(),
            Side::Right => conflict.right.as_ref(),
        };
        if let Some(entry) = modified_entry {
            let op_id = emit_propagate_create(
                state,
                modified_side,
                modified_side.other(),
                &conflict.path,
                entry,
                None,
            );
            rec.reason = DecisionReason::ConflictResolvedByPolicy(ConflictPolicy::KeepBothRename);
            rec.add_op_id_local(op_id);
        }
        return;
    }
    if let ConflictKind::DeleteModifySubtree { deleted_side } = conflict.kind
        && (conflict.left.is_none() || conflict.right.is_none())
    {
        let surviving_side = deleted_side.other();
        let surviving_entry = match surviving_side {
            Side::Left => conflict.left.as_ref(),
            Side::Right => conflict.right.as_ref(),
        };
        if let Some(entry) = surviving_entry {
            let op_id = emit_propagate_create(
                state,
                surviving_side,
                deleted_side,
                &conflict.path,
                entry,
                None,
            );
            rec.reason = DecisionReason::ConflictResolvedByPolicy(ConflictPolicy::KeepBothRename);
            rec.add_op_id_local(op_id);
            return;
        }
    }

    let (Some(left), Some(right)) = (conflict.left.clone(), conflict.right.clone()) else {
        mark_for_review(rec, conflict);
        return;
    };

    // Loser selection: strictly older mtime_ms (`< other - tol`); ties select Right as loser.
    let loser_side = if state
        .compare_ctx
        .is_strictly_older(left.mtime_ms, right.mtime_ms)
    {
        Side::Left
    } else {
        Side::Right
    };
    let winner_side = loser_side.other();
    let (winner_entry, loser_entry) = match loser_side {
        Side::Left => (&right, &left),
        Side::Right => (&left, &right),
    };

    let loser_caps = state.caps(loser_side);
    if !loser_caps.supports_server_side_move {
        mark_for_review(rec, conflict);
        return;
    }

    // TypeMismatch: rename loser Directory ONLY when `supports_dir_move == true`.
    if loser_entry.kind == EntryKind::Directory && !loser_caps.supports_dir_move {
        mark_for_review(rec, conflict);
        return;
    }

    let conflict_path =
        match generate_conflict_path(&conflict.path, loser_entry.kind, loser_side, state) {
            Ok(p) => p,
            Err((failed_side, attempted_path, reason)) => {
                let idx =
                    state.push_issue(PlanIssue::blocking_path(PlanIssueKind::InvalidRemoteName {
                        target_side: failed_side,
                        path: attempted_path,
                        reason,
                    }));
                rec.add_issue_idx(idx);
                mark_for_review(rec, conflict);
                return;
            }
        };

    state.reserve_occupied_path(&conflict_path);

    let gid = state.alloc_group_id();
    let move_op_id = state.insert_op(Action::Move {
        side: loser_side,
        from: conflict.path.clone(),
        to: conflict_path.clone(),
        kind: loser_entry.kind,
        case_only: false,
        expected_source: ExpectedEntryState::from_entry(loser_entry),
        expected_target: ExpectedEntryState::absent(),
        action_group_id: Some(gid.clone()),
    });

    let winner_to_loser_op_id = emit_propagate_create(
        state,
        winner_side,
        loser_side,
        &conflict.path,
        winner_entry,
        Some(gid.clone()),
    );

    let loser_to_winner_op_id = emit_propagate_create(
        state,
        loser_side,
        winner_side,
        &conflict_path,
        loser_entry,
        Some(gid.clone()),
    );

    rec.reason = DecisionReason::ConflictResolvedByPolicy(ConflictPolicy::KeepBothRename);
    rec.add_op_id_local(move_op_id);
    rec.add_op_id_local(winner_to_loser_op_id);
    rec.add_op_id_local(loser_to_winner_op_id);

    if loser_entry.kind == EntryKind::Directory {
        state
            .pending_conflict_dir_renames
            .push(PendingConflictDirRename {
                path: conflict.path.clone(),
                conflict_path,
                winner_side,
                loser_side,
                action_group_id: gid,
                move_op_id,
                original_conflict: conflict,
            });
    }
}

/// Formats `plan_now_ms` (Unix epoch ms UTC) as `YYYY-MM-DD HH-MM-SS` using pure integer
/// proleptic Gregorian arithmetic (Howard Hinnant's civil-from-days algorithm).
pub(crate) fn format_utc_timestamp(plan_now_ms: i64) -> String {
    let total_secs = plan_now_ms.div_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);

    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}-{minute:02}-{second:02}")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u64, u64) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    #[allow(clippy::cast_sign_loss)]
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    #[allow(clippy::cast_possible_wrap)]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Generates a valid, non-colliding `KeepBothRename` conflict path:
/// `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext` (with `-2`, `-3`, ... disambiguation
/// and stem truncation to fit both endpoints' `max_component_len` and `max_path_len`).
fn generate_conflict_path(
    path: &RelPath,
    kind: EntryKind,
    loser_side: Side,
    state: &PlannerState<'_>,
) -> Result<RelPath, (Side, RelPath, String)> {
    const MAX_ATTEMPTS: usize = 10_000;

    let ts = format_utc_timestamp(state.plan_now_ms);
    let side_label = match loser_side {
        Side::Left => "left",
        Side::Right => "right",
    };

    let (orig_stem, ext) = if kind == EntryKind::Directory {
        // Never split dots inside directory names (e.g. `release-v1.0` -> `release-v1.0 (conflict ...)`).
        (path.file_name(), None)
    } else {
        path.stem_and_extension()
    };
    let parent = path.parent();
    let stem_chars: Vec<char> = orig_stem.chars().collect();

    // For a loser Directory, pre-collect relative descendant paths on `loser_side` in O(log N + k)
    // along with whether each entry will be copied to `winner_side` (not user-excluded).
    let dir_descendants: Vec<(RelPath, EntryKind, bool)> = if kind == EntryKind::Directory {
        descendants_in_map(&state.snapshot(loser_side).entries, path)
            .into_iter()
            .filter_map(|(p, e)| {
                if state.compiled_filters.is_system_excluded(p) {
                    return None;
                }
                let rel = p.strip_prefix(path)?;
                let excluded_for_winner = state
                    .records
                    .get(p)
                    .is_some_and(|r| r.excluded_by_user_or_policy);
                Some((rel, e.kind, !excluded_for_winner))
            })
            .collect()
    } else {
        Vec::new()
    };

    for attempt in 1..=MAX_ATTEMPTS {
        let suffix = if attempt == 1 {
            format!(" (conflict {ts} {side_label})")
        } else {
            format!(" (conflict {ts} {side_label})-{attempt}")
        };

        let mut last_err: Option<(Side, RelPath, String)> = None;
        let mut chosen_valid: Option<RelPath> = None;

        // Shrink `stem` from full length down to 1 char until valid on both sides (including
        // any remapped descendants when `kind == EntryKind::Directory`).
        for len in (1..=stem_chars.len()).rev() {
            let trunc_stem: String = stem_chars[..len].iter().collect();
            let file_name = match ext {
                Some(e) => format!("{trunc_stem}{suffix}.{e}"),
                None => format!("{trunc_stem}{suffix}"),
            };

            let candidate = match &parent {
                Some(p) => match p.join(&file_name) {
                    Ok(c) => c,
                    Err(_) => continue,
                },
                None => match RelPath::new(&file_name) {
                    Ok(c) => c,
                    Err(_) => continue,
                },
            };

            if let Some(reason) = validate_remote_path(&candidate, kind, state.left_caps) {
                if last_err.is_none() {
                    last_err = Some((Side::Left, candidate, reason));
                }
                continue;
            }
            if let Some(reason) = validate_remote_path(&candidate, kind, state.right_caps) {
                if last_err.is_none() {
                    last_err = Some((Side::Right, candidate, reason));
                }
                continue;
            }

            if let Some(err) =
                validate_conflict_dir_descendants(&candidate, &dir_descendants, loser_side, state)
            {
                if last_err.is_none() {
                    last_err = Some(err);
                }
                continue;
            }

            chosen_valid = Some(candidate);
            break;
        }

        let Some(valid_candidate) = chosen_valid else {
            return Err(last_err.unwrap_or_else(|| {
                (
                    loser_side,
                    path.clone(),
                    "unable to construct a valid conflict-renamed path within endpoint limits"
                        .to_owned(),
                )
            }));
        };

        if !state.is_path_occupied_on_either_side(&valid_candidate) {
            return Ok(valid_candidate);
        }
    }

    Err((
        loser_side,
        path.clone(),
        "exhausted conflict-rename disambiguation attempts".to_owned(),
    ))
}

fn validate_conflict_dir_descendants(
    candidate_dir: &RelPath,
    dir_descendants: &[(RelPath, EntryKind, bool)],
    loser_side: Side,
    state: &PlannerState<'_>,
) -> Option<(Side, RelPath, String)> {
    let winner_side = loser_side.other();
    let loser_caps = state.caps(loser_side);
    let winner_caps = state.caps(winner_side);

    for (rel, desc_kind, copied_to_winner) in dir_descendants {
        let remapped = candidate_dir.join_path(rel);
        // Every non-system descendant moves in-place on `loser_side` -> always validate on `loser_caps`.
        if let Some(reason) = validate_remote_path(&remapped, *desc_kind, loser_caps) {
            return Some((loser_side, remapped, reason));
        }
        // Only validate against `winner_caps` if the descendant will actually be copied to `winner_side`.
        if *copied_to_winner
            && let Some(reason) = validate_remote_path(&remapped, *desc_kind, winner_caps)
        {
            return Some((winner_side, remapped, reason));
        }
    }

    None
}
