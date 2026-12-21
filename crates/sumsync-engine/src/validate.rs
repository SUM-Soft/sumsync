//! Step 4 — Pre-flight validation (`O(N)` post-plan case collisions, cross-OS & OneDrive
//! filename and UTF-16 path-length checks, non-atomic overwrite guard) and run-level safety
//! circuit breakers (`PossibleUnmountedRoot`, `DeleteThresholdExceeded`,
//! `UnattendedDeletesDisabled`) (`docs/SPEC.md` §5.2, §6.6).

use std::collections::{BTreeSet, HashMap};

use sumsync_model::{
    Action, DecisionReason, EndpointCapabilities, EntryKind, ExpectedEntryState, PlanIssue,
    PlanIssueKind, RelPath, SafetyViolation, Side, VersioningPolicy,
};

use crate::state::{OpId, PlannerState, descendants_in_map, side_ord};
use crate::subtree::{
    compute_surviving_paths_on_side, enforce_parent_consistency, preserve_non_empty_ancestors,
    prune_orphaned_synthesized_dirs,
};

/// Validates a target [`RelPath`] against `caps`, returning `Some(reason)` if invalid
/// or `None` if valid (`docs/SPEC.md` §5.2 & §6.6.3).
///
/// Enforces:
/// - Full decoded path length (`<= max_path_len`, avoiding off-by-one when `root_prefix_len == 0`;
///   measured in UTF-16 code units for Windows/OneDrive/SMB/FAT32 endpoints and UTF-8 bytes for
///   byte-limited endpoints such as S3/WebDAV)
/// - Per-component length (`<= max_component_len`)
/// - Disallowed characters & ASCII control characters `0x00..=0x1F`
/// - Leading whitespace (`forbids_leading_space`) and trailing whitespace/dot (`forbids_trailing_space_or_dot`)
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, exact or stem before first `.`)
/// - OneDrive / SharePoint rules (`COM0`/`LPT0`, `.lock`, `desktop.ini`, `~$` prefix, `_vti_` substring anywhere, root-level `forms` folder)
pub fn validate_remote_path(
    path: &RelPath,
    kind: EntryKind,
    caps: &EndpointCapabilities,
) -> Option<String> {
    let use_utf16_len = caps.forbids_windows_reserved_names || caps.forbids_onedrive_reserved_names;
    if let Some(max_path_len) = caps.max_path_len {
        let (full_len, unit) = if use_utf16_len {
            (caps.full_remote_utf16_len(path), "UTF-16 code units")
        } else {
            (caps.full_remote_utf8_len(path), "UTF-8 bytes")
        };
        if full_len > max_path_len {
            return Some(format!(
                "full decoded path length ({full_len} {unit}) exceeds limit ({max_path_len})"
            ));
        }
    }

    let check_control_chars = !caps.disallowed_chars.is_empty()
        || caps.forbids_windows_reserved_names
        || caps.forbids_onedrive_reserved_names;
    let use_utf16_component_len = use_utf16_len;
    let depth = path.depth();

    for (seg_idx, seg) in path.segments().enumerate() {
        if let Some(max_comp) = caps.max_component_len {
            let comp_len = if use_utf16_component_len {
                seg.encode_utf16().count()
            } else {
                seg.len()
            };
            if comp_len > max_comp {
                return Some(format!(
                    "path component '{seg}' length ({comp_len}) exceeds limit ({max_comp})"
                ));
            }
        }

        if check_control_chars && let Some(ctrl) = seg.chars().find(|&c| (c as u32) <= 0x1F) {
            return Some(format!(
                "path component '{seg}' contains forbidden control character U+{:04X}",
                ctrl as u32
            ));
        }

        if !caps.disallowed_chars.is_empty()
            && let Some(bad) = seg.chars().find(|&c| caps.disallowed_chars.contains(c))
        {
            return Some(format!(
                "path component '{seg}' contains forbidden character '{bad}'"
            ));
        }

        if caps.forbids_leading_space && seg.starts_with(char::is_whitespace) {
            return Some(format!(
                "path component '{seg}' starts with forbidden leading whitespace"
            ));
        }

        if caps.forbids_trailing_space_or_dot
            && (seg.ends_with('.') || seg.ends_with(char::is_whitespace))
        {
            return Some(format!(
                "path component '{seg}' ends with forbidden trailing whitespace or '.'"
            ));
        }

        if caps.forbids_windows_reserved_names && is_windows_reserved_name(seg) {
            return Some(format!(
                "path component '{seg}' is a Windows reserved device name"
            ));
        }

        if caps.forbids_onedrive_reserved_names
            && let Some(reason) = check_onedrive_rules(seg, seg_idx, depth, kind, caps)
        {
            return Some(reason);
        }
    }

    None
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn check_onedrive_rules(
    seg: &str,
    seg_idx: usize,
    depth: usize,
    kind: EntryKind,
    caps: &EndpointCapabilities,
) -> Option<String> {
    if seg.starts_with("~$") {
        return Some(format!(
            "path component '{seg}' starts with forbidden OneDrive/Office lock prefix '~$'"
        ));
    }

    let lower = seg.to_ascii_lowercase();
    if lower.contains("_vti_") {
        return Some(format!(
            "path component '{seg}' contains forbidden SharePoint/OneDrive substring '_vti_'"
        ));
    }

    if lower == ".lock" || lower == "desktop.ini" {
        return Some(format!(
            "path component '{seg}' is a reserved OneDrive filename"
        ));
    }

    let stem_upper = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if is_windows_reserved_name(seg) || stem_upper == "COM0" || stem_upper == "LPT0" {
        return Some(format!(
            "path component '{seg}' is a reserved OneDrive device name"
        ));
    }

    if caps.root_prefix_len == 0
        && seg_idx == 0
        && lower == "forms"
        && (depth > 1 || kind == EntryKind::Directory)
    {
        return Some(
            "root-level 'forms' folder is reserved on OneDrive/SharePoint document libraries"
                .to_owned(),
        );
    }

    None
}

/// Runs all Step 4 pre-flight checks and run-level safety circuit breakers.
pub(crate) fn run_validation_and_safety(state: &mut PlannerState<'_>) {
    let mut pre_case_cancelled = false;

    if validate_target_filenames(state) {
        pre_case_cancelled = true;
    }
    if validate_non_atomic_overwrites(state) {
        pre_case_cancelled = true;
    }
    if pre_case_cancelled {
        // Re-check parent consistency, prune any orphaned synthesized ancestor `CreateDir`s,
        // and re-preserve resurrected ancestors BEFORE case-delete and collision checks.
        enforce_parent_consistency(state);
        prune_orphaned_synthesized_dirs(state);
        preserve_non_empty_ancestors(state, false);
    }

    let (case_del_cancelled, promoted_deletes) = resolve_unpromoted_case_delete_ordering(state);
    if case_del_cancelled {
        enforce_parent_consistency(state);
        prune_orphaned_synthesized_dirs(state);
        preserve_non_empty_ancestors(state, false);
    }

    // Iterate post-plan case collision checks and parent-kind consistency to a fixed point so
    // cancelling any CreateDir/Move group can never leave orphan writes targeting a File/absent
    // ancestor, stray synthesized `CreateDir` ops, or cascading cross-side collisions.
    loop {
        let mut changed = false;
        if validate_post_plan_case_collisions(state) {
            changed = true;
            prune_orphaned_synthesized_dirs(state);
            preserve_non_empty_ancestors(state, false);
        }
        if enforce_parent_consistency(state) {
            changed = true;
            prune_orphaned_synthesized_dirs(state);
            preserve_non_empty_ancestors(state, false);
        }
        if !changed {
            break;
        }
    }

    // Revert any standalone `pre_replace: true` promotion whose colliding writes were ALL
    // subsequently cancelled (keeping Stage 1 strictly for active replacements).
    for (del_op_id, triggering_writes) in promoted_deletes {
        let any_write_survives = triggering_writes
            .iter()
            .any(|wid| state.ops.contains_key(wid));
        if !any_write_survives
            && let Some(Action::Delete {
                pre_replace,
                action_group_id: None,
                ..
            }) = state.ops.get_mut(&del_op_id)
        {
            *pre_replace = false;
        }
    }

    evaluate_safety_violations(state);
}

fn validate_target_filenames(state: &mut PlannerState<'_>) -> bool {
    let write_ops: Vec<(OpId, Side, RelPath, Option<RelPath>, EntryKind)> = state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::CreateDir { side, path, .. } => {
                Some((op_id, *side, path.clone(), None, EntryKind::Directory))
            }
            Action::CreateSymlink { side, path, .. } => {
                Some((op_id, *side, path.clone(), None, EntryKind::Symlink))
            }
            Action::Copy { to, path, .. } => {
                Some((op_id, *to, path.clone(), None, EntryKind::File))
            }
            Action::Move {
                side,
                from,
                to,
                kind,
                ..
            } => Some((op_id, *side, to.clone(), Some(from.clone()), *kind)),
            _ => None,
        })
        .collect();

    let mut cancelled = false;
    for (op_id, target_side, path, move_from, kind) in write_ops {
        if !state.ops.contains_key(&op_id) {
            continue;
        }

        let target_caps = state.caps(target_side);
        let invalid: Option<(RelPath, String)> =
            if let Some(reason) = validate_remote_path(&path, kind, target_caps) {
                Some((path.clone(), reason))
            } else if kind == EntryKind::Directory {
                // For directory Moves, also validate every descendant path that will live at
                // `to/<rel>` on `target_side` in O(log N + k).
                move_from.as_ref().and_then(|from_dir| {
                    descendants_in_map(&state.snapshot(target_side).entries, from_dir)
                        .into_iter()
                        .filter(|(d, _)| !state.compiled_filters.is_system_excluded(d))
                        .find_map(|(d, entry)| {
                            let rel = d.strip_prefix(from_dir)?;
                            let remapped = path.join_path(&rel);
                            validate_remote_path(&remapped, entry.kind, target_caps)
                                .map(|reason| (remapped, reason))
                        })
                })
            } else {
                None
            };

        let Some((bad_path, reason)) = invalid else {
            continue;
        };

        let idx = state.push_issue(PlanIssue::blocking_path(PlanIssueKind::InvalidRemoteName {
            target_side,
            path: bad_path,
            reason,
        }));
        cancel_op_or_group_with_issue(state, op_id, idx);
        cancelled = true;
    }

    cancelled
}

fn validate_non_atomic_overwrites(state: &mut PlannerState<'_>) -> bool {
    if !matches!(state.config.versioning, VersioningPolicy::PermanentDelete)
        || state.config.safety.allow_non_atomic_overwrite
    {
        return false;
    }

    let blocked_ops: Vec<(OpId, Side, RelPath)> = state
        .ops
        .iter()
        .filter_map(|(&op_id, action)| match action {
            Action::Copy {
                to,
                path,
                expected_target: ExpectedEntryState { exists: true, .. },
                ..
            } if !state.caps(*to).supports_atomic_rename => Some((op_id, *to, path.clone())),
            Action::CreateSymlink {
                side,
                path,
                expected_target: ExpectedEntryState { exists: true, .. },
                ..
            } if !state.caps(*side).supports_atomic_rename => Some((op_id, *side, path.clone())),
            _ => None,
        })
        .collect();

    let mut cancelled = false;
    for (op_id, target_side, path) in blocked_ops {
        if !state.ops.contains_key(&op_id) {
            continue;
        }
        let idx = state.push_issue(PlanIssue::overridable_by_policy(
            PlanIssueKind::NonAtomicOverwriteBlocked {
                target_side,
                path: path.clone(),
            },
            "safety.allow_non_atomic_overwrite",
        ));
        cancel_op_or_group_with_issue(state, op_id, idx);
        cancelled = true;
    }

    cancelled
}

/// On case-insensitive endpoints, if a non-promoted `Delete(old_path, pre_replace: false)`
/// case-collides with a newly written `new_path` (or any ancestor of a newly written path),
/// ensure the delete cannot execute *after* the write:
/// - For existing File/Symlink deletes (`state.entry_on(side, old_path).is_some()`): promote
///   `Delete` to `pre_replace: true` (Stage 1) so the old casing is removed before Stage 2/3.
/// - For Directory deletes or post-move `RewriteDelete` paths (not present before Stage 2):
///   emit `CaseCollision` and cancel all colliding writes (including descendants) plus the delete.
#[allow(clippy::too_many_lines)]
fn resolve_unpromoted_case_delete_ordering(
    state: &mut PlannerState<'_>,
) -> (bool, Vec<(OpId, Vec<OpId>)>) {
    let mut cancelled = false;
    let mut promoted_deletes: Vec<(OpId, Vec<OpId>)> = Vec::new();

    for side in [Side::Left, Side::Right] {
        let caps = state.caps(side);
        if caps.is_case_sensitive() {
            continue;
        }

        // Index BOTH each write's exact path AND every ancestor of that write by folded key.
        // Entry tuple: `(write_op_id, colliding_segment_path)`.
        let mut writes_by_fold: HashMap<String, Vec<(OpId, RelPath)>> = HashMap::new();
        for (&op_id, action) in &state.ops {
            let written = match action {
                Action::CreateDir { side: s, path, .. }
                | Action::CreateSymlink { side: s, path, .. }
                    if *s == side =>
                {
                    Some(path)
                }
                Action::Copy { to, path, .. } if *to == side => Some(path),
                Action::Move { side: s, to, .. } if *s == side => Some(to),
                _ => None,
            };
            if let Some(p) = written {
                writes_by_fold
                    .entry(caps.case_fold(p))
                    .or_default()
                    .push((op_id, p.clone()));
                for anc in p.ancestors() {
                    writes_by_fold
                        .entry(caps.case_fold(&anc))
                        .or_default()
                        .push((op_id, anc));
                }
            }
        }

        if writes_by_fold.is_empty() {
            continue;
        }

        let mut plain_deletes: Vec<(OpId, RelPath, EntryKind)> = state
            .ops
            .iter()
            .filter_map(|(&op_id, action)| match action {
                Action::Delete {
                    side: s,
                    path,
                    kind,
                    pre_replace: false,
                    ..
                } if *s == side => Some((op_id, path.clone(), *kind)),
                _ => None,
            })
            .collect();

        // Process shallowest deletes first so cancelling an outer colliding directory's writes
        // prevents spurious nested collisions and false child `pre_replace: true` promotions.
        plain_deletes.sort_by(|a, b| a.1.depth().cmp(&b.1.depth()).then_with(|| a.1.cmp(&b.1)));

        for (del_op_id, old_path, kind) in plain_deletes {
            if !state.ops.contains_key(&del_op_id) {
                continue;
            }
            let fold_key = caps.case_fold(&old_path);
            let Some(colliding_writes) = writes_by_fold.get(&fold_key) else {
                continue;
            };
            let distinct_writes: Vec<(OpId, RelPath)> = colliding_writes
                .iter()
                .filter(|(write_op_id, seg_path)| {
                    seg_path != &old_path && state.ops.contains_key(write_op_id)
                })
                .cloned()
                .collect();
            if distinct_writes.is_empty() {
                continue;
            }

            // Never promote a post-move `RewriteDelete` path (not present on disk before Stage 2)
            // to Stage 1 `pre_replace: true`, and never race a Stage 5 directory Delete against
            // Stage 2/3 writes.
            let exists_before_stage2 = state.entry_on(side, &old_path).is_some();
            if kind == EntryKind::Directory || !exists_before_stage2 {
                let mut paths: BTreeSet<RelPath> = BTreeSet::new();
                paths.insert(old_path.clone());
                for (_, seg_path) in &distinct_writes {
                    paths.insert(seg_path.clone());
                }
                let idx =
                    state.push_issue(PlanIssue::blocking_path(PlanIssueKind::CaseCollision {
                        target_side: side,
                        case_folded_key: fold_key,
                        paths: paths.iter().cloned().collect(),
                    }));
                for (write_op_id, _) in distinct_writes {
                    if state.ops.contains_key(&write_op_id) {
                        cancel_op_or_group_with_issue(state, write_op_id, idx);
                    }
                }
                cancel_op_or_group_with_issue(state, del_op_id, idx);
                cancelled = true;
                for p in paths {
                    let rec = state.record_mut(&p);
                    rec.reason = DecisionReason::BlockedByPlanIssue;
                    rec.add_issue_idx(idx);
                }
            } else if let Some(Action::Delete { pre_replace, .. }) = state.ops.get_mut(&del_op_id) {
                *pre_replace = true;
                promoted_deletes.push((
                    del_op_id,
                    distinct_writes.into_iter().map(|(wid, _)| wid).collect(),
                ));
            }
        }
    }

    (cancelled, promoted_deletes)
}

/// `O(N)` single-pass post-plan case-collision detector (`docs/SPEC.md` §6.6.2),
/// iterated to a cross-side fixed point whenever cancelling a `Move` on either side
/// resurrects `Move.from` and exposes a cascading collision on the same or opposite side.
#[allow(clippy::too_many_lines)]
fn validate_post_plan_case_collisions(state: &mut PlannerState<'_>) -> bool {
    let mut any_cancelled = false;
    let mut reported: BTreeSet<(u8, String, Vec<RelPath>)> = BTreeSet::new();

    loop {
        let mut cancelled_this_round = false;

        for side in [Side::Left, Side::Right] {
            if state.caps(side).is_case_sensitive() {
                continue;
            }

            let caps = state.caps(side);
            let surviving = compute_surviving_paths_on_side(state, side);
            let mut surviving_with_ancestors = surviving.clone();
            for p in &surviving {
                for anc in p.ancestors() {
                    surviving_with_ancestors.insert(anc);
                }
            }

            // Single-pass O(N) grouping by endpoint-configured case_fold key.
            let mut groups: HashMap<String, Vec<RelPath>> =
                HashMap::with_capacity(surviving_with_ancestors.len());
            for p in surviving_with_ancestors {
                groups.entry(caps.case_fold(&p)).or_default().push(p);
            }

            let mut collisions: Vec<(String, Vec<RelPath>)> = groups
                .into_iter()
                .filter_map(|(key, mut paths)| {
                    if paths.len() >= 2 {
                        paths.sort();
                        if !reported.contains(&(side_ord(side), key.clone(), paths.clone())) {
                            return Some((key, paths));
                        }
                    }
                    None
                })
                .collect();
            collisions.sort_by(|a, b| a.0.cmp(&b.0));

            let mut colliding_path_to_issue: HashMap<RelPath, usize> = HashMap::new();
            for (case_folded_key, paths) in collisions {
                reported.insert((side_ord(side), case_folded_key.clone(), paths.clone()));
                let idx =
                    state.push_issue(PlanIssue::blocking_path(PlanIssueKind::CaseCollision {
                        target_side: side,
                        case_folded_key,
                        paths: paths.clone(),
                    }));

                // Flag all colliding paths in `decisions` for complete audit visibility and
                // index them into one O(1)-lookup map for a single O(|ops| * depth) cancellation pass.
                for p in paths {
                    colliding_path_to_issue.entry(p.clone()).or_insert(idx);
                    let rec = state.record_mut(&p);
                    rec.reason = DecisionReason::BlockedByPlanIssue;
                    rec.add_issue_idx(idx);
                }
            }

            if colliding_path_to_issue.is_empty() {
                continue;
            }

            // Cancel EVERY write/move/baseline-update touching any colliding path (or descendant)
            // on EITHER side in a single O(|ops| * depth) scan across `state.ops`.
            let doomed_ops: Vec<(OpId, Vec<usize>)> = state
                .ops
                .iter()
                .filter_map(|(&op_id, action)| {
                    let mut hit_issues: Vec<usize> = Vec::new();
                    let mut collect_hits = |path: &RelPath| {
                        if let Some(&idx) = colliding_path_to_issue.get(path)
                            && !hit_issues.contains(&idx)
                        {
                            hit_issues.push(idx);
                        }
                        for anc in path.ancestors() {
                            if let Some(&idx) = colliding_path_to_issue.get(&anc)
                                && !hit_issues.contains(&idx)
                            {
                                hit_issues.push(idx);
                            }
                        }
                    };
                    match action {
                        Action::CreateDir { path, .. }
                        | Action::CreateSymlink { path, .. }
                        | Action::Copy { path, .. }
                        | Action::RecordBaselineOnly { path }
                        | Action::RefreshFileIdOnly { path } => collect_hits(path),
                        Action::Move { from, to, .. } => {
                            collect_hits(to);
                            collect_hits(from);
                        }
                        _ => {}
                    }
                    if hit_issues.is_empty() {
                        None
                    } else {
                        Some((op_id, hit_issues))
                    }
                })
                .collect();

            for (op_id, hit_issues) in doomed_ops {
                if !state.ops.contains_key(&op_id) {
                    continue;
                }
                let affected_paths = state.cancel_op_or_group_collecting_paths(op_id);
                for p in affected_paths {
                    let rec = state.record_mut(&p);
                    rec.reason = DecisionReason::BlockedByPlanIssue;
                    for &idx in &hit_issues {
                        rec.add_issue_idx(idx);
                    }
                }
                cancelled_this_round = true;
                any_cancelled = true;
            }
        }

        if !cancelled_this_round {
            break;
        }
        // Prune orphaned synthesized ancestor `CreateDir`s and re-run ancestor preservation
        // before the next collision pass so any resurrected directory is checked cleanly.
        prune_orphaned_synthesized_dirs(state);
        preserve_non_empty_ancestors(state, false);
    }

    any_cancelled
}

/// Cancels `op_id` (and every op sharing its `action_group_id`) and updates ALL affected
/// sibling [`crate::state::PathRecord`]s to `DecisionReason::BlockedByPlanIssue` with `issue_idx`.
fn cancel_op_or_group_with_issue(state: &mut PlannerState<'_>, op_id: OpId, issue_idx: usize) {
    let affected_paths = state.cancel_op_or_group_collecting_paths(op_id);
    for p in affected_paths {
        let rec = state.record_mut(&p);
        rec.reason = DecisionReason::BlockedByPlanIssue;
        rec.add_issue_idx(issue_idx);
    }
}

fn evaluate_safety_violations(state: &mut PlannerState<'_>) {
    let baseline_count = state
        .baseline
        .keys()
        .filter(|p| !state.compiled_filters.is_system_excluded(p))
        .count();

    let planned_deletes: usize = state
        .ops
        .values()
        .map(|action| match action {
            Action::Delete { .. } => 1,
            Action::ReplaceSubtree {
                descendants_deepest_first,
                ..
            } => 1 + descendants_deepest_first.len(),
            _ => 0,
        })
        .sum();

    // 1. Empty-Root Sentinel (`SafetyViolation::PossibleUnmountedRoot`).
    if state.config.safety.block_if_root_empty && baseline_count > 0 {
        for side in [Side::Left, Side::Right] {
            let live_count = state
                .snapshot(side)
                .entries
                .keys()
                .filter(|p| !state.compiled_filters.is_system_excluded(p))
                .count();
            if live_count == 0 {
                state
                    .safety_violations
                    .push(SafetyViolation::PossibleUnmountedRoot {
                        empty_side: side,
                        baseline_count,
                    });
            }
        }
    }

    // 2. Delete Threshold Circuit Breaker (`SafetyViolation::DeleteThresholdExceeded`).
    if planned_deletes > 0 {
        let delete_percent = compute_delete_percent(planned_deletes, baseline_count);
        let count_exceeded = state
            .config
            .safety
            .max_delete_count
            .is_some_and(|max| planned_deletes > max);
        let percent_exceeded = baseline_count >= 20
            && state
                .config
                .safety
                .max_delete_percent
                .is_some_and(|max_pct| delete_percent > max_pct);

        if count_exceeded || percent_exceeded {
            state
                .safety_violations
                .push(SafetyViolation::DeleteThresholdExceeded {
                    planned_deletes,
                    baseline_count,
                    delete_percent,
                    max_count: state.config.safety.max_delete_count,
                    max_percent: state.config.safety.max_delete_percent,
                });
        }
    }

    // 3. Unattended Delete Guard (`SafetyViolation::UnattendedDeletesDisabled`).
    if state.unattended && !state.config.safety.allow_unattended_deletes && planned_deletes > 0 {
        state
            .safety_violations
            .push(SafetyViolation::UnattendedDeletesDisabled { planned_deletes });
    }
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn compute_delete_percent(planned_deletes: usize, baseline_count: usize) -> f32 {
    if baseline_count == 0 {
        0.0
    } else {
        ((planned_deletes as f64 / baseline_count as f64) * 100.0) as f32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_remote_path_uses_utf8_bytes_for_s3_and_utf16_for_onedrive() {
        // 'é' is 2 UTF-8 bytes and 1 UTF-16 code unit.
        // 600 'é' chars = 1,200 UTF-8 bytes (> 1,024 S3 limit), 600 UTF-16 units (< 1,024).
        let s3_over = RelPath::new("é".repeat(600)).unwrap();
        let s3_caps = EndpointCapabilities::s3_object_store();
        let s3_reason = validate_remote_path(&s3_over, EntryKind::File, &s3_caps)
            .expect("S3 must reject paths exceeding 1,024 UTF-8 bytes");
        assert!(
            s3_reason.contains("UTF-8 bytes"),
            "expected UTF-8 bytes diagnostic, got: {s3_reason}"
        );

        // S3 `root_prefix_len` counts toward the 1,024 UTF-8 byte budget.
        let mut s3_prefixed = EndpointCapabilities::s3_object_store();
        s3_prefixed.root_prefix_len = 1_020;
        let short = RelPath::new("abcd").unwrap(); // 1020 + 1 + 4 = 1025 > 1024
        assert!(validate_remote_path(&short, EntryKind::File, &s3_prefixed).is_some());
        let exact = RelPath::new("abc").unwrap(); // 1020 + 1 + 3 = 1024 == 1024
        assert!(validate_remote_path(&exact, EntryKind::File, &s3_prefixed).is_none());

        // OneDrive uses UTF-16 code units: 201 emoji ('😀') = 402 UTF-16 units (> 400).
        let od_caps = EndpointCapabilities::onedrive_business();
        let od_over = RelPath::new("😀".repeat(201)).unwrap();
        let od_reason = validate_remote_path(&od_over, EntryKind::File, &od_caps)
            .expect("OneDrive must reject paths exceeding 400 UTF-16 code units");
        assert!(
            od_reason.contains("UTF-16 code units"),
            "expected UTF-16 code units diagnostic, got: {od_reason}"
        );
    }
}
