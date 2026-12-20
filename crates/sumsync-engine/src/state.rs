//! Internal mutable planning state passed through Steps 0..5 before
//! producing an immutable [`sumsync_model::DiffPlan`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound;

use sumsync_model::{
    Action, BaselineEntry, CompiledFilterRules, Conflict, ConflictPolicy, DecisionReason,
    EndpointCapabilities, EndpointSnapshot, FileEntry, HashAlgorithm, JobConfig, PlanIssue,
    RelPath, SafetyViolation, ScanIssue, Side,
};

use crate::compare::CompareContext;
use crate::{BaselineMap, ConflictResolutionSpec, PlanInput};

/// Monotonic internal handle for a planned [`Action`] prior to Stage 5 ordering.
pub(crate) type OpId = usize;

/// Classification of one side relative to `Baseline` (or absence thereof).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SideClassification {
    Absent,
    Created,
    Deleted,
    Unchanged { file_id_churned: bool },
    Modified,
    TypeChanged,
    PendingHash { target_alg: HashAlgorithm },
    UnknownHash,
}

/// Per-path mutable decision record tracked across all planner passes.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct PathRecord {
    pub path: RelPath,
    pub reason: DecisionReason,
    pub op_ids: Vec<OpId>,
    pub conflict: Option<Conflict>,
    pub issue_indices: Vec<usize>,
    pub left_change: Option<SideClassification>,
    pub right_change: Option<SideClassification>,
    /// True when a scan error (`PermissionDenied`, `NormalizationCollision`) blocked this path
    /// on `[Left, Right]` — the entry may still exist on disk even if absent from `snapshot`.
    pub scan_blocked_sides: [bool; 2],
    pub excluded_by_system: bool,
    pub excluded_by_user_or_policy: bool,
    pub blocked_by_scan: bool,
    pub needs_hash: bool,
    /// True when this non-conflict path fell outside `ConflictResolutionSpec::selected_roots`
    /// and its non-conflict actions were suppressed.
    pub suppressed_out_of_scope: bool,
}

impl PathRecord {
    pub(crate) fn new(path: RelPath, reason: DecisionReason) -> Self {
        Self {
            path,
            reason,
            op_ids: Vec::new(),
            conflict: None,
            issue_indices: Vec::new(),
            left_change: None,
            right_change: None,
            scan_blocked_sides: [false, false],
            excluded_by_system: false,
            excluded_by_user_or_policy: false,
            blocked_by_scan: false,
            needs_hash: false,
            suppressed_out_of_scope: false,
        }
    }

    pub(crate) fn add_issue_idx(&mut self, idx: usize) {
        if !self.issue_indices.contains(&idx) {
            self.issue_indices.push(idx);
        }
    }

    pub(crate) fn add_op_id_local(&mut self, op_id: OpId) {
        if !self.op_ids.contains(&op_id) {
            self.op_ids.push(op_id);
        }
    }

    pub(crate) fn remove_op_id(&mut self, op_id: OpId) {
        self.op_ids.retain(|&id| id != op_id);
    }

    pub(crate) fn mark_scan_blocked(&mut self, side: Side) {
        self.blocked_by_scan = true;
        self.scan_blocked_sides[side_index(side)] = true;
    }

    pub(crate) fn is_scan_blocked_on(&self, side: Side) -> bool {
        self.scan_blocked_sides[side_index(side)]
    }

    pub(crate) fn side_change(&self, side: Side) -> Option<SideClassification> {
        match side {
            Side::Left => self.left_change,
            Side::Right => self.right_change,
        }
    }
}

/// Candidate `Directory -> File/Symlink` compound replacement finalized in Step 2.
#[derive(Debug, Clone)]
pub(crate) struct PendingReplaceSubtree {
    pub path: RelPath,
    pub source_side: Side,
    pub target_side: Side,
    pub action_group_id: String,
    pub replace_op_id: OpId,
    /// `Some(policy)` when this replacement came from resolving a `TypeMismatch` conflict
    /// under an explicit preference policy; `None` when it came from `TypeChanged` vs `Unchanged`
    /// or `Mirror` mode.
    pub origin_policy: Option<ConflictPolicy>,
}

/// Candidate `KeepBothRename` directory rename on `TypeMismatch` finalized in Step 2.
#[derive(Debug, Clone)]
pub(crate) struct PendingConflictDirRename {
    pub path: RelPath,
    pub conflict_path: RelPath,
    pub winner_side: Side,
    pub loser_side: Side,
    pub action_group_id: String,
    pub move_op_id: OpId,
    pub original_conflict: Conflict,
}

/// Mutable internal state threaded across Steps 0 through 5.
///
/// Maintains `O(1)` reverse indices (`op_to_paths`, `group_to_ops`, `dependent_ops`) so
/// cancelling ops or groups scales linearly even on 500,000-entry plans.
pub(crate) struct PlannerState<'a> {
    pub left: &'a EndpointSnapshot,
    pub right: &'a EndpointSnapshot,
    pub baseline: &'a BaselineMap,
    pub left_caps: &'a EndpointCapabilities,
    pub right_caps: &'a EndpointCapabilities,
    pub config: &'a JobConfig,
    pub compiled_filters: CompiledFilterRules,
    pub compare_ctx: CompareContext,
    pub plan_now_ms: i64,
    pub unattended: bool,
    pub verbose_decisions: bool,
    pub conflict_resolution: Option<&'a ConflictResolutionSpec>,

    pub ops: BTreeMap<OpId, Action>,
    next_op_id: OpId,
    next_group_seq: usize,
    op_to_paths: HashMap<OpId, Vec<RelPath>>,
    group_to_ops: HashMap<String, BTreeSet<OpId>>,
    dependent_ops: HashMap<OpId, Vec<OpId>>,
    /// `CreateDir` ops synthesized by Step 2 `ensure_ancestors_for_writes` so they can be
    /// pruned cleanly if all motivating descendant writes are cancelled in Step 2 or Step 4.
    pub synthesized_ancestor_dirs: HashSet<OpId>,

    pub records: BTreeMap<RelPath, PathRecord>,
    pub issues: Vec<PlanIssue>,
    pub hash_requests: BTreeSet<(RelPath, u8, u8)>,
    pub safety_violations: Vec<SafetyViolation>,

    pub pending_replaces: Vec<PendingReplaceSubtree>,
    accepted_replace_roots: [HashSet<RelPath>; 2],
    pub pending_conflict_dir_renames: Vec<PendingConflictDirRename>,

    /// Occupied exact & case-folded paths (including implicit ancestors) tracked for
    /// deterministic `KeepBothRename` disambiguation.
    occupied_exact: HashSet<RelPath>,
    occupied_folded_left: HashSet<String>,
    occupied_folded_right: HashSet<String>,
}

impl<'a> PlannerState<'a> {
    pub(crate) fn new(input: &PlanInput<'a>, compiled_filters: CompiledFilterRules) -> Self {
        Self::new_with_conflict_resolution(input, compiled_filters, None)
    }

    pub(crate) fn new_with_conflict_resolution(
        input: &PlanInput<'a>,
        compiled_filters: CompiledFilterRules,
        conflict_resolution: Option<&'a ConflictResolutionSpec>,
    ) -> Self {
        let compare_ctx = CompareContext::new(
            input.left_caps,
            input.right_caps,
            input.config.compare_method,
        );

        let mut state = Self {
            left: input.left,
            right: input.right,
            baseline: input.baseline,
            left_caps: input.left_caps,
            right_caps: input.right_caps,
            config: input.config,
            compiled_filters,
            compare_ctx,
            plan_now_ms: input.plan_now_ms,
            unattended: input.options.unattended,
            verbose_decisions: input.options.verbose_decisions,
            conflict_resolution,
            ops: BTreeMap::new(),
            next_op_id: 0,
            next_group_seq: 0,
            op_to_paths: HashMap::new(),
            group_to_ops: HashMap::new(),
            dependent_ops: HashMap::new(),
            synthesized_ancestor_dirs: HashSet::new(),
            records: BTreeMap::new(),
            issues: Vec::new(),
            hash_requests: BTreeSet::new(),
            safety_violations: Vec::new(),
            pending_replaces: Vec::new(),
            accepted_replace_roots: [HashSet::new(), HashSet::new()],
            pending_conflict_dir_renames: Vec::new(),
            occupied_exact: HashSet::new(),
            occupied_folded_left: HashSet::new(),
            occupied_folded_right: HashSet::new(),
        };

        // Seed occupied sets from BOTH snapshots, `Baseline`, and any `ScanIssue` paths so
        // `KeepBothRename` never collides with existing entries, `ForgetBaseline` rows, or
        // unreadable/colliding entries omitted from `entries`.
        for path in input
            .left
            .entries
            .keys()
            .chain(input.right.entries.keys())
            .chain(input.baseline.keys())
        {
            state.reserve_occupied_path(path);
        }
        for issue in input.left.issues.iter().chain(input.right.issues.iter()) {
            match issue {
                ScanIssue::PermissionDenied { path, .. } => state.reserve_occupied_path(path),
                ScanIssue::NormalizationCollision {
                    normalized_path, ..
                } => state.reserve_occupied_path(normalized_path),
                ScanIssue::InvalidLocalPath { .. } => {}
            }
        }

        state
    }

    pub(crate) fn snapshot(&self, side: Side) -> &'a EndpointSnapshot {
        match side {
            Side::Left => self.left,
            Side::Right => self.right,
        }
    }

    pub(crate) fn entry_on(&self, side: Side, path: &RelPath) -> Option<&'a FileEntry> {
        self.snapshot(side).entries.get(path)
    }

    pub(crate) fn baseline_entry(&self, path: &RelPath) -> Option<&'a BaselineEntry> {
        self.baseline.get(path)
    }

    pub(crate) fn caps(&self, side: Side) -> &'a EndpointCapabilities {
        match side {
            Side::Left => self.left_caps,
            Side::Right => self.right_caps,
        }
    }

    pub(crate) const fn is_resolution_mode(&self) -> bool {
        self.conflict_resolution.is_some()
    }

    pub(crate) fn is_path_in_resolution_scope(&self, path: &RelPath) -> bool {
        let Some(res) = self.conflict_resolution else {
            return false;
        };
        res.selected_roots.contains(path)
            || path
                .ancestors()
                .iter()
                .any(|anc| res.selected_roots.contains(anc))
    }

    pub(crate) fn is_standalone_selected_root(&self, path: &RelPath) -> bool {
        let Some(res) = self.conflict_resolution else {
            return false;
        };
        res.selected_roots.contains(path)
            && !path
                .ancestors()
                .iter()
                .any(|anc| res.selected_roots.contains(anc))
    }

    pub(crate) fn effective_conflict_policy(&self, path: &RelPath) -> ConflictPolicy {
        match self.conflict_resolution {
            Some(res) if self.is_path_in_resolution_scope(path) => res.strategy,
            Some(_) => ConflictPolicy::MarkForReview,
            None => self.config.conflict_policy,
        }
    }

    pub(crate) fn detected_conflict(&self, path: &RelPath) -> Option<&'a Conflict> {
        self.conflict_resolution
            .and_then(|res| res.detected_conflicts.get(path))
    }

    /// Returns `Some((deleted_side, ancestor_resolved))` if `path` has an ancestor in
    /// `selected_roots` that was detected as `ConflictKind::DeleteModifySubtree { deleted_side }`.
    ///
    /// `ancestor_resolved` is `true` only when that already-classified ancestor did NOT fall back
    /// to `MarkForReview` (`conflict.is_none()`) AND `effective_conflict_policy(path)` is not
    /// `PreferNewerMtime`.
    pub(crate) fn selected_ancestor_delete_modify_subtree_state(
        &self,
        path: &RelPath,
    ) -> Option<(Side, bool)> {
        let res = self.conflict_resolution?;
        for anc in path.ancestors() {
            if res.selected_roots.contains(&anc)
                && let Some(Conflict {
                    kind: sumsync_model::ConflictKind::DeleteModifySubtree { deleted_side },
                    ..
                }) = res.detected_conflicts.get(&anc)
            {
                let anc_resolved = self.effective_conflict_policy(path)
                    != ConflictPolicy::PreferNewerMtime
                    && self.records.get(&anc).is_some_and(|r| {
                        r.conflict.is_none() && r.issue_indices.is_empty() && !r.op_ids.is_empty()
                    });
                return Some((*deleted_side, anc_resolved));
            }
        }
        None
    }

    pub(crate) fn alloc_group_id(&mut self) -> String {
        self.next_group_seq += 1;
        format!("grp-{}", self.next_group_seq)
    }

    pub(crate) fn insert_op(&mut self, action: Action) -> OpId {
        let id = self.next_op_id;
        self.next_op_id += 1;
        if let Some(gid) = action.action_group_id() {
            self.group_to_ops
                .entry(gid.to_owned())
                .or_default()
                .insert(id);
        }
        self.ops.insert(id, action);
        id
    }

    /// Registers an already-inserted op under `group_id` (used when a previously
    /// group-less op is retroactively assigned an `action_group_id`).
    pub(crate) fn register_group_member(&mut self, group_id: &str, op_id: OpId) {
        self.group_to_ops
            .entry(group_id.to_owned())
            .or_default()
            .insert(op_id);
    }

    /// Copies every path registration (and [`PathRecord`] attachment) from `src_op_id`
    /// to `dst_op_id` so a rewritten op's replacement shares its audit trail.
    pub(crate) fn clone_op_registrations(&mut self, src_op_id: OpId, dst_op_id: OpId) {
        if src_op_id == dst_op_id {
            return;
        }
        for path in self
            .op_to_paths
            .get(&src_op_id)
            .cloned()
            .unwrap_or_default()
        {
            self.register_op_path(dst_op_id, &path);
            if let Some(rec) = self.records.get_mut(&path) {
                rec.add_op_id_local(dst_op_id);
            }
        }
    }

    /// Inserts `rec` into `self.records` and registers all of its `op_ids` in `op_to_paths`.
    pub(crate) fn insert_record(&mut self, rec: PathRecord) {
        let path = rec.path.clone();
        for &op_id in &rec.op_ids {
            self.register_op_path(op_id, &path);
        }
        self.records.insert(path, rec);
    }

    /// Attaches `op_id` to `path`'s [`PathRecord`] and updates the `O(1)` reverse index.
    pub(crate) fn attach_op(&mut self, path: &RelPath, op_id: OpId) {
        self.register_op_path(op_id, path);
        self.record_mut(path).add_op_id_local(op_id);
    }

    fn register_op_path(&mut self, op_id: OpId, path: &RelPath) {
        let paths = self.op_to_paths.entry(op_id).or_default();
        if !paths.contains(path) {
            paths.push(path.clone());
        }
    }

    /// Declares that `dependent_op_id` assumes `parent_op_id` executed first (e.g. a
    /// rewritten child op under a directory `Move`). Cancelling `parent_op_id` cascades
    /// to `dependent_op_id` automatically.
    pub(crate) fn add_op_dependency(&mut self, parent_op_id: OpId, dependent_op_id: OpId) {
        if parent_op_id != dependent_op_id {
            let deps = self.dependent_ops.entry(parent_op_id).or_default();
            if !deps.contains(&dependent_op_id) {
                deps.push(dependent_op_id);
            }
        }
    }

    /// Removes `op_id` from `self.ops` and from every referencing [`PathRecord`] in `O(log K)` time.
    pub(crate) fn remove_op(&mut self, op_id: OpId) -> Option<Action> {
        let removed = self.ops.remove(&op_id)?;
        self.synthesized_ancestor_dirs.remove(&op_id);
        if let Some(gid) = removed.action_group_id()
            && let Some(members) = self.group_to_ops.get_mut(gid)
        {
            members.remove(&op_id);
            if members.is_empty() {
                self.group_to_ops.remove(gid);
            }
        }
        if let Some(paths) = self.op_to_paths.remove(&op_id) {
            for path in paths {
                if let Some(rec) = self.records.get_mut(&path) {
                    rec.remove_op_id(op_id);
                }
            }
        }
        self.dependent_ops.remove(&op_id);
        Some(removed)
    }

    /// Cancels `op_id`, every sibling op sharing its `action_group_id`, and every transitively
    /// dependent op (`dependent_ops`), returning all affected [`RelPath`]s in `O(k)` time.
    pub(crate) fn cancel_op_or_group_collecting_paths(&mut self, op_id: OpId) -> Vec<RelPath> {
        if !self.ops.contains_key(&op_id) {
            return Vec::new();
        }

        let mut doomed: BTreeSet<OpId> = BTreeSet::new();
        let mut queue: VecDeque<OpId> = VecDeque::new();
        doomed.insert(op_id);
        queue.push_back(op_id);

        while let Some(cur) = queue.pop_front() {
            if let Some(gid) = self.ops.get(&cur).and_then(Action::action_group_id)
                && let Some(siblings) = self.group_to_ops.get(gid)
            {
                for &sib in siblings {
                    if self.ops.contains_key(&sib) && doomed.insert(sib) {
                        queue.push_back(sib);
                    }
                }
            }
            if let Some(deps) = self.dependent_ops.get(&cur) {
                for &dep in deps {
                    if self.ops.contains_key(&dep) && doomed.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        let mut affected: BTreeSet<RelPath> = BTreeSet::new();
        for &id in &doomed {
            if let Some(action) = self.ops.get(&id) {
                affected.insert(action.primary_path().clone());
                if let Action::Move { from, .. } = action {
                    affected.insert(from.clone());
                }
            }
            if let Some(paths) = self.op_to_paths.get(&id) {
                for p in paths {
                    affected.insert(p.clone());
                }
            }
        }

        for id in doomed {
            self.remove_op(id);
        }

        affected.into_iter().collect()
    }

    /// Cancels every remaining action that belongs to `group_id` (and any dependent ops) in `O(K log K)` time.
    pub(crate) fn cancel_action_group(&mut self, group_id: &str) {
        let members: Vec<OpId> = self
            .group_to_ops
            .get(group_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        for op_id in members {
            self.cancel_op_or_group_collecting_paths(op_id);
        }
    }

    pub(crate) fn push_issue(&mut self, issue: PlanIssue) -> usize {
        let idx = self.issues.len();
        self.issues.push(issue);
        idx
    }

    pub(crate) fn request_hash(&mut self, side: Side, path: &RelPath, alg: HashAlgorithm) {
        self.hash_requests
            .insert((path.clone(), side_ord(side), hash_alg_ord(alg)));
    }

    pub(crate) fn is_path_occupied_on_either_side(&self, path: &RelPath) -> bool {
        if self.occupied_exact.contains(path) {
            return true;
        }
        if !self.left_caps.is_case_sensitive()
            && self
                .occupied_folded_left
                .contains(&self.left_caps.case_fold(path))
        {
            return true;
        }
        if !self.right_caps.is_case_sensitive()
            && self
                .occupied_folded_right
                .contains(&self.right_caps.case_fold(path))
        {
            return true;
        }
        false
    }

    fn reserve_single_occupied_path(&mut self, path: &RelPath) {
        if !self.occupied_exact.insert(path.clone()) {
            return;
        }
        if !self.left_caps.is_case_sensitive() {
            self.occupied_folded_left
                .insert(self.left_caps.case_fold(path));
        }
        if !self.right_caps.is_case_sensitive() {
            self.occupied_folded_right
                .insert(self.right_caps.case_fold(path));
        }
    }

    /// Reserves `path` AND all of its ancestor directory paths so `KeepBothRename`
    /// never collides with an explicit OR implicit directory on either endpoint.
    pub(crate) fn reserve_occupied_path(&mut self, path: &RelPath) {
        self.reserve_single_occupied_path(path);
        for anc in path.ancestors() {
            self.reserve_single_occupied_path(&anc);
        }
    }

    pub(crate) fn record_mut(&mut self, path: &RelPath) -> &mut PathRecord {
        self.records
            .entry(path.clone())
            .or_insert_with(|| PathRecord::new(path.clone(), DecisionReason::UnchangedBothSides))
    }

    /// Marks `path` as an accepted `ReplaceSubtree` root on `side` for `O(depth)` lookup.
    pub(crate) fn mark_accepted_replace_root(&mut self, side: Side, path: RelPath) {
        self.accepted_replace_roots[side_index(side)].insert(path);
    }

    /// Returns `true` if `path` is equal to or nested inside an accepted `ReplaceSubtree` root
    /// on `side` in `O(depth)` time (`O(1)` when no replaces are active).
    pub(crate) fn is_inside_accepted_replace(&self, side: Side, path: &RelPath) -> bool {
        let roots = &self.accepted_replace_roots[side_index(side)];
        if roots.is_empty() {
            return false;
        }
        if roots.contains(path) {
            return true;
        }
        path.ancestors().iter().any(|anc| roots.contains(anc))
    }
}

/// Iterates over all entries in `map` whose key is strictly a descendant of `root` in
/// `O(log N + k)` time (exploiting lexicographical contiguity of `"{root}/"`).
pub(crate) fn descendants_in_map<'m, V>(
    map: &'m BTreeMap<RelPath, V>,
    root: &RelPath,
) -> Vec<(&'m RelPath, &'m V)> {
    let prefix = format!("{}/", root.as_str());
    map.range::<str, _>((Bound::Excluded(prefix.as_str()), Bound::Unbounded))
        .take_while(|(p, _)| p.is_descendant_of(root))
        .collect()
}

/// Collects all paths in `set` strictly below `root` in `O(log N + k)` time.
pub(crate) fn descendants_in_set(set: &BTreeSet<RelPath>, root: &RelPath) -> Vec<RelPath> {
    let prefix = format!("{}/", root.as_str());
    set.range::<str, _>((Bound::Excluded(prefix.as_str()), Bound::Unbounded))
        .take_while(|p| p.is_descendant_of(root))
        .cloned()
        .collect()
}

pub(crate) const fn side_index(side: Side) -> usize {
    match side {
        Side::Left => 0,
        Side::Right => 1,
    }
}

pub(crate) const fn side_ord(side: Side) -> u8 {
    match side {
        Side::Left => 0,
        Side::Right => 1,
    }
}

pub(crate) const fn side_from_ord(ord: u8) -> Side {
    match ord {
        0 => Side::Left,
        _ => Side::Right,
    }
}

pub(crate) const fn hash_alg_ord(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Blake3 => 0,
        HashAlgorithm::QuickXor => 1,
        HashAlgorithm::Sha256 => 2,
    }
}

pub(crate) const fn hash_alg_from_ord(ord: u8) -> HashAlgorithm {
    match ord {
        0 => HashAlgorithm::Blake3,
        1 => HashAlgorithm::QuickXor,
        _ => HashAlgorithm::Sha256,
    }
}

/// Returns the target side mutated by `action`, if any (`None` for baseline-only bookkeeping).
pub(crate) const fn action_target_side(action: &Action) -> Option<Side> {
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
