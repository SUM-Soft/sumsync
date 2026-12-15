#![forbid(unsafe_code)]
//! Pure, zero-I/O 3-way diff planner and safety guardrails for **SumSync** (`docs/SPEC.md` §6).
//!
//! This crate depends strictly on [`sumsync_model`] and performs zero filesystem, network,
//! or database I/O. Given two [`EndpointSnapshot`]s, a [`BaselineMap`], endpoint capabilities,
//! a [`JobConfig`], a deterministic UTC timestamp, and [`PlanOptions`], [`plan`] deterministically
//! produces a [`DiffPlan`] containing 5-stage dependency-safe actions, hash requests, conflicts,
//! structured pre-flight [`sumsync_model::PlanIssue`]s, run-level [`sumsync_model::SafetyViolation`]s,
//! `unchanged_count`, and per-path [`sumsync_model::PathDecision`] audit records.

pub mod compare;
pub mod validate;

mod classify;
mod filter;
mod order;
mod rename;
mod state;
mod subtree;

use std::collections::{BTreeMap, BTreeSet};

use sumsync_model::{
    BaselineEntry, ConfigError, Conflict, ConflictPolicy, DiffPlan, EndpointCapabilities,
    EndpointSnapshot, JobConfig, RelPath,
};

pub use compare::{
    CompareContext, compare_entries, compare_with_baseline, matches_baseline_fast_path,
};
pub use validate::validate_remote_path;

/// Canonical 3-way sync baseline keyed by NFC-normalized [`RelPath`].
pub type BaselineMap = BTreeMap<RelPath, BaselineEntry>;

/// Scope for pure targeted or bulk conflict resolution (`sumsync conflicts resolve`).
#[derive(Debug, Clone)]
pub struct ConflictResolutionSpec {
    /// Selected conflict root paths whose conflicts (and descendants) should be resolved.
    pub selected_roots: BTreeSet<RelPath>,
    /// Resolution strategy applied strictly to `selected_roots` (and their descendants).
    pub strategy: ConflictPolicy,
    /// Full set of active conflicts discovered by the prior `MarkForReview` detection pass,
    /// keyed by path (preserves unselected conflict metadata and identifies `DeleteModifySubtree`).
    pub detected_conflicts: BTreeMap<RelPath, Conflict>,
}

/// Execution-context options influencing safety checks and decision materialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlanOptions {
    /// When `true` (daemon / `--non-interactive`), any planned delete triggers
    /// [`sumsync_model::SafetyViolation::UnattendedDeletesDisabled`] unless
    /// `config.safety.allow_unattended_deletes` is explicitly `true`.
    pub unattended: bool,
    /// When `true`, materialize [`sumsync_model::PathDecision`] rows for `UnchangedBothSides`
    /// entries (in addition to incrementing `DiffPlan::unchanged_count`) and plain
    /// `ExcludedBySystemRule` entries (SumSync's own `.sumsync-versions` / reserved temp
    /// artifacts) that are otherwise omitted from `DiffPlan.decisions` by default
    /// (`docs/SPEC.md` §13 Memory & Scale Budgets).
    pub verbose_decisions: bool,
}

/// Complete immutable input bundle fed into [`plan`].
#[derive(Debug, Clone)]
pub struct PlanInput<'a> {
    pub left: &'a EndpointSnapshot,
    pub right: &'a EndpointSnapshot,
    pub baseline: &'a BaselineMap,
    pub left_caps: &'a EndpointCapabilities,
    pub right_caps: &'a EndpointCapabilities,
    pub config: &'a JobConfig,
    /// Deterministic UTC timestamp in Unix epoch milliseconds (used by `KeepBothRename`).
    pub plan_now_ms: i64,
    pub options: PlanOptions,
}

/// Runs the pure, deterministic 6-step 3-way diff planning pipeline (`docs/SPEC.md` §6.1–§6.7):
///
/// - **Step 0:** System exclusions, unreadable subtree barriers & scan issues, user globs,
///   cross-side size boundary protection, and symlink pre-handling.
/// - **Step 1:** Strict `CompareOutcome` comparison, Tables 6.3a/6.3b/6.3c (`TwoWay`, `Mirror`,
///   `Update`), and deterministic `ConflictPolicy` resolution.
/// - **Step 2:** `KeepBothRename` directory remapping, compound `Directory -> File/Symlink`
///   (`ReplaceSubtree`) grouping & veto, parent-kind consistency, and non-empty ancestor preservation.
/// - **Step 3:** Strict file, directory (with independent-edit veto), and case-only move/rename
///   detection (excluding moves out of `ReplaceSubtree` targets).
/// - **Step 4:** Pre-flight filename & UTF-16 path-length checks, non-atomic overwrite guard,
///   `O(N)` post-plan case-collision grouping, and run-level safety circuit breakers.
/// - **Step 5:** Mandatory 5-stage dependency-safe action ordering and `DiffPlan` finalization.
pub fn plan(input: &PlanInput<'_>) -> Result<DiffPlan, ConfigError> {
    let compiled_filters = input.config.validate()?;
    let mut state = state::PlannerState::new(input, compiled_filters);

    // Step 0: Pre-filtering, system exclusions, scan barriers, size boundaries, symlinks.
    let eligible_paths = filter::run_prefilter(&mut state);

    // Step 1: Exhaustive per-path classification & ConflictPolicy resolution.
    classify::run_classify(&mut state, &eligible_paths);

    // Step 2: Ancestor/descendant resolution & compound ReplaceSubtree grouping.
    subtree::run_subtree_pass(&mut state);

    // Step 3: Strict file, directory, and case-only move/rename detection.
    rename::run_rename_pass(&mut state);

    // Step 4: Pre-flight validation & run-level safety guardrails.
    validate::run_validation_and_safety(&mut state);

    // Step 5: Mandatory 5-stage dependency-safe action ordering & DiffPlan finalization.
    Ok(order::finalize_plan(state))
}

/// Pure, zero-I/O planner for targeted or bulk conflict resolution (`sumsync conflicts resolve`).
///
/// Evaluates full snapshots and baseline so occupied paths, post-plan case collisions (**I6**),
/// unreadable/excluded subtree barriers (**I10**), and empty-root detection (**I8**) remain exact,
/// while emitting mutating actions **only** for `resolution.selected_roots` (including required
/// ancestor `CreateDir` ops, compound `action_group_id` steps, descendant ops, and explicit
/// `DeleteModifySubtree` resolution). Skips heuristic Step 3 rename promotion so unrelated files
/// are never touched, and keeps all unselected conflicts intact in `DiffPlan::conflicts`.
pub fn plan_conflict_resolution(
    input: &PlanInput<'_>,
    resolution: &ConflictResolutionSpec,
) -> Result<DiffPlan, ConfigError> {
    let compiled_filters = input.config.validate()?;
    let mut state = state::PlannerState::new_with_conflict_resolution(
        input,
        compiled_filters,
        Some(resolution),
    );

    // Step 0: Pre-filtering, system exclusions, scan barriers, size boundaries, symlinks.
    let eligible_paths = filter::run_prefilter(&mut state);

    // Step 1: Scoped classification & targeted ConflictPolicy resolution.
    classify::run_classify(&mut state, &eligible_paths);

    // Step 2: Ancestor/descendant resolution, ancestor CreateDir synthesis & compound grouping.
    subtree::run_subtree_pass(&mut state);

    // Step 3 (heuristic rename pass) is intentionally skipped during conflict resolution so
    // unrelated paths cannot be paired into moves.

    // Step 4: Pre-flight validation & run-level safety guardrails (scoped deletes, full empty-root).
    validate::run_validation_and_safety(&mut state);

    // Step 5: Mandatory 5-stage dependency-safe action ordering & DiffPlan finalization.
    Ok(order::finalize_plan(state))
}
