//! Planning comparison outcomes, conflicts, structured pre-flight issues, safety violations,
//! transfer journal states, execution events, and structured audit reasons.

use serde::{Deserialize, Serialize};

use crate::path::RelPath;
use crate::policy::ConflictPolicy;
use crate::types::{EntryKind, HashAlgorithm, Side};

/// Result of comparing two file entries under a [`crate::CompareMethod`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOutcome {
    Equal,
    Different,
    /// Runner must compute `target_alg` on missing/mismatched side(s) and re-run the pure planner.
    NeedsCommonHash {
        target_alg: HashAlgorithm,
    },
    /// Required hash comparison cannot be completed on at least one endpoint; NEVER treated as `Equal`.
    UnknownHashUnavailable,
}

/// Classification of concurrent conflicts detected during 3-way diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    BothCreatedDifferent,
    BothModified,
    ModifyDelete {
        modified_side: Side,
    },
    TypeMismatch {
        left_kind: EntryKind,
        right_kind: EntryKind,
    },
    DeleteModifySubtree {
        deleted_side: Side,
    },
}

/// Severity of a [`PlanIssue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Warning,
    Error,
}

/// Blast-radius scope blocked by a [`PlanIssue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueScope {
    Path,
    Subtree,
    EntireRun,
}

/// Explicit rule describing whether and how a [`PlanIssue`] may be overridden.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideRequirement {
    NotOverridable,
    InteractiveFlag { flag: String },
    ExplicitPolicyConfig { field: String },
}

/// Specific category of a pre-flight or scan [`PlanIssue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanIssueKind {
    CaseCollision {
        target_side: Side,
        case_folded_key: String,
        paths: Vec<RelPath>,
    },
    NormalizationCollision {
        side: Side,
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    InvalidRemoteName {
        target_side: Side,
        path: RelPath,
        reason: String,
    },
    UnsupportedSymlink {
        target_side: Side,
        path: RelPath,
    },
    UpdateTypeConflict {
        path: RelPath,
        left_kind: EntryKind,
        right_kind: EntryKind,
    },
    HashUnavailable {
        path: RelPath,
        reason: String,
    },
    SubtreeScanIncomplete {
        side: Side,
        barrier_path: RelPath,
        affected_path: RelPath,
        message: String,
    },
    ScanPermissionDenied {
        side: Side,
        path: RelPath,
        message: String,
    },
    InvalidLocalPath {
        side: Side,
        raw_path: String,
        reason: String,
    },
    SizeFilterBoundaryConflict {
        path: RelPath,
        left_size: Option<u64>,
        right_size: Option<u64>,
    },
    NonAtomicOverwriteBlocked {
        target_side: Side,
        path: RelPath,
    },
}

/// Standardized pre-flight issue descriptor with explicit blocking and override semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanIssue {
    pub kind: PlanIssueKind,
    pub severity: IssueSeverity,
    pub scope: IssueScope,
    pub can_be_overridden: bool,
    pub override_requirement: OverrideRequirement,
}

impl PlanIssue {
    /// Non-overridable error blocking a single path.
    #[must_use]
    pub const fn blocking_path(kind: PlanIssueKind) -> Self {
        Self {
            kind,
            severity: IssueSeverity::Error,
            scope: IssueScope::Path,
            can_be_overridden: false,
            override_requirement: OverrideRequirement::NotOverridable,
        }
    }

    /// Non-overridable error blocking an entire directory subtree (e.g., unreadable directory barrier).
    #[must_use]
    pub const fn blocking_subtree(kind: PlanIssueKind) -> Self {
        Self {
            kind,
            severity: IssueSeverity::Error,
            scope: IssueScope::Subtree,
            can_be_overridden: false,
            override_requirement: OverrideRequirement::NotOverridable,
        }
    }

    /// Path-scoped error that can only be lifted by explicitly setting a policy configuration field.
    #[must_use]
    pub fn overridable_by_policy(kind: PlanIssueKind, field: impl Into<String>) -> Self {
        Self {
            kind,
            severity: IssueSeverity::Error,
            scope: IssueScope::Path,
            can_be_overridden: true,
            override_requirement: OverrideRequirement::ExplicitPolicyConfig {
                field: field.into(),
            },
        }
    }
}

/// Run-level safety guardrail violation that aborts automated execution unless explicitly overridden.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyViolation {
    PossibleUnmountedRoot {
        empty_side: Side,
        baseline_count: usize,
    },
    DeleteThresholdExceeded {
        planned_deletes: usize,
        baseline_count: usize,
        delete_percent: f32,
        max_count: Option<usize>,
        max_percent: Option<f32>,
    },
    UnattendedDeletesDisabled {
        planned_deletes: usize,
    },
}

/// Structured, auditable explanation for every path evaluated by `sumsync-engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    UnchangedBothSides,
    UnchangedFileIdRefreshed,
    CreatedOnSource,
    ModifiedOnSource,
    DeletedOnSource,
    DeletedOnBothSides,
    ConvergedIdentical,
    MirrorLeftToRight,
    MirrorDeleteExtraneousRight,
    UpdateAdditiveCopy,
    UpdateSkippedDestructive,
    PromotedToFileMove,
    PromotedToDirMove,
    PromotedToCaseOnlyRename,
    PreservedNonEmptyAncestor,
    ReplacedEntryKind,
    ExcludedBySystemRule,
    ExcludedByUserFilter,
    ExcludedBySizeBoundaryMismatch,
    SymlinkSkippedByPolicy,
    NeedsHashComparison,
    BlockedByUnreadableAncestor,
    ConflictDetected(ConflictKind),
    ConflictResolvedByPolicy(ConflictPolicy),
    BlockedByPlanIssue,
}

/// Canonical 9-state lifecycle for `transfer_journal` entries in `sumsync-state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Pending,
    InProgress,
    ReconcileRequired,
    Resumable,
    Superseded,
    Reconciled,
    Done,
    Failed,
    Aborted,
}

/// Outcome recorded per entry in `run_audit_events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Planned,
    Executed,
    Skipped,
    Conflict,
    Blocked,
    Failed,
}

/// Structured execution event stream shared across `sumsync-runner`, `sumsync-cli`, and UI clients.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvent {
    LockAcquired {
        job_id: String,
        fencing_token: i64,
    },
    LeaseLost {
        job_id: String,
        fencing_token: i64,
    },
    ReconciliationStarted {
        interrupted_run_id: String,
        pending_ops: usize,
    },
    ReconciliationCompleted {
        reconciled: usize,
        resumable: usize,
        aborted: usize,
        failed: usize,
    },
    ScanProgress {
        side: Side,
        entries_scanned: usize,
        /// Subset of planner-visible entries excluded by the user's `FilterRules`
        /// (issue #103; `docs/specs/runner.md` §8.6). Always `<= entries_scanned`.
        /// `#[serde(default)]` keeps deserialization compatible with older event
        /// payloads that omit the field.
        #[serde(default)]
        entries_excluded: usize,
        /// `true` for a periodic heartbeat while the side is still being scanned:
        /// `entries_scanned` is then the raw, indicative discovered-entry count and
        /// `entries_excluded` is `0`. `false` (the default) is the authoritative result.
        #[serde(default)]
        in_progress: bool,
    },
    PlanReady {
        actions: usize,
        conflicts: usize,
        issues: usize,
        safety_violations: usize,
        /// Planned content bytes of all `Copy` actions (source entry sizes).
        #[serde(default)]
        total_bytes: u64,
    },
    ActionStarted {
        op_index: usize,
        op_id: String,
        path: RelPath,
    },
    TransferProgress {
        op_id: String,
        path: RelPath,
        bytes_transferred: u64,
        total_bytes: u64,
    },
    /// Source bytes below a resumed upload's offset are being re-read to rebuild the
    /// content hash. Nothing is transferred.
    ResumeHashProgress {
        op_id: String,
        path: RelPath,
        bytes_hashed: u64,
        resume_offset: u64,
        total_bytes: u64,
    },
    ActionCompleted {
        op_index: usize,
        op_id: String,
        path: RelPath,
    },
    /// An operation ended with an error (the reason is logged and audited, not carried here).
    ActionFailed {
        op_index: usize,
        op_id: String,
        path: RelPath,
    },
    /// An in-flight operation finished with cooperative cancellation (neither completed nor
    /// failed; consumers remove it from active-operation tracking without advancing done counts).
    ActionCancelled {
        op_index: usize,
        op_id: String,
        path: RelPath,
    },
    SkippedConcurrentModification {
        op_id: String,
        side: Side,
        path: RelPath,
    },
    VerificationFailed {
        op_id: String,
        path: RelPath,
        reason: String,
    },
    SafetyBlocked {
        violations: Vec<SafetyViolation>,
    },
    CancellationDraining {
        in_flight: usize,
    },
    RunFinished {
        run_id: String,
        status: String,
        files_copied: usize,
        files_moved: usize,
        files_deleted: usize,
        conflicts: usize,
    },
}
