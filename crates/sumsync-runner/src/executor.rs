//! Core Local <-> Local execution orchestrator: two-layer locking, startup recovery prep,
//! two-pass hash planning, safety gating, journaled atomic execution, `PreCommitHook` TOCTOU
//! guards, `StreamHash`/`VerifyReadBack` verification, collision-free versioning, and audit logging.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sumsync_engine::{BaselineMap, PlanOptions};
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CompareMethod, Conflict, ContentHash, DecisionReason,
    DiffPlan, EndpointCapabilities, EndpointSnapshot, EntryKind, ExecutionEvent,
    ExpectedEntryState, FileEntry, HashAlgorithm, IssueScope, IssueSeverity, JournalStatus,
    PathDecision, PlanIssue, RelPath, SafetyViolation, ScanIssue, Side, VerifyPolicy,
};
use sumsync_state::{
    BaselineMutation, DEFAULT_LEASE_TTL_MS, EndpointCursor, JobLease, JobRecord, NewAuditEvent,
    NewJournalEntry, RetentionPolicy, RunStatus, StateError, StateStore, SyncRun, SyncRunCounters,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, case_file_name, job_prefix,
};
use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::lock::{FencedJobLock, LeaseMonitor, current_unix_ms};
use crate::planner::{
    PlanOutcome, plan_endpoints_with_state_fenced, plan_endpoints_with_state_readonly,
    planned_transfer_bytes,
};
use crate::reconcile::{is_swap_temp_path, reconcile_startup_state};
use crate::stream::{
    HashingProgressStream, PROGRESS_EMIT_INTERVAL, PROGRESS_EMIT_STEP_BYTES, StreamHashState,
};
use crate::versioning::{ActiveVersioning, move_to_version_folder, prune_local_version_root};

/// Pluggable AEAD sealing/unsealing seam for `transfer_journal.upload_session_url_enc`
/// (`docs/specs/security.md` §9.3; concrete `ChaCha20-Poly1305` implementation wired in Step 5c).
pub trait UploadSessionProtector: Send + Sync + fmt::Debug {
    /// Encrypts a plaintext upload session URL bound to `(job_id, run_id, op_id)` AAD.
    fn seal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        upload_session_url: &SecretString,
    ) -> Result<Vec<u8>, RunnerError>;

    /// Decrypts an encrypted upload session envelope bound to `(job_id, run_id, op_id)` AAD.
    fn unseal(
        &self,
        job_id: &str,
        run_id: &str,
        op_id: &str,
        envelope: &[u8],
    ) -> Result<SecretString, RunnerError>;
}

/// Default maximum number of independent sync operations executed concurrently within a stage.
///
/// Matches Microsoft Graph's recommended per-endpoint concurrency (`4` in-flight requests) while
/// keeping bounded chunk buffers at `<= 10 MiB` per worker (`docs/SPEC.md` §13).
pub const DEFAULT_MAX_CONCURRENCY: usize = 4;

/// Options controlling a [`sync_job`] or [`sync_endpoints`] execution run.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct SyncOptions {
    /// Non-interactive / unattended execution mode (daemon or `--non-interactive`).
    pub non_interactive: bool,
    /// Interactive-only single-run override for [`SafetyViolation::DeleteThresholdExceeded`].
    /// Forbidden when `non_interactive == true`.
    pub force_delete_override: bool,
    /// Interactive-only single-run confirmation for [`SafetyViolation::PossibleUnmountedRoot`].
    /// Forbidden when `non_interactive == true`.
    pub confirm_empty_root: bool,
    /// Materialize `UnchangedBothSides` and plain `ExcludedBySystemRule` rows into
    /// `DiffPlan::decisions` and `run_audit_events` (both are omitted by default;
    /// `docs/SPEC.md` §13).
    pub verbose_decisions: bool,
    /// Optional explicit directory for Layer-1 OS lock files (defaults to `<db_dir>/locks`).
    pub locks_dir_override: Option<PathBuf>,
    /// SQLite lease TTL in milliseconds (defaults to [`DEFAULT_LEASE_TTL_MS`]).
    pub lease_ttl_ms: i64,
    /// Post-run history retention policy for completed runs (default: 90 days / 200 runs).
    pub history_retention: RetentionPolicy,
    /// Optional deterministic timestamp override (Unix epoch ms) for tests.
    pub now_ms_override: Option<i64>,
    /// Cooperative cancellation token (e.g. wired to `SIGINT`/`SIGTERM`).
    pub cancel: CancellationToken,
    /// Structured [`ExecutionEvent`] sink.
    pub emitter: EventEmitter,
    /// Optional AEAD envelope protector for `transfer_journal.upload_session_url_enc`
    /// used at chunk checkpoints and cross-run `resumable` -> `superseded` adoption.
    pub session_protector: Option<Arc<dyn UploadSessionProtector>>,
    /// Maximum number of independent operations executed concurrently within a stage
    /// (default: [`DEFAULT_MAX_CONCURRENCY`] = `4`; must be `>= 1`).
    pub max_concurrency: usize,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            non_interactive: false,
            force_delete_override: false,
            confirm_empty_root: false,
            verbose_decisions: false,
            locks_dir_override: None,
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
            history_retention: RetentionPolicy::default(),
            now_ms_override: None,
            cancel: CancellationToken::new(),
            emitter: EventEmitter::noop(),
            session_protector: None,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        }
    }
}

impl SyncOptions {
    /// Validates mutually exclusive flag combinations before acquiring locks or touching endpoints.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if self.non_interactive && self.force_delete_override {
            return Err(RunnerError::InvalidFlags(
                "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
                    .to_owned(),
            ));
        }
        if self.non_interactive && self.confirm_empty_root {
            return Err(RunnerError::InvalidFlags(
                "--confirm-empty-root is interactive-only and cannot be combined with --non-interactive"
                    .to_owned(),
            ));
        }
        if self.max_concurrency == 0 {
            return Err(RunnerError::InvalidFlags(
                "max_concurrency (--concurrency) must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Summary returned by a completed or failed [`sync_job`] / [`sync_endpoints`] run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOutcome {
    pub run: SyncRun,
    pub plan: DiffPlan,
    pub actions_executed: usize,
    pub actions_skipped_concurrent: usize,
    pub actions_failed: usize,
    pub versions_pruned: usize,
    #[serde(default)]
    pub history_runs_pruned: usize,
}

/// Looks up a job by `name` first, then by `job_id`.
pub fn resolve_job(store: &StateStore, name_or_id: &str) -> Result<JobRecord, RunnerError> {
    if let Some(job) = store.get_job_by_name(name_or_id)? {
        return Ok(job);
    }
    if let Some(job) = store.get_job(name_or_id)? {
        return Ok(job);
    }
    Err(RunnerError::JobNotFound(name_or_id.to_owned()))
}

/// Runs a read-only dry-run preview (`sumsync plan`) for a persisted job without acquiring
/// write locks or mutating endpoints/baseline.
pub async fn plan_job(
    store: &StateStore,
    name_or_id: &str,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<(JobRecord, PlanOutcome), RunnerError> {
    let job = resolve_job(store, name_or_id)?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
    let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;
    let outcome = plan_job_with_endpoints(
        store,
        &job,
        left.as_ref(),
        right.as_ref(),
        options,
        cancel,
        emitter,
    )
    .await?;

    Ok((job, outcome))
}

/// Runs a read-only dry-run preview (`sumsync plan`) for `job` against caller-constructed
/// [`StorageEndpoint`] instances (used for remote/cloud endpoints such as `OneDriveEndpoint`
/// while preserving the strict DAG between `sumsync-runner` and `sumsync-onedrive`).
pub async fn plan_job_with_endpoints(
    store: &StateStore,
    job: &JobRecord,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    options: PlanOptions,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<PlanOutcome, RunnerError> {
    let baseline = store.load_baseline(&job.job_id)?;
    let now_ms = current_unix_ms();

    let outcome = plan_endpoints_with_state_readonly(
        store,
        &job.job_id,
        left,
        right,
        baseline,
        &job.config,
        now_ms,
        options,
        cancel,
        emitter,
    )
    .await?;

    emitter.emit(ExecutionEvent::PlanReady {
        actions: outcome.diff_plan.actions.len(),
        conflicts: outcome.diff_plan.conflicts.len(),
        issues: outcome.diff_plan.issues.len(),
        safety_violations: outcome.diff_plan.safety_violations.len(),
        total_bytes: planned_transfer_bytes(
            &outcome.diff_plan,
            &outcome.left_snapshot,
            &outcome.right_snapshot,
        ),
    });

    Ok(outcome)
}

/// Executes a persisted Local <-> Local sync job under two-layer mutual exclusion.
pub async fn sync_job(
    store: Arc<Mutex<StateStore>>,
    name_or_id: &str,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;

    let job = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        resolve_job(&guard, name_or_id)?
    };

    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
    let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;

    let local_roots = (
        left_cfg.local_path().map(PathBuf::from),
        right_cfg.local_path().map(PathBuf::from),
    );

    sync_endpoints_inner(store, &job, left, right, local_roots, options).await
}

/// Executes a persisted sync job against caller-constructed [`StorageEndpoint`] instances
/// (e.g. `LocalEndpoint <-> OneDriveEndpoint`), deriving local version-pruning roots from
/// `job.{left,right}_endpoint_json` for any `Local` side.
pub async fn sync_job_with_endpoints(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;
    let local_roots = (
        left_cfg.local_path().map(PathBuf::from),
        right_cfg.local_path().map(PathBuf::from),
    );
    sync_endpoints_inner(store, job, left, right, local_roots, options).await
}

/// Executes a sync run for `job` against arbitrary [`StorageEndpoint`] instances (used by both
/// [`sync_job`] and `MemoryEndpoint` chaos/integration test suites).
pub async fn sync_endpoints(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    options.validate()?;
    sync_endpoints_inner(store, job, left, right, (None, None), options).await
}

/// Verifies that endpoint-baked settings (`symlink_policy`, `versioning.trash_folder_name()`,
/// and `{left,right}_endpoint_json`) did not drift between pre-lock endpoint construction and
/// reloading the persisted [`JobRecord`] under [`FencedJobLock`] (issue #143, Invariant I12).
pub(crate) fn verify_endpoint_baked_config_unchanged(
    pre_lock: &JobRecord,
    refreshed: &JobRecord,
) -> Result<(), RunnerError> {
    let mut changed = Vec::new();
    if pre_lock.config.symlink_policy != refreshed.config.symlink_policy {
        changed.push("symlink_policy");
    }
    if pre_lock.config.versioning.trash_folder_name()
        != refreshed.config.versioning.trash_folder_name()
    {
        changed.push("versioning.folder_name");
    }
    if pre_lock.left_endpoint_json != refreshed.left_endpoint_json {
        changed.push("left_endpoint_json");
    }
    if pre_lock.right_endpoint_json != refreshed.right_endpoint_json {
        changed.push("right_endpoint_json");
    }
    if !changed.is_empty() {
        return Err(RunnerError::ConfigChanged {
            job_id: refreshed.job_id.clone(),
            fields: changed.join(", "),
        });
    }
    Ok(())
}

/// Anchored local root path paired with its physical directory identity captured prior to
/// post-run version pruning (`issue #143`, Invariant I12).
pub(crate) type LocalRootAnchor = (PathBuf, Option<String>);

pub(crate) fn capture_local_root_anchor(path: PathBuf) -> LocalRootAnchor {
    let identity = sumsync_storage::LocalEndpoint::dir_identity_if_real(&path)
        .ok()
        .flatten();
    (path, identity)
}

#[allow(clippy::too_many_lines)]
async fn sync_endpoints_inner(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    options: SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    let run_started_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);

    // Phase 0: Acquire Layer-1 OS exclusive lock FIRST, Layer-2 SQLite fencing lease SECOND.
    let fenced_lock = FencedJobLock::acquire(
        &store,
        options.locks_dir_override.as_deref(),
        &job.job_id,
        options.lease_ttl_ms,
        run_started_ms,
        &options.cancel,
        &options.emitter,
    )?;
    let monitor = fenced_lock.monitor();

    let exec_result = run_under_lease(
        &store,
        &monitor,
        job,
        left,
        right,
        local_roots,
        run_started_ms,
        &options,
    )
    .await;

    // Always release Layer-2 SQLite lease before dropping Layer-1 OS lock.
    let (recorded_lease_loss, release_res) = fenced_lock.release(&store).await;
    if let Some((job_id, fencing_token)) = recorded_lease_loss {
        monitor.mark_lost(job_id.clone(), fencing_token, &options.emitter);
        return Err(RunnerError::LeaseLost {
            job_id,
            fencing_token,
        });
    }
    let final_res = match (exec_result, release_res) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Ok(_), Err(release_err)) => Err(release_err),
        (Err(RunnerError::Cancelled), Err(err @ RunnerError::LeaseLost { .. })) => Err(err),
        (Err(exec_err), _) => Err(exec_err),
    };
    // Ensure `ExecutionEvent::LeaseLost` is emitted exactly once and `CancellationToken` is
    // self-fenced when detected synchronously by a fenced SQLite write or lease release.
    if let Err(RunnerError::LeaseLost {
        ref job_id,
        fencing_token,
    }) = final_res
    {
        monitor.mark_lost(job_id.clone(), fencing_token, &options.emitter);
    }
    final_res
}

/// Optional targeted/bulk conflict-resolution context threaded into [`execute_plan_under_lease`].
pub(crate) struct ConflictExecutionContext<'a> {
    pub detected_conflicts: &'a BTreeMap<RelPath, Conflict>,
    pub selected_roots: &'a BTreeSet<RelPath>,
}

impl ConflictExecutionContext<'_> {
    pub(crate) fn is_in_selected_scope(&self, path: &RelPath) -> bool {
        self.selected_roots.contains(path)
            || path
                .ancestors()
                .iter()
                .any(|anc| self.selected_roots.contains(anc))
    }
}

/// Complete execution result produced by [`execute_plan_under_lease`].
pub(crate) struct ExecutedPlanResult {
    pub outcome: SyncOutcome,
    pub remaining_conflicts: Vec<Conflict>,
    pub resolved_conflict_paths: Vec<RelPath>,
    pub unresolved_selected_paths: Vec<RelPath>,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_under_lease(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    pre_lock_job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    run_started_ms: i64,
    options: &SyncOptions,
) -> Result<SyncOutcome, RunnerError> {
    let lease = lease_monitor.lease();
    let run_id = Uuid::new_v4().to_string();

    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Re-read the persisted JobRecord immediately under lock so any concurrent `job update`
    // (e.g., tightening SafetyPolicy, filters, conflict/verify policy) that committed before
    // `FencedJobLock::acquire` is strictly enforced (Invariant I12).
    let refreshed_job = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get_job(&lease.job_id)
            .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?
            .ok_or_else(|| RunnerError::JobNotFound(lease.job_id.clone()))?
    };
    verify_endpoint_baked_config_unchanged(pre_lock_job, &refreshed_job)?;
    let job = &refreshed_job;

    // Probe both endpoints before Startup Reconciliation so reconciliation observes dynamic
    // protocol capabilities (`supports_atomic_rename`, `case_folding`, etc.) rather than
    // unprobed constructor defaults (`docs/specs/runner.md` §8.1, issue #131).
    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    let local_root_anchors = (
        local_roots.0.map(capture_local_root_anchor),
        local_roots.1.map(capture_local_root_anchor),
    );
    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Phase 0b: Full Startup Reconciliation (Pre-Step stranded swap/case recovery, Cases A/B/C,
    // compound action_group_id recovery, expired resumable abort, and post-reconcile temp cleanup).
    let reconcile_outcome = reconcile_startup_state(
        store,
        lease_monitor,
        job,
        left.as_ref(),
        right.as_ref(),
        run_started_ms,
        &options.cancel,
        &options.emitter,
    )
    .await?;

    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Start new `sync_runs` row stamped with our active fencing_token and persist any
    // Startup Reconciliation recovery audit events immediately so they survive even if
    // planning fails or is blocked by safety guardrails.
    let initial_audit_seq = (reconcile_outcome.audit_events.len() as u64) + 1;
    {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .start_sync_run(lease, &run_id, RunStatus::Running, run_started_ms)
            .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
        if !reconcile_outcome.audit_events.is_empty() {
            guard
                .record_audit_events(
                    lease,
                    &run_id,
                    &reconcile_outcome.audit_events,
                    options.verbose_decisions,
                )
                .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
        }
    }

    let baseline = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.load_baseline(&job.job_id)?
    };

    // Phase 1 + 2: Fresh scan (with DAG-clean delta merge & cursor recovery) + two-pass hash
    // comparison loop strictly under the job lock.
    let plan_res = plan_endpoints_with_state_fenced(
        store,
        lease_monitor,
        left.as_ref(),
        right.as_ref(),
        baseline,
        &job.config,
        run_started_ms,
        PlanOptions {
            unattended: options.non_interactive,
            verbose_decisions: options.verbose_decisions,
        },
        &options.cancel,
        &options.emitter,
        Some((left_root, right_root)),
    )
    .await;

    let plan_outcome = match plan_res {
        Ok(outcome) => outcome,
        Err(err) => {
            // If heartbeat self-fencing cancelled planning, abort immediately with LeaseLost
            // without touching SQLite or emitting RunFinished(aborted).
            lease_monitor.verify(store, &options.emitter)?;
            let status = if matches!(err, RunnerError::Cancelled) {
                RunStatus::Aborted
            } else {
                RunStatus::Failed
            };
            if let Err(lease_err @ RunnerError::LeaseLost { .. }) = finalize_run_record(
                store,
                lease_monitor,
                &run_id,
                status,
                SyncRunCounters::default(),
                Some(&err.to_string()),
                options.now_ms_override.unwrap_or_else(current_unix_ms),
                &options.emitter,
            ) {
                return Err(lease_err);
            }
            return Err(err);
        }
    };

    execute_plan_under_lease(
        store,
        lease_monitor,
        job,
        left,
        right,
        local_root_anchors,
        &run_id,
        run_started_ms,
        initial_audit_seq,
        plan_outcome,
        options,
        None,
    )
    .await
    .map(|res| res.outcome)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn execute_plan_under_lease(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<LocalRootAnchor>, Option<LocalRootAnchor>),
    run_id: &str,
    run_started_ms: i64,
    initial_audit_seq: u64,
    plan_outcome: PlanOutcome,
    options: &SyncOptions,
    conflict_ctx: Option<&ConflictExecutionContext<'_>>,
) -> Result<ExecutedPlanResult, RunnerError> {
    let lease = lease_monitor.lease();
    let job8 = job_prefix(&job.job_id);
    let active_versioning =
        ActiveVersioning::from_policy(&job.config.versioning, run_started_ms, run_id);

    // Enforce self-fencing and cooperative cancellation immediately after planning returns
    // (covering 0-action plans where the action loop would otherwise execute 0 iterations).
    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let mut audit_seq = initial_audit_seq;
        let mut conflicts_count = 0u64;
        if let Some(cctx) = conflict_ctx {
            let events = build_conflict_audit_events(
                cctx.detected_conflicts.values(),
                &mut audit_seq,
                finish_ms,
            );
            conflicts_count = cctx.detected_conflicts.len() as u64;
            if !events.is_empty() {
                lease_monitor.verify(store, &options.emitter)?;
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .record_audit_events(lease, run_id, &events, options.verbose_decisions)
                    .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
            }
        }
        let counters = SyncRunCounters {
            conflicts_count,
            ..SyncRunCounters::default()
        };
        let _ = finalize_run_record(
            store,
            lease_monitor,
            run_id,
            RunStatus::Aborted,
            counters,
            Some("sync run cancelled"),
            finish_ms,
            &options.emitter,
        )?;
        return Err(RunnerError::Cancelled);
    }

    let diff_plan = plan_outcome.diff_plan;
    options.emitter.emit(ExecutionEvent::PlanReady {
        actions: diff_plan.actions.len(),
        conflicts: diff_plan.conflicts.len(),
        issues: diff_plan.issues.len(),
        safety_violations: diff_plan.safety_violations.len(),
        total_bytes: planned_transfer_bytes(
            &diff_plan,
            &plan_outcome.left_snapshot,
            &plan_outcome.right_snapshot,
        ),
    });

    // Record endpoint root fingerprints / full-scan timestamps for sides not already
    // atomically committed during delta merge.
    record_endpoint_cursors(
        store,
        lease_monitor,
        &plan_outcome.left_root,
        plan_outcome.left_cursor_committed,
        plan_outcome.left_full_scan_cursor.as_deref(),
        &plan_outcome.right_root,
        plan_outcome.right_cursor_committed,
        plan_outcome.right_full_scan_cursor.as_deref(),
        run_started_ms,
        &options.emitter,
    )?;

    // Re-check lease & cancellation after `PlanReady` callback and cursor update so a
    // cancellation fired during `PlanReady` still aborts cleanly (even on 0-action plans).
    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let mut audit_seq = initial_audit_seq;
        let conflicts_count = if let Some(cctx) = conflict_ctx {
            let events = build_conflict_audit_events(
                cctx.detected_conflicts.values(),
                &mut audit_seq,
                finish_ms,
            );
            if !events.is_empty() {
                lease_monitor.verify(store, &options.emitter)?;
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .record_audit_events(lease, run_id, &events, options.verbose_decisions)
                    .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
            }
            cctx.detected_conflicts.len() as u64
        } else {
            diff_plan.conflicts.len() as u64
        };
        let counters = SyncRunCounters {
            unchanged_count: diff_plan.unchanged_count as u64,
            conflicts_count,
            ..SyncRunCounters::default()
        };
        let _ = finalize_run_record(
            store,
            lease_monitor,
            run_id,
            RunStatus::Aborted,
            counters,
            Some("sync run cancelled"),
            finish_ms,
            &options.emitter,
        )?;
        return Err(RunnerError::Cancelled);
    }

    // Phase 3: Safety & Preview Gate.
    if let Some((blocking_violations, reason)) = evaluate_safety_gate(&diff_plan, options) {
        lease_monitor.verify(store, &options.emitter)?;
        options.emitter.emit(ExecutionEvent::SafetyBlocked {
            violations: blocking_violations.clone(),
        });

        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let mut audit_seq = initial_audit_seq;
        let mut blocked_events = build_plan_audit_events(
            &diff_plan,
            &mut audit_seq,
            finish_ms,
            true,
            options.verbose_decisions,
        );
        let conflicts_count = if let Some(cctx) = conflict_ctx {
            // Preserve `AuditOutcome::Conflict` for EVERY unresolved conflict (including
            // selected conflicts whose resolution was blocked) so `conflicts list` never
            // loses visibility after a SafetyBlocked attempt.
            let already_audited: HashSet<RelPath> = blocked_events
                .iter()
                .filter(|ev| ev.outcome == AuditOutcome::Conflict)
                .map(|ev| ev.rel_path.clone())
                .collect();
            let extra = build_conflict_audit_events(
                cctx.detected_conflicts
                    .values()
                    .filter(|c| !already_audited.contains(&c.path)),
                &mut audit_seq,
                finish_ms,
            );
            blocked_events.extend(extra);
            cctx.detected_conflicts.len() as u64
        } else {
            diff_plan.conflicts.len() as u64
        };
        if !blocked_events.is_empty() {
            lease_monitor.verify(store, &options.emitter)?;
            let audit_res = {
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .record_audit_events(lease, run_id, &blocked_events, options.verbose_decisions)
                    .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))
            };
            if let Err(lease_err @ RunnerError::LeaseLost { .. }) = audit_res {
                return Err(lease_err);
            }
        }

        let counters = SyncRunCounters {
            unchanged_count: diff_plan.unchanged_count as u64,
            conflicts_count,
            ..SyncRunCounters::default()
        };
        if let Err(lease_err @ RunnerError::LeaseLost { .. }) = finalize_run_record(
            store,
            lease_monitor,
            run_id,
            RunStatus::Aborted,
            counters,
            Some(&reason),
            finish_ms,
            &options.emitter,
        ) {
            return Err(lease_err);
        }

        return Err(RunnerError::SafetyBlocked {
            violations: blocking_violations,
            reason,
        });
    }

    // Phase 4: Pre-execution transfer journal materialization (`Pending`).
    // Defer inserting `Copy` rows whose path has an existing `resumable` upload so adoption
    // runs lazily right before that operation executes (preserving valid resumable sessions
    // untouched if an earlier operation is cancelled).
    let resumable_paths: HashSet<RelPath> = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)
            .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?
            .into_iter()
            .filter(|op| op.fencing_token < lease.fencing_token)
            .map(|op| op.rel_path)
            .collect()
    };

    let planned_ops: Vec<(usize, String, Action)> = diff_plan
        .actions
        .iter()
        .enumerate()
        .map(|(idx, action)| (idx, Uuid::new_v4().to_string(), action.clone()))
        .collect();

    let mut deferred_resumable_ops: HashSet<String> = HashSet::new();
    let mut planned_standalone_copy_paths: HashSet<RelPath> = HashSet::new();
    if !planned_ops.is_empty() {
        lease_monitor.verify(store, &options.emitter)?;
        let mut journal_rows: Vec<NewJournalEntry> = Vec::with_capacity(planned_ops.len());
        for (idx, op_id, action) in &planned_ops {
            if let Action::Copy {
                path,
                action_group_id: None,
                ..
            } = action
            {
                planned_standalone_copy_paths.insert(path.clone());
            }
            // Only standalone copies may defer journal materialization for lazy resumable
            // adoption; compound `action_group_id` steps MUST ALL materialize upfront as `Pending`
            // so a crash after Step 1 (`Done`) is always visible to Startup Reconciliation (I3).
            let is_resumable_copy_candidate = matches!(
                action,
                Action::Copy {
                    path,
                    action_group_id: None,
                    ..
                } if resumable_paths.contains(path)
            );
            if is_resumable_copy_candidate {
                deferred_resumable_ops.insert(op_id.clone());
                continue;
            }
            journal_rows.push(build_pending_journal_entry(
                run_id,
                *idx as u64,
                op_id,
                action,
                &plan_outcome.left_snapshot,
                &plan_outcome.right_snapshot,
                run_started_ms,
            ));
        }

        if !journal_rows.is_empty() {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .insert_journal_entries(lease, &journal_rows)
                .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
        }
    }

    // Group accounting for atomic `action_group_id` baseline commits and count-tracked follow-up
    // maps (distinguishing target mutations from leaf move sources so exact-path swaps and move
    // chains never suppress baseline commits).
    let mut group_remaining: HashMap<String, usize> = HashMap::new();
    let mut pending_target_ops: HashMap<(Side, RelPath), usize> = HashMap::new();
    let mut pending_leaf_move_from: HashMap<(Side, RelPath), usize> = HashMap::new();
    for (_, _, action) in &planned_ops {
        if let Some(gid) = action.action_group_id() {
            *group_remaining.entry(gid.to_owned()).or_insert(0) += 1;
        }
        match action {
            Action::Copy { to, path, .. } => {
                *pending_target_ops.entry((*to, path.clone())).or_insert(0) += 1;
            }
            Action::CreateSymlink { side, path, .. } | Action::Delete { side, path, .. } => {
                *pending_target_ops.entry((*side, path.clone())).or_insert(0) += 1;
            }
            Action::Move {
                side, from, kind, ..
            } if *kind != EntryKind::Directory => {
                *pending_leaf_move_from
                    .entry((*side, from.clone()))
                    .or_insert(0) += 1;
            }
            _ => {}
        }
    }

    let worker_env = Arc::new(WorkerEnv {
        store: Arc::clone(store),
        lease_monitor: lease_monitor.clone(),
        lease: lease.clone(),
        run_id: run_id.to_owned(),
        job_id: job.job_id.clone(),
        verify_policy: job.config.verify_policy,
        compare_method: job.config.compare_method,
        left: Arc::clone(&left),
        right: Arc::clone(&right),
        left_caps: plan_outcome.left_caps.clone(),
        right_caps: plan_outcome.right_caps.clone(),
        versioning: active_versioning.clone(),
        now_ms_override: options.now_ms_override,
        cancel: options.cancel.clone(),
        emitter: options.emitter.clone(),
        session_protector: options.session_protector.clone(),
        restored_non_mtime_ops: Arc::new(Mutex::new(HashSet::new())),
        unrestored_victim_ops: Arc::new(Mutex::new(HashSet::new())),
        commit_uncertain_ops: Arc::new(Mutex::new(HashSet::new())),
    });

    let mut ctx = ExecutionContext {
        env: worker_env,
        store,
        lease_monitor,
        lease,
        run_id,
        job8: &job8,
        left,
        right,
        left_caps: plan_outcome.left_caps,
        right_caps: plan_outcome.right_caps,
        left_snapshot: plan_outcome.left_snapshot,
        right_snapshot: plan_outcome.right_snapshot,
        live_baseline: plan_outcome.baseline,
        versioning: active_versioning.as_ref(),
        options,
        group_remaining,
        group_mutations: HashMap::new(),
        failed_groups: HashSet::new(),
        pending_target_ops,
        pending_leaf_move_from,
        refreshed_etags: HashMap::new(),
        swap_origins: HashMap::new(),
        swap_baseline_snapshot: HashMap::new(),
        counters: SyncRunCounters {
            unchanged_count: diff_plan.unchanged_count as u64,
            conflicts_count: diff_plan.conflicts.len() as u64,
            ..SyncRunCounters::default()
        },
        actions_executed: 0,
        actions_skipped_concurrent: 0,
        actions_failed: 0,
        first_error: None,
        audit_events: Vec::new(),
        audit_seq: initial_audit_seq,
        action_reasons: map_action_reasons(&diff_plan),
    };

    // Execute planned actions in mandatory 5-stage + baseline order, executing independent
    // operations within concurrent-safe stages up to `options.max_concurrency` (`docs/specs/runner.md` §8.5).
    let mut executed_op_indices: HashSet<usize> = HashSet::new();
    let mut cancelled = options.cancel.is_cancelled();
    let mut deferred_to_abort: Vec<PlannedOp> = Vec::new();
    let mut batches = partition_planned_ops(planned_ops).into_iter();
    while let Some(batch) = batches.next() {
        if cancelled {
            collect_unstarted_deferred_from_batch(
                batch,
                &mut deferred_resumable_ops,
                &mut deferred_to_abort,
            );
            for remaining in batches {
                collect_unstarted_deferred_from_batch(
                    remaining,
                    &mut deferred_resumable_ops,
                    &mut deferred_to_abort,
                );
            }
            ctx.bulk_abort_remaining_cancelled_ops(deferred_to_abort)?;
            break;
        }
        match batch {
            ExecBatch::Sequential(op) => {
                let (op_index, op_id, action) = *op;
                if options.cancel.is_cancelled() {
                    ctx.verify_lease_held()?;
                    cancelled = true;
                    if deferred_resumable_ops.remove(&op_id) {
                        deferred_to_abort.push((op_index, op_id, action));
                    }
                    for remaining in batches {
                        collect_unstarted_deferred_from_batch(
                            remaining,
                            &mut deferred_resumable_ops,
                            &mut deferred_to_abort,
                        );
                    }
                    ctx.bulk_abort_remaining_cancelled_ops(deferred_to_abort)?;
                    break;
                }
                ctx.execute_sequential_op(
                    op_index,
                    op_id,
                    action,
                    &mut deferred_resumable_ops,
                    &mut executed_op_indices,
                    &mut cancelled,
                )
                .await?;
                if cancelled {
                    for remaining in batches {
                        collect_unstarted_deferred_from_batch(
                            remaining,
                            &mut deferred_resumable_ops,
                            &mut deferred_to_abort,
                        );
                    }
                    ctx.bulk_abort_remaining_cancelled_ops(deferred_to_abort)?;
                    break;
                }
            }
            ExecBatch::Concurrent { kind, ops } => {
                if options.max_concurrency <= 1 || ops.len() <= 1 {
                    let mut ops_iter = ops.into_iter();
                    while let Some((op_index, op_id, action)) = ops_iter.next() {
                        if options.cancel.is_cancelled() {
                            ctx.verify_lease_held()?;
                            cancelled = true;
                            if deferred_resumable_ops.remove(&op_id) {
                                deferred_to_abort.push((op_index, op_id, action));
                            }
                            for rem in ops_iter {
                                if deferred_resumable_ops.remove(&rem.1) {
                                    deferred_to_abort.push(rem);
                                }
                            }
                            break;
                        }
                        ctx.execute_sequential_op(
                            op_index,
                            op_id,
                            action,
                            &mut deferred_resumable_ops,
                            &mut executed_op_indices,
                            &mut cancelled,
                        )
                        .await?;
                        if cancelled {
                            for rem in ops_iter {
                                if deferred_resumable_ops.remove(&rem.1) {
                                    deferred_to_abort.push(rem);
                                }
                            }
                            break;
                        }
                    }
                    if cancelled {
                        for remaining in batches {
                            collect_unstarted_deferred_from_batch(
                                remaining,
                                &mut deferred_resumable_ops,
                                &mut deferred_to_abort,
                            );
                        }
                        ctx.bulk_abort_remaining_cancelled_ops(deferred_to_abort)?;
                        break;
                    }
                } else {
                    ctx.execute_concurrent_batch(
                        kind,
                        ops,
                        &mut deferred_resumable_ops,
                        &mut deferred_to_abort,
                        &mut executed_op_indices,
                        &mut cancelled,
                    )
                    .await?;
                    if cancelled {
                        for remaining in batches {
                            collect_unstarted_deferred_from_batch(
                                remaining,
                                &mut deferred_resumable_ops,
                                &mut deferred_to_abort,
                            );
                        }
                        ctx.bulk_abort_remaining_cancelled_ops(deferred_to_abort)?;
                        break;
                    }
                }
            }
        }
    }

    lease_monitor.verify(store, &options.emitter)?;

    // Best-effort no-clobber rollback of any `.sumsync.swap.*` entries still evacuated
    // (e.g., if cancellation or a mid-cycle error interrupted a swap cycle before Leg 2 ran).
    ctx.rollback_all_stranded_swaps().await;

    // Re-verify lease after async swap rollbacks so a self-fenced run never writes audits or
    // emits `RunFinished` after `ExecutionEvent::LeaseLost`.
    lease_monitor.verify(store, &options.emitter)?;

    // On non-cancelled runs, abort any remaining prior-lease `resumable` rows that were no longer
    // in the plan so `upload_session_url_enc` is cleanly wiped (`docs/specs/state.md` §7.4).
    // During targeted conflict resolution, only abort prior `resumable` rows inside the selected
    // conflict scope so unrelated valid resumable sessions remain preserved (Invariant I4).
    if !cancelled {
        let abort_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        abort_unplanned_prior_resumable_ops(
            store,
            lease_monitor,
            &planned_standalone_copy_paths,
            conflict_ctx,
            abort_ms,
            &options.emitter,
        )?;
    }

    // Append audit events for conflicts, blocking issues, and non-action path decisions.
    let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
    let plan_events = build_plan_audit_events(
        &diff_plan,
        &mut ctx.audit_seq,
        finish_ms,
        false,
        options.verbose_decisions,
    );
    ctx.audit_events.extend(plan_events);

    let (remaining_conflicts, resolved_conflict_paths, unresolved_selected_paths) =
        if let Some(cctx) = conflict_ctx {
            let (remaining, extra_events, resolved_paths, unresolved_selected) =
                reconcile_post_execution_conflicts(
                    cctx,
                    &diff_plan,
                    &executed_op_indices,
                    &mut ctx.audit_seq,
                    finish_ms,
                );
            ctx.audit_events.extend(extra_events);
            ctx.counters.conflicts_count = remaining.len() as u64;
            (remaining, resolved_paths, unresolved_selected)
        } else {
            (diff_plan.conflicts.clone(), Vec::new(), Vec::new())
        };

    if !ctx.audit_events.is_empty() {
        lease_monitor.verify(store, &options.emitter)?;
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .record_audit_events(lease, run_id, &ctx.audit_events, options.verbose_decisions)
            .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
    }

    let final_status = if cancelled {
        RunStatus::Aborted
    } else if ctx.actions_failed > 0 {
        RunStatus::Failed
    } else {
        RunStatus::Completed
    };

    let error_summary = if cancelled {
        Some("sync run cancelled".to_owned())
    } else {
        ctx.first_error.clone()
    };

    let run = finalize_run_record(
        store,
        lease_monitor,
        run_id,
        final_status,
        ctx.counters,
        error_summary.as_deref(),
        finish_ms,
        &options.emitter,
    )?;

    // Retention cleanup (version folders + SQLite history) runs ONLY after a sync finishes with
    // status `'completed'`, zero errors, no pending cancellation (§8.4, SPEC.md §13), and only
    // while our fencing lease is still held (Invariant I12).
    let mut versions_pruned = 0usize;
    let mut history_runs_pruned = 0usize;
    if final_status == RunStatus::Completed
        && ctx.actions_failed == 0
        && !options.cancel.is_cancelled()
    {
        ctx.verify_lease_held()?;
        if let Some(ref active) = active_versioning {
            let mut protected_run_ids = {
                let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .list_protected_version_run_ids(&job.job_id)
                    .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?
            };
            protected_run_ids.insert(run_id.to_owned());

            for (root, expected_id) in [&local_roots.0, &local_roots.1].into_iter().flatten() {
                ctx.verify_lease_held()?;
                if options.cancel.is_cancelled() {
                    break;
                }
                let root_owned = root.clone();
                let root_for_warn = root.clone();
                let expected_id_owned = expected_id.clone();
                let folder_name = active.folder_name.clone();
                let retention_days = active.retention_days;
                let protected_c = protected_run_ids.clone();
                let store_c = Arc::clone(store);
                let lease_mon_c = lease_monitor.clone();
                let cancel_c = options.cancel.clone();
                let emitter_c = options.emitter.clone();
                match tokio::task::spawn_blocking(move || {
                    prune_local_version_root(
                        &root_owned,
                        expected_id_owned.as_deref(),
                        &folder_name,
                        retention_days,
                        finish_ms,
                        &protected_c,
                        || {
                            lease_mon_c.verify(&store_c, &emitter_c)?;
                            if cancel_c.is_cancelled() {
                                return Err(RunnerError::Cancelled);
                            }
                            Ok(())
                        },
                    )
                })
                .await
                {
                    Ok(Ok(n)) => versions_pruned += n,
                    Ok(Err(err @ RunnerError::LeaseLost { .. })) => return Err(err),
                    Ok(Err(RunnerError::Cancelled)) => break,
                    Ok(Err(err)) => {
                        warn!(root = %root_for_warn.display(), error = %err, "version retention cleanup failed");
                    }
                    Err(join_err) => {
                        warn!(root = %root_for_warn.display(), error = %join_err, "version retention cleanup task failed");
                    }
                }
            }
        }

        ctx.verify_lease_held()?;
        let prune_res = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.prune_history(lease, &options.history_retention, finish_ms)
        };
        match prune_res {
            Ok(stats) => {
                history_runs_pruned = stats.runs_deleted;
            }
            Err(StateError::LeaseLost {
                job_id,
                fencing_token,
            }) => {
                lease_monitor.mark_lost(job_id.clone(), fencing_token, &options.emitter);
                return Err(RunnerError::LeaseLost {
                    job_id,
                    fencing_token,
                });
            }
            Err(err) => {
                warn!(
                    job_id = %job.job_id,
                    error = %err,
                    "post-run history retention cleanup failed"
                );
            }
        }
    }

    info!(
        run_id = %run.run_id,
        status = %run.status.as_str(),
        copied = run.counters.files_copied,
        moved = run.counters.files_moved,
        deleted = run.counters.files_deleted,
        conflicts = run.counters.conflicts_count,
        versions_pruned,
        history_runs_pruned,
        "sync run finished"
    );

    if cancelled {
        return Err(RunnerError::Cancelled);
    }

    Ok(ExecutedPlanResult {
        outcome: SyncOutcome {
            run,
            plan: diff_plan,
            actions_executed: ctx.actions_executed,
            actions_skipped_concurrent: ctx.actions_skipped_concurrent,
            actions_failed: ctx.actions_failed,
            versions_pruned,
            history_runs_pruned,
        },
        remaining_conflicts,
        resolved_conflict_paths,
        unresolved_selected_paths,
    })
}

fn reconcile_post_execution_conflicts(
    cctx: &ConflictExecutionContext<'_>,
    diff_plan: &DiffPlan,
    executed_op_indices: &HashSet<usize>,
    audit_seq: &mut u64,
    finish_ms: i64,
) -> (
    Vec<Conflict>,
    Vec<NewAuditEvent>,
    Vec<RelPath>,
    Vec<RelPath>,
) {
    let mut remaining_map: BTreeMap<RelPath, Conflict> = diff_plan
        .conflicts
        .iter()
        .map(|c| (c.path.clone(), c.clone()))
        .collect();

    let mut group_ops: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, action) in diff_plan.actions.iter().enumerate() {
        if let Some(gid) = action.action_group_id() {
            group_ops.entry(gid).or_default().push(idx);
        }
    }

    let decisions_by_path: HashMap<&RelPath, &PathDecision> =
        diff_plan.decisions.iter().map(|d| (&d.path, d)).collect();

    let mut extra_events = Vec::new();
    for (path, orig_conflict) in cctx.detected_conflicts {
        if remaining_map.contains_key(path) {
            continue;
        }
        let resolved = decisions_by_path.get(path).is_some_and(|dec| {
            dec.conflict.is_none()
                && dec.issue_indices.is_empty()
                && !dec.action_indices.is_empty()
                && dec.action_indices.iter().all(|&idx| {
                    if !executed_op_indices.contains(&idx) {
                        return false;
                    }
                    if let Some(gid) = diff_plan.actions.get(idx).and_then(Action::action_group_id)
                    {
                        group_ops.get(gid).is_none_or(|members| {
                            members.iter().all(|m| executed_op_indices.contains(m))
                        })
                    } else {
                        true
                    }
                })
        });
        if !resolved {
            remaining_map.insert(path.clone(), orig_conflict.clone());
            let seq = *audit_seq;
            *audit_seq += 1;
            extra_events.push(NewAuditEvent {
                seq,
                rel_path: orig_conflict.path.clone(),
                decision_reason: DecisionReason::ConflictDetected(orig_conflict.kind.clone()),
                action_summary: None,
                outcome: AuditOutcome::Conflict,
                detail_json: serde_json::to_string(orig_conflict).ok(),
                timestamp_ms: finish_ms,
            });
        }
    }

    let mut resolved_paths = Vec::new();
    let mut unresolved_selected_paths = Vec::new();
    for path in cctx.detected_conflicts.keys() {
        if !cctx.is_in_selected_scope(path) {
            continue;
        }
        if remaining_map.contains_key(path) {
            unresolved_selected_paths.push(path.clone());
        } else {
            resolved_paths.push(path.clone());
        }
    }

    (
        remaining_map.into_values().collect(),
        extra_events,
        resolved_paths,
        unresolved_selected_paths,
    )
}

enum OpOutcome {
    Executed,
    SkippedConcurrent { side: Side, reason: String },
}

type PlannedOp = (usize, String, Action);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConcurrentBatchKind {
    /// Stage 2 standalone `CreateDir` on `side`: parent-completion DAG (parent before child).
    CreateDirs(Side),
    /// Stage 3 `Copy` & `CreateSymlink` (non-Stage-1): concurrent up to `max_concurrency` with
    /// per-path/folded-path and per-`action_group_id` exclusion.
    Transfers,
    /// Stage 4 file/symlink `Delete` (`pre_replace == false`): concurrent up to `max_concurrency`.
    LeafDeletes,
    /// Stage 5 standalone directory `Delete` (`pre_replace == false`) on `side`: child-completion
    /// DAG (all descendants finish before parent `rmdir`).
    DirDeletes(Side),
}

enum ExecBatch {
    Sequential(Box<PlannedOp>),
    Concurrent {
        kind: ConcurrentBatchKind,
        ops: Vec<PlannedOp>,
    },
}

/// Partitions `planned_ops` (already in mandatory 5-stage + baseline order from `sumsync-engine`)
/// into sequential barriers and contiguous concurrent-safe stage batches (`docs/specs/runner.md` §8.5).
fn partition_planned_ops(planned_ops: Vec<PlannedOp>) -> Vec<ExecBatch> {
    // Identify Stage 1 `action_group_id`s (ReplaceSubtree or PreReplaceDelete) so their paired
    // follow-up Copy/CreateSymlink always stays in Stage 1 sequential execution.
    let stage1_groups: HashSet<String> = planned_ops
        .iter()
        .filter_map(|(_, _, action)| match action {
            Action::ReplaceSubtree {
                action_group_id, ..
            } => Some(action_group_id.clone()),
            Action::Delete {
                pre_replace: true,
                action_group_id: Some(gid),
                ..
            } => Some(gid.clone()),
            _ => None,
        })
        .collect();

    let classify = |action: &Action| -> Option<ConcurrentBatchKind> {
        match action {
            Action::CreateDir {
                side,
                action_group_id: None,
                ..
            } => Some(ConcurrentBatchKind::CreateDirs(*side)),
            Action::Copy {
                action_group_id, ..
            }
            | Action::CreateSymlink {
                action_group_id, ..
            } => {
                if action_group_id
                    .as_deref()
                    .is_some_and(|gid| stage1_groups.contains(gid))
                {
                    None
                } else {
                    Some(ConcurrentBatchKind::Transfers)
                }
            }
            Action::Delete {
                kind: EntryKind::File | EntryKind::Symlink,
                pre_replace: false,
                ..
            } => Some(ConcurrentBatchKind::LeafDeletes),
            Action::Delete {
                side,
                kind: EntryKind::Directory,
                pre_replace: false,
                action_group_id: None,
                ..
            } => Some(ConcurrentBatchKind::DirDeletes(*side)),
            _ => None,
        }
    };

    let mut batches: Vec<ExecBatch> = Vec::new();
    for op in planned_ops {
        match classify(&op.2) {
            Some(kind) => {
                if let Some(ExecBatch::Concurrent {
                    kind: prev_kind,
                    ops,
                }) = batches.last_mut()
                    && *prev_kind == kind
                {
                    ops.push(op);
                    continue;
                }
                batches.push(ExecBatch::Concurrent {
                    kind,
                    ops: vec![op],
                });
            }
            None => batches.push(ExecBatch::Sequential(Box::new(op))),
        }
    }
    batches
}

fn collect_unstarted_deferred_from_batch(
    batch: ExecBatch,
    deferred_resumable_ops: &mut HashSet<String>,
    deferred_to_abort: &mut Vec<PlannedOp>,
) {
    match batch {
        ExecBatch::Sequential(op) => {
            if deferred_resumable_ops.remove(&op.1) {
                deferred_to_abort.push(*op);
            }
        }
        ExecBatch::Concurrent { ops, .. } => {
            for op in ops {
                if deferred_resumable_ops.remove(&op.1) {
                    deferred_to_abort.push(op);
                }
            }
        }
    }
}

/// Immutable, `Send + Sync + 'static` environment shared across concurrent worker tasks.
struct WorkerEnv {
    store: Arc<Mutex<StateStore>>,
    lease_monitor: LeaseMonitor,
    lease: JobLease,
    run_id: String,
    job_id: String,
    verify_policy: VerifyPolicy,
    compare_method: CompareMethod,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    left_caps: EndpointCapabilities,
    right_caps: EndpointCapabilities,
    versioning: Option<ActiveVersioning>,
    now_ms_override: Option<i64>,
    cancel: CancellationToken,
    emitter: EventEmitter,
    session_protector: Option<Arc<dyn UploadSessionProtector>>,
    /// Tracks `op_id`s where `best_effort_restore_victim` moved a victim back on a
    /// `!preserves_mtime` endpoint during an incomplete/skipped/cancelled/failed op so
    /// `finalize_action_result` keeps the row `ReconcileRequired` for Startup Reconciliation
    /// (preserving **I4a** while preventing false conflicts — **I3**/**I12**).
    restored_non_mtime_ops: Arc<Mutex<HashSet<String>>>,
    /// Tracks `op_id`s where a victim was moved into `.sumsync-versions` and NOT confirmed
    /// restored by `best_effort_restore_victim` (or unverified target cleanup failed before
    /// restoring it), forcing `JournalStatus::ReconcileRequired` so Startup Reconciliation
    /// Case B restores the victim instead of leaving a vacant target (issue #131, I2/I3).
    unrestored_victim_ops: Arc<Mutex<HashSet<String>>>,
    /// Tracks `op_id`s where `before_commit` already returned `Ok` (meaning target commit may
    /// have reached the endpoint) before `write_stream` failed under cancellation, forcing
    /// `JournalStatus::ReconcileRequired` instead of `Aborted`/`Resumable` (I3/I4).
    commit_uncertain_ops: Arc<Mutex<HashSet<String>>>,
}

/// Self-contained per-operation inputs prepared synchronously on the coordinator before spawning.
enum WorkerJob {
    CreateDir {
        side: Side,
        path: RelPath,
    },
    CreateSymlink {
        side: Side,
        path: RelPath,
        target: String,
        refreshed_target: ExpectedEntryState,
    },
    Copy {
        from: Side,
        to: Side,
        path: RelPath,
        scanned_source: Option<Box<FileEntry>>,
        refreshed_target: ExpectedEntryState,
        deferred_journal_template: Option<Box<NewJournalEntry>>,
    },
    Delete {
        side: Side,
        path: RelPath,
        kind: EntryKind,
        refreshed_target: ExpectedEntryState,
        pre_replace: bool,
    },
}

/// Pure data outcome returned by a worker task to the coordinator for serialized state/SQLite commit.
enum WorkerSuccess {
    CreatedDir {
        side: Side,
        path: RelPath,
        created: FileEntry,
    },
    CreatedSymlink {
        side: Side,
        path: RelPath,
        target: String,
        created: FileEntry,
        verified_source: Option<Box<FileEntry>>,
    },
    Copied {
        from: Side,
        to: Side,
        path: RelPath,
        updated_source: Box<FileEntry>,
        updated_target: Box<FileEntry>,
        bytes_written: u64,
        verified_hash: Option<ContentHash>,
    },
    Deleted {
        side: Side,
        path: RelPath,
        pre_replace: bool,
    },
    SkippedConcurrent {
        side: Side,
        reason: String,
    },
}

struct WorkerCompleted {
    local_idx: usize,
    op_index: usize,
    op_id: String,
    action: Action,
    path_keys: Vec<(Side, String)>,
    group_key: Option<String>,
    result: Result<WorkerSuccess, RunnerError>,
}

impl WorkerEnv {
    fn endpoint(&self, side: Side) -> Arc<dyn StorageEndpoint> {
        match side {
            Side::Left => Arc::clone(&self.left),
            Side::Right => Arc::clone(&self.right),
        }
    }

    fn caps(&self, side: Side) -> &EndpointCapabilities {
        match side {
            Side::Left => &self.left_caps,
            Side::Right => &self.right_caps,
        }
    }

    fn verify_lease_held(&self) -> Result<(), RunnerError> {
        self.lease_monitor.verify(&self.store, &self.emitter)
    }

    fn check_lease_and_cancel(&self) -> Result<(), RunnerError> {
        self.verify_lease_held()?;
        if self.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        Ok(())
    }

    async fn move_to_version_folder_fenced(
        &self,
        endpoint: &dyn StorageEndpoint,
        versioning: &ActiveVersioning,
        op_id: &str,
        rel_path: &RelPath,
        expected_victim: &ExpectedEntryState,
    ) -> Result<RelPath, RunnerError> {
        move_to_version_folder(
            endpoint,
            versioning,
            op_id,
            rel_path,
            expected_victim,
            || self.verify_lease_held(),
        )
        .await
    }

    /// Attempts to remove or roll back an unverified committed target after a verification failure
    /// or cancellation during post-commit `VerifyReadBack`.
    ///
    /// Returns `true` only when the target was confirmed restored to its pre-operation state
    /// (deleted when previously absent, or versioned victim confirmed restored). Returns `false`
    /// when lease was lost, deletion failed, victim restore failed, or this was an unversioned
    /// overwrite (`target_existed_before && versioned_victim.is_none()`).
    #[allow(clippy::too_many_arguments)]
    async fn cleanup_unverified_target(
        &self,
        op_id: &str,
        side: Side,
        target_ep: &dyn StorageEndpoint,
        path: &RelPath,
        written_entry: &FileEntry,
        target_existed_before: bool,
        versioned_victim: Option<&RelPath>,
    ) -> bool {
        if self.verify_lease_held().is_err() {
            debug!(
                path = %path,
                "skipping unverified target cleanup after lease loss (Invariant I12)"
            );
            return false;
        }
        // Only remove the unverified file if either the target slot was vacant before this copy
        // or we have a versioned backup to restore into its place.
        if !target_existed_before || versioned_victim.is_some() {
            let expected_written = ExpectedEntryState::from_entry(written_entry);
            let del_res = sumsync_storage::with_uncancellable_cleanup(
                target_ep.delete_entry_if_unchanged(path, &expected_written),
            )
            .await;
            if let Err(err) = del_res {
                debug!(
                    path = %path,
                    error = %err,
                    "best-effort cleanup of unverified target skipped"
                );
                if versioned_victim.is_some() {
                    self.unrestored_victim_ops
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(op_id.to_owned());
                }
                return false;
            }
            if versioned_victim.is_some() {
                return self
                    .best_effort_restore_victim(op_id, side, target_ep, versioned_victim, path)
                    .await;
            }
            return true;
        }
        false
    }

    /// Attempts to restore a versioned victim back to `original_path` after an aborted/failed op.
    ///
    /// Returns `true` if no victim was moved out or the victim was confirmed restored, and `false`
    /// if a victim was moved out and could NOT be confirmed restored (recording `op_id` in
    /// `unrestored_victim_ops` so `finalize_action_result` forces `JournalStatus::ReconcileRequired`
    /// for Startup Reconciliation Case B recovery — issue #131, I2/I3).
    async fn best_effort_restore_victim(
        &self,
        op_id: &str,
        side: Side,
        target_ep: &dyn StorageEndpoint,
        versioned_victim: Option<&RelPath>,
        original_path: &RelPath,
    ) -> bool {
        let Some(vpath) = versioned_victim else {
            return true;
        };
        if self.verify_lease_held().is_err() {
            debug!(
                from = %vpath,
                to = %original_path,
                "skipping victim restore after lease loss (Invariant I12)"
            );
            return false;
        }
        let stat_res = sumsync_storage::with_uncancellable_cleanup(target_ep.stat(vpath)).await;
        match stat_res {
            Ok(Some(v_entry)) => {
                // Re-verify lease after async stat and strictly before endpoint mutation (I12).
                if self.verify_lease_held().is_err() {
                    debug!(
                        from = %vpath,
                        to = %original_path,
                        "skipping victim restore after lease loss during stat (Invariant I12)"
                    );
                    return false;
                }
                let expected_src = ExpectedEntryState::from_entry(&v_entry);
                let move_res =
                    sumsync_storage::with_uncancellable_cleanup(target_ep.move_entry_if_unchanged(
                        vpath,
                        original_path,
                        &expected_src,
                        &ExpectedEntryState::absent(),
                    ))
                    .await;
                match move_res {
                    Ok(_) => {
                        // Per Invariant I4a, incomplete transfers MUST NEVER mutate `baseline_entries`.
                        // On `!preserves_mtime` endpoints, record this `op_id` so the coordinator
                        // keeps the row `ReconcileRequired` and Startup Reconciliation refreshes metadata
                        // — but only when a verifiable matching baseline row exists (otherwise
                        // `target_matches_pre_state_with_restore_check` would fail closed and non-atomic
                        // recovery would fall into `handle_case_c_copy` with no backup, wiping any
                        // unexpired resumable session URL — Invariant I4d).
                        if !self.caps(side).preserves_mtime
                            && self.has_verifiable_baseline_for_restore(
                                op_id,
                                side,
                                original_path,
                                &v_entry,
                            )
                        {
                            self.restored_non_mtime_ops
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(op_id.to_owned());
                        }
                        true
                    }
                    Err(err) => {
                        warn!(
                            op_id = %op_id,
                            from = %vpath,
                            to = %original_path,
                            error = %err,
                            "best-effort victim restore failed; forcing reconcile_required so Case B recovers it"
                        );
                        self.unrestored_victim_ops
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(op_id.to_owned());
                        false
                    }
                }
            }
            Ok(None) => {
                warn!(
                    op_id = %op_id,
                    from = %vpath,
                    to = %original_path,
                    "versioned victim backup missing during restore; forcing reconcile_required"
                );
                self.unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(op_id.to_owned());
                false
            }
            Err(err) => {
                warn!(
                    op_id = %op_id,
                    from = %vpath,
                    to = %original_path,
                    error = %err,
                    "failed to stat versioned victim during restore; forcing reconcile_required"
                );
                self.unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(op_id.to_owned());
                false
            }
        }
    }

    /// Read-only check matching `target_matches_pre_state_with_restore_check`: returns `true`
    /// only when an existing `baseline_entries` row matches the journal entry's `target_pre_state`
    /// and carries a `hash` that Startup Reconciliation can verify after restoring on a
    /// `!preserves_mtime` endpoint.
    fn has_verifiable_baseline_for_restore(
        &self,
        op_id: &str,
        side: Side,
        original_path: &RelPath,
        v_entry: &FileEntry,
    ) -> bool {
        if v_entry.kind != EntryKind::File {
            return false;
        }
        let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok(Some(baseline)) = guard.get_baseline_entry(&self.job_id, original_path) else {
            return false;
        };
        if baseline.kind != EntryKind::File
            || baseline.size != v_entry.size
            || baseline.hash.is_none()
        {
            return false;
        }
        let Ok(Some(journal_entry)) = guard.get_journal_entry(op_id) else {
            return false;
        };
        let Some(pre) = journal_entry.target_pre_state else {
            return false;
        };
        pre.exists
            && pre.ctag.is_none()
            && Some(baseline.size) == pre.size
            && baseline.etag_on(side) == pre.etag.as_deref()
            && Some(baseline.mtime_ms_on(side)) == pre.mtime_ms
    }

    /// Lazily adopts a valid, unexpired prior `resumable` upload into a fresh `InProgress` row
    /// in the current run (`resumed_from_op_id = old_op_id`, `old.status = 'superseded'`,
    /// `old.upload_session_url_enc = NULL`), or aborts stale/changed-source `resumable` rows and
    /// inserts a fresh `InProgress` row (`docs/specs/state.md` §7.4).
    #[allow(clippy::too_many_lines)]
    async fn prepare_copy_with_optional_adoption(
        &self,
        op_id: &str,
        action: &Action,
        template: NewJournalEntry,
        now_ms: i64,
    ) -> Result<Option<ResumeContext>, RunnerError> {
        let Action::Copy { from, to, path, .. } = action else {
            let mut entry = template;
            entry.status = JournalStatus::InProgress;
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .insert_journal_entries(&self.lease, &[entry])
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.emitter))?;
            return Ok(None);
        };

        let latest_resumable = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .find_latest_resumable_upload(&self.job_id, path)
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.emitter))?
        };

        let live_source = match self.endpoint(*from).stat(path).await {
            Ok(entry) => entry,
            Err(err) => {
                self.verify_lease_held()?;
                let mut entry = template;
                entry.status = JournalStatus::InProgress;
                {
                    let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .insert_journal_entries(&self.lease, &[entry])
                        .map_err(|e| self.lease_monitor.map_state_err(e, &self.emitter))?;
                }
                if self.cancel.is_cancelled() {
                    return Err(RunnerError::Cancelled);
                }
                return Err(RunnerError::Storage(err));
            }
        };
        let mut live_source_state = live_source.as_ref().map(ExpectedEntryState::from_entry);

        let mut adopted: Option<(String, ResumeContext)> = None;
        if let Some(ref old) = latest_resumable {
            let same_direction = matches!(
                old.action,
                Action::Copy {
                    from: old_from,
                    to: old_to,
                    ..
                } if old_from == *from && old_to == *to
            );
            let unexpired = old.session_expires_ms.filter(|&exp| exp > now_ms);
            let mut source_matches = false;
            if old.run_id != self.run_id
                && same_direction
                && unexpired.is_some()
                && let (Some(old_src), Some(cur_src)) =
                    (&old.source_pre_state, &mut live_source_state)
                && old_src.exists
                && expected_state_metadata_matches(old_src, cur_src)
            {
                source_matches = match (&old_src.expected_hash, &cur_src.expected_hash) {
                    (Some(exp_hash), Some(cur_hash)) => cur_hash == exp_hash,
                    (Some(exp_hash), None) => {
                        if self.caps(*from).supported_hashes.contains(&exp_hash.alg) {
                            match self.endpoint(*from).compute_hash(path, exp_hash.alg).await {
                                Ok(live_hash) if live_hash == *exp_hash => {
                                    cur_src.expected_hash = Some(live_hash);
                                    true
                                }
                                Ok(_) | Err(StorageError::PreconditionFailed { .. }) => false,
                                Err(err) => {
                                    // If the source entry vanished between `stat` and
                                    // `compute_hash`, treat as mismatch so we abort the stale
                                    // resumable row and let the fresh copy skip cleanly.
                                    let vanished = matches!(err, StorageError::Permanent(_))
                                        && matches!(
                                            self.endpoint(*from).stat(path).await,
                                            Ok(None)
                                        );
                                    if vanished {
                                        false
                                    } else {
                                        self.verify_lease_held()?;
                                        let mut entry = template;
                                        entry.status = JournalStatus::InProgress;
                                        {
                                            let mut guard = self
                                                .store
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner);
                                            guard
                                                .insert_journal_entries(&self.lease, &[entry])
                                                .map_err(|e| {
                                                    self.lease_monitor
                                                        .map_state_err(e, &self.emitter)
                                                })?;
                                        }
                                        if self.cancel.is_cancelled() {
                                            return Err(RunnerError::Cancelled);
                                        }
                                        return Err(RunnerError::Storage(err));
                                    }
                                }
                            }
                        } else {
                            // Fail closed if the source endpoint can no longer verify the pinned
                            // content hash recorded on the prior resumable upload.
                            false
                        }
                    }
                    (None, Some(_) | None) => true,
                };
            }

            if source_matches
                && let (Some(expires_ms), Some(old_enc), Some(protector)) = (
                    unexpired,
                    old.upload_session_url_enc.as_deref(),
                    self.session_protector.as_ref(),
                )
                && let Ok(session_url) =
                    protector.unseal(&self.job_id, &old.run_id, &old.op_id, old_enc)
                && let Ok(new_enc) = protector.seal(&self.job_id, &self.run_id, op_id, &session_url)
                && new_enc != old_enc
            {
                let mut new_entry = template.clone();
                new_entry.status = JournalStatus::InProgress;
                new_entry.resumed_from_op_id = Some(old.op_id.clone());
                new_entry.source_pre_state.clone_from(&live_source_state);
                new_entry.upload_session_url_enc = Some(new_enc);
                new_entry.session_expires_ms = Some(expires_ms);
                new_entry.bytes_transferred = old.bytes_transferred;

                self.verify_lease_held()?;
                let adopt_res = {
                    let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.adopt_resumable_upload(&self.lease, &old.op_id, &new_entry, now_ms)
                };
                match adopt_res {
                    Ok(_) => {
                        adopted = Some((
                            old.op_id.clone(),
                            ResumeContext {
                                upload_session_url: session_url,
                                bytes_transferred: old.bytes_transferred,
                                session_expires_ms: expires_ms,
                            },
                        ));
                    }
                    Err(err @ StateError::LeaseLost { .. }) => {
                        return Err(self.lease_monitor.map_state_err(err, &self.emitter));
                    }
                    Err(err) => {
                        warn!(
                            old_op_id = %old.op_id,
                            path = %path,
                            error = %err,
                            "failed adopting resumable upload; falling back to fresh copy"
                        );
                    }
                }
            }
        }

        // Abort any remaining stale/superseded-candidate `resumable` rows for `(job_id, path)`.
        let remaining_resumable: Vec<String> = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .list_journal_entries_by_status(&self.job_id, JournalStatus::Resumable)
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.emitter))?
                .into_iter()
                .filter(|r| r.rel_path == *path && r.fencing_token < self.lease.fencing_token)
                .map(|r| r.op_id)
                .collect()
        };
        for stale_op_id in remaining_resumable {
            transition_journal(
                &self.store,
                &self.lease_monitor,
                &stale_op_id,
                JournalStatus::Aborted,
                Some("stale, expired, or changed-source resumable upload aborted"),
                now_ms,
                &self.emitter,
            )?;
        }

        if let Some((_old_id, resume_ctx)) = adopted {
            return Ok(Some(resume_ctx));
        }

        // No adoption occurred: insert the new `Copy` journal row fresh as `InProgress`.
        let mut fresh_entry = template;
        fresh_entry.status = JournalStatus::InProgress;
        self.verify_lease_held()?;
        {
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .insert_journal_entries(&self.lease, &[fresh_entry])
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.emitter))?;
        }
        Ok(None)
    }

    async fn run_create_dir_io(
        &self,
        side: Side,
        path: &RelPath,
    ) -> Result<WorkerSuccess, RunnerError> {
        self.check_lease_and_cancel()?;
        let ep = self.endpoint(side);
        let created = match ep.create_dir_all_with_entry(path).await {
            Ok(entry) => entry,
            Err(err) => {
                self.verify_lease_held()?;
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(WorkerSuccess::SkippedConcurrent { side, reason });
                }
                return Err(RunnerError::Storage(err));
            }
        };
        if created.kind != EntryKind::Directory {
            return Ok(WorkerSuccess::SkippedConcurrent {
                side,
                reason: format!(
                    "created directory '{path}' was concurrently replaced by {:?}",
                    created.kind
                ),
            });
        }
        Ok(WorkerSuccess::CreatedDir {
            side,
            path: path.clone(),
            created,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn run_create_symlink_io(
        &self,
        op_id: &str,
        side: Side,
        path: &RelPath,
        target: &str,
        refreshed_target: &ExpectedEntryState,
    ) -> Result<WorkerSuccess, RunnerError> {
        self.check_lease_and_cancel()?;
        let source_side = side.other();
        let source_ep = self.endpoint(source_side);
        let ep = self.endpoint(side);

        // Re-stat the source symlink before versioning/mutating the target so a retargeted,
        // deleted, or replaced source symlink never commits a stale symlink or baseline (I12).
        let source_pre = match source_ep.stat(path).await? {
            Some(entry)
                if entry.kind == EntryKind::Symlink
                    && entry.symlink_target.as_deref() == Some(target) =>
            {
                entry
            }
            Some(entry) => {
                return Ok(WorkerSuccess::SkippedConcurrent {
                    side: source_side,
                    reason: format!(
                        "source symlink '{path}' changed before CreateSymlink (kind={:?}, target={:?})",
                        entry.kind, entry.symlink_target
                    ),
                });
            }
            None => {
                return Ok(WorkerSuccess::SkippedConcurrent {
                    side: source_side,
                    reason: format!("source symlink '{path}' vanished before CreateSymlink"),
                });
            }
        };

        let mut effective_expected = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;

        if refreshed_target.exists
            && let Some(ref versioning) = self.versioning
        {
            match self
                .move_to_version_folder_fenced(
                    ep.as_ref(),
                    versioning,
                    op_id,
                    path,
                    refreshed_target,
                )
                .await
            {
                Ok(vpath) => {
                    versioned_victim = Some(vpath);
                    effective_expected = ExpectedEntryState::absent();
                }
                Err(RunnerError::Storage(StorageError::PreconditionFailed { reason, .. })) => {
                    return Ok(WorkerSuccess::SkippedConcurrent { side, reason });
                }
                Err(err) => return Err(err),
            }
        }

        self.verify_lease_held()?;
        if self.cancel.is_cancelled() {
            self.best_effort_restore_victim(
                op_id,
                side,
                ep.as_ref(),
                versioned_victim.as_ref(),
                path,
            )
            .await;
            return Err(RunnerError::Cancelled);
        }

        let created = match ep.create_symlink(path, target, &effective_expected).await {
            Ok(entry) => entry,
            Err(StorageError::PreconditionFailed { reason, .. }) => {
                self.verify_lease_held()?;
                self.best_effort_restore_victim(
                    op_id,
                    side,
                    ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;
                return Ok(WorkerSuccess::SkippedConcurrent { side, reason });
            }
            Err(err) => {
                self.verify_lease_held()?;
                self.best_effort_restore_victim(
                    op_id,
                    side,
                    ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;
                return Err(RunnerError::Storage(err));
            }
        };

        // Re-stat the source symlink after target creation before committing baseline so a
        // mid-flight retarget or deletion never marks the stale target synced (I12).
        let verified_source = match source_ep.stat(path).await? {
            Some(post)
                if post.kind == EntryKind::Symlink
                    && post.symlink_target.as_deref() == Some(target)
                    && source_stable_across_read(&source_pre, &post) =>
            {
                Some(Box::new(post))
            }
            _ => None,
        };

        Ok(WorkerSuccess::CreatedSymlink {
            side,
            path: path.clone(),
            target: target.to_owned(),
            created,
            verified_source,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_copy_io(
        &self,
        op_id: &str,
        from: Side,
        to: Side,
        path: &RelPath,
        scanned_source: Option<&FileEntry>,
        refreshed_target: &ExpectedEntryState,
        resume_ctx: Option<ResumeContext>,
    ) -> Result<WorkerSuccess, RunnerError> {
        self.check_lease_and_cancel()?;
        let source_ep = self.endpoint(from);
        let target_ep = self.endpoint(to);
        let source_caps = self.caps(from).clone();
        let target_caps = self.caps(to).clone();

        // Snapshot source immediately before reading and ensure it still matches our scan.
        let Some(source_pre) = source_ep.stat(path).await? else {
            return Ok(WorkerSuccess::SkippedConcurrent {
                side: from,
                reason: "source file vanished before transfer".to_owned(),
            });
        };
        if source_pre.kind != EntryKind::File {
            return Ok(WorkerSuccess::SkippedConcurrent {
                side: from,
                reason: format!(
                    "source entry kind changed to {:?} before transfer",
                    source_pre.kind
                ),
            });
        }
        if let Some(scanned_src) = scanned_source
            && !entry_matches_snapshot(&source_pre, scanned_src)
        {
            return Ok(WorkerSuccess::SkippedConcurrent {
                side: from,
                reason: "source file modified between scan and transfer".to_owned(),
            });
        }

        // Verify lease & cancellation immediately before any target versioning/mutation (I12).
        self.check_lease_and_cancel()?;

        // Versioning before destructive overwrite (§8.4).
        let mut effective_expected_target = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;
        if refreshed_target.exists
            && let Some(ref versioning) = self.versioning
        {
            match self
                .move_to_version_folder_fenced(
                    target_ep.as_ref(),
                    versioning,
                    op_id,
                    path,
                    refreshed_target,
                )
                .await
            {
                Ok(vpath) => {
                    versioned_victim = Some(vpath);
                    effective_expected_target = ExpectedEntryState::absent();
                }
                Err(RunnerError::Storage(StorageError::PreconditionFailed { reason, .. })) => {
                    return Ok(WorkerSuccess::SkippedConcurrent { side: to, reason });
                }
                Err(err) => return Err(err),
            }
        }

        // Determine streaming hash algorithm according to VerifyPolicy, CompareMethod, and capabilities.
        let verify_policy = self.verify_policy;
        let stream_hash_alg = select_transfer_hash_alg(
            verify_policy,
            self.compare_method,
            &source_caps,
            &target_caps,
        );
        let stream_state = StreamHashState::new(stream_hash_alg);

        self.verify_lease_held()?;
        if self.cancel.is_cancelled() {
            self.best_effort_restore_victim(
                op_id,
                to,
                target_ep.as_ref(),
                versioned_victim.as_ref(),
                path,
            )
            .await;
            return Err(RunnerError::Cancelled);
        }

        let mut raw_stream = match source_ep.read_stream(path, 0).await {
            Ok(s) => s,
            Err(err) => {
                self.verify_lease_held()?;
                self.best_effort_restore_victim(
                    op_id,
                    to,
                    target_ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;
                if self.cancel.is_cancelled() {
                    return Err(RunnerError::Cancelled);
                }
                return Err(RunnerError::Storage(err));
            }
        };

        // When resuming an adopted upload at `offset > 0`, advance `raw_stream` across
        // `[0..offset)` in bounded 64 KiB chunks so `StreamHashState` hashes the full file
        // while `write_stream` transmits only the remaining suffix `[offset..total_size)`.
        if let Some(ref rctx) = resume_ctx {
            let mut remaining_prefix = rctx.bytes_transferred;
            let mut prefix_buf = vec![0u8; 64 * 1024];
            let mut last_emitted = 0;
            let mut last_emitted_at = Instant::now();
            while remaining_prefix > 0 {
                if self.cancel.is_cancelled() {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        to,
                        target_ep.as_ref(),
                        versioned_victim.as_ref(),
                        path,
                    )
                    .await;
                    return Err(RunnerError::Cancelled);
                }
                let to_read = usize::try_from(remaining_prefix)
                    .unwrap_or(prefix_buf.len())
                    .min(prefix_buf.len());
                let n = raw_stream
                    .read(&mut prefix_buf[..to_read])
                    .await
                    .map_err(|err| {
                        RunnerError::Storage(StorageError::Transient(format!(
                            "failed hashing resumed source prefix for '{path}': {err}"
                        )))
                    })?;
                if n == 0 {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        to,
                        target_ep.as_ref(),
                        versioned_victim.as_ref(),
                        path,
                    )
                    .await;
                    return Ok(WorkerSuccess::SkippedConcurrent {
                        side: from,
                        reason: "source file truncated below resumable upload offset".to_owned(),
                    });
                }
                stream_state.update_prefix(&prefix_buf[..n]);
                remaining_prefix = remaining_prefix.saturating_sub(n as u64);
                let bytes_hashed = rctx.bytes_transferred - remaining_prefix;
                if remaining_prefix == 0
                    || bytes_hashed - last_emitted >= PROGRESS_EMIT_STEP_BYTES
                    || last_emitted_at.elapsed() >= PROGRESS_EMIT_INTERVAL
                {
                    last_emitted = bytes_hashed;
                    last_emitted_at = Instant::now();
                    self.emitter.emit(ExecutionEvent::ResumeHashProgress {
                        op_id: op_id.to_owned(),
                        path: path.clone(),
                        bytes_hashed,
                        resume_offset: rctx.bytes_transferred,
                        total_bytes: source_pre.size,
                    });
                }
            }
        }

        // Re-verify lease & cancellation after opening source stream and strictly before write_stream.
        self.verify_lease_held()?;
        if self.cancel.is_cancelled() {
            self.best_effort_restore_victim(
                op_id,
                to,
                target_ep.as_ref(),
                versioned_victim.as_ref(),
                path,
            )
            .await;
            return Err(RunnerError::Cancelled);
        }

        let wrapped_stream: BoxAsyncRead = Box::pin(HashingProgressStream::new(
            raw_stream,
            Arc::clone(&stream_state),
            op_id.to_owned(),
            path.clone(),
            source_pre.size,
            self.emitter.clone(),
            self.cancel.clone(),
        ));

        // Build checkpoint callback sealing upload_session_url (when a session_protector is
        // configured) and persisting progress/expiry without wiping existing envelopes.
        let on_checkpoint = {
            let lease_store = Arc::clone(&self.store);
            let lease_mon = self.lease_monitor.clone();
            let job_id_owned = self.job_id.clone();
            let run_id_owned = self.run_id.clone();
            let op_id_owned = op_id.to_owned();
            let now_override = self.now_ms_override;
            let cancel_tok = self.cancel.clone();
            let emitter = self.emitter.clone();
            let session_protector = self.session_protector.clone();

            CheckpointCallback::new(move |rctx| {
                let lease_store = Arc::clone(&lease_store);
                let lease_mon = lease_mon.clone();
                let job_id_owned = job_id_owned.clone();
                let run_id_owned = run_id_owned.clone();
                let op_id_owned = op_id_owned.clone();
                let cancel_tok = cancel_tok.clone();
                let emitter = emitter.clone();
                let session_protector = session_protector.clone();
                async move {
                    if lease_mon.verify(&lease_store, &emitter).is_err() {
                        return Err(StorageError::Transient(
                            "lease lost during upload checkpoint".to_owned(),
                        ));
                    }
                    let sealed_enc = if let Some(ref protector) = session_protector {
                        match protector.seal(
                            &job_id_owned,
                            &run_id_owned,
                            &op_id_owned,
                            &rctx.upload_session_url,
                        ) {
                            Ok(bytes) => Some(bytes),
                            Err(err) => {
                                return Err(StorageError::Transient(format!(
                                    "failed to seal upload session URL at checkpoint: {err}"
                                )));
                            }
                        }
                    } else {
                        None
                    };
                    let now_ms = now_override.unwrap_or_else(current_unix_ms);
                    {
                        let mut guard = lease_store.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Err(err) = guard.checkpoint_upload_progress(
                            lease_mon.lease(),
                            &op_id_owned,
                            rctx.bytes_transferred,
                            sealed_enc.as_deref(),
                            Some(rctx.session_expires_ms),
                            now_ms,
                        ) {
                            if let StateError::LeaseLost {
                                ref job_id,
                                fencing_token,
                            } = err
                            {
                                lease_mon.mark_lost(job_id.clone(), fencing_token, &emitter);
                            }
                            return Err(StorageError::Transient(format!(
                                "failed to checkpoint upload progress: {err}"
                            )));
                        }
                    }
                    if cancel_tok.is_cancelled() {
                        return Err(StorageError::Transient(
                            "cancelled during upload checkpoint".to_owned(),
                        ));
                    }
                    Ok(())
                }
            })
        };

        // Build PreCommitHook source stability, lease fencing, and dual-write pre-commit
        // `expected_hash` persistence guard (§7.4, §8.2, I3 & I12).
        let source_mutated = Arc::new(AtomicBool::new(false));
        let commit_started = Arc::new(AtomicBool::new(false));
        let source_hash_cell: Arc<Mutex<Option<ContentHash>>> = Arc::new(Mutex::new(None));
        let source_post_etag_cell: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let before_commit = {
            let src_ep = Arc::clone(&source_ep);
            let src_path = path.clone();
            let src_pre = source_pre.clone();
            let st = Arc::clone(&stream_state);
            let mutated_flag = Arc::clone(&source_mutated);
            let commit_started_hook = Arc::clone(&commit_started);
            let hash_out = Arc::clone(&source_hash_cell);
            let post_etag_out = Arc::clone(&source_post_etag_cell);
            let cancel_tok = self.cancel.clone();
            let lease_store = Arc::clone(&self.store);
            let lease_mon = self.lease_monitor.clone();
            let emitter = self.emitter.clone();
            let op_id_owned = op_id.to_owned();
            let now_override = self.now_ms_override;

            PreCommitHook::new(move || async move {
                // Verify active SQLite fencing lease & self-fence monitor before target commit (I12).
                if lease_mon.verify(&lease_store, &emitter).is_err() {
                    return Err(StorageError::Transient(
                        "lease lost before target commit".to_owned(),
                    ));
                }

                if cancel_tok.is_cancelled() {
                    return Err(StorageError::Transient(
                        "cancelled before target commit".to_owned(),
                    ));
                }

                let read_bytes = st.bytes_read();
                if read_bytes != src_pre.size {
                    mutated_flag.store(true, Ordering::Release);
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: format!(
                            "source byte count changed mid-read (expected {}, read {})",
                            src_pre.size, read_bytes
                        ),
                    });
                }

                let post_stat = src_ep.stat(&src_path).await?;
                // Re-verify active lease and cancellation AFTER async source.stat() and strictly
                // BEFORE persisting expected_hash / returning Ok(hash) into target commit (I12).
                if lease_mon.verify(&lease_store, &emitter).is_err() {
                    return Err(StorageError::Transient(
                        "lease lost before target commit".to_owned(),
                    ));
                }
                if cancel_tok.is_cancelled() {
                    return Err(StorageError::Transient(
                        "cancelled before target commit".to_owned(),
                    ));
                }

                let stable = post_stat
                    .as_ref()
                    .is_some_and(|post| source_stable_across_read(&src_pre, post));
                if !stable {
                    mutated_flag.store(true, Ordering::Release);
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: "source modified during read".to_owned(),
                    });
                }

                let computed = st.finalize_hash();
                // Dual-Write Pre-Commit Hash Persistence (Invariant I3): durably persist
                // `expected_hash` onto the active `in_progress` journal row strictly BEFORE
                // atomic target commit so Case A recovery can verify exact committed bytes
                // even if the source mutates or vanishes after a crash.
                if let Some(ref hash) = computed {
                    let now_ms = now_override.unwrap_or_else(current_unix_ms);
                    let mut guard = lease_store.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Err(err) = guard.set_journal_expected_hash(
                        lease_mon.lease(),
                        &op_id_owned,
                        hash,
                        now_ms,
                    ) {
                        if let StateError::LeaseLost {
                            ref job_id,
                            fencing_token,
                        } = err
                        {
                            lease_mon.mark_lost(job_id.clone(), fencing_token, &emitter);
                        }
                        return Err(StorageError::Transient(format!(
                            "failed to persist expected_hash before target commit: {err}"
                        )));
                    }
                }
                {
                    let mut guard = hash_out.lock().unwrap_or_else(PoisonError::into_inner);
                    (*guard).clone_from(&computed);
                }
                if let Some(ref post) = post_stat
                    && post.etag != src_pre.etag
                {
                    let mut guard = post_etag_out.lock().unwrap_or_else(PoisonError::into_inner);
                    (*guard).clone_from(&post.etag);
                }
                // Record that `before_commit` approved target commit so any subsequent failure
                // under cancellation transitions the journal row to `ReconcileRequired` rather
                // than `Aborted`/`Resumable` (Invariant I3/I4).
                commit_started_hook.store(true, Ordering::Release);
                Ok(computed)
            })
        };

        let write_res = target_ep
            .write_stream(
                op_id,
                path,
                source_pre.size,
                source_pre.mtime_ms,
                wrapped_stream,
                Some(&effective_expected_target),
                verify_policy,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await;
        let receipt = match write_res {
            Ok(r) => r,
            Err(err) => {
                // Verify lease BEFORE attempting any victim-restore endpoint mutation (Invariant I12).
                self.verify_lease_held()?;

                // Restore any versioned victim on write failure if the target slot is still vacant.
                self.best_effort_restore_victim(
                    op_id,
                    to,
                    target_ep.as_ref(),
                    versioned_victim.as_ref(),
                    path,
                )
                .await;

                if self.cancel.is_cancelled() {
                    if commit_started.load(Ordering::Acquire) {
                        self.commit_uncertain_ops
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(op_id.to_owned());
                    }
                    return Err(RunnerError::Cancelled);
                }

                let mut is_source_mutated = source_mutated.load(Ordering::Acquire);
                // On real filesystems (`LocalEndpoint`), a mid-read source size growth/shrink
                // causes `write_stream` to return `VerificationMismatch` before invoking
                // `before_commit`. Re-stat source to classify live source edits accurately (I12).
                if !is_source_mutated
                    && (matches!(err, StorageError::VerificationMismatch { .. })
                        || stream_state.bytes_read() != source_pre.size)
                    && let Ok(post_opt) = source_ep.stat(path).await
                {
                    let stable = post_opt
                        .as_ref()
                        .is_some_and(|post| source_stable_across_read(&source_pre, post));
                    if !stable {
                        is_source_mutated = true;
                    }
                }

                if is_source_mutated {
                    return Ok(WorkerSuccess::SkippedConcurrent {
                        side: from,
                        reason: "source modified during read".to_owned(),
                    });
                }
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(WorkerSuccess::SkippedConcurrent { side: to, reason });
                }
                return Err(RunnerError::Storage(err));
            }
        };

        // Post-copy defense-in-depth verification (§8.3).
        if receipt.bytes_written != source_pre.size {
            self.verify_lease_held()?;
            self.cleanup_unverified_target(
                op_id,
                to,
                target_ep.as_ref(),
                path,
                &receipt.entry,
                refreshed_target.exists,
                versioned_victim.as_ref(),
            )
            .await;
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{} bytes", source_pre.size),
                actual: format!("{} bytes", receipt.bytes_written),
            }));
        }

        let source_hash = {
            let guard = source_hash_cell
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.clone()
        };
        if verify_policy != VerifyPolicy::SizeOnly && source_hash.is_none() {
            self.verify_lease_held()?;
            self.cleanup_unverified_target(
                op_id,
                to,
                target_ep.as_ref(),
                path,
                &receipt.entry,
                refreshed_target.exists,
                versioned_victim.as_ref(),
            )
            .await;
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: "source pre-commit hash".to_owned(),
                actual: "missing (before_commit did not run)".to_owned(),
            }));
        }

        let mut target_verified_hash = receipt.verified_hash.clone();
        if verify_policy == VerifyPolicy::VerifyReadBack {
            if let Some(ref src_h) = source_hash {
                let already_matched_alg = target_verified_hash
                    .as_ref()
                    .is_some_and(|tgt_h| tgt_h.alg == src_h.alg);
                if !already_matched_alg {
                    let readback_res = if target_caps.supported_hashes.contains(&src_h.alg) {
                        match target_ep.compute_hash(path, src_h.alg).await {
                            Ok(h) => Ok(h),
                            Err(StorageError::Unsupported { .. }) => {
                                read_back_hash(target_ep.as_ref(), path, src_h.alg, &self.cancel)
                                    .await
                            }
                            Err(err) => Err(RunnerError::Storage(err)),
                        }
                    } else {
                        read_back_hash(target_ep.as_ref(), path, src_h.alg, &self.cancel).await
                    };
                    match readback_res {
                        Ok(h) => {
                            target_verified_hash = Some(h);
                        }
                        Err(err) => {
                            self.verify_lease_held()?;
                            let cleaned_up = self
                                .cleanup_unverified_target(
                                    op_id,
                                    to,
                                    target_ep.as_ref(),
                                    path,
                                    &receipt.entry,
                                    refreshed_target.exists,
                                    versioned_victim.as_ref(),
                                )
                                .await;
                            if self.cancel.is_cancelled() {
                                if !cleaned_up {
                                    self.commit_uncertain_ops
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner)
                                        .insert(op_id.to_owned());
                                }
                                return Err(RunnerError::Cancelled);
                            }
                            return Err(err);
                        }
                    }
                }
                // Fail closed under `VerifyReadBack`: target read-back hash MUST exist and match
                // both the exact algorithm and digest of `source_hash` before committing baseline.
                let matched = target_verified_hash.as_ref() == Some(src_h);
                if !matched {
                    self.verify_lease_held()?;
                    self.cleanup_unverified_target(
                        op_id,
                        to,
                        target_ep.as_ref(),
                        path,
                        &receipt.entry,
                        refreshed_target.exists,
                        versioned_victim.as_ref(),
                    )
                    .await;
                    let actual_desc = target_verified_hash.as_ref().map_or_else(
                        || "missing".to_owned(),
                        |tgt_h| {
                            if tgt_h.alg == src_h.alg {
                                tgt_h.value.clone()
                            } else {
                                format!("{:?}:{}", tgt_h.alg, tgt_h.value)
                            }
                        },
                    );
                    let expected_desc = if target_verified_hash
                        .as_ref()
                        .is_some_and(|tgt_h| tgt_h.alg != src_h.alg)
                    {
                        format!("{:?}:{}", src_h.alg, src_h.value)
                    } else {
                        src_h.value.clone()
                    };
                    return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: expected_desc,
                        actual: actual_desc,
                    }));
                }
            }
        } else if verify_policy == VerifyPolicy::StreamHash
            && let (Some(src_h), Some(tgt_h)) = (&source_hash, &target_verified_hash)
            && src_h.alg == tgt_h.alg
            && src_h.value != tgt_h.value
        {
            self.verify_lease_held()?;
            self.cleanup_unverified_target(
                op_id,
                to,
                target_ep.as_ref(),
                path,
                &receipt.entry,
                refreshed_target.exists,
                versioned_victim.as_ref(),
            )
            .await;
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: src_h.value.clone(),
                actual: tgt_h.value.clone(),
            }));
        }

        let verified_hash = select_baseline_hash(
            target_verified_hash.as_ref(),
            source_hash.as_ref(),
            source_pre.hash.as_ref(),
            receipt.entry.hash.as_ref(),
            stream_hash_alg,
            &source_caps,
            &target_caps,
        );

        let mut updated_source = source_pre;
        if let Some(graduated_etag) = source_post_etag_cell
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            updated_source.etag = Some(graduated_etag);
        }
        if updated_source.hash.is_none() {
            updated_source.hash.clone_from(&verified_hash);
        }
        let mut updated_target = receipt.entry;
        if updated_target.hash.is_none() {
            updated_target.hash.clone_from(&verified_hash);
        }

        Ok(WorkerSuccess::Copied {
            from,
            to,
            path: path.clone(),
            updated_source: Box::new(updated_source),
            updated_target: Box::new(updated_target),
            bytes_written: receipt.bytes_written,
            verified_hash,
        })
    }

    async fn run_delete_io(
        &self,
        op_id: &str,
        side: Side,
        path: &RelPath,
        kind: EntryKind,
        refreshed_target: &ExpectedEntryState,
        pre_replace: bool,
    ) -> Result<WorkerSuccess, RunnerError> {
        self.check_lease_and_cancel()?;
        let ep = self.endpoint(side);

        // Stage 5 directory deletes MUST ALWAYS use non-recursive `delete_entry_if_unchanged`
        // (`rmdir` semantics, `docs/specs/engine.md` §6.7.5) so a skipped Stage 4 child delete or
        // concurrently created file inside `path` is never swept out of the working tree!
        let use_versioning = self.versioning.is_some() && kind != EntryKind::Directory;

        if use_versioning {
            if let Some(ref versioning) = self.versioning {
                match self
                    .move_to_version_folder_fenced(
                        ep.as_ref(),
                        versioning,
                        op_id,
                        path,
                        refreshed_target,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(WorkerSuccess::SkippedConcurrent { side, reason });
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            self.verify_lease_held()?;
            if let Err(err) = ep.delete_entry_if_unchanged(path, refreshed_target).await {
                self.verify_lease_held()?;
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(WorkerSuccess::SkippedConcurrent { side, reason });
                }
                return Err(RunnerError::Storage(err));
            }
        }

        Ok(WorkerSuccess::Deleted {
            side,
            path: path.clone(),
            pre_replace,
        })
    }

    async fn run_worker_job(
        &self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        job: WorkerJob,
        step_now_ms: i64,
    ) -> Result<WorkerSuccess, RunnerError> {
        match job {
            WorkerJob::CreateDir { side, path } => self.run_create_dir_io(side, &path).await,
            WorkerJob::CreateSymlink {
                side,
                path,
                target,
                refreshed_target,
            } => {
                self.run_create_symlink_io(op_id, side, &path, &target, &refreshed_target)
                    .await
            }
            WorkerJob::Copy {
                from,
                to,
                path,
                scanned_source,
                refreshed_target,
                deferred_journal_template,
            } => {
                let resume_ctx = if let Some(template) = deferred_journal_template {
                    let adopted = self
                        .prepare_copy_with_optional_adoption(op_id, action, *template, step_now_ms)
                        .await?;
                    self.emitter.emit(ExecutionEvent::ActionStarted {
                        op_index,
                        op_id: op_id.to_owned(),
                        path: action.primary_path().clone(),
                    });
                    adopted
                } else {
                    None
                };
                self.run_copy_io(
                    op_id,
                    from,
                    to,
                    &path,
                    scanned_source.as_deref(),
                    &refreshed_target,
                    resume_ctx,
                )
                .await
            }
            WorkerJob::Delete {
                side,
                path,
                kind,
                refreshed_target,
                pre_replace,
            } => {
                self.run_delete_io(op_id, side, &path, kind, &refreshed_target, pre_replace)
                    .await
            }
        }
    }
}

struct ExecutionContext<'a> {
    env: Arc<WorkerEnv>,
    store: &'a Arc<Mutex<StateStore>>,
    lease_monitor: &'a LeaseMonitor,
    lease: &'a JobLease,
    run_id: &'a str,
    job8: &'a str,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    left_caps: EndpointCapabilities,
    right_caps: EndpointCapabilities,
    left_snapshot: EndpointSnapshot,
    right_snapshot: EndpointSnapshot,
    live_baseline: BaselineMap,
    versioning: Option<&'a ActiveVersioning>,
    options: &'a SyncOptions,
    group_remaining: HashMap<String, usize>,
    group_mutations: HashMap<String, Vec<BaselineMutation>>,
    failed_groups: HashSet<String>,
    pending_target_ops: HashMap<(Side, RelPath), usize>,
    pending_leaf_move_from: HashMap<(Side, RelPath), usize>,
    refreshed_etags: HashMap<(Side, RelPath), (Option<String>, Option<String>)>,
    swap_origins: HashMap<(Side, RelPath), RelPath>,
    swap_baseline_snapshot: HashMap<RelPath, BaselineEntry>,
    counters: SyncRunCounters,
    actions_executed: usize,
    actions_skipped_concurrent: usize,
    actions_failed: usize,
    first_error: Option<String>,
    audit_events: Vec<NewAuditEvent>,
    audit_seq: u64,
    action_reasons: HashMap<usize, DecisionReason>,
}

impl ExecutionContext<'_> {
    fn endpoint(&self, side: Side) -> Arc<dyn StorageEndpoint> {
        match side {
            Side::Left => Arc::clone(&self.left),
            Side::Right => Arc::clone(&self.right),
        }
    }

    fn caps(&self, side: Side) -> &EndpointCapabilities {
        match side {
            Side::Left => &self.left_caps,
            Side::Right => &self.right_caps,
        }
    }

    fn snapshot(&self, side: Side) -> &EndpointSnapshot {
        match side {
            Side::Left => &self.left_snapshot,
            Side::Right => &self.right_snapshot,
        }
    }

    fn snapshot_mut(&mut self, side: Side) -> &mut EndpointSnapshot {
        match side {
            Side::Left => &mut self.left_snapshot,
            Side::Right => &mut self.right_snapshot,
        }
    }

    fn now_ms(&self) -> i64 {
        self.options.now_ms_override.unwrap_or_else(current_unix_ms)
    }

    fn mark_group_failed(&mut self, action: &Action) {
        if let Some(gid) = action.action_group_id() {
            self.failed_groups.insert(gid.to_owned());
            self.group_mutations.remove(gid);
        }
    }

    fn consume_pending_op(&mut self, action: &Action) {
        let decrement = |map: &mut HashMap<(Side, RelPath), usize>, side: Side, path: &RelPath| {
            let key = (side, path.clone());
            if let Some(cnt) = map.get_mut(&key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&key);
                }
            }
        };
        match action {
            Action::Copy { to, path, .. } => decrement(&mut self.pending_target_ops, *to, path),
            Action::CreateSymlink { side, path, .. } | Action::Delete { side, path, .. } => {
                decrement(&mut self.pending_target_ops, *side, path);
            }
            Action::Move {
                side, from, kind, ..
            } if *kind != EntryKind::Directory => {
                decrement(&mut self.pending_leaf_move_from, *side, from);
            }
            _ => {}
        }
    }

    fn has_pending_target_op(&self, side: Side, path: &RelPath) -> bool {
        self.pending_target_ops
            .get(&(side, path.clone()))
            .copied()
            .unwrap_or(0)
            > 0
    }

    fn has_pending_descendant_followup(&self, side: Side, path: &RelPath) -> bool {
        self.has_pending_target_op(side, path)
            || self
                .pending_leaf_move_from
                .get(&(side, path.clone()))
                .copied()
                .unwrap_or(0)
                > 0
    }

    fn complete_op_and_maybe_commit(
        &mut self,
        op_id: &str,
        action: &Action,
        mutations: Vec<BaselineMutation>,
    ) -> Result<(), RunnerError> {
        // Ensure a heartbeat-self-fenced run never commits baseline or `Done` to SQLite (I12).
        self.verify_lease_held()?;
        let now_ms = self.now_ms();
        let to_commit = if let Some(gid) = action.action_group_id() {
            self.group_mutations
                .entry(gid.to_owned())
                .or_default()
                .extend(mutations);
            let remaining = self.group_remaining.get_mut(gid).map_or(0, |rem| {
                *rem = rem.saturating_sub(1);
                *rem
            });
            if remaining == 0 {
                self.group_mutations.remove(gid).unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            mutations
        };

        {
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .complete_journal_op_with_baseline(
                    self.lease,
                    op_id,
                    JournalStatus::Done,
                    &to_commit,
                    now_ms,
                )
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.options.emitter))?;
        }

        // Keep in-memory baseline mirror aligned with committed SQLite mutations.
        for mutation in to_commit {
            match mutation {
                BaselineMutation::Upsert(entry) => {
                    self.live_baseline.insert(entry.path.clone(), entry);
                }
                BaselineMutation::Delete(path) => {
                    self.live_baseline.remove(&path);
                }
                BaselineMutation::RefreshFileIds {
                    path,
                    left_file_id,
                    right_file_id,
                    synced_at_ms,
                } => {
                    if let Some(existing) = self.live_baseline.get_mut(&path) {
                        existing.left_file_id = left_file_id;
                        existing.right_file_id = right_file_id;
                        existing.synced_at_ms = synced_at_ms;
                    }
                }
            }
        }

        Ok(())
    }

    fn push_action_audit(
        &mut self,
        op_index: usize,
        action: &Action,
        outcome: AuditOutcome,
        detail: Option<&str>,
        timestamp_ms: i64,
    ) {
        let seq = self.audit_seq;
        self.audit_seq += 1;

        let reason = self
            .action_reasons
            .get(&op_index)
            .cloned()
            .unwrap_or_else(|| default_reason_for_action(action));
        let detail_json = detail.map(|msg| serde_json::json!({ "message": msg }).to_string());

        self.audit_events.push(NewAuditEvent {
            seq,
            rel_path: action.primary_path().clone(),
            decision_reason: reason,
            action_summary: Some(summarize_action(action)),
            outcome,
            detail_json,
            timestamp_ms,
        });
    }

    /// Aborts all remaining unstarted `'pending'` journal rows and inserts `'aborted'` rows for
    /// deferred resumable candidates in **one atomic fenced SQLite transaction**
    /// (`docs/specs/state.md` §7.4, Invariant I12).
    fn bulk_abort_remaining_cancelled_ops(
        &mut self,
        deferred_ops: Vec<PlannedOp>,
    ) -> Result<(), RunnerError> {
        self.verify_lease_held()?;
        let now_ms = self.now_ms();
        let reason = "run cancelled before starting operation";
        let deferred_entries: Vec<NewJournalEntry> = deferred_ops
            .into_iter()
            .map(|(op_index, op_id, action)| {
                let mut entry = build_pending_journal_entry(
                    self.run_id,
                    op_index as u64,
                    &op_id,
                    &action,
                    &self.left_snapshot,
                    &self.right_snapshot,
                    now_ms,
                );
                entry.status = JournalStatus::Aborted;
                entry.last_error = Some(reason.to_owned());
                entry
            })
            .collect();
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .bulk_abort_unstarted_ops(
                self.lease,
                self.run_id,
                None,
                &deferred_entries,
                reason,
                now_ms,
            )
            .map_err(|err| self.lease_monitor.map_state_err(err, &self.options.emitter))?;
        Ok(())
    }

    fn abort_unstarted_op(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        reason: &str,
        audit_detail: Option<&str>,
        deferred_resumable_ops: &mut HashSet<String>,
    ) -> Result<(), RunnerError> {
        let now_ms = self.now_ms();
        if deferred_resumable_ops.remove(op_id) {
            let mut aborted_entry = build_pending_journal_entry(
                self.run_id,
                op_index as u64,
                op_id,
                action,
                &self.left_snapshot,
                &self.right_snapshot,
                now_ms,
            );
            aborted_entry.status = JournalStatus::Aborted;
            aborted_entry.last_error = Some(reason.to_owned());
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .insert_journal_entries(self.lease, &[aborted_entry])
                .map_err(|err| self.lease_monitor.map_state_err(err, &self.options.emitter))?;
        } else if let Err(err @ RunnerError::LeaseLost { .. }) = transition_journal(
            self.store,
            self.lease_monitor,
            op_id,
            JournalStatus::Aborted,
            Some(reason),
            now_ms,
            &self.options.emitter,
        ) {
            return Err(err);
        }
        if let Some(detail) = audit_detail {
            self.push_action_audit(
                op_index,
                action,
                AuditOutcome::Skipped,
                Some(detail),
                now_ms,
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_worker_success(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        success: WorkerSuccess,
    ) -> Result<OpOutcome, RunnerError> {
        match success {
            WorkerSuccess::CreatedDir {
                side,
                path,
                created,
            } => {
                self.snapshot_mut(side)
                    .entries
                    .insert(path.clone(), created.clone());
                let now_ms = self.now_ms();
                let mut mutations = Vec::new();
                if let Some(other_entry) = self.snapshot(side.other()).entries.get(&path)
                    && other_entry.kind == EntryKind::Directory
                {
                    let (left_e, right_e) = order_pair(side, &created, other_entry);
                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                        &path, left_e, right_e, None, now_ms,
                    )));
                }
                self.complete_op_and_maybe_commit(op_id, action, mutations)?;
                self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
                Ok(OpOutcome::Executed)
            }
            WorkerSuccess::CreatedSymlink {
                side,
                path,
                target,
                created,
                verified_source,
            } => {
                self.snapshot_mut(side)
                    .entries
                    .insert(path.clone(), created.clone());
                self.counters.files_copied += 1;
                let now_ms = self.now_ms();
                let mut mutations = Vec::new();
                if let Some(other_entry) = verified_source
                    && other_entry.kind == EntryKind::Symlink
                    && other_entry.symlink_target.as_deref() == Some(target.as_str())
                {
                    let other_entry = *other_entry;
                    self.snapshot_mut(side.other())
                        .entries
                        .insert(path.clone(), other_entry.clone());
                    let (left_e, right_e) = order_pair(side, &created, &other_entry);
                    mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                        &path, left_e, right_e, None, now_ms,
                    )));
                }
                self.complete_op_and_maybe_commit(op_id, action, mutations)?;
                self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
                Ok(OpOutcome::Executed)
            }
            WorkerSuccess::Copied {
                from,
                to,
                path,
                updated_source,
                updated_target,
                bytes_written,
                verified_hash,
            } => {
                let updated_source = *updated_source;
                let updated_target = *updated_target;
                self.snapshot_mut(from)
                    .entries
                    .insert(path.clone(), updated_source.clone());
                self.snapshot_mut(to)
                    .entries
                    .insert(path.clone(), updated_target.clone());
                self.counters.files_copied += 1;
                self.counters.bytes_transferred = self
                    .counters
                    .bytes_transferred
                    .saturating_add(bytes_written);

                let now_ms = self.now_ms();
                let (left_e, right_e) = order_pair(from, &updated_source, &updated_target);
                let baseline_entry =
                    build_baseline_entry(&path, left_e, right_e, verified_hash, now_ms);

                // Verify lease before persisting final progress or committing baseline (Invariant I12).
                self.verify_lease_held()?;

                // Persist final `bytes_transferred` on the transfer_journal row before completion.
                {
                    let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .checkpoint_upload_progress(
                            self.lease,
                            op_id,
                            bytes_written,
                            None,
                            None,
                            now_ms,
                        )
                        .map_err(|err| {
                            self.lease_monitor.map_state_err(err, &self.options.emitter)
                        })?;
                }

                self.complete_op_and_maybe_commit(
                    op_id,
                    action,
                    vec![BaselineMutation::Upsert(baseline_entry)],
                )?;
                self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
                Ok(OpOutcome::Executed)
            }
            WorkerSuccess::Deleted {
                side,
                path,
                pre_replace,
            } => {
                self.snapshot_mut(side).entries.remove(&path);
                if !pre_replace {
                    self.counters.files_deleted += 1;
                }
                let now_ms = self.now_ms();
                // Always emit `BaselineMutation::Delete(path)`:
                // - For standalone deletes (including ungrouped Stage 1 case-collision `pre_replace: true`
                //   deletes like `A.txt` before `Copy(a.txt)`), this removes the deleted path immediately.
                // - For grouped same-path replacements (`action_group_id.is_some()`), this queues inside
                //   `group_mutations` and commits atomically alongside the follow-up `Upsert(path)`.
                let mutations = vec![BaselineMutation::Delete(path)];
                self.complete_op_and_maybe_commit(op_id, action, mutations)?;
                self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
                Ok(OpOutcome::Executed)
            }
            WorkerSuccess::SkippedConcurrent { side, reason } => {
                Ok(OpOutcome::SkippedConcurrent { side, reason })
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn finalize_action_result(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        action_result: Result<OpOutcome, RunnerError>,
        executed_op_indices: &mut HashSet<usize>,
        cancelled: &mut bool,
    ) -> Result<(), RunnerError> {
        match action_result {
            Ok(OpOutcome::Executed) => {
                self.actions_executed += 1;
                executed_op_indices.insert(op_index);
                self.options.emitter.emit(ExecutionEvent::ActionCompleted {
                    op_index,
                    op_id: op_id.to_owned(),
                    path: action.primary_path().clone(),
                });
            }
            Ok(OpOutcome::SkippedConcurrent { side, reason }) => {
                self.actions_skipped_concurrent += 1;
                self.mark_group_failed(action);
                let now_ms = self.now_ms();
                let needs_reconcile_after_restore = self
                    .env
                    .restored_non_mtime_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let victim_unrestored = self
                    .env
                    .unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let next_status = if needs_reconcile_after_restore || victim_unrestored {
                    JournalStatus::ReconcileRequired
                } else {
                    JournalStatus::Aborted
                };
                transition_journal(
                    self.store,
                    self.lease_monitor,
                    op_id,
                    next_status,
                    Some(&reason),
                    now_ms,
                    &self.options.emitter,
                )?;
                self.options
                    .emitter
                    .emit(ExecutionEvent::SkippedConcurrentModification {
                        op_id: op_id.to_owned(),
                        side,
                        path: action.primary_path().clone(),
                    });
                self.push_action_audit(
                    op_index,
                    action,
                    AuditOutcome::Skipped,
                    Some(&reason),
                    now_ms,
                );
            }
            Err(err @ RunnerError::LeaseLost { .. }) => {
                self.env
                    .restored_non_mtime_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                self.env
                    .unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                self.env
                    .commit_uncertain_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                return Err(err);
            }
            Err(RunnerError::Cancelled) => {
                // If cancellation was triggered by heartbeat self-fencing or lease takeover,
                // immediately surface LeaseLost without touching SQLite or endpoints.
                self.verify_lease_held()?;

                *cancelled = true;
                self.mark_group_failed(action);
                let now_ms = self.now_ms();
                let needs_reconcile_after_restore = self
                    .env
                    .restored_non_mtime_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let victim_unrestored = self
                    .env
                    .unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let commit_uncertain = self
                    .env
                    .commit_uncertain_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let force_reconcile =
                    needs_reconcile_after_restore || victim_unrestored || commit_uncertain;
                let reconcile_reason = if commit_uncertain {
                    Some(
                        "cancelled after target commit started; left reconcile_required for startup reconciliation",
                    )
                } else if victim_unrestored {
                    Some(
                        "cancelled after victim restore failed; left reconcile_required for startup reconciliation",
                    )
                } else if needs_reconcile_after_restore {
                    Some("cancelled after restoring victim on !preserves_mtime endpoint")
                } else {
                    None
                };
                let preserved_resumable = finalize_cancelled_in_progress_op(
                    self.store,
                    self.lease_monitor,
                    op_id,
                    reconcile_reason,
                    now_ms,
                    &self.options.emitter,
                )?;
                if !preserved_resumable
                    && !force_reconcile
                    && let Action::Copy { to, path, .. } = action
                    && self.verify_lease_held().is_ok()
                {
                    let _ = sumsync_storage::with_uncancellable_cleanup(
                        self.endpoint(*to).cleanup_temp_file(path, op_id),
                    )
                    .await;
                }
                let audit_msg = if commit_uncertain {
                    "cancelled after target commit started; left reconcile_required for startup reconciliation"
                } else if victim_unrestored {
                    "cancelled after victim restore failed; left reconcile_required for startup reconciliation"
                } else if needs_reconcile_after_restore {
                    "cancelled after restoring victim on !preserves_mtime endpoint; left reconcile_required for startup reconciliation"
                } else if preserved_resumable {
                    "cancelled during execution; valid resumable upload session preserved"
                } else {
                    "cancelled during execution"
                };
                self.push_action_audit(
                    op_index,
                    action,
                    AuditOutcome::Skipped,
                    Some(audit_msg),
                    now_ms,
                );
                self.options.emitter.emit(ExecutionEvent::ActionCancelled {
                    op_index,
                    op_id: op_id.to_owned(),
                    path: action.primary_path().clone(),
                });
            }
            Err(err) => {
                self.actions_failed += 1;
                self.mark_group_failed(action);
                let err_msg = err.to_string();
                if self.first_error.is_none() {
                    self.first_error = Some(err_msg.clone());
                }
                let now_ms = self.now_ms();
                let needs_reconcile_after_restore = self
                    .env
                    .restored_non_mtime_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                let victim_unrestored = self
                    .env
                    .unrestored_victim_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                self.env
                    .commit_uncertain_ops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(op_id);
                // Transition uncertain-outcome endpoint errors (`Transient`, `Throttled`,
                // ambiguous I/O, non-`LeaseLost` `StateError`), `!preserves_mtime` victim
                // restores, or failed victim restores to `ReconcileRequired` rather than guessing
                // `Aborted`/`Failed` (`docs/specs/state.md` §7.4, I2/I3/I4).
                let next_status = if is_uncertain_outcome_error(&err)
                    || needs_reconcile_after_restore
                    || victim_unrestored
                {
                    JournalStatus::ReconcileRequired
                } else {
                    JournalStatus::Failed
                };
                transition_journal(
                    self.store,
                    self.lease_monitor,
                    op_id,
                    next_status,
                    Some(&err_msg),
                    now_ms,
                    &self.options.emitter,
                )?;
                if matches!(
                    err,
                    RunnerError::Storage(StorageError::VerificationMismatch { .. })
                ) {
                    self.options
                        .emitter
                        .emit(ExecutionEvent::VerificationFailed {
                            op_id: op_id.to_owned(),
                            path: action.primary_path().clone(),
                            reason: err_msg.clone(),
                        });
                }
                self.push_action_audit(
                    op_index,
                    action,
                    AuditOutcome::Failed,
                    Some(&err_msg),
                    now_ms,
                );
                warn!(op_id = %op_id, path = %action.primary_path(), error = %err_msg, "sync operation failed");
                self.options.emitter.emit(ExecutionEvent::ActionFailed {
                    op_index,
                    op_id: op_id.to_owned(),
                    path: action.primary_path().clone(),
                });
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_sequential_op(
        &mut self,
        op_index: usize,
        op_id: String,
        action: Action,
        deferred_resumable_ops: &mut HashSet<String>,
        executed_op_indices: &mut HashSet<usize>,
        cancelled: &mut bool,
    ) -> Result<(), RunnerError> {
        self.consume_pending_op(&action);

        if let Some((job_id, fencing_token)) = self.lease_monitor.lost_lease() {
            return Err(RunnerError::LeaseLost {
                job_id,
                fencing_token,
            });
        }

        if self.options.cancel.is_cancelled() {
            self.verify_lease_held()?;
            *cancelled = true;
            return self.abort_unstarted_op(
                op_index,
                &op_id,
                &action,
                "run cancelled before starting operation",
                None,
                deferred_resumable_ops,
            );
        }

        if let Some(gid) = action.action_group_id()
            && self.failed_groups.contains(gid)
        {
            return self.abort_unstarted_op(
                op_index,
                &op_id,
                &action,
                "skipped because an earlier step in action_group failed",
                Some("skipped due to failed action_group prerequisite"),
                deferred_resumable_ops,
            );
        }

        // Verify lease before transitioning Pending -> InProgress (covers self-fenced heartbeat).
        self.verify_lease_held()?;

        let step_now_ms = self.now_ms();
        let action_result = {
            let _draining_guard = if self.options.cancel.is_cancelled() {
                None
            } else {
                let cancel_c = self.options.cancel.clone();
                let emitter_c = self.options.emitter.clone();
                let lease_mon_c = self.lease_monitor.clone();
                Some(AbortOnDrop(tokio::spawn(async move {
                    cancel_c.cancelled().await;
                    if lease_mon_c.lost_lease().is_none() {
                        emitter_c.emit(ExecutionEvent::CancellationDraining { in_flight: 1 });
                    }
                })))
            };
            if deferred_resumable_ops.remove(&op_id) {
                let template = build_pending_journal_entry(
                    self.run_id,
                    op_index as u64,
                    &op_id,
                    &action,
                    &self.left_snapshot,
                    &self.right_snapshot,
                    step_now_ms,
                );
                match self
                    .env
                    .prepare_copy_with_optional_adoption(&op_id, &action, template, step_now_ms)
                    .await
                {
                    Ok(adopted_resume_ctx) => {
                        self.options.emitter.emit(ExecutionEvent::ActionStarted {
                            op_index,
                            op_id: op_id.clone(),
                            path: action.primary_path().clone(),
                        });
                        self.execute_single_action(op_index, &op_id, &action, adopted_resume_ctx)
                            .await
                    }
                    Err(err) => Err(err),
                }
            } else {
                match transition_journal(
                    self.store,
                    self.lease_monitor,
                    &op_id,
                    JournalStatus::InProgress,
                    None,
                    step_now_ms,
                    &self.options.emitter,
                ) {
                    Ok(()) => {
                        self.options.emitter.emit(ExecutionEvent::ActionStarted {
                            op_index,
                            op_id: op_id.clone(),
                            path: action.primary_path().clone(),
                        });
                        self.execute_single_action(op_index, &op_id, &action, None)
                            .await
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        self.finalize_action_result(
            op_index,
            &op_id,
            &action,
            action_result,
            executed_op_indices,
            cancelled,
        )
        .await
    }

    fn conflict_path_keys(&self, action: &Action) -> Vec<(Side, String)> {
        let fold = |side: Side, path: &RelPath| -> (Side, String) {
            let caps = self.caps(side);
            let key = if caps.is_case_sensitive() {
                path.as_str().to_owned()
            } else {
                caps.case_fold(path)
            };
            (side, key)
        };
        match action {
            Action::CreateDir { side, path, .. }
            | Action::CreateSymlink { side, path, .. }
            | Action::Delete { side, path, .. } => vec![fold(*side, path)],
            Action::Copy { from, to, path, .. } => vec![fold(*from, path), fold(*to, path)],
            _ => Vec::new(),
        }
    }

    fn build_worker_job(
        &self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        is_deferred_resumable: bool,
        step_now_ms: i64,
    ) -> WorkerJob {
        match action {
            Action::CreateDir { side, path, .. } => WorkerJob::CreateDir {
                side: *side,
                path: path.clone(),
            },
            Action::CreateSymlink {
                side,
                path,
                target,
                expected_target,
                ..
            } => WorkerJob::CreateSymlink {
                side: *side,
                path: path.clone(),
                target: target.clone(),
                refreshed_target: self.refresh_expected_state(*side, path, expected_target),
            },
            Action::Copy {
                from,
                to,
                path,
                expected_target,
                ..
            } => {
                let deferred_journal_template = if is_deferred_resumable {
                    Some(Box::new(build_pending_journal_entry(
                        self.run_id,
                        op_index as u64,
                        op_id,
                        action,
                        &self.left_snapshot,
                        &self.right_snapshot,
                        step_now_ms,
                    )))
                } else {
                    None
                };
                WorkerJob::Copy {
                    from: *from,
                    to: *to,
                    path: path.clone(),
                    scanned_source: self
                        .snapshot(*from)
                        .entries
                        .get(path)
                        .cloned()
                        .map(Box::new),
                    refreshed_target: self.refresh_expected_state(*to, path, expected_target),
                    deferred_journal_template,
                }
            }
            Action::Delete {
                side,
                path,
                kind,
                expected_target,
                pre_replace,
                ..
            } => WorkerJob::Delete {
                side: *side,
                path: path.clone(),
                kind: *kind,
                refreshed_target: self.refresh_expected_state(*side, path, expected_target),
                pre_replace: *pre_replace,
            },
            _ => unreachable!("only concurrent-safe action variants enter build_worker_job"),
        }
    }

    /// Executes a contiguous batch of concurrent-safe operations up to `options.max_concurrency`
    /// while respecting DAG dependencies (`CreateDirs` parent->child, `DirDeletes` child->parent),
    /// per-path/folded-path and per-`action_group_id` exclusion, serialized SQLite commits on the
    /// coordinator, immediate abort/drain on `LeaseLost` (I12), and cooperative drain on cancel.
    #[allow(clippy::too_many_lines)]
    async fn execute_concurrent_batch(
        &mut self,
        kind: ConcurrentBatchKind,
        ops: Vec<PlannedOp>,
        deferred_resumable_ops: &mut HashSet<String>,
        deferred_to_abort: &mut Vec<PlannedOp>,
        executed_op_indices: &mut HashSet<usize>,
        cancelled: &mut bool,
    ) -> Result<(), RunnerError> {
        let n = ops.len();
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_degree: Vec<usize> = vec![0; n];

        match kind {
            ConcurrentBatchKind::CreateDirs(_) => {
                let path_to_idx: HashMap<&RelPath, usize> = ops
                    .iter()
                    .enumerate()
                    .map(|(i, (_, _, a))| (a.primary_path(), i))
                    .collect();
                for (i, (_, _, action)) in ops.iter().enumerate() {
                    if let Some(parent_idx) = action
                        .primary_path()
                        .ancestors()
                        .into_iter()
                        .rev()
                        .find_map(|anc| path_to_idx.get(&anc).copied())
                        && parent_idx != i
                    {
                        dependents[parent_idx].push(i);
                        in_degree[i] += 1;
                    }
                }
            }
            ConcurrentBatchKind::DirDeletes(_) => {
                let path_to_idx: HashMap<&RelPath, usize> = ops
                    .iter()
                    .enumerate()
                    .map(|(i, (_, _, a))| (a.primary_path(), i))
                    .collect();
                for (i, (_, _, action)) in ops.iter().enumerate() {
                    if let Some(parent_idx) = action
                        .primary_path()
                        .ancestors()
                        .into_iter()
                        .rev()
                        .find_map(|anc| path_to_idx.get(&anc).copied())
                        && parent_idx != i
                    {
                        dependents[i].push(parent_idx);
                        in_degree[parent_idx] += 1;
                    }
                }
            }
            ConcurrentBatchKind::Transfers | ConcurrentBatchKind::LeafDeletes => {}
        }

        let mut ready: BTreeSet<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
        let mut held_by_conflict: Vec<usize> = Vec::new();
        let mut dispatched = vec![false; n];
        let mut join_set: JoinSet<WorkerCompleted> = JoinSet::new();
        let mut active_paths: HashSet<(Side, String)> = HashSet::new();
        let mut active_groups: HashSet<String> = HashSet::new();
        let max_concurrency = self.options.max_concurrency;
        let mut last_draining_reported: Option<usize> = None;

        while !join_set.is_empty() || (!*cancelled && !ready.is_empty()) {
            if let Some((job_id, fencing_token)) = self.lease_monitor.lost_lease() {
                join_set.shutdown().await;
                return Err(RunnerError::LeaseLost {
                    job_id,
                    fencing_token,
                });
            }

            if self.options.cancel.is_cancelled() {
                *cancelled = true;
            }

            while !*cancelled && join_set.len() < max_concurrency {
                let Some(local_idx) = ready.pop_first() else {
                    break;
                };
                if let Some((job_id, fencing_token)) = self.lease_monitor.lost_lease() {
                    join_set.shutdown().await;
                    return Err(RunnerError::LeaseLost {
                        job_id,
                        fencing_token,
                    });
                }
                if self.options.cancel.is_cancelled() {
                    ready.insert(local_idx);
                    *cancelled = true;
                    break;
                }

                let (op_index, ref op_id, ref action) = ops[local_idx];
                let path_keys = self.conflict_path_keys(action);
                let group_key = action.action_group_id().map(ToOwned::to_owned);
                let conflicts_with_active = path_keys.iter().any(|k| active_paths.contains(k))
                    || group_key
                        .as_ref()
                        .is_some_and(|g| active_groups.contains(g));
                if conflicts_with_active {
                    held_by_conflict.push(local_idx);
                    continue;
                }

                dispatched[local_idx] = true;
                let op_id = op_id.clone();
                let action = action.clone();
                self.consume_pending_op(&action);

                if let Some(ref gid) = group_key
                    && self.failed_groups.contains(gid)
                {
                    if let Err(err) = self.abort_unstarted_op(
                        op_index,
                        &op_id,
                        &action,
                        "skipped because an earlier step in action_group failed",
                        Some("skipped due to failed action_group prerequisite"),
                        deferred_resumable_ops,
                    ) {
                        join_set.shutdown().await;
                        return Err(err);
                    }
                    for &dep in &dependents[local_idx] {
                        in_degree[dep] = in_degree[dep].saturating_sub(1);
                        if in_degree[dep] == 0 {
                            ready.insert(dep);
                        }
                    }
                    continue;
                }

                if let Err(err) = self.verify_lease_held() {
                    join_set.shutdown().await;
                    return Err(err);
                }

                let step_now_ms = self.now_ms();
                let is_deferred = deferred_resumable_ops.remove(&op_id);
                if !is_deferred {
                    if let Err(err) = transition_journal(
                        self.store,
                        self.lease_monitor,
                        &op_id,
                        JournalStatus::InProgress,
                        None,
                        step_now_ms,
                        &self.options.emitter,
                    ) {
                        join_set.shutdown().await;
                        return Err(err);
                    }
                    self.options.emitter.emit(ExecutionEvent::ActionStarted {
                        op_index,
                        op_id: op_id.clone(),
                        path: action.primary_path().clone(),
                    });
                }

                let worker_job =
                    self.build_worker_job(op_index, &op_id, &action, is_deferred, step_now_ms);
                for k in &path_keys {
                    active_paths.insert(k.clone());
                }
                if let Some(ref gid) = group_key {
                    active_groups.insert(gid.clone());
                }

                let env = Arc::clone(&self.env);
                join_set.spawn(async move {
                    let result = env
                        .run_worker_job(op_index, &op_id, &action, worker_job, step_now_ms)
                        .await;
                    WorkerCompleted {
                        local_idx,
                        op_index,
                        op_id,
                        action,
                        path_keys,
                        group_key,
                        result,
                    }
                });
            }

            let joined = if !*cancelled && !join_set.is_empty() {
                tokio::select! {
                    biased;
                    () = self.options.cancel.cancelled() => {
                        *cancelled = true;
                        if self.lease_monitor.lost_lease().is_none() {
                            let in_flight = join_set.len();
                            if last_draining_reported != Some(in_flight) {
                                last_draining_reported = Some(in_flight);
                                self.options
                                    .emitter
                                    .emit(ExecutionEvent::CancellationDraining { in_flight });
                            }
                        }
                        match join_set.join_next().await {
                            Some(res) => res,
                            None => break,
                        }
                    }
                    res = join_set.join_next() => match res {
                        Some(res) => res,
                        None => break,
                    },
                }
            } else {
                if *cancelled && !join_set.is_empty() && self.lease_monitor.lost_lease().is_none() {
                    let in_flight = join_set.len();
                    if last_draining_reported != Some(in_flight) {
                        last_draining_reported = Some(in_flight);
                        self.options
                            .emitter
                            .emit(ExecutionEvent::CancellationDraining { in_flight });
                    }
                }
                match join_set.join_next().await {
                    Some(res) => res,
                    None => break,
                }
            };
            let completed = match joined {
                Ok(c) => c,
                Err(join_err) => {
                    join_set.shutdown().await;
                    self.verify_lease_held()?;
                    return Err(RunnerError::Storage(StorageError::Transient(format!(
                        "concurrent sync worker task aborted unexpectedly: {join_err}"
                    ))));
                }
            };

            for k in &completed.path_keys {
                active_paths.remove(k);
            }
            if let Some(ref gid) = completed.group_key {
                active_groups.remove(gid);
            }
            for held_idx in held_by_conflict.drain(..) {
                ready.insert(held_idx);
            }

            let action_result = match completed.result {
                Ok(success) => self.apply_worker_success(
                    completed.op_index,
                    &completed.op_id,
                    &completed.action,
                    success,
                ),
                Err(err @ RunnerError::LeaseLost { .. }) => {
                    join_set.shutdown().await;
                    return Err(err);
                }
                Err(err) => Err(err),
            };

            if let Err(err) = self
                .finalize_action_result(
                    completed.op_index,
                    &completed.op_id,
                    &completed.action,
                    action_result,
                    executed_op_indices,
                    cancelled,
                )
                .await
            {
                join_set.shutdown().await;
                return Err(err);
            }

            for &dep in &dependents[completed.local_idx] {
                in_degree[dep] = in_degree[dep].saturating_sub(1);
                if in_degree[dep] == 0 {
                    ready.insert(dep);
                }
            }
        }

        // If cancelled mid-batch, collect undispatched deferred resumable ops so the caller
        // aborts all remaining unstarted `'pending'` and deferred rows in ONE atomic fenced
        // SQLite transaction (`bulk_abort_unstarted_ops`).
        if *cancelled {
            self.verify_lease_held()?;
            for (local_idx, op) in ops.into_iter().enumerate() {
                if dispatched[local_idx] {
                    continue;
                }
                if deferred_resumable_ops.remove(&op.1) {
                    deferred_to_abort.push(op);
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_single_action(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        resume_ctx: Option<ResumeContext>,
    ) -> Result<OpOutcome, RunnerError> {
        match action {
            Action::CreateDir { side, path, .. } => {
                self.exec_create_dir(op_index, op_id, action, *side, path)
                    .await
            }
            Action::CreateSymlink {
                side,
                path,
                target,
                expected_target,
                ..
            } => {
                self.exec_create_symlink(
                    op_index,
                    op_id,
                    action,
                    *side,
                    path,
                    target,
                    expected_target,
                )
                .await
            }
            Action::Copy {
                from,
                to,
                path,
                expected_target,
                ..
            } => {
                self.exec_copy(
                    op_index,
                    op_id,
                    action,
                    *from,
                    *to,
                    path,
                    expected_target,
                    resume_ctx,
                )
                .await
            }
            Action::Move {
                side,
                from,
                to,
                kind,
                case_only,
                expected_source,
                expected_target,
                ..
            } => {
                self.exec_move(
                    op_index,
                    op_id,
                    action,
                    *side,
                    from,
                    to,
                    *kind,
                    *case_only,
                    expected_source,
                    expected_target,
                )
                .await
            }
            Action::Delete {
                side,
                path,
                kind,
                expected_target,
                pre_replace,
                ..
            } => {
                self.exec_delete(
                    op_index,
                    op_id,
                    action,
                    *side,
                    path,
                    *kind,
                    expected_target,
                    *pre_replace,
                )
                .await
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                self.exec_replace_subtree(
                    op_index,
                    op_id,
                    action,
                    *target_side,
                    path,
                    descendants_deepest_first,
                )
                .await
            }
            Action::RecordBaselineOnly { path } => {
                self.exec_record_baseline_only(op_index, op_id, action, path)
            }
            Action::RefreshFileIdOnly { path } => {
                self.exec_refresh_file_id_only(op_index, op_id, action, path)
            }
            Action::ForgetBaseline { path } => {
                self.exec_forget_baseline(op_index, op_id, action, path)
            }
        }
    }

    async fn exec_create_dir(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let success = self.env.run_create_dir_io(side, path).await?;
        self.apply_worker_success(op_index, op_id, action, success)
    }

    fn refresh_expected_state(
        &self,
        side: Side,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> ExpectedEntryState {
        let mut refreshed = expected.clone();
        if let Some((orig_etag, latest_etag)) = self.refreshed_etags.get(&(side, path.clone()))
            && refreshed.etag == *orig_etag
        {
            refreshed.etag.clone_from(latest_etag);
        }
        // Attach expected content hash for volatile-`file_id` (e.g. FAT32/exFAT) or
        // `ContentHashAlways` endpoints so same-size/same-mtime edits cannot escape
        // `verify_expected_state` (issue #133, Invariant I12).
        if refreshed.exists
            && refreshed.kind == Some(EntryKind::File)
            && refreshed.expected_hash.is_none()
        {
            if let Some(snap_hash) = self
                .snapshot(side)
                .entries
                .get(path)
                .and_then(|e| e.hash.clone())
            {
                refreshed.expected_hash = Some(snap_hash);
            } else if (refreshed.file_id.is_none()
                || self.env.compare_method == CompareMethod::ContentHashAlways)
                && let Some(base) = self.live_baseline.get(path)
                && let Some(ref base_hash) = base.hash
                && self.snapshot(side).entries.get(path).is_some_and(|e| {
                    e.kind == EntryKind::File
                        && e.size == base.size
                        && e.mtime_ms == base.mtime_ms_on(side)
                        && e.file_id.as_deref() == base.file_id_on(side)
                        && e.etag.as_deref() == base.etag_on(side)
                })
            {
                refreshed.expected_hash = Some(base_hash.clone());
            }
        }
        refreshed
    }

    fn record_move_etag_transition(
        &mut self,
        side: Side,
        from: &RelPath,
        to: &RelPath,
        plan_source_etag: Option<String>,
        post_move_etag: Option<String>,
    ) {
        let orig_plan_etag = self
            .refreshed_etags
            .remove(&(side, from.clone()))
            .map_or(plan_source_etag, |(orig, _)| orig);
        self.refreshed_etags
            .insert((side, to.clone()), (orig_plan_etag, post_move_etag));
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_create_symlink(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<OpOutcome, RunnerError> {
        let refreshed_target = self.refresh_expected_state(side, path, expected_target);
        let success = self
            .env
            .run_create_symlink_io(op_id, side, path, target, &refreshed_target)
            .await?;
        self.apply_worker_success(op_index, op_id, action, success)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_copy(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        from: Side,
        to: Side,
        path: &RelPath,
        expected_target: &ExpectedEntryState,
        resume_ctx: Option<ResumeContext>,
    ) -> Result<OpOutcome, RunnerError> {
        let scanned_source = self.snapshot(from).entries.get(path).cloned();
        let refreshed_target = self.refresh_expected_state(to, path, expected_target);
        let success = self
            .env
            .run_copy_io(
                op_id,
                from,
                to,
                path,
                scanned_source.as_ref(),
                &refreshed_target,
                resume_ctx,
            )
            .await?;
        self.apply_worker_success(op_index, op_id, action, success)
    }

    /// Verifies that this run has neither self-fenced nor lost its active SQLite fencing lease.
    ///
    /// Called immediately before every endpoint mutation, versioning step, and rollback/restore
    /// so a paused or stale task aborts with [`RunnerError::LeaseLost`] before mutating endpoints
    /// (Invariant I12).
    fn verify_lease_held(&self) -> Result<(), RunnerError> {
        self.env.verify_lease_held()
    }

    /// Checks active fencing lease first (surfacing [`RunnerError::LeaseLost`] over cancellation),
    /// then checks cooperative cancellation.
    fn check_lease_and_cancel(&self) -> Result<(), RunnerError> {
        self.env.check_lease_and_cancel()
    }

    async fn move_to_version_folder_fenced(
        &self,
        endpoint: &dyn StorageEndpoint,
        versioning: &ActiveVersioning,
        op_id: &str,
        rel_path: &RelPath,
        expected_victim: &ExpectedEntryState,
    ) -> Result<RelPath, RunnerError> {
        self.env
            .move_to_version_folder_fenced(endpoint, versioning, op_id, rel_path, expected_victim)
            .await
    }

    async fn best_effort_restore_victim(
        &self,
        op_id: &str,
        side: Side,
        target_ep: &dyn StorageEndpoint,
        versioned_victim: Option<&RelPath>,
        original_path: &RelPath,
    ) -> bool {
        self.env
            .best_effort_restore_victim(op_id, side, target_ep, versioned_victim, original_path)
            .await
    }

    /// Performs a best-effort no-clobber rollback of an evacuated `.sumsync.swap.*` staging entry
    /// back to its original path (`orig_from`) when swap Leg 2 fails/skips or the run is cancelled.
    async fn rollback_swap_entry(&mut self, side: Side, swap_path: &RelPath) {
        if self.verify_lease_held().is_err() {
            debug!(
                from = %swap_path,
                "skipping swap rollback after lease loss (Invariant I12)"
            );
            return;
        }
        let Some(orig_from) = self.swap_origins.remove(&(side, swap_path.clone())) else {
            return;
        };
        let ep = self.endpoint(side);
        let Ok(Some(swap_entry)) =
            sumsync_storage::with_uncancellable_cleanup(ep.stat(swap_path)).await
        else {
            return;
        };
        // Re-verify lease after async stat and strictly before endpoint mutation (I12).
        if self.verify_lease_held().is_err() {
            debug!(
                from = %swap_path,
                to = %orig_from,
                "skipping swap rollback after lease loss during stat (Invariant I12)"
            );
            return;
        }
        let expected_src = ExpectedEntryState::from_entry(&swap_entry);
        match sumsync_storage::with_uncancellable_cleanup(ep.move_entry_if_unchanged(
            swap_path,
            &orig_from,
            &expected_src,
            &ExpectedEntryState::absent(),
        ))
        .await
        {
            Ok(restored) => {
                let kind = restored.kind;
                let snap = self.snapshot_mut(side);
                snap.entries.remove(swap_path);
                snap.entries.insert(orig_from.clone(), restored);
                if kind == EntryKind::Directory {
                    let desc_paths: Vec<RelPath> = snap
                        .entries
                        .keys()
                        .filter(|p| p.is_descendant_of(swap_path))
                        .cloned()
                        .collect();
                    for old_p in desc_paths {
                        if let Some(mut entry) = snap.entries.remove(&old_p)
                            && let Some(rel) = old_p.strip_prefix(swap_path)
                        {
                            let restored_p = orig_from.join_path(&rel);
                            entry.path = restored_p.clone();
                            snap.entries.insert(restored_p, entry);
                        }
                    }
                }
            }
            Err(err) => {
                debug!(
                    from = %swap_path,
                    to = %orig_from,
                    error = %err,
                    "best-effort swap rollback skipped (original slot may be occupied)"
                );
            }
        }
    }

    /// Rolls back any remaining evacuated `.sumsync.swap.*` entries still present in `swap_origins`.
    async fn rollback_all_stranded_swaps(&mut self) {
        if self.swap_origins.is_empty() || self.verify_lease_held().is_err() {
            return;
        }
        let mut stranded: Vec<(Side, RelPath)> = self.swap_origins.keys().cloned().collect();
        stranded.sort_by(|a, b| a.1.cmp(&b.1));
        for (side, swap_path) in stranded {
            self.rollback_swap_entry(side, &swap_path).await;
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn exec_move(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        from: &RelPath,
        to: &RelPath,
        kind: EntryKind,
        case_only: bool,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<OpOutcome, RunnerError> {
        self.check_lease_and_cancel()?;
        let ep = self.endpoint(side);
        let caps = self.caps(side).clone();

        let refreshed_source = self.refresh_expected_state(side, from, expected_source);
        let refreshed_target = self.refresh_expected_state(side, to, expected_target);
        let mut effective_expected_target = refreshed_target.clone();
        let mut versioned_victim: Option<RelPath> = None;

        if refreshed_target.exists
            && let Some(versioning) = self.versioning
        {
            match self
                .move_to_version_folder_fenced(
                    ep.as_ref(),
                    versioning,
                    op_id,
                    to,
                    &refreshed_target,
                )
                .await
            {
                Ok(vpath) => {
                    versioned_victim = Some(vpath);
                    effective_expected_target = ExpectedEntryState::absent();
                }
                Err(RunnerError::Storage(StorageError::PreconditionFailed { reason, .. })) => {
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                Err(err) => return Err(err),
            }
        }

        self.verify_lease_held()?;
        // On `!preserves_mtime` endpoints (e.g. S3 `CopyObject` resets `LastModified`), persist
        // the known baseline/snapshot content hash onto the active journal row before moving so
        // Startup Reconciliation Case A (including swap-leg moves) can verify content identity
        // if `mtime_ms` changes (issue #131, I3).
        if !caps.preserves_mtime && kind == EntryKind::File {
            let hash_lookup_path = self.swap_origins.get(&(side, from.clone())).unwrap_or(from);
            let known_hash = self
                .live_baseline
                .get(hash_lookup_path)
                .and_then(|b| b.hash.clone())
                .or_else(|| {
                    self.snapshot(side)
                        .entries
                        .get(from)
                        .and_then(|e| e.hash.clone())
                });
            if let Some(hash) = known_hash {
                let now_ms = self.now_ms();
                let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .set_journal_expected_hash(self.lease, op_id, &hash, now_ms)
                    .map_err(|err| self.lease_monitor.map_state_err(err, &self.options.emitter))?;
            }
        }
        if self.options.cancel.is_cancelled() {
            self.best_effort_restore_victim(
                op_id,
                side,
                ep.as_ref(),
                versioned_victim.as_ref(),
                to,
            )
            .await;
            return Err(RunnerError::Cancelled);
        }

        let moved_entry = if case_only && !caps.supports_case_only_rename {
            // Two-step case-only rename through `.sumsync.case.<job8>.<op_id>` in the same parent.
            let temp_name = case_file_name(self.job8, op_id);
            let temp_seg = RelPath::from_segments([temp_name.as_str()])?;
            let temp_path = match from.parent() {
                Some(parent) => parent.join_path(&temp_seg),
                None => temp_seg,
            };

            self.verify_lease_held()?;
            let step1 = match ep
                .move_entry_if_unchanged(
                    from,
                    &temp_path,
                    &refreshed_source,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                Ok(entry) => entry,
                Err(StorageError::PreconditionFailed { reason, .. }) => {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        side,
                        ep.as_ref(),
                        versioned_victim.as_ref(),
                        to,
                    )
                    .await;
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                Err(err) => {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        side,
                        ep.as_ref(),
                        versioned_victim.as_ref(),
                        to,
                    )
                    .await;
                    return Err(RunnerError::Storage(err));
                }
            };

            let temp_expected = ExpectedEntryState::from_entry(&step1);
            // Verify lease before Step 2 of two-step case-only rename (Invariant I12).
            self.verify_lease_held()?;
            match ep
                .move_entry_if_unchanged(&temp_path, to, &temp_expected, &effective_expected_target)
                .await
            {
                Ok(entry) => entry,
                Err(err) => {
                    // Verify lease BEFORE attempting rollback/restore endpoint mutations (I12).
                    self.verify_lease_held()?;
                    let _ =
                        sumsync_storage::with_uncancellable_cleanup(ep.move_entry_if_unchanged(
                            &temp_path,
                            from,
                            &temp_expected,
                            &ExpectedEntryState::absent(),
                        ))
                        .await;
                    self.best_effort_restore_victim(
                        op_id,
                        side,
                        ep.as_ref(),
                        versioned_victim.as_ref(),
                        to,
                    )
                    .await;
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent { side, reason });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        } else {
            self.verify_lease_held()?;
            match ep
                .move_entry_if_unchanged(from, to, &refreshed_source, &effective_expected_target)
                .await
            {
                Ok(entry) => entry,
                Err(StorageError::PreconditionFailed { reason, .. }) => {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        side,
                        ep.as_ref(),
                        versioned_victim.as_ref(),
                        to,
                    )
                    .await;
                    if is_swap_temp_path(from) {
                        self.rollback_swap_entry(side, from).await;
                    }
                    return Ok(OpOutcome::SkippedConcurrent { side, reason });
                }
                Err(err) => {
                    self.verify_lease_held()?;
                    self.best_effort_restore_victim(
                        op_id,
                        side,
                        ep.as_ref(),
                        versioned_victim.as_ref(),
                        to,
                    )
                    .await;
                    if is_swap_temp_path(from) {
                        self.rollback_swap_entry(side, from).await;
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        };

        // Record runner-caused `etag` rotation so follow-up ops (swap leg 2, grouped rename+edit,
        // RewriteLeafMove+Copy) pass the updated precondition instead of failing on stale scan etag.
        self.record_move_etag_transition(
            side,
            from,
            to,
            expected_source.etag.clone(),
            moved_entry.etag.clone(),
        );

        // Remap in-memory snapshot for `side`.
        let mut moved_descendants: Vec<(RelPath, RelPath, FileEntry)> = Vec::new();
        {
            let snap = self.snapshot_mut(side);
            snap.entries.remove(from);
            snap.entries.insert(to.clone(), moved_entry.clone());

            if kind == EntryKind::Directory {
                let old_desc_paths: Vec<RelPath> = snap
                    .entries
                    .keys()
                    .filter(|p| p.is_descendant_of(from))
                    .cloned()
                    .collect();
                for old_p in old_desc_paths {
                    if let Some(mut entry) = snap.entries.remove(&old_p)
                        && let Some(rel) = old_p.strip_prefix(from)
                    {
                        let new_p = to.join_path(&rel);
                        entry.path = new_p.clone();
                        moved_descendants.push((old_p, new_p.clone(), entry.clone()));
                        snap.entries.insert(new_p, entry);
                    }
                }
            }
        }

        let is_swap_evac = is_swap_temp_path(to);
        let is_swap_complete = is_swap_temp_path(from);
        if !is_swap_evac {
            self.counters.files_moved += 1;
        }

        let now_ms = self.now_ms();
        let mut mutations = Vec::new();

        if is_swap_evac {
            // Leg 1 of a §6.7.2 swap cycle: remember original source path and snapshot its
            // pre-swap baseline entries (preserving hashes and descendants for Leg 2).
            self.swap_origins.insert((side, to.clone()), from.clone());
            if let Some(base_entry) = self.live_baseline.get(from).cloned() {
                self.swap_baseline_snapshot.insert(from.clone(), base_entry);
            }
            if kind == EntryKind::Directory {
                let desc_entries: Vec<(RelPath, BaselineEntry)> = self
                    .live_baseline
                    .iter()
                    .filter(|(p, _)| p.is_descendant_of(from))
                    .map(|(p, b)| (p.clone(), b.clone()))
                    .collect();
                for (p, b) in desc_entries {
                    self.swap_baseline_snapshot.insert(p, b);
                }
            }
        } else {
            let orig_from = if is_swap_complete {
                self.swap_origins.remove(&(side, from.clone()))
            } else {
                Some(from.clone())
            };

            if let Some(other_entry) = self.snapshot(side.other()).entries.get(to).cloned() {
                if other_entry.kind == moved_entry.kind {
                    // Delete old baseline root if it is not a surviving destination on `other`
                    // and has no pending follow-up mutation (e.g. from another swap leg).
                    if let Some(ref orig) = orig_from {
                        let orig_survives_on_other =
                            self.snapshot(side.other()).entries.contains_key(orig);
                        let orig_has_pending = self.has_pending_descendant_followup(side, orig);
                        if orig != to
                            && (!is_swap_complete || (!orig_survives_on_other && !orig_has_pending))
                        {
                            mutations.push(BaselineMutation::Delete(orig.clone()));
                        }
                    }

                    // Only defer upserting `to` when a future Stage 3/4 Copy/CreateSymlink/Delete
                    // targets `to` (e.g., grouped case-only rename + edit); NEVER conflate with
                    // Stage 2 leaf move sources (`pending_leaf_move_from`) so exact-path swaps and
                    // file chains always commit their upserted baseline entries cleanly!
                    let has_followup_at_to =
                        kind != EntryKind::Directory && self.has_pending_target_op(side, to);
                    if has_followup_at_to {
                        // For non-grouped moves with a follow-up op, preserve original v1 baseline
                        // metadata at `to`; grouped moves defer commit until the follow-up Copy.
                        if action.action_group_id().is_none()
                            && let Some(orig_base) = orig_from.as_ref().and_then(|o| {
                                self.swap_baseline_snapshot
                                    .get(o)
                                    .or_else(|| self.live_baseline.get(o))
                            })
                        {
                            mutations.push(BaselineMutation::Upsert(
                                remap_baseline_for_moved_side(
                                    orig_base,
                                    to,
                                    side,
                                    &moved_entry,
                                    now_ms,
                                ),
                            ));
                        }
                    } else {
                        let old_hash = orig_from
                            .as_ref()
                            .and_then(|o| {
                                self.swap_baseline_snapshot
                                    .get(o)
                                    .or_else(|| self.live_baseline.get(o))
                            })
                            .and_then(|b| b.hash.clone())
                            .or_else(|| other_entry.hash.clone())
                            .or_else(|| moved_entry.hash.clone());
                        let (left_e, right_e) = order_pair(side, &moved_entry, &other_entry);
                        mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                            to, left_e, right_e, old_hash, now_ms,
                        )));
                    }

                    if kind == EntryKind::Directory {
                        if let Some(ref orig) = orig_from {
                            // For swap leg 2, collect pre-swap baseline descendants ONLY from
                            // `swap_baseline_snapshot` (never `live_baseline`, which may already
                            // hold newly remapped rows from an earlier completed swap leg!).
                            let old_base_desc: HashSet<RelPath> = if is_swap_complete {
                                self.swap_baseline_snapshot
                                    .keys()
                                    .filter(|p| p.is_descendant_of(orig))
                                    .cloned()
                                    .collect()
                            } else {
                                self.live_baseline
                                    .keys()
                                    .filter(|p| p.is_descendant_of(orig))
                                    .cloned()
                                    .collect()
                            };
                            for old_p in old_base_desc {
                                let survives_on_other =
                                    self.snapshot(side.other()).entries.contains_key(&old_p);
                                let has_pending =
                                    self.has_pending_descendant_followup(side, &old_p);
                                if !is_swap_complete || (!survives_on_other && !has_pending) {
                                    mutations.push(BaselineMutation::Delete(old_p));
                                }
                            }
                        }

                        for (old_p, new_p, moved_child) in &moved_descendants {
                            let orig_desc_path = if is_swap_complete {
                                orig_from.as_ref().and_then(|orig| {
                                    old_p.strip_prefix(from).map(|rel| orig.join_path(&rel))
                                })
                            } else {
                                Some(old_p.clone())
                            };
                            let orig_desc_base = orig_desc_path.as_ref().and_then(|orig_d| {
                                self.swap_baseline_snapshot
                                    .get(orig_d)
                                    .or_else(|| self.live_baseline.get(orig_d))
                            });

                            if self.has_pending_descendant_followup(side, new_p) {
                                // Descendant still has a pending Stage 2/3/4 overwrite, delete,
                                // or leaf-move: remap ONLY its original baseline metadata to
                                // `new_p` (updating moved-side id/etag) so failure/skip never
                                // causes silent divergence or resurrection!
                                if let Some(old_base) = orig_desc_base {
                                    mutations.push(BaselineMutation::Upsert(
                                        remap_baseline_for_moved_side(
                                            old_base,
                                            new_p,
                                            side,
                                            moved_child,
                                            now_ms,
                                        ),
                                    ));
                                }
                            } else if let Some(other_child) =
                                self.snapshot(side.other()).entries.get(new_p)
                                && other_child.kind == moved_child.kind
                            {
                                let child_hash = orig_desc_base
                                    .and_then(|b| b.hash.clone())
                                    .or_else(|| other_child.hash.clone())
                                    .or_else(|| moved_child.hash.clone());
                                let (lc, rc) = order_pair(side, moved_child, other_child);
                                mutations.push(BaselineMutation::Upsert(build_baseline_entry(
                                    new_p, lc, rc, child_hash, now_ms,
                                )));
                            }
                        }
                    }
                }
            } else if kind == EntryKind::Directory && action.action_group_id().is_some() {
                // `KeepBothRename` loser directory move on `Side::Left` (runs before `CreateDir`
                // on `Side::Right`): queue deletion of old baseline descendants into the atomic
                // `action_group_id` so they are cleaned up when the conflict group commits.
                if let Some(ref orig) = orig_from {
                    let old_base_desc: Vec<RelPath> = self
                        .live_baseline
                        .keys()
                        .filter(|p| p.is_descendant_of(orig))
                        .cloned()
                        .collect();
                    for old_p in old_base_desc {
                        mutations.push(BaselineMutation::Delete(old_p));
                    }
                }
            }
        }

        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn exec_delete(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        side: Side,
        path: &RelPath,
        kind: EntryKind,
        expected_target: &ExpectedEntryState,
        pre_replace: bool,
    ) -> Result<OpOutcome, RunnerError> {
        let refreshed_target = self.refresh_expected_state(side, path, expected_target);
        let success = self
            .env
            .run_delete_io(op_id, side, path, kind, &refreshed_target, pre_replace)
            .await?;
        self.apply_worker_success(op_index, op_id, action, success)
    }

    #[allow(clippy::too_many_lines)]
    async fn exec_replace_subtree(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        target_side: Side,
        path: &RelPath,
        descendants_deepest_first: &[(RelPath, EntryKind)],
    ) -> Result<OpOutcome, RunnerError> {
        self.check_lease_and_cancel()?;
        let ep = self.endpoint(target_side);
        let caps = self.caps(target_side).clone();

        let expected_root = match self.snapshot(target_side).entries.get(path) {
            Some(entry) => ExpectedEntryState::from_entry(entry),
            None => {
                return Ok(OpOutcome::SkippedConcurrent {
                    side: target_side,
                    reason: format!("directory '{path}' vanished before ReplaceSubtree"),
                });
            }
        };

        if let Some(versioning) = self.versioning {
            let mut use_whole_dir_move = caps.supports_dir_move;
            if use_whole_dir_move {
                // Validate every planned descendant AND ensure no unscanned child appeared under
                // `path` after scan before issuing the whole-directory move (issue #131, I2/I11).
                match validate_replace_subtree_descendants(
                    ep.as_ref(),
                    path,
                    descendants_deepest_first,
                    self.snapshot(target_side),
                )
                .await?
                {
                    SubtreeValidation::Clean => {}
                    SubtreeValidation::ConcurrentChange(reason) => {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    SubtreeValidation::CannotEnumerate => {
                        // Endpoint cannot enumerate unscanned children without a full scan; fall
                        // back to leaf-by-leaf versioning + non-recursive `rmdir` so any unseen
                        // child causes `rmdir` to fail closed instead of moving silently.
                        use_whole_dir_move = false;
                    }
                }
            }
            if use_whole_dir_move {
                self.check_lease_and_cancel()?;
                match self
                    .move_to_version_folder_fenced(
                        ep.as_ref(),
                        versioning,
                        op_id,
                        path,
                        &expected_root,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        reason, ..
                    })) => {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    Err(err) => return Err(err),
                }
            } else {
                // Fallback when directory move is unsupported: version leaf entries individually,
                // then remove empty directories deepest-first.
                for (desc_path, desc_kind) in descendants_deepest_first {
                    self.check_lease_and_cancel()?;
                    let expected_desc = match self.snapshot(target_side).entries.get(desc_path) {
                        Some(entry) => ExpectedEntryState::from_entry(entry),
                        None => continue,
                    };
                    if *desc_kind == EntryKind::Directory {
                        if let Err(err) = ep
                            .delete_entry_if_unchanged(desc_path, &expected_desc)
                            .await
                        {
                            self.verify_lease_held()?;
                            if let StorageError::PreconditionFailed { reason, .. } = err {
                                return Ok(OpOutcome::SkippedConcurrent {
                                    side: target_side,
                                    reason,
                                });
                            }
                            return Err(RunnerError::Storage(err));
                        }
                    } else {
                        match self
                            .move_to_version_folder_fenced(
                                ep.as_ref(),
                                versioning,
                                op_id,
                                desc_path,
                                &expected_desc,
                            )
                            .await
                        {
                            Ok(_) => {}
                            Err(RunnerError::Storage(StorageError::PreconditionFailed {
                                reason,
                                ..
                            })) => {
                                return Ok(OpOutcome::SkippedConcurrent {
                                    side: target_side,
                                    reason,
                                });
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                self.check_lease_and_cancel()?;
                if let Err(err) = ep.delete_entry_if_unchanged(path, &expected_root).await {
                    self.verify_lease_held()?;
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
        } else {
            // PermanentDelete: delete descendants deepest-first, then root directory.
            for (desc_path, _) in descendants_deepest_first {
                self.check_lease_and_cancel()?;
                let expected_desc = match self.snapshot(target_side).entries.get(desc_path) {
                    Some(entry) => ExpectedEntryState::from_entry(entry),
                    None => continue,
                };
                if let Err(err) = ep
                    .delete_entry_if_unchanged(desc_path, &expected_desc)
                    .await
                {
                    self.verify_lease_held()?;
                    if let StorageError::PreconditionFailed { reason, .. } = err {
                        return Ok(OpOutcome::SkippedConcurrent {
                            side: target_side,
                            reason,
                        });
                    }
                    return Err(RunnerError::Storage(err));
                }
            }
            self.check_lease_and_cancel()?;
            if let Err(err) = ep.delete_entry_if_unchanged(path, &expected_root).await {
                self.verify_lease_held()?;
                if let StorageError::PreconditionFailed { reason, .. } = err {
                    return Ok(OpOutcome::SkippedConcurrent {
                        side: target_side,
                        reason,
                    });
                }
                return Err(RunnerError::Storage(err));
            }
        }

        // Remove replaced directory and all its descendants from live snapshot.
        {
            let snap = self.snapshot_mut(target_side);
            snap.entries.remove(path);
            for (desc_path, _) in descendants_deepest_first {
                snap.entries.remove(desc_path);
            }
        }
        self.counters.files_deleted += (descendants_deepest_first.len() + 1) as u64;

        // Queue descendant baseline deletions into this `action_group_id` — they will commit
        // atomically ONLY when the follow-up replacement Copy/CreateSymlink completes!
        let mutations: Vec<BaselineMutation> = descendants_deepest_first
            .iter()
            .map(|(p, _)| BaselineMutation::Delete(p.clone()))
            .collect();

        let now_ms = self.now_ms();
        self.complete_op_and_maybe_commit(op_id, action, mutations)?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_record_baseline_only(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let (Some(left_e), Some(right_e)) = (
            self.left_snapshot.entries.get(path).cloned(),
            self.right_snapshot.entries.get(path).cloned(),
        ) else {
            return Ok(OpOutcome::SkippedConcurrent {
                side: Side::Left,
                reason: format!("converged entry '{path}' missing from snapshot"),
            });
        };

        // Only record hashes verified from live snapshot entries that are compatible with both
        // endpoints — never inherit a stale hash from `live_baseline`, which would pair an
        // outdated hash with updated size/mtime under `TimeAndSize` or when no common hash
        // algorithm exists (Invariant I2 / I7).
        let hash = [left_e.hash.as_ref(), right_e.hash.as_ref()]
            .into_iter()
            .flatten()
            .find(|h| {
                is_hash_compatible_with_caps(h.alg, &self.left_caps)
                    && is_hash_compatible_with_caps(h.alg, &self.right_caps)
            })
            .cloned();

        let now_ms = self.now_ms();
        let entry = build_baseline_entry(path, &left_e, &right_e, hash, now_ms);
        self.complete_op_and_maybe_commit(op_id, action, vec![BaselineMutation::Upsert(entry)])?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_refresh_file_id_only(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let left_file_id = self
            .left_snapshot
            .entries
            .get(path)
            .and_then(|e| e.file_id.clone());
        let right_file_id = self
            .right_snapshot
            .entries
            .get(path)
            .and_then(|e| e.file_id.clone());

        let now_ms = self.now_ms();
        let mutation = BaselineMutation::RefreshFileIds {
            path: path.clone(),
            left_file_id,
            right_file_id,
            synced_at_ms: now_ms,
        };
        self.complete_op_and_maybe_commit(op_id, action, vec![mutation])?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }

    fn exec_forget_baseline(
        &mut self,
        op_index: usize,
        op_id: &str,
        action: &Action,
        path: &RelPath,
    ) -> Result<OpOutcome, RunnerError> {
        let now_ms = self.now_ms();
        self.complete_op_and_maybe_commit(
            op_id,
            action,
            vec![BaselineMutation::Delete(path.clone())],
        )?;
        self.push_action_audit(op_index, action, AuditOutcome::Executed, None, now_ms);
        Ok(OpOutcome::Executed)
    }
}

/// Evaluates run-level safety violations and blocking plan issues (`docs/specs/engine.md` §6.6).
///
/// Returns `Some((blocking_violations, reason))` if execution MUST be blocked.
fn evaluate_safety_gate(
    plan: &DiffPlan,
    options: &SyncOptions,
) -> Option<(Vec<SafetyViolation>, String)> {
    let mut blocking_violations = Vec::new();
    for violation in &plan.safety_violations {
        let overridden = match violation {
            SafetyViolation::DeleteThresholdExceeded { .. } => {
                !options.non_interactive && options.force_delete_override
            }
            SafetyViolation::PossibleUnmountedRoot { .. } => {
                !options.non_interactive && options.confirm_empty_root
            }
            SafetyViolation::UnattendedDeletesDisabled { .. } => false,
        };
        if !overridden {
            blocking_violations.push(violation.clone());
        }
    }

    if !blocking_violations.is_empty() {
        let reason = blocking_violations
            .iter()
            .map(format_safety_violation)
            .collect::<Vec<_>>()
            .join("; ");
        return Some((blocking_violations, reason));
    }

    // Any EntireRun error issue always blocks execution.
    let entire_run_errors: Vec<&PlanIssue> = plan
        .issues
        .iter()
        .filter(|issue| {
            issue.severity == IssueSeverity::Error && issue.scope == IssueScope::EntireRun
        })
        .collect();
    if !entire_run_errors.is_empty() {
        return Some((
            Vec::new(),
            format!(
                "{} run-blocking plan issue(s) prevented execution",
                entire_run_errors.len()
            ),
        ));
    }

    // Unattended/non-interactive runs NEVER perform destructive actions when any blocking
    // `PlanIssue` exists (`docs/SPEC.md` §1.5).
    if options.non_interactive {
        let has_blocking_issue = plan
            .issues
            .iter()
            .any(|issue| issue.severity == IssueSeverity::Error);
        let has_destructive_action = plan.actions.iter().any(is_destructive_action);
        if has_blocking_issue && has_destructive_action {
            return Some((
                Vec::new(),
                "non-interactive run blocked: destructive actions cannot proceed while blocking plan issues exist"
                    .to_owned(),
            ));
        }
    }

    None
}

fn is_destructive_action(action: &Action) -> bool {
    match action {
        Action::Delete { .. } | Action::ReplaceSubtree { .. } => true,
        Action::Copy {
            expected_target, ..
        }
        | Action::CreateSymlink {
            expected_target, ..
        }
        | Action::Move {
            expected_target, ..
        } => expected_target.exists,
        Action::CreateDir { .. }
        | Action::RecordBaselineOnly { .. }
        | Action::RefreshFileIdOnly { .. }
        | Action::ForgetBaseline { .. } => false,
    }
}

pub(crate) fn format_safety_violation(violation: &SafetyViolation) -> String {
    match violation {
        SafetyViolation::PossibleUnmountedRoot {
            empty_side,
            baseline_count,
        } => format!(
            "possible unmounted root on {empty_side:?} (0 entries scanned vs {baseline_count} baseline entries; pass --confirm-empty-root interactively if intentional)"
        ),
        SafetyViolation::DeleteThresholdExceeded {
            planned_deletes,
            baseline_count,
            delete_percent,
            max_count,
            max_percent,
        } => format!(
            "delete threshold exceeded: {planned_deletes} planned delete(s) ({delete_percent:.1}% of {baseline_count} baseline entries; limits count={max_count:?}, percent={max_percent:?}; pass --force-delete-override interactively to override)"
        ),
        SafetyViolation::UnattendedDeletesDisabled { planned_deletes } => format!(
            "unattended deletes are disabled ({planned_deletes} delete(s) planned; enable safety.allow_unattended_deletes on the job or run interactively)"
        ),
    }
}

fn is_uncertain_outcome_error(err: &RunnerError) -> bool {
    match err {
        RunnerError::Storage(StorageError::Transient(_) | StorageError::Throttled { .. })
        | RunnerError::Io { .. } => true,
        // Post-mutation SQLite failures (e.g. `SQLITE_BUSY` / `SQLITE_FULL` / trigger abort on
        // `checkpoint_upload_progress` or `complete_journal_op_with_baseline`) must transition
        // to `ReconcileRequired` so Startup Reconciliation converges `baseline_entries` (I3).
        RunnerError::State(state_err) => !matches!(state_err, StateError::LeaseLost { .. }),
        _ => false,
    }
}

enum SubtreeValidation {
    Clean,
    ConcurrentChange(String),
    CannotEnumerate,
}

/// Validates every planned descendant of `root_path` and checks that no unscanned child appeared
/// underneath `root_path` since scan time.
///
/// Order of enumeration:
/// 1. `StorageEndpoint::list_dir` (O(subtree), local & memory endpoints).
/// 2. For delta-capable endpoints (`supports_delta_scan`), `StorageEndpoint::enumerate_subtree_by_id`
///    (avoids a full-drive `scan(None)` while still detecting every unscanned child).
/// 3. For non-delta endpoints, `ep.scan(None)` expecting `ScanResult::Full`.
/// 4. If none of the above can enumerate children, returns [`SubtreeValidation::CannotEnumerate`]
///    so `exec_replace_subtree` falls back to leaf-by-leaf versioning + non-recursive `rmdir`.
#[allow(clippy::too_many_lines)]
async fn validate_replace_subtree_descendants(
    ep: &dyn StorageEndpoint,
    root_path: &RelPath,
    descendants_deepest_first: &[(RelPath, EntryKind)],
    snapshot: &EndpointSnapshot,
) -> Result<SubtreeValidation, RunnerError> {
    let planned_set: HashSet<&RelPath> = descendants_deepest_first.iter().map(|(p, _)| p).collect();
    let mut dirs_to_check: Vec<&RelPath> = Vec::with_capacity(descendants_deepest_first.len() + 1);
    dirs_to_check.push(root_path);
    for (desc_path, desc_kind) in descendants_deepest_first {
        if *desc_kind == EntryKind::Directory {
            dirs_to_check.push(desc_path);
        }
    }

    let mut seen_planned: HashSet<RelPath> = HashSet::with_capacity(planned_set.len());
    let mut unsupported_list_dir = false;

    for dir in dirs_to_check {
        match ep.list_dir(dir).await {
            Ok(Some(children)) => {
                for child in children {
                    if !planned_set.contains(&child.path) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "unexpected child '{}' appeared under '{}' after scan",
                            child.path, root_path
                        )));
                    }
                    let Some(expected) = snapshot.entries.get(&child.path) else {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "descendant '{}' missing from snapshot for '{}'",
                            child.path, root_path
                        )));
                    };
                    if !entry_matches_snapshot_state(&child, expected) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "descendant '{}' under '{}' changed concurrently after scan",
                            child.path, root_path
                        )));
                    }
                    if !seen_planned.insert(child.path.clone()) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "duplicate or NFC-colliding child '{}' appeared under '{}' after scan",
                            child.path, root_path
                        )));
                    }
                }
            }
            Ok(None) => {
                return Ok(SubtreeValidation::ConcurrentChange(format!(
                    "directory '{dir}' vanished or changed kind before ReplaceSubtree"
                )));
            }
            Err(StorageError::Unsupported { .. }) => {
                unsupported_list_dir = true;
                break;
            }
            Err(StorageError::PreconditionFailed { reason, .. }) => {
                return Ok(SubtreeValidation::ConcurrentChange(reason));
            }
            Err(err) => return Err(RunnerError::Storage(err)),
        }
    }

    if unsupported_list_dir {
        if ep.capabilities().supports_delta_scan {
            let Some(root_item_id) = snapshot
                .entries
                .get(root_path)
                .and_then(|e| e.file_id.as_deref())
            else {
                return Ok(SubtreeValidation::CannotEnumerate);
            };
            return match ep.enumerate_subtree_by_id(root_item_id).await {
                Ok(items) => Ok(validate_enumerated_subtree(
                    root_path,
                    root_item_id,
                    &items,
                    &planned_set,
                    snapshot,
                )),
                Err(StorageError::Unsupported { .. }) => Ok(SubtreeValidation::CannotEnumerate),
                Err(StorageError::PreconditionFailed { reason, .. }) => {
                    Ok(SubtreeValidation::ConcurrentChange(reason))
                }
                Err(err) => Err(RunnerError::Storage(err)),
            };
        }

        return match ep.scan(None).await? {
            ScanResult::Full {
                snapshot: live_snap,
                ..
            } => {
                // Reject if any scan issue (unreadable subdir barrier, NFC collision, or invalid
                // OS path) or user-excluded pruned dir affects `root_path` or its descendants so
                // whole-directory ReplaceSubtree never silently moves unseen/protected entries (I2/I10/I11).
                for issue in &live_snap.issues {
                    match issue {
                        ScanIssue::NormalizationCollision {
                            normalized_path, ..
                        } => {
                            if normalized_path == root_path
                                || normalized_path.is_descendant_of(root_path)
                            {
                                return Ok(SubtreeValidation::ConcurrentChange(format!(
                                    "NFC normalization collision '{normalized_path}' under '{root_path}' during ReplaceSubtree validation"
                                )));
                            }
                        }
                        ScanIssue::PermissionDenied { path, .. } => {
                            if path == root_path || path.is_descendant_of(root_path) {
                                return Ok(SubtreeValidation::ConcurrentChange(format!(
                                    "unreadable entry '{path}' under '{root_path}' during ReplaceSubtree validation"
                                )));
                            }
                        }
                        ScanIssue::InvalidLocalPath { raw_path, .. } => {
                            return Ok(SubtreeValidation::ConcurrentChange(format!(
                                "unrepresentable path '{raw_path}' encountered during ReplaceSubtree validation of '{root_path}'"
                            )));
                        }
                    }
                }
                for pruned_dir in &live_snap.pruned_excluded_dirs {
                    if pruned_dir == root_path || pruned_dir.is_descendant_of(root_path) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "pruned excluded directory '{pruned_dir}' exists under '{root_path}'"
                        )));
                    }
                }
                for (live_path, live_entry) in &live_snap.entries {
                    if !live_path.is_descendant_of(root_path) {
                        continue;
                    }
                    if !planned_set.contains(live_path) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "unexpected child '{live_path}' appeared under '{root_path}' after scan"
                        )));
                    }
                    let Some(expected) = snapshot.entries.get(live_path) else {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "descendant '{live_path}' missing from snapshot for '{root_path}'"
                        )));
                    };
                    if !entry_matches_snapshot_state(live_entry, expected) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "descendant '{live_path}' under '{root_path}' changed concurrently after scan"
                        )));
                    }
                }
                for (desc_path, _) in descendants_deepest_first {
                    if !live_snap.entries.contains_key(desc_path) {
                        return Ok(SubtreeValidation::ConcurrentChange(format!(
                            "descendant '{desc_path}' under '{root_path}' vanished before ReplaceSubtree"
                        )));
                    }
                }
                Ok(SubtreeValidation::Clean)
            }
            ScanResult::Delta { .. } => Ok(SubtreeValidation::CannotEnumerate),
        };
    }

    if seen_planned.len() != planned_set.len() {
        for desc_path in planned_set {
            if !seen_planned.contains(desc_path) {
                return Ok(SubtreeValidation::ConcurrentChange(format!(
                    "descendant '{desc_path}' under '{root_path}' vanished before ReplaceSubtree"
                )));
            }
        }
    }

    Ok(SubtreeValidation::Clean)
}

fn validate_enumerated_subtree(
    root_path: &RelPath,
    root_item_id: &str,
    items: &[sumsync_model::DeltaItem],
    planned_set: &HashSet<&RelPath>,
    snapshot: &EndpointSnapshot,
) -> SubtreeValidation {
    let mut by_id: HashMap<&str, &sumsync_model::DeltaItem> = HashMap::with_capacity(items.len());
    for item in items {
        if !item.deleted {
            by_id.insert(item.item_id.as_str(), item);
        }
    }

    let mut seen_planned: HashSet<RelPath> = HashSet::with_capacity(planned_set.len());
    for item in by_id.values() {
        if item.item_id == root_item_id {
            continue;
        }
        let mut segments: Vec<&str> = Vec::new();
        let mut cur = Some(*item);
        let mut visited: HashSet<&str> = HashSet::new();
        let mut reached_root = false;
        while let Some(node) = cur {
            if !visited.insert(node.item_id.as_str()) {
                return SubtreeValidation::ConcurrentChange(format!(
                    "cycle detected while enumerating subtree '{root_path}'"
                ));
            }
            segments.push(node.name.as_str());
            match node.parent_id.as_deref() {
                Some(pid) if pid == root_item_id => {
                    reached_root = true;
                    break;
                }
                Some(pid) => cur = by_id.get(pid).copied(),
                None => break,
            }
        }
        if !reached_root {
            return SubtreeValidation::ConcurrentChange(format!(
                "unlinked item '{}' appeared while enumerating subtree '{root_path}'",
                item.name
            ));
        }
        segments.reverse();
        let Ok(rel_suffix) = RelPath::from_segments(segments) else {
            return SubtreeValidation::ConcurrentChange(format!(
                "invalid child path '{}' appeared under '{root_path}'",
                item.name
            ));
        };
        let full_path = root_path.join_path(&rel_suffix);
        if !planned_set.contains(&full_path) {
            return SubtreeValidation::ConcurrentChange(format!(
                "unexpected child '{full_path}' appeared under '{root_path}' after scan"
            ));
        }
        let (Some(expected), Some(meta)) =
            (snapshot.entries.get(&full_path), item.metadata.as_ref())
        else {
            return SubtreeValidation::ConcurrentChange(format!(
                "descendant '{full_path}' metadata mismatch for '{root_path}'"
            ));
        };
        let live_entry = FileEntry {
            path: full_path.clone(),
            kind: meta.kind,
            size: meta.size,
            mtime_ms: meta.mtime_ms,
            file_id: meta.file_id.clone(),
            etag: meta.etag.clone(),
            ctag: meta.ctag.clone(),
            hash: meta.hash.clone(),
            symlink_target: meta.symlink_target.clone(),
            unix_mode: meta.unix_mode,
        };
        if !entry_matches_snapshot_state(&live_entry, expected) {
            return SubtreeValidation::ConcurrentChange(format!(
                "descendant '{full_path}' under '{root_path}' changed concurrently after scan"
            ));
        }
        if !seen_planned.insert(full_path.clone()) {
            return SubtreeValidation::ConcurrentChange(format!(
                "NFC collision detected for '{full_path}' under '{root_path}'"
            ));
        }
    }

    if seen_planned.len() != planned_set.len() {
        for desc_path in planned_set {
            if !seen_planned.contains(*desc_path) {
                return SubtreeValidation::ConcurrentChange(format!(
                    "descendant '{desc_path}' under '{root_path}' vanished before ReplaceSubtree"
                ));
            }
        }
    }

    SubtreeValidation::Clean
}

fn entry_matches_snapshot_state(actual: &FileEntry, expected: &FileEntry) -> bool {
    if actual.kind != expected.kind {
        return false;
    }
    if actual.kind != EntryKind::Directory
        && (actual.size != expected.size || actual.mtime_ms != expected.mtime_ms)
    {
        return false;
    }
    if expected.file_id.is_some() && actual.file_id != expected.file_id {
        return false;
    }
    if expected.etag.is_some()
        && !etag_matches_or_graduated(expected.etag.as_deref(), actual.etag.as_deref())
    {
        return false;
    }
    if expected.ctag.is_some() && actual.ctag != expected.ctag {
        return false;
    }
    if actual.kind == EntryKind::Symlink && actual.symlink_target != expected.symlink_target {
        return false;
    }
    true
}

fn abort_unplanned_prior_resumable_ops(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    planned_standalone_copy_paths: &HashSet<RelPath>,
    conflict_ctx: Option<&ConflictExecutionContext<'_>>,
    now_ms: i64,
    emitter: &EventEmitter,
) -> Result<(), RunnerError> {
    lease_monitor.verify(store, emitter)?;
    let lease = lease_monitor.lease();
    let stale_resumable_ids: Vec<String> = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .list_journal_entries_by_status(&lease.job_id, JournalStatus::Resumable)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?
            .into_iter()
            .filter(|op| {
                op.fencing_token < lease.fencing_token
                    && !planned_standalone_copy_paths.contains(&op.rel_path)
                    && conflict_ctx.is_none_or(|cctx| cctx.is_in_selected_scope(&op.rel_path))
            })
            .map(|op| op.op_id)
            .collect()
    };
    for op_id in stale_resumable_ids {
        transition_journal(
            store,
            lease_monitor,
            &op_id,
            JournalStatus::Aborted,
            Some("aborted no-longer-planned resumable upload session"),
            now_ms,
            emitter,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_endpoint_cursors(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    left_root: &sumsync_model::RootInfo,
    left_already_committed: bool,
    left_full_scan_cursor: Option<&str>,
    right_root: &sumsync_model::RootInfo,
    right_already_committed: bool,
    right_full_scan_cursor: Option<&str>,
    now_ms: i64,
    emitter: &EventEmitter,
) -> Result<(), RunnerError> {
    if left_already_committed && right_already_committed {
        return Ok(());
    }
    lease_monitor.verify(store, emitter)?;
    let lease = lease_monitor.lease();
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    for (side, root, already_committed, full_cursor) in [
        (
            Side::Left,
            left_root,
            left_already_committed,
            left_full_scan_cursor,
        ),
        (
            Side::Right,
            right_root,
            right_already_committed,
            right_full_scan_cursor,
        ),
    ] {
        if already_committed {
            continue;
        }
        let existing = guard.get_endpoint_cursor(&lease.job_id, side)?;
        let cursor = EndpointCursor {
            job_id: lease.job_id.clone(),
            side,
            delta_cursor: full_cursor
                .map(str::to_owned)
                .or_else(|| existing.and_then(|c| c.delta_cursor)),
            root_item_id: root.root_id.clone(),
            root_fingerprint: Some(root.fingerprint.clone()),
            last_full_scan_ms: Some(now_ms),
        };
        guard
            .upsert_endpoint_cursor(lease, &cursor)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_run_record(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    run_id: &str,
    status: RunStatus,
    counters: SyncRunCounters,
    error_summary: Option<&str>,
    finished_at_ms: i64,
    emitter: &EventEmitter,
) -> Result<SyncRun, RunnerError> {
    lease_monitor.verify(store, emitter)?;
    let lease = lease_monitor.lease();
    let run = {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .update_sync_run(
                lease,
                run_id,
                status,
                counters,
                Some(finished_at_ms),
                error_summary,
            )
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?
    };

    emitter.emit(ExecutionEvent::RunFinished {
        run_id: run.run_id.clone(),
        status: run.status.as_str().to_owned(),
        files_copied: usize::try_from(run.counters.files_copied).unwrap_or(usize::MAX),
        files_moved: usize::try_from(run.counters.files_moved).unwrap_or(usize::MAX),
        files_deleted: usize::try_from(run.counters.files_deleted).unwrap_or(usize::MAX),
        conflicts: usize::try_from(run.counters.conflicts_count).unwrap_or(usize::MAX),
    });

    Ok(run)
}

fn transition_journal(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    op_id: &str,
    status: JournalStatus,
    last_error: Option<&str>,
    now_ms: i64,
    emitter: &EventEmitter,
) -> Result<(), RunnerError> {
    lease_monitor.verify(store, emitter)?;
    let lease = lease_monitor.lease();
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .transition_journal_status(lease, op_id, status, last_error, now_ms)
        .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Finalizes an `InProgress` journal row after cooperative cancellation (`docs/SPEC.md` §13).
///
/// If `reconcile_reason` is `Some(reason)` (e.g., target commit may have started after
/// `before_commit` returned `Ok`, victim restore failed, or victim was restored on a
/// `!preserves_mtime` endpoint), leaves the row in [`JournalStatus::ReconcileRequired`]
/// (preserving `expected_hash` and any encrypted upload session) so Startup Reconciliation
/// verifies safely without mutating `baseline_entries` during an incomplete transfer (**I3/I4**).
/// Otherwise, if the row carries a valid, unexpired encrypted upload session
/// (`upload_session_url_enc` is non-empty and `session_expires_ms > now_ms`), transitions it to
/// [`JournalStatus::Resumable`] **without** wiping `upload_session_url_enc` and returns `Ok(true)`.
/// Otherwise transitions it to [`JournalStatus::Aborted`] and returns `Ok(false)`.
fn finalize_cancelled_in_progress_op(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    op_id: &str,
    reconcile_reason: Option<&str>,
    now_ms: i64,
    emitter: &EventEmitter,
) -> Result<bool, RunnerError> {
    lease_monitor.verify(store, emitter)?;
    let lease = lease_monitor.lease();
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(reason) = reconcile_reason {
        guard
            .transition_journal_status(
                lease,
                op_id,
                JournalStatus::ReconcileRequired,
                Some(reason),
                now_ms,
            )
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
        return Ok(false);
    }
    let current = guard
        .get_journal_entry(op_id)
        .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    let valid_resumable = current.as_ref().and_then(|row| {
        let has_enc = row
            .upload_session_url_enc
            .as_deref()
            .is_some_and(|bytes| !bytes.is_empty());
        let unexpired_exp = row.session_expires_ms.filter(|&exp| exp > now_ms);
        if has_enc {
            unexpired_exp.map(|exp| (exp, row.bytes_transferred))
        } else {
            None
        }
    });

    if let Some((session_expires_ms, bytes_transferred)) = valid_resumable {
        guard
            .mark_journal_resumable(
                lease,
                op_id,
                None,
                session_expires_ms,
                bytes_transferred,
                Some("cancelled during execution; resumable session preserved"),
                now_ms,
            )
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
        Ok(true)
    } else {
        guard
            .transition_journal_status(
                lease,
                op_id,
                JournalStatus::Aborted,
                Some("cancelled during execution"),
                now_ms,
            )
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
        Ok(false)
    }
}

/// Streams a target file back from `endpoint` in bounded chunks to verify `VerifyReadBack`
/// on endpoints that do not support server-side `compute_hash`.
async fn read_back_hash(
    endpoint: &dyn StorageEndpoint,
    path: &RelPath,
    alg: HashAlgorithm,
    cancel: &CancellationToken,
) -> Result<ContentHash, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    let mut stream = endpoint.read_stream(path, 0).await?;
    let mut hasher = ContentHasher::new(alg);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RunnerError::Cancelled),
            res = stream.read(&mut buf) => res,
        };
        let n = read_res.map_err(|err| {
            RunnerError::Storage(StorageError::Transient(format!(
                "failed reading back target '{path}' for verification: {err}"
            )))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn build_pending_journal_entry(
    run_id: &str,
    op_index: u64,
    op_id: &str,
    action: &Action,
    left_snapshot: &EndpointSnapshot,
    right_snapshot: &EndpointSnapshot,
    now_ms: i64,
) -> NewJournalEntry {
    let snapshot_for = |side: Side| match side {
        Side::Left => left_snapshot,
        Side::Right => right_snapshot,
    };

    let (source_pre_state, target_pre_state, expected_size, expected_hash, total_bytes) =
        match action {
            Action::Copy {
                from,
                path,
                expected_target,
                ..
            } => {
                let src = snapshot_for(*from).entries.get(path);
                let src_state = src.map(ExpectedEntryState::from_entry);
                let size = src.map(|e| e.size);
                let hash = src.and_then(|e| e.hash.clone());
                (
                    src_state,
                    Some(expected_target.clone()),
                    size,
                    hash,
                    size.unwrap_or(0),
                )
            }
            Action::Move {
                expected_source,
                expected_target,
                ..
            } => (
                Some(expected_source.clone()),
                Some(expected_target.clone()),
                expected_source.size,
                None,
                0,
            ),
            Action::Delete {
                expected_target, ..
            } => (None, Some(expected_target.clone()), None, None, 0),
            Action::CreateSymlink {
                side,
                path,
                expected_target,
                ..
            } => {
                let src_state = snapshot_for(side.other())
                    .entries
                    .get(path)
                    .map(ExpectedEntryState::from_entry);
                (src_state, Some(expected_target.clone()), None, None, 0)
            }
            Action::ReplaceSubtree {
                target_side, path, ..
            } => {
                let tgt_state = snapshot_for(*target_side)
                    .entries
                    .get(path)
                    .map(ExpectedEntryState::from_entry);
                (None, tgt_state, None, None, 0)
            }
            Action::CreateDir { side, path, .. } => {
                let src_state = snapshot_for(side.other())
                    .entries
                    .get(path)
                    .map(ExpectedEntryState::from_entry);
                let tgt_state = Some(
                    snapshot_for(*side)
                        .entries
                        .get(path)
                        .map_or_else(ExpectedEntryState::absent, ExpectedEntryState::from_entry),
                );
                (src_state, tgt_state, None, None, 0)
            }
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => (None, None, None, None, 0),
        };

    NewJournalEntry {
        run_id: run_id.to_owned(),
        op_index,
        op_id: op_id.to_owned(),
        action_group_id: action.action_group_id().map(ToOwned::to_owned),
        resumed_from_op_id: None,
        rel_path: action.primary_path().clone(),
        action: action.clone(),
        status: JournalStatus::Pending,
        source_pre_state,
        target_pre_state,
        expected_size,
        expected_hash,
        upload_session_url_enc: None,
        session_expires_ms: None,
        bytes_transferred: 0,
        total_bytes,
        last_error: None,
        updated_at_ms: now_ms,
    }
}

fn expected_state_metadata_matches(left: &ExpectedEntryState, right: &ExpectedEntryState) -> bool {
    left.exists == right.exists
        && left.kind == right.kind
        && left.size == right.size
        && left.mtime_ms == right.mtime_ms
        && left.file_id == right.file_id
        && left.etag == right.etag
        && left.ctag == right.ctag
}

/// Selects the canonical content-hash algorithm for a pair of endpoints when verifying
/// transfers or recording a shared `baseline_entries.hash`.
pub(crate) fn select_pair_hash_alg(
    source_caps: &EndpointCapabilities,
    target_caps: &EndpointCapabilities,
) -> HashAlgorithm {
    source_caps
        .common_hash_algorithm(target_caps)
        .or(target_caps.preferred_hash)
        .or_else(|| target_caps.supported_hashes.first().copied())
        .or(source_caps.preferred_hash)
        .or_else(|| source_caps.supported_hashes.first().copied())
        .unwrap_or(HashAlgorithm::Blake3)
}

/// Returns `true` when `caps` can accept a persisted `baseline.hash` of algorithm `alg`
/// without triggering `PlanIssueKind::HashUnavailable` on subsequent scans.
///
/// Endpoints with empty `supported_hashes` (e.g., S3, WebDAV, SFTP, SMB) never emit pre-fetched
/// hashes and fall back to metadata comparison regardless of `alg`. Endpoints declaring
/// non-empty `supported_hashes` (e.g., OneDrive `[QuickXor]`) must include `alg`, otherwise
/// `compare_with_baseline` rejects a mismatched pre-fetched hash (**I7**).
pub(crate) fn is_hash_compatible_with_caps(
    alg: HashAlgorithm,
    caps: &EndpointCapabilities,
) -> bool {
    caps.supported_hashes.is_empty() || caps.supported_hashes.contains(&alg)
}

/// Selects the verified content hash to persist in `baseline_entries.hash` after a copy.
///
/// Prefers a verified hash matching `preferred_alg` (the transfer hash algorithm selected from
/// both endpoints' capabilities) and compatible with both endpoints, so a remote backend's
/// streaming `Blake3` `WriteReceipt.verified_hash` never overrides e.g. OneDrive's `QuickXor`
/// source hash and causes permanent `PlanIssueKind::HashUnavailable` (**I1** / **I7**).
fn select_baseline_hash(
    target_verified_hash: Option<&ContentHash>,
    source_hash: Option<&ContentHash>,
    source_pre_hash: Option<&ContentHash>,
    target_entry_hash: Option<&ContentHash>,
    preferred_alg: Option<HashAlgorithm>,
    source_caps: &EndpointCapabilities,
    target_caps: &EndpointCapabilities,
) -> Option<ContentHash> {
    let compatible = |h: &ContentHash| {
        is_hash_compatible_with_caps(h.alg, source_caps)
            && is_hash_compatible_with_caps(h.alg, target_caps)
    };
    let candidates = [
        target_verified_hash,
        source_hash,
        source_pre_hash,
        target_entry_hash,
    ];
    if let Some(alg) = preferred_alg
        && let Some(h) = candidates
            .into_iter()
            .flatten()
            .find(|h| h.alg == alg && compatible(h))
    {
        return Some(h.clone());
    }
    candidates
        .into_iter()
        .flatten()
        .find(|h| compatible(h))
        .cloned()
}

fn select_transfer_hash_alg(
    verify: VerifyPolicy,
    compare: CompareMethod,
    source_caps: &EndpointCapabilities,
    target_caps: &EndpointCapabilities,
) -> Option<HashAlgorithm> {
    match verify {
        VerifyPolicy::SizeOnly => {
            if compare == CompareMethod::ContentHashAlways {
                source_caps.common_hash_algorithm(target_caps)
            } else {
                None
            }
        }
        VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => {
            Some(select_pair_hash_alg(source_caps, target_caps))
        }
    }
}

/// Compares an earlier `expected` `ETag` against a later `actual` `ETag`, permitting exact
/// equality or a strictly one-way RFC 9110 weak-to-strong graduation (`W/<tag>` / `w/<tag>`
/// -> strong `<tag>`, as Apache `mod_dav_fs` performs once a file's mtime passes the 1-second
/// granularity window). Strong-to-weak downgrades and differing tags are always rejected.
pub(crate) fn etag_matches_or_graduated(expected: Option<&str>, actual: Option<&str>) -> bool {
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (Some(prev), Some(curr)) => {
            let prev_t = prev.trim();
            let curr_t = curr.trim();
            if prev_t == curr_t {
                return true;
            }
            let Some(inner) = prev_t
                .strip_prefix("W/")
                .or_else(|| prev_t.strip_prefix("w/"))
            else {
                return false;
            };
            !inner.is_empty()
                && !inner.starts_with("W/")
                && !inner.starts_with("w/")
                && inner == curr_t
        }
        _ => false,
    }
}

fn entry_matches_snapshot(current: &FileEntry, scanned: &FileEntry) -> bool {
    let ctag_matches = match (&scanned.ctag, &current.ctag) {
        (Some(s), Some(c)) => s == c,
        (Some(_), None) => false,
        // Graph `/delta` feeds may omit optional `cTag` while fresh `stat()` hydrates it
        // (`docs/specs/onedrive.md` §5.2). Only permit `None -> Some(_)` hydration when a
        // concrete `eTag` matched (since `eTag` changes on any metadata or content update).
        (None, Some(_)) => scanned.etag.is_some(),
        (None, None) => true,
    };
    current.kind == scanned.kind
        && current.size == scanned.size
        && current.mtime_ms == scanned.mtime_ms
        && current.file_id == scanned.file_id
        && etag_matches_or_graduated(scanned.etag.as_deref(), current.etag.as_deref())
        && ctag_matches
}

fn source_stable_across_read(before: &FileEntry, after: &FileEntry) -> bool {
    before.kind == after.kind
        && before.size == after.size
        && before.mtime_ms == after.mtime_ms
        && before.file_id == after.file_id
        && etag_matches_or_graduated(before.etag.as_deref(), after.etag.as_deref())
        && before.ctag == after.ctag
}

fn order_pair<'a>(
    first_side: Side,
    first: &'a FileEntry,
    second: &'a FileEntry,
) -> (&'a FileEntry, &'a FileEntry) {
    match first_side {
        Side::Left => (first, second),
        Side::Right => (second, first),
    }
}

fn build_baseline_entry(
    path: &RelPath,
    left: &FileEntry,
    right: &FileEntry,
    hash: Option<ContentHash>,
    synced_at_ms: i64,
) -> BaselineEntry {
    let symlink_target = if left.kind == EntryKind::Symlink {
        left.symlink_target
            .clone()
            .or_else(|| right.symlink_target.clone())
    } else {
        None
    };

    BaselineEntry {
        path: path.clone(),
        kind: left.kind,
        size: if left.kind == EntryKind::Directory {
            0
        } else {
            left.size
        },
        left_file_id: left.file_id.clone(),
        right_file_id: right.file_id.clone(),
        left_mtime_ms: left.mtime_ms,
        right_mtime_ms: right.mtime_ms,
        left_etag: left.etag.clone(),
        right_etag: right.etag.clone(),
        left_ctag: left.ctag.clone(),
        right_ctag: right.ctag.clone(),
        hash: if left.kind == EntryKind::File {
            hash
        } else {
            None
        },
        symlink_target,
        synced_at_ms,
    }
}

/// Remaps a baseline row from an old path to `new_path` after a directory/leaf move on `moved_side`,
/// updating ONLY `moved_side`'s post-move `file_id`/`etag`/`ctag` while preserving the original
/// baseline `size`, `hash`, and `other_side` metadata so any pending follow-up overwrite/delete
/// still retries cleanly if aborted or skipped.
fn remap_baseline_for_moved_side(
    orig: &BaselineEntry,
    new_path: &RelPath,
    moved_side: Side,
    moved_entry: &FileEntry,
    synced_at_ms: i64,
) -> BaselineEntry {
    let mut remapped = orig.clone();
    remapped.path = new_path.clone();
    remapped.synced_at_ms = synced_at_ms;
    match moved_side {
        Side::Left => {
            remapped.left_file_id.clone_from(&moved_entry.file_id);
            remapped.left_etag.clone_from(&moved_entry.etag);
            remapped.left_ctag.clone_from(&moved_entry.ctag);
        }
        Side::Right => {
            remapped.right_file_id.clone_from(&moved_entry.file_id);
            remapped.right_etag.clone_from(&moved_entry.etag);
            remapped.right_ctag.clone_from(&moved_entry.ctag);
        }
    }
    remapped
}

fn map_action_reasons(plan: &DiffPlan) -> HashMap<usize, DecisionReason> {
    let mut map = HashMap::new();
    for decision in &plan.decisions {
        for &idx in &decision.action_indices {
            map.entry(idx).or_insert_with(|| decision.reason.clone());
        }
    }
    map
}

fn default_reason_for_action(action: &Action) -> DecisionReason {
    match action {
        Action::CreateDir { .. } | Action::Copy { .. } | Action::CreateSymlink { .. } => {
            DecisionReason::ModifiedOnSource
        }
        Action::Move {
            kind: EntryKind::Directory,
            ..
        } => DecisionReason::PromotedToDirMove,
        Action::Move {
            case_only: true, ..
        } => DecisionReason::PromotedToCaseOnlyRename,
        Action::Move { .. } => DecisionReason::PromotedToFileMove,
        Action::Delete { .. } => DecisionReason::DeletedOnSource,
        Action::ReplaceSubtree { .. } => DecisionReason::ReplacedEntryKind,
        Action::RecordBaselineOnly { .. } => DecisionReason::ConvergedIdentical,
        Action::RefreshFileIdOnly { .. } => DecisionReason::UnchangedFileIdRefreshed,
        Action::ForgetBaseline { .. } => DecisionReason::DeletedOnBothSides,
    }
}

fn summarize_action(action: &Action) -> String {
    match action {
        Action::CreateDir { side, path, .. } => format!("create_dir {side:?}:{path}"),
        Action::CreateSymlink {
            side, path, target, ..
        } => format!("create_symlink {side:?}:{path} -> {target}"),
        Action::Copy { from, to, path, .. } => format!("copy {from:?}->{to:?}:{path}"),
        Action::Move {
            side,
            from,
            to,
            case_only,
            ..
        } => {
            if *case_only {
                format!("case_rename {side:?}:{from} -> {to}")
            } else {
                format!("move {side:?}:{from} -> {to}")
            }
        }
        Action::Delete {
            side,
            path,
            pre_replace,
            ..
        } => {
            if *pre_replace {
                format!("pre_replace_delete {side:?}:{path}")
            } else {
                format!("delete {side:?}:{path}")
            }
        }
        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            ..
        } => format!(
            "replace_subtree {target_side:?}:{path} ({} descendants)",
            descendants_deepest_first.len()
        ),
        Action::RecordBaselineOnly { path } => format!("record_baseline:{path}"),
        Action::RefreshFileIdOnly { path } => format!("refresh_file_id:{path}"),
        Action::ForgetBaseline { path } => format!("forget_baseline:{path}"),
    }
}

fn build_plan_audit_events(
    plan: &DiffPlan,
    seq_counter: &mut u64,
    timestamp_ms: i64,
    run_blocked: bool,
    include_unchanged: bool,
) -> Vec<NewAuditEvent> {
    let mut events = Vec::new();
    for decision in &plan.decisions {
        // Actions are already audited individually during execution unless the whole run was blocked.
        if !run_blocked && !decision.action_indices.is_empty() {
            continue;
        }
        if !include_unchanged && decision.reason == DecisionReason::UnchangedBothSides {
            continue;
        }

        let (outcome, detail_json) = if let Some(ref conflict) = decision.conflict {
            (AuditOutcome::Conflict, serde_json::to_string(conflict).ok())
        } else if !decision.issue_indices.is_empty() {
            let issues: Vec<&PlanIssue> = decision
                .issue_indices
                .iter()
                .filter_map(|&idx| plan.issues.get(idx))
                .collect();
            (AuditOutcome::Blocked, serde_json::to_string(&issues).ok())
        } else if run_blocked && !decision.action_indices.is_empty() {
            (
                AuditOutcome::Blocked,
                serde_json::to_string(&plan.safety_violations).ok(),
            )
        } else {
            (AuditOutcome::Skipped, None)
        };

        let action_summary = if decision.action_indices.is_empty() {
            None
        } else {
            let parts: Vec<String> = decision
                .action_indices
                .iter()
                .filter_map(|&idx| plan.actions.get(idx))
                .map(summarize_action)
                .collect();
            Some(parts.join("; "))
        };

        let seq = *seq_counter;
        *seq_counter += 1;
        events.push(NewAuditEvent {
            seq,
            rel_path: decision.path.clone(),
            decision_reason: decision.reason.clone(),
            action_summary,
            outcome,
            detail_json,
            timestamp_ms,
        });
    }
    events
}

pub(crate) fn build_conflict_audit_events<'a>(
    conflicts: impl IntoIterator<Item = &'a Conflict>,
    seq_counter: &mut u64,
    timestamp_ms: i64,
) -> Vec<NewAuditEvent> {
    let mut events = Vec::new();
    for conflict in conflicts {
        let seq = *seq_counter;
        *seq_counter += 1;
        events.push(NewAuditEvent {
            seq,
            rel_path: conflict.path.clone(),
            decision_reason: DecisionReason::ConflictDetected(conflict.kind.clone()),
            action_summary: None,
            outcome: AuditOutcome::Conflict,
            detail_json: serde_json::to_string(conflict).ok(),
            timestamp_ms,
        });
    }
    events
}

// Compile-time check that StateError is mapped cleanly.
const _: fn(StateError) -> RunnerError = RunnerError::from_state;

#[cfg(test)]
mod etag_graduation_tests {
    use super::*;

    fn sample_entry(etag: Option<&str>, size: u64, mtime_ms: i64) -> FileEntry {
        FileEntry {
            path: RelPath::new("server.txt").expect("valid relpath"),
            kind: EntryKind::File,
            size,
            mtime_ms,
            hash: None,
            file_id: None,
            etag: etag.map(str::to_owned),
            ctag: None,
            symlink_target: None,
            unix_mode: None,
        }
    }

    #[test]
    fn etag_matches_or_graduated_allows_only_one_way_weak_to_strong() {
        assert!(etag_matches_or_graduated(None, None));
        assert!(etag_matches_or_graduated(Some("\"abc\""), Some("\"abc\"")));
        assert!(etag_matches_or_graduated(
            Some("W/\"abc\""),
            Some("W/\"abc\"")
        ));
        assert!(etag_matches_or_graduated(
            Some("W/\"abc\""),
            Some("\"abc\"")
        ));
        assert!(etag_matches_or_graduated(
            Some("w/\"abc\""),
            Some("\"abc\"")
        ));

        // Strong -> weak downgrade, double-weak, mismatched tags, or missing tags MUST fail.
        assert!(!etag_matches_or_graduated(
            Some("\"abc\""),
            Some("W/\"abc\"")
        ));
        assert!(!etag_matches_or_graduated(
            Some("W/W/\"abc\""),
            Some("W/\"abc\"")
        ));
        assert!(!etag_matches_or_graduated(
            Some("W/\"abc\""),
            Some("\"def\"")
        ));
        assert!(!etag_matches_or_graduated(Some("W/\"abc\""), None));
        assert!(!etag_matches_or_graduated(None, Some("\"abc\"")));
        assert!(!etag_matches_or_graduated(Some("W/"), Some("")));
    }

    #[test]
    fn snapshot_and_source_stability_accept_weak_to_strong_only_when_metadata_matches() {
        let scanned = sample_entry(Some("W/\"d-61a000\""), 13, 1_700_000_000_000);
        let graduated = sample_entry(Some("\"d-61a000\""), 13, 1_700_000_000_000);
        let mutated_size = sample_entry(Some("\"d-61a000\""), 14, 1_700_000_000_000);
        let mutated_mtime = sample_entry(Some("\"d-61a000\""), 13, 1_700_000_001_000);
        let mutated_tag = sample_entry(Some("\"d-61a001\""), 13, 1_700_000_000_000);

        assert!(entry_matches_snapshot(&graduated, &scanned));
        assert!(source_stable_across_read(&scanned, &graduated));
        assert!(entry_matches_snapshot_state(&graduated, &scanned));

        // Reverse direction (strong -> weak) must fail.
        assert!(!entry_matches_snapshot(&scanned, &graduated));
        assert!(!source_stable_across_read(&graduated, &scanned));
        assert!(!entry_matches_snapshot_state(&scanned, &graduated));

        // Any size, mtime, or tag change must fail.
        assert!(!entry_matches_snapshot(&mutated_size, &scanned));
        assert!(!source_stable_across_read(&scanned, &mutated_size));
        assert!(!entry_matches_snapshot(&mutated_mtime, &scanned));
        assert!(!source_stable_across_read(&scanned, &mutated_mtime));
        assert!(!entry_matches_snapshot(&mutated_tag, &scanned));
        assert!(!source_stable_across_read(&scanned, &mutated_tag));
    }
}
