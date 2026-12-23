//! Unresolved conflict inspection (`list_job_conflicts`) and targeted/bulk conflict resolution
//! (`resolve_job_conflicts`, `resolve_endpoint_conflicts`) (`docs/specs/cli.md` §11.3).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sumsync_engine::{ConflictResolutionSpec, PlanOptions};
use sumsync_model::{
    AuditOutcome, Conflict, ConflictKind, ConflictPolicy, DecisionReason, DiffPlan, ExecutionEvent,
    FileEntry, RelPath, SafetyViolation,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, JobRecord, RetentionPolicy, RunAuditEvent, RunStatus, StateStore,
    SyncRun, SyncRunCounters,
};
use sumsync_storage::StorageEndpoint;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::executor::{
    ConflictExecutionContext, DEFAULT_MAX_CONCURRENCY, SyncOptions, UploadSessionProtector,
    build_conflict_audit_events, execute_plan_under_lease, finalize_run_record,
    format_safety_violation, resolve_job,
};
use crate::lock::{FencedJobLock, LeaseMonitor, current_unix_ms};
use crate::planner::{plan_conflict_resolution_from_outcome, plan_endpoints_with_state_fenced};
use crate::reconcile::reconcile_startup_state;

/// User-selected conflict resolution strategy (`sumsync conflicts resolve --choose`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictChoice {
    Left,
    Right,
    KeepBoth,
    Newer,
}

impl ConflictChoice {
    /// Converts this choice into the corresponding [`ConflictPolicy`] for `sumsync-engine`.
    pub const fn to_policy(self) -> ConflictPolicy {
        match self {
            Self::Left => ConflictPolicy::PreferLeft,
            Self::Right => ConflictPolicy::PreferRight,
            Self::KeepBoth => ConflictPolicy::KeepBothRename,
            Self::Newer => ConflictPolicy::PreferNewerMtime,
        }
    }

    /// Canonical CLI flag representation (`left`, `right`, `keep-both`, `newer`).
    pub const fn as_cli_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::KeepBoth => "keep-both",
            Self::Newer => "newer",
        }
    }
}

/// Target selector for conflict resolution (`<path>` vs `--all`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictSelection {
    Path(RelPath),
    All,
}

/// Single unresolved conflict entry decoded from persisted `run_audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedConflict {
    pub seq: u64,
    pub path: RelPath,
    pub kind: Option<ConflictKind>,
    pub reason: DecisionReason,
    pub left: Option<FileEntry>,
    pub right: Option<FileEntry>,
    pub timestamp_ms: i64,
}

/// Result returned by [`list_job_conflicts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictListOutcome {
    pub job_id: String,
    pub job_name: String,
    pub run_id: Option<String>,
    pub run: Option<SyncRun>,
    pub conflicts: Vec<ListedConflict>,
}

/// Options controlling [`resolve_job_conflicts`] and [`resolve_endpoint_conflicts`].
#[derive(Debug, Clone)]
pub struct ResolveConflictsOptions {
    /// Target conflict selection (`Path(RelPath)` or `All`).
    pub selection: ConflictSelection,
    /// Chosen resolution strategy (`Left`, `Right`, `KeepBoth`, `Newer`).
    pub choice: ConflictChoice,
    /// Non-interactive / unattended execution mode (forbidden with `force_delete_override`).
    pub non_interactive: bool,
    /// Interactive-only single-run override for `DeleteThresholdExceeded`
    /// (forbidden when `non_interactive == true`).
    pub force_delete_override: bool,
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
    /// Optional AEAD envelope protector for `transfer_journal.upload_session_url_enc`.
    pub session_protector: Option<Arc<dyn UploadSessionProtector>>,
    /// Maximum number of independent sync operations executed concurrently (default: `4`).
    pub max_concurrency: usize,
}

impl ResolveConflictsOptions {
    /// Creates default resolution options for `selection` and `choice`.
    pub fn new(selection: ConflictSelection, choice: ConflictChoice) -> Self {
        Self {
            selection,
            choice,
            non_interactive: false,
            force_delete_override: false,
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

    /// Validates mutually exclusive flag combinations before acquiring locks or touching endpoints.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if self.non_interactive && self.force_delete_override {
            return Err(RunnerError::InvalidFlags(
                "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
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

    fn to_sync_options(&self) -> SyncOptions {
        SyncOptions {
            non_interactive: self.non_interactive,
            force_delete_override: self.force_delete_override,
            confirm_empty_root: false,
            verbose_decisions: false,
            locks_dir_override: self.locks_dir_override.clone(),
            lease_ttl_ms: self.lease_ttl_ms,
            history_retention: self.history_retention,
            now_ms_override: self.now_ms_override,
            cancel: self.cancel.clone(),
            emitter: self.emitter.clone(),
            session_protector: self.session_protector.clone(),
            max_concurrency: self.max_concurrency,
        }
    }
}

/// Summary returned by [`resolve_job_conflicts`] and [`resolve_endpoint_conflicts`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictResolveOutcome {
    pub job_id: String,
    pub job_name: String,
    pub selection: ConflictSelection,
    pub choice: ConflictChoice,
    /// Conflict paths matched by `selection` on live endpoints before resolution.
    pub selected_conflicts: Vec<RelPath>,
    /// Selected conflict paths resolved cleanly in this run.
    pub resolved_paths: Vec<RelPath>,
    /// Selected conflict paths that remained unresolved (e.g. equal-mtime tie or `ModifyDelete`
    /// under `newer`, blocking `PlanIssue`, concurrent modification skip, or failed op).
    pub unresolved_selected_paths: Vec<RelPath>,
    /// All unresolved conflicts remaining after this run (both `unresolved_selected_paths` and
    /// unselected sibling conflicts), matching `run_audit_events`.
    pub remaining_conflicts: Vec<Conflict>,
    pub run: SyncRun,
    pub plan: DiffPlan,
    pub actions_executed: usize,
    pub actions_skipped_concurrent: usize,
    pub actions_failed: usize,
    pub versions_pruned: usize,
    pub history_runs_pruned: usize,
}

/// Lists persisted unresolved `AuditOutcome::Conflict` events for `name_or_id` from the latest
/// `sync_runs` row (or from an explicit `run_id` after verifying it exists and belongs to the job).
///
/// Read-only: acquires no write locks and creates no lock files.
pub fn list_job_conflicts(
    store: &StateStore,
    name_or_id: &str,
    run_id: Option<&str>,
) -> Result<ConflictListOutcome, RunnerError> {
    let job = resolve_job(store, name_or_id)?;

    let target_run = match run_id {
        Some(explicit_run_id) => {
            let Some(run) = store.get_sync_run(explicit_run_id)? else {
                return Err(RunnerError::RunNotFound(explicit_run_id.to_owned()));
            };
            if run.job_id != job.job_id {
                return Err(RunnerError::RunJobMismatch {
                    run_id: explicit_run_id.to_owned(),
                    expected_job_id: job.job_id,
                    actual_job_id: run.job_id,
                });
            }
            Some(run)
        }
        None => store
            .list_sync_runs(&job.job_id, None)?
            .into_iter()
            .find(|r| !r.run_id.starts_with("restore-")),
    };

    let (resolved_run_id, conflicts) = match &target_run {
        Some(run) => {
            let events = store.list_audit_events(&run.run_id, Some(AuditOutcome::Conflict))?;
            let decoded = events.into_iter().map(decode_listed_conflict).collect();
            (Some(run.run_id.clone()), decoded)
        }
        None => (None, Vec::new()),
    };

    Ok(ConflictListOutcome {
        job_id: job.job_id,
        job_name: job.name,
        run_id: resolved_run_id,
        run: target_run,
        conflicts,
    })
}

/// Resolves a single conflict path or all live conflicts for a persisted job under full two-layer
/// mutual exclusion (`OsJobLock` + fenced SQLite lease) and Startup Reconciliation.
pub async fn resolve_job_conflicts(
    store: Arc<Mutex<StateStore>>,
    name_or_id: &str,
    options: ResolveConflictsOptions,
) -> Result<ConflictResolveOutcome, RunnerError> {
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

    resolve_endpoints_inner(store, &job, left, right, local_roots, options).await
}

/// Resolves a single conflict path or all live conflicts for `job` against caller-constructed
/// [`StorageEndpoint`] instances (e.g. `LocalEndpoint <-> OneDriveEndpoint`), deriving local
/// version-pruning roots from `job.{left,right}_endpoint_json` for any `Local` side.
pub async fn resolve_job_conflicts_with_endpoints(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    options: ResolveConflictsOptions,
) -> Result<ConflictResolveOutcome, RunnerError> {
    options.validate()?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;
    let local_roots = (
        left_cfg.local_path().map(PathBuf::from),
        right_cfg.local_path().map(PathBuf::from),
    );
    resolve_endpoints_inner(store, job, left, right, local_roots, options).await
}

/// Resolves a single conflict path or all live conflicts for `job` against arbitrary
/// [`StorageEndpoint`] instances (used by both [`resolve_job_conflicts`] and chaos/proptest suites).
pub async fn resolve_endpoint_conflicts(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    options: ResolveConflictsOptions,
) -> Result<ConflictResolveOutcome, RunnerError> {
    options.validate()?;
    resolve_endpoints_inner(store, job, left, right, (None, None), options).await
}

#[allow(clippy::too_many_lines)]
async fn resolve_endpoints_inner(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    options: ResolveConflictsOptions,
) -> Result<ConflictResolveOutcome, RunnerError> {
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

    let exec_result = run_conflict_resolution_under_lease(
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
    if let Err(RunnerError::LeaseLost {
        ref job_id,
        fencing_token,
    }) = final_res
    {
        monitor.mark_lost(job_id.clone(), fencing_token, &options.emitter);
    }
    final_res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_conflict_resolution_under_lease(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    pre_lock_job: &JobRecord,
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    local_roots: (Option<PathBuf>, Option<PathBuf>),
    run_started_ms: i64,
    options: &ResolveConflictsOptions,
) -> Result<ConflictResolveOutcome, RunnerError> {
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
    crate::executor::verify_endpoint_baked_config_unchanged(pre_lock_job, &refreshed_job)?;
    let job = &refreshed_job;

    // Probe both endpoints before Startup Reconciliation so reconciliation observes dynamic
    // protocol capabilities (`supports_atomic_rename`, `case_folding`, etc.) rather than
    // unprobed constructor defaults (`docs/specs/runner.md` §8.1, issue #131).
    let (left_root, right_root) = tokio::try_join!(left.probe_root(), right.probe_root())?;
    let local_root_anchors = (
        local_roots
            .0
            .map(crate::executor::capture_local_root_anchor),
        local_roots
            .1
            .map(crate::executor::capture_local_root_anchor),
    );
    lease_monitor.verify(store, &options.emitter)?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Phase 0b: Full Startup Reconciliation strictly under lock before scanning or resolving.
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
        persist_aborted_recovery_run_if_needed(
            store,
            lease_monitor,
            &run_id,
            run_started_ms,
            &reconcile_outcome.audit_events,
            None,
            RunStatus::Aborted,
            "conflict resolution cancelled",
            options,
        )?;
        return Err(RunnerError::Cancelled);
    }

    let baseline = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.load_baseline(&job.job_id)?
    };

    // Phase 1 + 2a: Fresh scan + bounded two-pass hash resolution with `MarkForReview` to
    // establish the authoritative live set of unresolved conflicts under lock.
    let mut detection_config = job.config.clone();
    detection_config.conflict_policy = ConflictPolicy::MarkForReview;
    let plan_opts = PlanOptions {
        unattended: options.non_interactive,
        verbose_decisions: false,
    };

    let mut detection_outcome = match plan_endpoints_with_state_fenced(
        store,
        lease_monitor,
        left.as_ref(),
        right.as_ref(),
        baseline,
        &detection_config,
        run_started_ms,
        plan_opts,
        &options.cancel,
        &options.emitter,
        Some((left_root, right_root)),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            lease_monitor.verify(store, &options.emitter)?;
            let status = if matches!(err, RunnerError::Cancelled) {
                RunStatus::Aborted
            } else {
                RunStatus::Failed
            };
            persist_aborted_recovery_run_if_needed(
                store,
                lease_monitor,
                &run_id,
                run_started_ms,
                &reconcile_outcome.audit_events,
                None,
                status,
                &err.to_string(),
                options,
            )?;
            return Err(err);
        }
    };

    lease_monitor.verify(store, &options.emitter)?;

    let detected_conflicts: BTreeMap<RelPath, Conflict> = detection_outcome
        .diff_plan
        .conflicts
        .iter()
        .map(|c| (c.path.clone(), c.clone()))
        .collect();

    // Enforce `PossibleUnmountedRoot` circuit breaker BEFORE checking for zero conflicts or
    // `ConflictNotFound` so an unmounted drive never falsely reports "0 conflicts" (Invariant I8).
    let unmounted_violations: Vec<SafetyViolation> = detection_outcome
        .diff_plan
        .safety_violations
        .iter()
        .filter(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        .cloned()
        .collect();
    if !unmounted_violations.is_empty() {
        let reason = unmounted_violations
            .iter()
            .map(format_safety_violation)
            .collect::<Vec<_>>()
            .join("; ");
        options.emitter.emit(ExecutionEvent::SafetyBlocked {
            violations: unmounted_violations.clone(),
        });
        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let initial_audit_seq = start_run_with_recovery_events(
            store,
            lease_monitor,
            &run_id,
            run_started_ms,
            &reconcile_outcome.audit_events,
            &options.emitter,
        )?;
        let mut audit_seq = initial_audit_seq;
        let conflict_events =
            build_conflict_audit_events(detected_conflicts.values(), &mut audit_seq, finish_ms);
        if !conflict_events.is_empty() {
            lease_monitor.verify(store, &options.emitter)?;
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .record_audit_events(lease, &run_id, &conflict_events, false)
                .map_err(|err| lease_monitor.map_state_err(err, &options.emitter))?;
        }
        let counters = SyncRunCounters {
            unchanged_count: detection_outcome.diff_plan.unchanged_count as u64,
            conflicts_count: detected_conflicts.len() as u64,
            ..SyncRunCounters::default()
        };
        let _ = finalize_run_record(
            store,
            lease_monitor,
            &run_id,
            RunStatus::Aborted,
            counters,
            Some(&reason),
            finish_ms,
            &options.emitter,
        )?;
        return Err(RunnerError::SafetyBlocked {
            violations: unmounted_violations,
            reason,
        });
    }

    // Verify requested target selection against live detected conflicts.
    let selected_roots: BTreeSet<RelPath> = match &options.selection {
        ConflictSelection::Path(target_path) => {
            if !detected_conflicts.contains_key(target_path) {
                let err = RunnerError::ConflictNotFound(target_path.clone());
                // Only write a `sync_runs` row if Startup Reconciliation generated recovery audits
                // (preserving `detected_conflicts` too so `conflicts list` stays accurate).
                persist_aborted_recovery_run_if_needed(
                    store,
                    lease_monitor,
                    &run_id,
                    run_started_ms,
                    &reconcile_outcome.audit_events,
                    Some(&detected_conflicts),
                    RunStatus::Aborted,
                    &err.to_string(),
                    options,
                )?;
                return Err(err);
            }
            BTreeSet::from([target_path.clone()])
        }
        ConflictSelection::All => detected_conflicts.keys().cloned().collect(),
    };

    // Start `sync_runs` row and persist Startup Reconciliation audit events.
    let initial_audit_seq = start_run_with_recovery_events(
        store,
        lease_monitor,
        &run_id,
        run_started_ms,
        &reconcile_outcome.audit_events,
        &options.emitter,
    )?;

    // Phase 2b: Produce the scoped resolution `DiffPlan` (or clean zero-action plan for `--all`
    // with zero live conflicts).
    let resolution_plan = if selected_roots.is_empty() {
        DiffPlan {
            actions: Vec::new(),
            hash_requests: Vec::new(),
            conflicts: Vec::new(),
            issues: detection_outcome.diff_plan.issues.clone(),
            safety_violations: Vec::new(),
            unchanged_count: detection_outcome.diff_plan.unchanged_count,
            decisions: Vec::new(),
        }
    } else {
        let spec = ConflictResolutionSpec {
            selected_roots: selected_roots.clone(),
            strategy: options.choice.to_policy(),
            detected_conflicts: detected_conflicts.clone(),
        };
        match plan_conflict_resolution_from_outcome(
            left.as_ref(),
            right.as_ref(),
            &mut detection_outcome,
            &job.config,
            plan_opts,
            &spec,
            &options.cancel,
        )
        .await
        {
            Ok(plan) => plan,
            Err(err) => {
                lease_monitor.verify(store, &options.emitter)?;
                let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                let mut audit_seq = initial_audit_seq;
                let conflict_events = build_conflict_audit_events(
                    detected_conflicts.values(),
                    &mut audit_seq,
                    finish_ms,
                );
                if !conflict_events.is_empty() {
                    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .record_audit_events(lease, &run_id, &conflict_events, false)
                        .map_err(|e| lease_monitor.map_state_err(e, &options.emitter))?;
                }
                let status = if matches!(err, RunnerError::Cancelled) {
                    RunStatus::Aborted
                } else {
                    RunStatus::Failed
                };
                let counters = SyncRunCounters {
                    unchanged_count: detection_outcome.diff_plan.unchanged_count as u64,
                    conflicts_count: detected_conflicts.len() as u64,
                    ..SyncRunCounters::default()
                };
                let _ = finalize_run_record(
                    store,
                    lease_monitor,
                    &run_id,
                    status,
                    counters,
                    Some(&err.to_string()),
                    finish_ms,
                    &options.emitter,
                )?;
                return Err(err);
            }
        }
    };

    detection_outcome.diff_plan = resolution_plan;

    let cctx = ConflictExecutionContext {
        detected_conflicts: &detected_conflicts,
        selected_roots: &selected_roots,
    };
    let selected_conflicts: Vec<RelPath> = detected_conflicts
        .keys()
        .filter(|p| cctx.is_in_selected_scope(p))
        .cloned()
        .collect();

    let sync_options = options.to_sync_options();
    let executed = execute_plan_under_lease(
        store,
        lease_monitor,
        job,
        left,
        right,
        local_root_anchors,
        &run_id,
        run_started_ms,
        initial_audit_seq,
        detection_outcome,
        &sync_options,
        Some(&cctx),
    )
    .await?;

    Ok(ConflictResolveOutcome {
        job_id: job.job_id.clone(),
        job_name: job.name.clone(),
        selection: options.selection.clone(),
        choice: options.choice,
        selected_conflicts,
        resolved_paths: executed.resolved_conflict_paths,
        unresolved_selected_paths: executed.unresolved_selected_paths,
        remaining_conflicts: executed.remaining_conflicts,
        run: executed.outcome.run,
        plan: executed.outcome.plan,
        actions_executed: executed.outcome.actions_executed,
        actions_skipped_concurrent: executed.outcome.actions_skipped_concurrent,
        actions_failed: executed.outcome.actions_failed,
        versions_pruned: executed.outcome.versions_pruned,
        history_runs_pruned: executed.outcome.history_runs_pruned,
    })
}

fn start_run_with_recovery_events(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    run_id: &str,
    run_started_ms: i64,
    recovery_events: &[sumsync_state::NewAuditEvent],
    emitter: &EventEmitter,
) -> Result<u64, RunnerError> {
    let lease = lease_monitor.lease();
    let initial_audit_seq = (recovery_events.len() as u64) + 1;
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .start_sync_run(lease, run_id, RunStatus::Running, run_started_ms)
        .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    if !recovery_events.is_empty() {
        guard
            .record_audit_events(lease, run_id, recovery_events, false)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    }
    Ok(initial_audit_seq)
}

#[allow(clippy::too_many_arguments)]
fn persist_aborted_recovery_run_if_needed(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    run_id: &str,
    run_started_ms: i64,
    recovery_events: &[sumsync_state::NewAuditEvent],
    detected_conflicts: Option<&BTreeMap<RelPath, Conflict>>,
    status: RunStatus,
    error_summary: &str,
    options: &ResolveConflictsOptions,
) -> Result<(), RunnerError> {
    if recovery_events.is_empty() {
        return Ok(());
    }
    let lease = lease_monitor.lease();
    let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
    let mut audit_seq = start_run_with_recovery_events(
        store,
        lease_monitor,
        run_id,
        run_started_ms,
        recovery_events,
        &options.emitter,
    )?;
    let mut conflicts_count = 0u64;
    if let Some(conflicts) = detected_conflicts {
        conflicts_count = conflicts.len() as u64;
        let events = build_conflict_audit_events(conflicts.values(), &mut audit_seq, finish_ms);
        if !events.is_empty() {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .record_audit_events(lease, run_id, &events, false)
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
        status,
        counters,
        Some(error_summary),
        finish_ms,
        &options.emitter,
    )?;
    Ok(())
}

fn decode_listed_conflict(event: RunAuditEvent) -> ListedConflict {
    let parsed: Option<Conflict> = event
        .detail_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Conflict>(raw).ok());
    let kind = parsed
        .as_ref()
        .map(|c| c.kind.clone())
        .or_else(|| match &event.decision_reason {
            DecisionReason::ConflictDetected(k) => Some(k.clone()),
            _ => None,
        });
    let (left, right) = match parsed {
        Some(c) => (c.left, c.right),
        None => (None, None),
    };
    ListedConflict {
        seq: event.seq,
        path: event.rel_path,
        kind,
        reason: event.decision_reason,
        left,
        right,
        timestamp_ms: event.timestamp_ms,
    }
}
