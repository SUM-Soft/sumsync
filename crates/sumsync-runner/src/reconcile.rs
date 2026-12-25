//! Startup Reconciliation engine (`docs/specs/state.md` §7.4, Invariants **I3**, **I4**, **I12**).
//!
//! Executes strictly under the two-layer OS + SQLite `fencing_token` lock **before** generic
//! temp-file cleanup or fresh scanning:
//! 1. Finalizes interrupted prior `sync_runs` (`fencing_token < active`) and transitions
//!    interrupted `in_progress` journal rows to `reconcile_required`.
//! 2. Aborts expired `resumable` upload sessions (`session_expires_ms <= now_ms`), clearing
//!    `upload_session_url_enc = NULL`.
//! 3. **Pre-Step:** Recovers stranded `.sumsync.swap.*` and `.sumsync.case.*` staging entries
//!    (completing safe renames -> Case A, or rolling back no-clobber -> Case B; never deleting
//!    stranded swap/case entries).
//! 4. **Decision Matrix (Cases A / B / C) & Compound `action_group_id` Recovery:**
//!    - **Case A (Committed on Target):** Verifies exact post-state (`expected_size` +
//!      `expected_hash` for `Copy`, destination match & source absent for `Move`, target absent
//!      for `Delete`, entry present for `CreateDir`/`CreateSymlink`), reconstructs baseline using
//!      `source_pre_state` so post-crash source edits are never lost, and commits standalone or
//!      complete compound-group baseline mutations in **one atomic SQLite transaction**.
//!    - **Case B (Uncommitted / External Edit):** Cleans `.sumsync.tmp.<job8>.<op_id>`, restores
//!      versioned victims no-clobber when the target slot is vacant, preserves valid unexpired
//!      upload sessions as `resumable`, rolls back safe incomplete group pre-steps no-clobber,
//!      leaves externally modified targets and `baseline_entries` untouched, and marks ops
//!      `aborted` (or `resumable`).
//!    - **Case C (Non-Atomic Overwrite Interrupted Mid-Write):** On `!supports_atomic_rename`
//!      endpoints where target matches neither `target_pre_state` nor expected post-state,
//!      restores `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>` -> `aborted` (baseline
//!      untouched), or if no backup exists (`PermanentDelete` + `allow_non_atomic_overwrite`),
//!      marks `failed`, keeps baseline untouched, and emits an explicit recovery audit event.
//! 5. Runs generic `cleanup_temp_files(None)` strictly AFTER Pre-Step & reconciliation (never
//!    removing `.sumsync.swap.*` or `.sumsync.case.*`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CompiledFilterRules, ContentHash, DecisionReason,
    EndpointCapabilities, EntryKind, ExecutionEvent, ExpectedEntryState, FileEntry, FilterDecision,
    HashAlgorithm, JournalStatus, RelPath, Side, SymlinkPolicy, VerifyPolicy,
};
use sumsync_state::{
    BaselineMutation, IncompleteGroupJournalTransition, JobRecord, NewAuditEvent, StateStore,
    TransferJournalEntry,
};
use sumsync_storage::{
    ContentHasher, SWAP_PREFIX, ScanResult, StorageEndpoint, StorageError, case_file_name,
    job_prefix,
};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::lock::LeaseMonitor;
use crate::versioning::{ActiveVersioning, resolve_version_folder_name};

/// Summary produced by Startup Reconciliation.
#[derive(Debug, Clone, Default)]
pub struct ReconciliationOutcome {
    /// Count of `reconcile_required` operations verified committed on target (Case A).
    pub reconciled: usize,
    /// Count of `reconcile_required` operations preserved with a valid unexpired upload session.
    pub resumable: usize,
    /// Count of `reconcile_required` operations rolled back / aborted (Case B / restored Case C).
    pub aborted: usize,
    /// Count of `reconcile_required` operations marked terminally failed (unrecoverable Case C).
    pub failed: usize,
    /// Count of expired `resumable` sessions aborted during startup.
    pub expired_resumable_aborted: usize,
    /// Recovery audit events (e.g. unrecoverable Case C non-atomic overwrite or stranded swap)
    /// to be persisted on the new run's `run_audit_events`.
    pub audit_events: Vec<NewAuditEvent>,
}

/// Runs full pre-scan Startup Reconciliation under the active two-layer job lock.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn reconcile_startup_state(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    job: &JobRecord,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    now_ms: i64,
    cancel: &CancellationToken,
    emitter: &EventEmitter,
) -> Result<ReconciliationOutcome, RunnerError> {
    lease_monitor.verify(store, emitter)?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let lease = lease_monitor.lease();
    let job8 = job_prefix(&job.job_id);
    let left_caps = left.capabilities();
    let right_caps = right.capabilities();

    // Step 0: Transition crashed runs/ops in SQLite and gather work items.
    let (reconcile_ops, stale_pending_ops, expired_resumable_ops, run_started_map) = {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .abort_interrupted_runs(lease, now_ms, "interrupted prior run aborted on startup")
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
        let reconcile = guard
            .mark_interrupted_ops_for_reconciliation(lease, now_ms)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
        let stale_pending: Vec<TransferJournalEntry> = guard
            .list_journal_entries_by_status(&lease.job_id, JournalStatus::Pending)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?
            .into_iter()
            .filter(|op| op.fencing_token < lease.fencing_token)
            .collect();
        let expired_resumable: Vec<TransferJournalEntry> = guard
            .list_journal_entries_by_status(&lease.job_id, JournalStatus::Resumable)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?
            .into_iter()
            .filter(|op| op.session_expires_ms.is_none_or(|exp| exp <= now_ms))
            .collect();

        let mut run_ids: HashSet<String> = HashSet::new();
        for op in reconcile.iter().chain(stale_pending.iter()) {
            run_ids.insert(op.run_id.clone());
        }
        let mut started_map = HashMap::new();
        for run_id in run_ids {
            if let Some(run) = guard
                .get_sync_run(&run_id)
                .map_err(|err| lease_monitor.map_state_err(err, emitter))?
            {
                started_map.insert(run_id, run.started_at_ms);
            }
        }

        (reconcile, stale_pending, expired_resumable, started_map)
    };

    let mut ctx = ReconcileCtx {
        store,
        lease_monitor,
        job,
        job8: &job8,
        left,
        right,
        left_caps: &left_caps,
        right_caps: &right_caps,
        run_started_map: &run_started_map,
        now_ms,
        cancel,
        emitter,
        outcome: ReconciliationOutcome::default(),
        audit_seq: 1,
    };

    // Abort expired `resumable` upload sessions cleanly (`upload_session_url_enc = NULL`).
    for expired_op in &expired_resumable_ops {
        ctx.check_lease_and_cancel()?;
        ctx.transition_op(
            &expired_op.op_id,
            JournalStatus::Aborted,
            Some("expired resumable upload session aborted on startup"),
        )?;
        ctx.outcome.expired_resumable_aborted += 1;
    }

    // Emit `ReconciliationStarted` for each interrupted run having `reconcile_required` ops.
    let had_reconcile_ops = !reconcile_ops.is_empty();
    if had_reconcile_ops {
        let mut by_run: BTreeMap<String, usize> = BTreeMap::new();
        for op in &reconcile_ops {
            *by_run.entry(op.run_id.clone()).or_insert(0) += 1;
        }
        for (interrupted_run_id, pending_ops) in by_run {
            emitter.emit(ExecutionEvent::ReconciliationStarted {
                interrupted_run_id,
                pending_ops,
            });
        }
    }

    // Collect distinct compound `(run_id, action_group_id)` groups appearing in either
    // `reconcile_ops` OR `stale_pending_ops` (so a crash strictly between step 1 `Done` and
    // step 2 `Pending` — e.g. swap Leg 1 or `ReplaceSubtree` — is also cleanly recovered!).
    // Interrupted `versions restore --overwrite` vacating records (`run_id` prefixed `restore-`)
    // are isolated into `restore_reconcile_ops` so they restore victims no-clobber without ever
    // mutating/deleting `baseline_entries` (issue #143, Invariants I2/I3).
    let mut group_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut standalone_reconcile_ops: Vec<TransferJournalEntry> = Vec::new();
    let mut restore_reconcile_ops: Vec<TransferJournalEntry> = Vec::new();
    for op in reconcile_ops {
        if op.run_id.starts_with("restore-") {
            restore_reconcile_ops.push(op);
        } else if let Some(ref gid) = op.action_group_id {
            group_keys.insert((op.run_id.clone(), gid.clone()));
        } else {
            standalone_reconcile_ops.push(op);
        }
    }
    for op in &stale_pending_ops {
        if let Some(ref gid) = op.action_group_id {
            group_keys.insert((op.run_id.clone(), gid.clone()));
        }
    }

    // Load full group member lists and classify swap groups vs non-swap compound groups.
    let mut swap_groups_reconcile_leg2: Vec<(String, String, Vec<TransferJournalEntry>)> =
        Vec::new();
    let mut swap_groups_other: Vec<(String, String, Vec<TransferJournalEntry>)> = Vec::new();
    let mut other_groups: Vec<(String, String, Vec<TransferJournalEntry>)> = Vec::new();

    for (run_id, gid) in group_keys {
        ctx.check_lease_and_cancel()?;
        let members = {
            let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .list_action_group_entries(&run_id, &gid)
                .map_err(|err| lease_monitor.map_state_err(err, emitter))?
        };
        if is_swap_group(&members) {
            let has_reconcile_leg2 = members.iter().any(|m| {
                m.status == JournalStatus::ReconcileRequired
                    && matches!(&m.action, Action::Move { from, .. } if is_swap_temp_path(from))
            });
            if has_reconcile_leg2 {
                swap_groups_reconcile_leg2.push((run_id, gid, members));
            } else {
                swap_groups_other.push((run_id, gid, members));
            }
        } else {
            other_groups.push((run_id, gid, members));
        }
    }

    // Track op_ids already finalized by group handlers so stale-pending cleanup doesn't double-touch.
    let mut handled_op_ids: HashSet<String> = HashSet::new();

    // Track all un-reconciled swap group `(side, orig_from)` roots so Leg 2 #1's stale-`to`
    // pruning NEVER wipes a sibling swap group's intact pre-swap `baseline[orig_from/*]` rows
    // before Leg 2 #2 reconciles (Invariants I2/I3).
    let mut remaining_swap_origins: HashSet<(Side, RelPath)> = HashSet::new();
    for (_, _, members) in swap_groups_reconcile_leg2
        .iter()
        .chain(swap_groups_other.iter())
    {
        if let Some(origin) = swap_group_origin(members) {
            remaining_swap_origins.insert(origin);
        }
    }

    // Step 1 (Pre-Step): Stranded `.sumsync.swap.*` & `.sumsync.case.*` recovery runs STRICTLY
    // before `cleanup_temp_files` or fresh scanning.
    // Pass 1a: Swap groups where Leg 2 (`swap -> dest`) is `ReconcileRequired` (may complete -> Case A).
    for (run_id, gid, members) in swap_groups_reconcile_leg2 {
        ctx.check_lease_and_cancel()?;
        if let Some(origin) = swap_group_origin(&members) {
            remaining_swap_origins.remove(&origin);
        }
        for m in &members {
            handled_op_ids.insert(m.op_id.clone());
        }
        ctx.reconcile_swap_group(&run_id, &gid, &members, &remaining_swap_origins)
            .await?;
    }
    // Pass 1b: Remaining swap groups (e.g. Leg 1 `ReconcileRequired` or Leg 1 `Done` + Leg 2 `Pending`).
    for (run_id, gid, members) in swap_groups_other {
        ctx.check_lease_and_cancel()?;
        if let Some(origin) = swap_group_origin(&members) {
            remaining_swap_origins.remove(&origin);
        }
        for m in &members {
            handled_op_ids.insert(m.op_id.clone());
        }
        ctx.reconcile_swap_group(&run_id, &gid, &members, &remaining_swap_origins)
            .await?;
    }

    // Step 2a: Reconcile all non-swap compound `action_group_id` groups
    // (`ReplaceSubtree + Copy/CreateSymlink`, `PreReplaceDelete + Create/Copy`,
    // `KeepBothRename`, grouped 2-step `case_only` move + overwrite).
    for (run_id, gid, members) in other_groups {
        ctx.check_lease_and_cancel()?;
        for m in &members {
            handled_op_ids.insert(m.op_id.clone());
        }
        ctx.reconcile_compound_group(&run_id, &gid, &members)
            .await?;
    }

    // Step 2b: Reconcile all standalone `reconcile_required` operations (includes Pre-step
    // `.sumsync.case.*` and standalone `.sumsync.swap.*` recovery before Case A/B/C).
    for op in &standalone_reconcile_ops {
        ctx.check_lease_and_cancel()?;
        handled_op_ids.insert(op.op_id.clone());
        ctx.reconcile_standalone_op(op).await?;
    }

    // Step 2c: Reconcile interrupted `versions restore --overwrite` vacating records (issue #143).
    for op in &restore_reconcile_ops {
        ctx.check_lease_and_cancel()?;
        handled_op_ids.insert(op.op_id.clone());
        ctx.reconcile_restore_op(op).await?;
    }

    // Step 3: Abort any remaining unstarted `Pending` ops from interrupted prior runs.
    for pending_op in &stale_pending_ops {
        if handled_op_ids.contains(&pending_op.op_id) {
            continue;
        }
        ctx.check_lease_and_cancel()?;
        ctx.transition_op(
            &pending_op.op_id,
            JournalStatus::Aborted,
            Some("aborted unstarted pending operation from interrupted prior run"),
        )?;
    }

    if had_reconcile_ops {
        emitter.emit(ExecutionEvent::ReconciliationCompleted {
            reconciled: ctx.outcome.reconciled,
            resumable: ctx.outcome.resumable,
            aborted: ctx.outcome.aborted,
            failed: ctx.outcome.failed,
        });
    }

    // Step 4: Best-effort generic cleanup of any remaining job-scoped `.sumsync.tmp.<job8>.*`
    // orphans strictly AFTER Pre-Step & reconciliation (never deletes `.sumsync.swap.*` or
    // `.sumsync.case.*`), gated by active lease (I12).
    ctx.check_lease_and_cancel()?;
    let _ = left.cleanup_temp_files(None).await;
    ctx.check_lease_and_cancel()?;
    let _ = right.cleanup_temp_files(None).await;

    Ok(ctx.outcome)
}

struct ReconcileCtx<'a> {
    store: &'a Arc<Mutex<StateStore>>,
    lease_monitor: &'a LeaseMonitor,
    job: &'a JobRecord,
    job8: &'a str,
    left: &'a dyn StorageEndpoint,
    right: &'a dyn StorageEndpoint,
    left_caps: &'a EndpointCapabilities,
    right_caps: &'a EndpointCapabilities,
    run_started_map: &'a HashMap<String, i64>,
    now_ms: i64,
    cancel: &'a CancellationToken,
    emitter: &'a EventEmitter,
    outcome: ReconciliationOutcome,
    audit_seq: u64,
}

impl<'a> ReconcileCtx<'a> {
    fn endpoint(&self, side: Side) -> &'a dyn StorageEndpoint {
        match side {
            Side::Left => self.left,
            Side::Right => self.right,
        }
    }

    fn caps(&self, side: Side) -> &'a EndpointCapabilities {
        match side {
            Side::Left => self.left_caps,
            Side::Right => self.right_caps,
        }
    }

    fn prior_versioning(&self, run_id: &str) -> Option<ActiveVersioning> {
        let started_ms = *self.run_started_map.get(run_id)?;
        if run_id.starts_with("restore-") {
            return Some(ActiveVersioning::for_restore_backup(
                resolve_version_folder_name(&self.job.config.versioning),
                started_ms,
                run_id,
            ));
        }
        ActiveVersioning::from_policy(&self.job.config.versioning, started_ms, run_id)
    }

    fn verify_lease(&self) -> Result<(), RunnerError> {
        self.lease_monitor.verify(self.store, self.emitter)
    }

    fn check_lease_and_cancel(&self) -> Result<(), RunnerError> {
        self.verify_lease()?;
        if self.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        Ok(())
    }

    fn transition_op(
        &self,
        op_id: &str,
        status: JournalStatus,
        last_error: Option<&str>,
    ) -> Result<(), RunnerError> {
        self.verify_lease()?;
        let lease = self.lease_monitor.lease();
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .transition_journal_status(lease, op_id, status, last_error, self.now_ms)
            .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?;
        Ok(())
    }

    fn mark_op_resumable(
        &self,
        op: &TransferJournalEntry,
        session_expires_ms: i64,
        last_error: Option<&str>,
    ) -> Result<(), RunnerError> {
        self.verify_lease()?;
        let lease = self.lease_monitor.lease();
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .mark_journal_resumable(
                lease,
                &op.op_id,
                None,
                session_expires_ms,
                op.bytes_transferred,
                last_error,
                self.now_ms,
            )
            .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?;
        Ok(())
    }

    fn complete_reconciled_with_baseline(
        &self,
        op_id: &str,
        mutations: &[BaselineMutation],
    ) -> Result<(), RunnerError> {
        self.verify_lease()?;
        let lease = self.lease_monitor.lease();
        let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .complete_journal_op_with_baseline(
                lease,
                op_id,
                JournalStatus::Reconciled,
                mutations,
                self.now_ms,
            )
            .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?;
        Ok(())
    }

    fn push_recovery_audit(
        &mut self,
        op: &TransferJournalEntry,
        outcome: AuditOutcome,
        summary: &str,
        case_tag: &str,
        message: &str,
    ) {
        let seq = self.audit_seq;
        self.audit_seq += 1;
        let detail = serde_json::json!({
            "phase": "startup_reconciliation",
            "case": case_tag,
            "interrupted_run_id": op.run_id,
            "op_id": op.op_id,
            "message": message,
        })
        .to_string();
        self.outcome.audit_events.push(NewAuditEvent {
            seq,
            rel_path: op.rel_path.clone(),
            decision_reason: default_reason_for_action(&op.action),
            action_summary: Some(summary.to_owned()),
            outcome,
            detail_json: Some(detail),
            timestamp_ms: self.now_ms,
        });
    }

    async fn cleanup_op_temp(
        &self,
        side: Side,
        path: &RelPath,
        op_id: &str,
    ) -> Result<(), RunnerError> {
        self.verify_lease()?;
        let _ = self.endpoint(side).cleanup_temp_file(path, op_id).await;
        Ok(())
    }

    fn valid_unexpired_session_expiry(&self, op: &TransferJournalEntry) -> Option<i64> {
        let has_enc = op
            .upload_session_url_enc
            .as_deref()
            .is_some_and(|bytes| !bytes.is_empty());
        if has_enc {
            op.session_expires_ms.filter(|&exp| exp > self.now_ms)
        } else {
            None
        }
    }

    // =========================================================================
    // Interrupted Version Restore Reconciliation (issue #143, Invariants I2/I3)
    // =========================================================================

    async fn reconcile_restore_op(&mut self, op: &TransferJournalEntry) -> Result<(), RunnerError> {
        let prior_ver = self.prior_versioning(&op.run_id);
        let (side, restored) = match &op.action {
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                let r = self
                    .restore_replace_subtree_no_clobber(
                        *target_side,
                        prior_ver.as_ref(),
                        &op.op_id,
                        path,
                        descendants_deepest_first,
                    )
                    .await?;
                (*target_side, r)
            }
            Action::Delete { side, path, .. } => {
                let r = self
                    .restore_versioned_victim_no_clobber(*side, prior_ver.as_ref(), &op.op_id, path)
                    .await?;
                (*side, r)
            }
            _ => {
                // Unknown restore journal action: fail closed without mutating baseline.
                self.transition_op(
                    &op.op_id,
                    JournalStatus::Aborted,
                    Some("interrupted restore record aborted without mutating baseline"),
                )?;
                self.outcome.aborted += 1;
                return Ok(());
            }
        };

        let reason = if restored {
            format!(
                "restored interrupted versions-restore backup for '{}' on {side:?} no-clobber",
                op.rel_path
            )
        } else {
            format!(
                "interrupted versions-restore aborted for '{}' on {side:?}; destination preserved/occupied or backup absent",
                op.rel_path
            )
        };
        let action_summary = if restored {
            "startup_reconciliation:restore_victim_restored"
        } else {
            "startup_reconciliation:restore_aborted"
        };
        let case_tag = if restored {
            "restore_victim_restored"
        } else {
            "restore_aborted"
        };
        self.transition_op(&op.op_id, JournalStatus::Aborted, Some(&reason))?;
        self.outcome.aborted += 1;
        self.push_recovery_audit(op, AuditOutcome::Skipped, action_summary, case_tag, &reason);
        Ok(())
    }

    // =========================================================================
    // Standalone Operation Reconciliation
    // =========================================================================

    #[allow(clippy::too_many_lines)]
    async fn reconcile_standalone_op(
        &mut self,
        op: &TransferJournalEntry,
    ) -> Result<(), RunnerError> {
        match &op.action {
            Action::Copy {
                from,
                to,
                path,
                expected_target,
                ..
            } => {
                self.reconcile_standalone_copy(op, *from, *to, path, expected_target)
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
                self.reconcile_standalone_move(
                    op,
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
            Action::Delete { side, path, .. } => {
                self.reconcile_standalone_delete(op, *side, path).await
            }
            Action::CreateDir { side, path, .. } => {
                self.reconcile_standalone_create_dir(op, *side, path).await
            }
            Action::CreateSymlink {
                side,
                path,
                target,
                expected_target,
                ..
            } => {
                self.reconcile_standalone_create_symlink(op, *side, path, target, expected_target)
                    .await
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                // Standalone ReplaceSubtree without a follow-up op cannot commit replacement
                // baseline; restore versioned subtree no-clobber and forget any irreversibly
                // deleted unversioned entries atomically with aborting the op.
                let prior_ver = self.prior_versioning(&op.run_id);
                self.restore_replace_subtree_no_clobber(
                    *target_side,
                    prior_ver.as_ref(),
                    &op.op_id,
                    path,
                    descendants_deepest_first,
                )
                .await?;
                let mut irreversible_deletes = BTreeSet::new();
                self.collect_irreversible_pre_replace_deletes(
                    op,
                    prior_ver.as_ref(),
                    &mut irreversible_deletes,
                )
                .await?;
                let delete_vec: Vec<RelPath> = irreversible_deletes.into_iter().collect();
                let transition = [IncompleteGroupJournalTransition::Terminal {
                    op_id: &op.op_id,
                    status: JournalStatus::Aborted,
                    last_error: Some(
                        "aborted standalone ReplaceSubtree without follow-up replacement",
                    ),
                }];
                self.verify_lease()?;
                {
                    let lease = self.lease_monitor.lease();
                    let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                    guard
                        .finalize_incomplete_group_reconciliation(
                            lease,
                            &transition,
                            &delete_vec,
                            self.now_ms,
                        )
                        .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?;
                }
                self.outcome.aborted += 1;
                Ok(())
            }
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => {
                self.transition_op(
                    &op.op_id,
                    JournalStatus::Aborted,
                    Some("aborted interrupted metadata-only baseline operation"),
                )?;
                self.outcome.aborted += 1;
                Ok(())
            }
        }
    }

    async fn reconcile_standalone_copy(
        &mut self,
        op: &TransferJournalEntry,
        from: Side,
        to: Side,
        path: &RelPath,
        expected_target: &ExpectedEntryState,
    ) -> Result<(), RunnerError> {
        let target_ep = self.endpoint(to);
        let source_ep = self.endpoint(from);
        let target_caps = self.caps(to);
        let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
        let target_now = target_ep.stat(path).await?;

        // Case A: Committed on Target.
        if let Some(verified) = self
            .verify_copy_case_a(op, to, path, target_now.as_ref())
            .await?
        {
            self.cleanup_op_temp(to, path, &op.op_id).await?;
            let baseline_entry = self
                .build_copy_baseline_entry(
                    op,
                    from,
                    to,
                    path,
                    &verified.target_entry,
                    verified.verified_hash,
                    source_ep,
                )
                .await?;
            self.complete_reconciled_with_baseline(
                &op.op_id,
                &[BaselineMutation::Upsert(baseline_entry)],
            )?;
            self.outcome.reconciled += 1;
            return Ok(());
        }

        // Case B(1): Target still matches `target_pre_state` (accounting for `etag` rotation when
        // `exec_copy`'s `move_to_version_folder_fenced` + `best_effort_restore_victim` already
        // restored the intact victim under `MoveToTrashFolder`), OR target slot is vacant after
        // pre-overwrite versioning moved the victim to `.sumsync-versions`.
        let prior_ver = self.prior_versioning(&op.run_id);
        let matches_pre = self
            .target_matches_pre_state_with_restore_check(
                to,
                path,
                target_now.as_ref(),
                target_pre,
                prior_ver.is_some(),
                prior_ver.as_ref(),
                &op.op_id,
            )
            .await?;
        let restored_victim = target_pre.exists
            && target_now.is_none()
            && self
                .restore_versioned_victim_no_clobber(to, prior_ver.as_ref(), &op.op_id, path)
                .await?;

        if matches_pre || restored_victim {
            // If `best_effort_restore_victim` already moved the victim back before a prior crash
            // (rotating `mtime_ms`/`etag`), refresh that side's baseline metadata consistently
            // before checking `valid_unexpired_session_expiry` (matching `restore_versioned_victim_no_clobber`;
            // already a no-op within granularity on `preserves_mtime == true` endpoints).
            if matches_pre
                && let Some(tgt) = target_now.as_ref()
                && !target_matches_pre_state(Some(tgt), target_pre)
            {
                self.refresh_baseline_metadata_after_restore(to, path, tgt)
                    .await?;
            }
            if let Some(expires_ms) = self.valid_unexpired_session_expiry(op) {
                self.mark_op_resumable(
                    op,
                    expires_ms,
                    Some("reconciled Case B: preserved valid unexpired resumable upload session"),
                )?;
                self.outcome.resumable += 1;
            } else {
                self.cleanup_op_temp(to, path, &op.op_id).await?;
                self.transition_op(
                    &op.op_id,
                    JournalStatus::Aborted,
                    Some("reconciled Case B: uncommitted copy cleaned and rolled back"),
                )?;
                self.outcome.aborted += 1;
            }
            return Ok(());
        }

        // Target matches NEITHER `target_pre_state` NOR expected post-state.
        if target_caps.supports_atomic_rename {
            // Case B(2): External concurrent edit on an atomic endpoint — never clobber target
            // or update baseline; clean op temp file and let next fresh scan surface a conflict.
            self.cleanup_op_temp(to, path, &op.op_id).await?;
            self.transition_op(
                &op.op_id,
                JournalStatus::Aborted,
                Some("reconciled Case B(2): external concurrent target edit preserved"),
            )?;
            self.outcome.aborted += 1;
            return Ok(());
        }

        // Case C: Non-atomic endpoint (`!supports_atomic_rename`) interrupted mid-write!
        self.handle_case_c_copy(op, to, path, target_now.as_ref(), prior_ver.as_ref())
            .await
    }

    async fn handle_case_c_copy(
        &mut self,
        op: &TransferJournalEntry,
        to: Side,
        path: &RelPath,
        target_now: Option<&FileEntry>,
        prior_ver: Option<&ActiveVersioning>,
    ) -> Result<(), RunnerError> {
        let restore_outcome = self
            .restore_non_atomic_backup(to, prior_ver, &op.op_id, path, target_now)
            .await?;
        self.cleanup_op_temp(to, path, &op.op_id).await?;
        match restore_outcome {
            CaseCRestoreOutcome::Restored => {
                self.transition_op(
                    &op.op_id,
                    JournalStatus::Aborted,
                    Some(
                        "reconciled Case C: restored non-atomic overwrite backup from versions folder",
                    ),
                )?;
                self.outcome.aborted += 1;
            }
            CaseCRestoreOutcome::RestoredPreservingTarget { preserved_path } => {
                let msg = format!(
                    "reconciled Case C: preserved unrecognized target '{path}' at '{preserved_path}' before restoring backup from versions folder"
                );
                self.transition_op(&op.op_id, JournalStatus::Aborted, Some(&msg))?;
                self.push_recovery_audit(
                    op,
                    AuditOutcome::Conflict,
                    "startup_reconciliation:case_c_preserved_target",
                    "case_c_preserved_unrecognized_target",
                    &msg,
                );
                self.outcome.aborted += 1;
            }
            CaseCRestoreOutcome::NotRestored => {
                let msg = "reconciled Case C: non-atomic overwrite interrupted mid-write with no version backup (PermanentDelete + allow_non_atomic_overwrite); target and baseline left untouched";
                self.transition_op(&op.op_id, JournalStatus::Failed, Some(msg))?;
                self.push_recovery_audit(
                    op,
                    AuditOutcome::Failed,
                    "startup_reconciliation:case_c_unrecoverable_overwrite",
                    "case_c_non_atomic_overwrite_no_backup",
                    msg,
                );
                self.outcome.failed += 1;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn reconcile_standalone_move(
        &mut self,
        op: &TransferJournalEntry,
        side: Side,
        from: &RelPath,
        to: &RelPath,
        kind: EntryKind,
        case_only: bool,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let caps = self.caps(side);
        let prior_ver = self.prior_versioning(&op.run_id);

        // Pre-Step 1: Stranded `.sumsync.case.<job8>.<op_id>` recovery for 2-step case-only renames.
        if case_only && !caps.supports_case_only_rename {
            let case_temp = case_temp_path(from, self.job8, &op.op_id)?;
            if let Some(temp_entry) = ep.stat(&case_temp).await? {
                let dst_now = ep.stat(to).await?;
                if dst_now.is_none()
                    && self
                        .verify_moved_entry_matches_source(
                            side,
                            op,
                            from,
                            &case_temp,
                            &temp_entry,
                            expected_source,
                        )
                        .await?
                {
                    // Complete safe rename -> advances to Case A below!
                    self.verify_lease()?;
                    let temp_exp = ExpectedEntryState::from_entry(&temp_entry);
                    match ep
                        .move_entry_if_unchanged(
                            &case_temp,
                            to,
                            &temp_exp,
                            &ExpectedEntryState::absent(),
                        )
                        .await
                    {
                        Ok(_) => {
                            debug!(
                                op_id = %op.op_id,
                                from = %case_temp,
                                to = %to,
                                "Pre-step completed stranded .sumsync.case.* rename"
                            );
                        }
                        Err(StorageError::PreconditionFailed { .. }) => {
                            // Fall through to no-clobber rollback below.
                        }
                        Err(err) => return Err(RunnerError::Storage(err)),
                    }
                }
                // If staging entry is STILL present (destination existed or complete failed),
                // roll back no-clobber to `from` (when `from` is absent) and fall into Case B.
                if let Some(still_temp) = ep.stat(&case_temp).await? {
                    self.rollback_temp_to_origin_no_clobber(
                        side,
                        &case_temp,
                        from,
                        &still_temp,
                        op,
                    )
                    .await?;
                    let dst_case_now = ep.stat(to).await?;
                    self.restore_or_refresh_victim(
                        side,
                        prior_ver.as_ref(),
                        &op.op_id,
                        to,
                        expected_target,
                        dst_case_now.as_ref(),
                    )
                    .await?;
                    self.transition_op(
                        &op.op_id,
                        JournalStatus::Aborted,
                        Some("reconciled Case B: rolled back stranded .sumsync.case.* rename"),
                    )?;
                    self.outcome.aborted += 1;
                    return Ok(());
                }
            }
        }

        // Pre-Step 2: Standalone stranded `.sumsync.swap.*` move.
        if is_swap_temp_path(from) {
            if let Some(swap_entry) = ep.stat(from).await? {
                let dst_now = ep.stat(to).await?;
                if dst_now.is_none()
                    && self
                        .verify_moved_entry_matches_source(
                            side,
                            op,
                            from,
                            from,
                            &swap_entry,
                            expected_source,
                        )
                        .await?
                {
                    self.verify_lease()?;
                    let swap_exp = ExpectedEntryState::from_entry(&swap_entry);
                    match ep
                        .move_entry_if_unchanged(from, to, &swap_exp, &ExpectedEntryState::absent())
                        .await
                    {
                        Ok(_) | Err(StorageError::PreconditionFailed { .. }) => {}
                        Err(err) => return Err(RunnerError::Storage(err)),
                    }
                }
                if ep.stat(from).await?.is_some() {
                    // Could not complete safely; leave stranded swap untouched (never clobber).
                    let dst_swap_now = ep.stat(to).await?;
                    self.restore_or_refresh_victim(
                        side,
                        prior_ver.as_ref(),
                        &op.op_id,
                        to,
                        expected_target,
                        dst_swap_now.as_ref(),
                    )
                    .await?;
                    self.push_recovery_audit(
                        op,
                        AuditOutcome::Failed,
                        "startup_reconciliation:stranded_swap_blocked",
                        "stranded_swap_destination_occupied",
                        "stranded .sumsync.swap.* entry could not complete because destination is occupied",
                    );
                    self.transition_op(
                        &op.op_id,
                        JournalStatus::Aborted,
                        Some("reconciled Case B: stranded swap destination occupied"),
                    )?;
                    self.outcome.aborted += 1;
                    return Ok(());
                }
            }
        } else if is_swap_temp_path(to) {
            if let Some(swap_entry) = ep.stat(to).await? {
                self.rollback_temp_to_origin_no_clobber(side, to, from, &swap_entry, op)
                    .await?;
            }
            self.transition_op(
                &op.op_id,
                JournalStatus::Aborted,
                Some("reconciled Case B: rolled back standalone swap evacuation"),
            )?;
            self.outcome.aborted += 1;
            return Ok(());
        }

        // Case A: Source is absent AND destination exists matching `expected_source`
        // (relaxing `mtime_ms` with content-hash verification on `!preserves_mtime` endpoints).
        // Also reconcile half-completed non-atomic file moves (e.g., S3 `CopyObject` succeeded
        // before `DeleteObject` crashed/failed) when `src_now` still matches `expected_source`
        // and `dst_now` is verified content-equivalent (`Blake3`) to `src_now`.
        let mut src_now = ep.stat(from).await?;
        let dst_now = ep.stat(to).await?;
        let mut verified_half_move = false;

        if from != to
            && kind == EntryKind::File
            && !caps.supports_dir_move
            && !expected_target.exists
            && let (Some(src_entry), Some(dst_entry)) = (src_now.as_ref(), dst_now.as_ref())
            && entry_matches_pre_state(src_entry, expected_source)
            && entry_matches_moved_source_mode(dst_entry, expected_source, caps.preserves_mtime)
        {
            let src_hash = compute_entry_hash(ep, from, HashAlgorithm::Blake3, self.cancel).await?;
            let dst_hash = compute_entry_hash(ep, to, HashAlgorithm::Blake3, self.cancel).await?;
            if src_hash == dst_hash {
                self.verify_lease()?;
                let src_exp = ExpectedEntryState::from_entry(src_entry);
                match ep.delete_entry_if_unchanged(from, &src_exp).await {
                    Ok(()) => {
                        debug!(
                            op_id = %op.op_id,
                            from = %from,
                            to = %to,
                            "reconciled half-completed non-atomic move by deleting verified duplicate source"
                        );
                        src_now = None;
                        verified_half_move = true;
                    }
                    Err(StorageError::PreconditionFailed { .. }) => {
                        // Source mutated concurrently; fall through to Case B without reconciling.
                    }
                    Err(err) => return Err(RunnerError::Storage(err)),
                }
            }
        }

        if src_now.is_none()
            && let Some(ref dst_entry) = dst_now
            && (verified_half_move
                || self
                    .verify_moved_entry_matches_source(
                        side,
                        op,
                        from,
                        to,
                        dst_entry,
                        expected_source,
                    )
                    .await?)
        {
            let empty_swaps = HashSet::new();
            let mutations = self
                .build_move_baseline_mutations(side, from, to, kind, dst_entry, false, &empty_swaps)
                .await?;
            self.complete_reconciled_with_baseline(&op.op_id, &mutations)?;
            self.outcome.reconciled += 1;
            return Ok(());
        }

        // Case B: Uncommitted or external edit — restore versioned victim no-clobber if vacant,
        // or refresh baseline metadata if a victim was already pre-restored; mark `aborted`.
        self.restore_or_refresh_victim(
            side,
            prior_ver.as_ref(),
            &op.op_id,
            to,
            expected_target,
            dst_now.as_ref(),
        )
        .await?;
        self.transition_op(
            &op.op_id,
            JournalStatus::Aborted,
            Some("reconciled Case B: uncommitted move rolled back"),
        )?;
        self.outcome.aborted += 1;
        Ok(())
    }

    async fn reconcile_standalone_delete(
        &mut self,
        op: &TransferJournalEntry,
        side: Side,
        path: &RelPath,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let target_now = ep.stat(path).await?;
        if target_now.is_none() {
            // Case A: Target is absent -> delete committed!
            self.complete_reconciled_with_baseline(
                &op.op_id,
                &[BaselineMutation::Delete(path.clone())],
            )?;
            self.outcome.reconciled += 1;
        } else {
            // Case B: Target still exists -> uncommitted (or externally recreated); leave untouched.
            self.transition_op(
                &op.op_id,
                JournalStatus::Aborted,
                Some("reconciled Case B: target still present for interrupted delete"),
            )?;
            self.outcome.aborted += 1;
        }
        Ok(())
    }

    async fn reconcile_standalone_create_dir(
        &mut self,
        op: &TransferJournalEntry,
        side: Side,
        path: &RelPath,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let target_now = ep.stat(path).await?;
        if let Some(ref dir_entry) = target_now
            && dir_entry.kind == EntryKind::Directory
        {
            // Case A: Directory exists on target!
            let mutations = self
                .build_dir_baseline_mutation(op, side, path, dir_entry)
                .await?;
            self.complete_reconciled_with_baseline(&op.op_id, &mutations)?;
            self.outcome.reconciled += 1;
            return Ok(());
        }
        // Case B: Absent or externally replaced by non-directory.
        self.transition_op(
            &op.op_id,
            JournalStatus::Aborted,
            Some("reconciled Case B: interrupted CreateDir not committed"),
        )?;
        self.outcome.aborted += 1;
        Ok(())
    }

    async fn reconcile_standalone_create_symlink(
        &mut self,
        op: &TransferJournalEntry,
        side: Side,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let target_now = ep.stat(path).await?;
        if let Some(ref sym_entry) = target_now
            && sym_entry.kind == EntryKind::Symlink
            && sym_entry.symlink_target.as_deref() == Some(target)
        {
            // Case A: Symlink with exact expected target exists on endpoint!
            let mutations = self
                .build_symlink_baseline_mutation(op, side, path, target, sym_entry)
                .await?;
            self.complete_reconciled_with_baseline(&op.op_id, &mutations)?;
            self.outcome.reconciled += 1;
            return Ok(());
        }

        // Case B: Uncommitted or externally edited — restore versioned victim no-clobber if vacant,
        // or refresh baseline metadata if a victim was already pre-restored.
        let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
        let prior_ver = self.prior_versioning(&op.run_id);
        self.restore_or_refresh_victim(
            side,
            prior_ver.as_ref(),
            &op.op_id,
            path,
            target_pre,
            target_now.as_ref(),
        )
        .await?;
        self.transition_op(
            &op.op_id,
            JournalStatus::Aborted,
            Some("reconciled Case B: interrupted CreateSymlink rolled back"),
        )?;
        self.outcome.aborted += 1;
        Ok(())
    }

    // =========================================================================
    // Swap Cycle Group Recovery (Pre-Step + Case A / Case B)
    // =========================================================================

    #[allow(clippy::too_many_lines)]
    async fn reconcile_swap_group(
        &mut self,
        run_id: &str,
        _gid: &str,
        members: &[TransferJournalEntry],
        remaining_swap_origins: &HashSet<(Side, RelPath)>,
    ) -> Result<(), RunnerError> {
        let leg1 = members
            .iter()
            .find(|m| matches!(&m.action, Action::Move { to, .. } if is_swap_temp_path(to)));
        let leg2 = members
            .iter()
            .find(|m| matches!(&m.action, Action::Move { from, .. } if is_swap_temp_path(from)));

        let (Some(leg1), Some(leg2)) = (leg1, leg2) else {
            // Degenerate swap group: fall back to per-op standalone reconciliation.
            for m in members {
                if m.status == JournalStatus::ReconcileRequired {
                    self.reconcile_standalone_op(m).await?;
                } else if m.status == JournalStatus::Pending {
                    self.transition_op(
                        &m.op_id,
                        JournalStatus::Aborted,
                        Some("aborted unstarted step in degenerate swap group"),
                    )?;
                }
            }
            return Ok(());
        };

        let Action::Move {
            side,
            from: orig_from,
            to: swap_path,
            kind,
            ..
        } = &leg1.action
        else {
            unreachable!();
        };
        let Action::Move {
            to: final_dest,
            expected_source: leg2_expected_source,
            expected_target: leg2_expected_target,
            ..
        } = &leg2.action
        else {
            unreachable!();
        };

        let ep = self.endpoint(*side);
        let prior_ver = self.prior_versioning(run_id);

        // Case 1: Leg 2 is `ReconcileRequired` (it started executing!).
        if leg2.status == JournalStatus::ReconcileRequired
            && matches!(
                leg1.status,
                JournalStatus::Done | JournalStatus::Reconciled | JournalStatus::ReconcileRequired
            )
        {
            // Pre-step: if `swap_path` is still stranded on disk, try completing `swap -> final_dest`
            // when `final_dest` is absent and `swap_path` matches `expected_source`.
            if let Some(swap_entry) = ep.stat(swap_path).await? {
                let dst_now = ep.stat(final_dest).await?;
                if dst_now.is_none()
                    && self
                        .verify_moved_entry_matches_source(
                            *side,
                            leg2,
                            orig_from,
                            swap_path,
                            &swap_entry,
                            leg2_expected_source,
                        )
                        .await?
                {
                    self.verify_lease()?;
                    let swap_exp = ExpectedEntryState::from_entry(&swap_entry);
                    match ep
                        .move_entry_if_unchanged(
                            swap_path,
                            final_dest,
                            &swap_exp,
                            &ExpectedEntryState::absent(),
                        )
                        .await
                    {
                        Ok(_) => {
                            debug!(
                                op_id = %leg2.op_id,
                                from = %swap_path,
                                to = %final_dest,
                                "Pre-step completed stranded .sumsync.swap.* Leg 2 rename"
                            );
                        }
                        Err(StorageError::PreconditionFailed { .. }) => {}
                        Err(err) => return Err(RunnerError::Storage(err)),
                    }
                }
            }

            // Check Case A: `swap_path` is absent AND `final_dest` exists matching `expected_source`.
            let swap_now = ep.stat(swap_path).await?;
            let dst_now = ep.stat(final_dest).await?;
            if swap_now.is_none()
                && let Some(ref dst_entry) = dst_now
                && self
                    .verify_moved_entry_matches_source(
                        *side,
                        leg2,
                        orig_from,
                        final_dest,
                        dst_entry,
                        leg2_expected_source,
                    )
                    .await?
            {
                if leg1.status == JournalStatus::ReconcileRequired {
                    self.complete_reconciled_with_baseline(&leg1.op_id, &[])?;
                    self.outcome.reconciled += 1;
                }
                let mutations = self
                    .build_move_baseline_mutations(
                        *side,
                        orig_from,
                        final_dest,
                        *kind,
                        dst_entry,
                        true,
                        remaining_swap_origins,
                    )
                    .await?;
                self.complete_reconciled_with_baseline(&leg2.op_id, &mutations)?;
                self.outcome.reconciled += 1;
                return Ok(());
            }

            // Otherwise Case B: roll back stranded `swap_path -> orig_from` no-clobber if present.
            if let Some(swap_entry) = swap_now {
                self.rollback_temp_to_origin_no_clobber(
                    *side,
                    swap_path,
                    orig_from,
                    &swap_entry,
                    leg2,
                )
                .await?;
            }
            let final_dest_now = ep.stat(final_dest).await?;
            self.restore_or_refresh_victim(
                *side,
                prior_ver.as_ref(),
                &leg2.op_id,
                final_dest,
                leg2.target_pre_state
                    .as_ref()
                    .unwrap_or(leg2_expected_target),
                final_dest_now.as_ref(),
            )
            .await?;
            if leg2.status == JournalStatus::ReconcileRequired {
                self.transition_op(
                    &leg2.op_id,
                    JournalStatus::Aborted,
                    Some("reconciled Case B: rolled back interrupted swap Leg 2"),
                )?;
                self.outcome.aborted += 1;
            }
            if leg1.status == JournalStatus::ReconcileRequired {
                self.transition_op(
                    &leg1.op_id,
                    JournalStatus::Aborted,
                    Some("reconciled Case B: rolled back interrupted swap Leg 1"),
                )?;
                self.outcome.aborted += 1;
            }
            return Ok(());
        }

        // Case 2: Incomplete swap group (Leg 2 never started or already aborted/failed, while
        // Leg 1 is `Done`, `ReconcileRequired`, or `Pending`).
        if let Some(swap_entry) = ep.stat(swap_path).await? {
            let mut rolled_back_to_origin = false;
            if ep.stat(orig_from).await?.is_none() {
                // First try rolling back `swap_path -> orig_from` no-clobber to restore exact
                // pre-swap state. On case-insensitive endpoints (`windows_ntfs`, `macos_apfs`,
                // `onedrive`), a completed sibling swap leg may occupy a case-colliding alias of
                // `orig_from` (e.g. `A.txt` colliding with `a.txt`), causing `PreconditionFailed`
                // even when exact `stat(orig_from)` is `None` — fall through to `final_dest` below!
                self.verify_lease()?;
                let swap_exp = ExpectedEntryState::from_entry(&swap_entry);
                match ep
                    .move_entry_if_unchanged(
                        swap_path,
                        orig_from,
                        &swap_exp,
                        &ExpectedEntryState::absent(),
                    )
                    .await
                {
                    Ok(_) => {
                        rolled_back_to_origin = true;
                    }
                    Err(StorageError::PreconditionFailed { .. }) => {}
                    Err(err) => return Err(RunnerError::Storage(err)),
                }
            }

            if !rolled_back_to_origin {
                // `orig_from` (or its case-folded slot) is already occupied (e.g. another
                // completed swap leg moved into it). Re-stat `swap_path` and, if `final_dest` is
                // vacant and `swap_entry` matches `expected_source`, complete `swap_path -> final_dest`
                // no-clobber so the entry is never stranded!
                if let Some(live_swap) = ep.stat(swap_path).await? {
                    let dst_now = ep.stat(final_dest).await?;
                    if dst_now.is_none()
                        && self
                            .verify_moved_entry_matches_source(
                                *side,
                                leg2,
                                orig_from,
                                swap_path,
                                &live_swap,
                                leg2_expected_source,
                            )
                            .await?
                    {
                        self.verify_lease()?;
                        let swap_exp = ExpectedEntryState::from_entry(&live_swap);
                        match ep
                            .move_entry_if_unchanged(
                                swap_path,
                                final_dest,
                                &swap_exp,
                                &ExpectedEntryState::absent(),
                            )
                            .await
                        {
                            Ok(_) => {}
                            Err(StorageError::PreconditionFailed { .. }) => {
                                self.push_recovery_audit(
                                    leg1,
                                    AuditOutcome::Failed,
                                    "startup_reconciliation:stranded_swap_blocked",
                                    "stranded_swap_complete_precondition_failed",
                                    "stranded .sumsync.swap.* completion blocked by concurrent precondition race; staging entry preserved",
                                );
                            }
                            Err(err) => return Err(RunnerError::Storage(err)),
                        }
                    } else {
                        self.push_recovery_audit(
                            leg1,
                            AuditOutcome::Failed,
                            "startup_reconciliation:stranded_swap_blocked",
                            "stranded_swap_both_slots_occupied",
                            "stranded .sumsync.swap.* entry left intact because both original and destination slots are occupied",
                        );
                    }
                }
            }
        }

        // Abort any non-terminal ops in the incomplete swap group (keep baseline untouched!).
        for m in members {
            match m.status {
                JournalStatus::ReconcileRequired => {
                    self.transition_op(
                        &m.op_id,
                        JournalStatus::Aborted,
                        Some("reconciled Case B: incomplete swap group rolled back"),
                    )?;
                    self.outcome.aborted += 1;
                }
                JournalStatus::Pending => {
                    self.transition_op(
                        &m.op_id,
                        JournalStatus::Aborted,
                        Some("aborted unstarted step in incomplete swap group"),
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    // =========================================================================
    // Non-Swap Compound `action_group_id` Recovery
    // (`ReplaceSubtree + Copy`, `PreReplaceDelete + Create/Copy`,
    //  `KeepBothRename`, grouped 2-step `case_only` move + overwrite)
    // =========================================================================

    #[allow(clippy::too_many_lines)]
    async fn reconcile_compound_group(
        &mut self,
        run_id: &str,
        _gid: &str,
        members: &[TransferJournalEntry],
    ) -> Result<(), RunnerError> {
        let can_complete_case_a = !members.is_empty()
            && members.iter().all(|m| {
                matches!(
                    m.status,
                    JournalStatus::Done
                        | JournalStatus::Reconciled
                        | JournalStatus::ReconcileRequired
                )
            });

        if can_complete_case_a
            && let Some(group_mutations) = self.try_verify_compound_group_case_a(members).await?
        {
            // Clean any op-scoped temp files for all ops in the group.
            for m in members {
                if let Action::Copy { to, path, .. } = &m.action {
                    self.cleanup_op_temp(*to, path, &m.op_id).await?;
                }
            }

            // Commit all `ReconcileRequired` ops; attach `group_mutations` ONLY on the final
            // `ReconcileRequired` op so SQLite commits all baseline mutations atomically in
            // ONE transaction once every sibling is `Done` or `Reconciled`.
            let reconcile_indices: Vec<usize> = members
                .iter()
                .enumerate()
                .filter_map(|(idx, m)| {
                    (m.status == JournalStatus::ReconcileRequired).then_some(idx)
                })
                .collect();

            if let Some((&last_idx, earlier)) = reconcile_indices.split_last() {
                for &idx in earlier {
                    self.complete_reconciled_with_baseline(&members[idx].op_id, &[])?;
                    self.outcome.reconciled += 1;
                }
                self.complete_reconciled_with_baseline(&members[last_idx].op_id, &group_mutations)?;
                self.outcome.reconciled += 1;
            }
            return Ok(());
        }

        // Group is INCOMPLETE or did NOT pass Case A:
        // NEVER update `baseline_entries`! Abort incomplete steps, restore versioned victims
        // no-clobber when target slot is vacant, and safely roll back reversible pre-steps.
        let prior_ver = self.prior_versioning(run_id);

        // Pre-compute group-level move context:
        // (1) Targets of earlier group `Move` steps whose `etag` rotated when moved (Finding 4).
        // (2) `KeepBothRename` loser moves whose `to` (`conflict_path`) is also scheduled to be
        //     copied/created onto `side.other()` (Finding 6 — distinguishing from
        //     `RewriteLeafMove(case_only: false) + Copy` where `side.other()` is the Copy source!).
        let prior_group_move_targets: HashSet<(Side, RelPath)> = members
            .iter()
            .filter_map(|m| match &m.action {
                Action::Move { side, to, .. } => Some((*side, to.clone())),
                _ => None,
            })
            .collect();
        let keep_both_loser_moves: HashSet<(Side, RelPath)> = members
            .iter()
            .filter_map(|m| match &m.action {
                Action::Copy { from, to, path, .. } if *from != *to => Some((*from, path.clone())),
                Action::CreateDir { side, path, .. } | Action::CreateSymlink { side, path, .. } => {
                    Some((side.other(), path.clone()))
                }
                _ => None,
            })
            .collect();

        // Phase 1a: Roll back any newly created EMPTY `CreateDir` entries (`Done` or
        // `ReconcileRequired`, deepest-first) BEFORE rolling back `Move` / `PreReplaceDelete`
        // pre-steps. For `KeepBothRename` directory conflicts (`CreateDir(winner, conflict_dir)`
        // + `Move(loser, path -> conflict_dir)`), removing the empty `conflict_dir` on the winner
        // side first prevents orphan conflict directories AND unblocks no-clobber rollback of the
        // loser `Move` (and `delete_entry_if_unchanged` refuses to remove non-empty directories,
        // guaranteeing zero data loss if any file already landed inside, I2/I3).
        let mut created_dirs: Vec<(&TransferJournalEntry, Side, &RelPath)> = members
            .iter()
            .filter_map(|m| {
                if !matches!(
                    m.status,
                    JournalStatus::Done | JournalStatus::ReconcileRequired
                ) {
                    return None;
                }
                let Action::CreateDir { side, path, .. } = &m.action else {
                    return None;
                };
                let was_existing_dir = m
                    .target_pre_state
                    .as_ref()
                    .is_some_and(|pre| pre.exists && pre.kind == Some(EntryKind::Directory));
                if was_existing_dir {
                    return None;
                }
                Some((m, *side, path))
            })
            .collect();
        created_dirs.sort_by(|a, b| {
            b.2.depth()
                .cmp(&a.2.depth())
                .then_with(|| b.2.as_str().cmp(a.2.as_str()))
        });
        for (_m, side, path) in created_dirs {
            self.check_lease_and_cancel()?;
            self.rollback_empty_created_dir(side, path).await?;
        }

        // Phase 1b: Execute ALL remaining endpoint cleanup / victim restore / pre-step rollbacks
        // in reverse order BEFORE transitioning ANY SQLite journal rows to terminal status. If a
        // transient storage error, cancellation, or crash interrupts an earlier `Done` pre-step
        // rollback, the group's `Pending`/`ReconcileRequired` rows remain intact so the next
        // startup retries cleanly (Invariants I2/I3).
        //
        // When `VersioningPolicy::PermanentDelete` (`prior_ver.is_none()`) irreversibly deleted
        // old target entries during a `PreReplaceDelete` or `ReplaceSubtree` pre-step, record
        // those confirmed-absent target paths to forget atomically in Phase 2 so the next fresh
        // scan does not misclassify SumSync's own pre-replace delete as a concurrent target delete
        // (`ModifyDelete` false conflict or silent deletion of source's replacement, I2/I3).
        let mut deferred_transitions: Vec<DeferredGroupTransition> = Vec::new();
        let mut irreversible_baseline_deletes: BTreeSet<RelPath> = BTreeSet::new();
        for m in members.iter().rev() {
            self.check_lease_and_cancel()?;
            match m.status {
                JournalStatus::ReconcileRequired => {
                    let transition = self
                        .rollback_incomplete_group_reconcile_op(
                            m,
                            prior_ver.as_ref(),
                            &prior_group_move_targets,
                            &keep_both_loser_moves,
                        )
                        .await?;
                    self.collect_irreversible_pre_replace_deletes(
                        m,
                        prior_ver.as_ref(),
                        &mut irreversible_baseline_deletes,
                    )
                    .await?;
                    deferred_transitions.push(transition);
                }
                JournalStatus::Pending => {
                    deferred_transitions.push(DeferredGroupTransition::Transition {
                        op_id: m.op_id.clone(),
                        status: JournalStatus::Aborted,
                        last_error: "aborted unstarted step in incomplete action_group".to_owned(),
                        count_in_outcome: false,
                        recovery_audit: None,
                    });
                }
                JournalStatus::Done => {
                    self.rollback_incomplete_group_done_prestep(
                        m,
                        prior_ver.as_ref(),
                        &keep_both_loser_moves,
                    )
                    .await?;
                    self.collect_irreversible_pre_replace_deletes(
                        m,
                        prior_ver.as_ref(),
                        &mut irreversible_baseline_deletes,
                    )
                    .await?;
                }
                _ => {}
            }
        }

        // Phase 2: All endpoint rollbacks succeeded — atomically commit all deferred SQLite
        // journal transitions AND any irreversible pre-replace baseline deletes in ONE fenced tx.
        let tx_transitions: Vec<IncompleteGroupJournalTransition<'_>> = deferred_transitions
            .iter()
            .map(|t| match t {
                DeferredGroupTransition::Transition {
                    op_id,
                    status,
                    last_error,
                    ..
                } => IncompleteGroupJournalTransition::Terminal {
                    op_id: op_id.as_str(),
                    status: *status,
                    last_error: Some(last_error.as_str()),
                },
                DeferredGroupTransition::MarkResumable {
                    op,
                    session_expires_ms,
                    last_error,
                } => IncompleteGroupJournalTransition::Resumable {
                    op_id: op.op_id.as_str(),
                    session_expires_ms: *session_expires_ms,
                    bytes_transferred: op.bytes_transferred,
                    last_error: Some(*last_error),
                },
            })
            .collect();
        let baseline_delete_vec: Vec<RelPath> = irreversible_baseline_deletes.into_iter().collect();

        if !tx_transitions.is_empty() || !baseline_delete_vec.is_empty() {
            self.verify_lease()?;
            let lease = self.lease_monitor.lease();
            let mut guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .finalize_incomplete_group_reconciliation(
                    lease,
                    &tx_transitions,
                    &baseline_delete_vec,
                    self.now_ms,
                )
                .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?;
        }

        for transition in deferred_transitions {
            match transition {
                DeferredGroupTransition::Transition {
                    status,
                    count_in_outcome,
                    recovery_audit,
                    ..
                } => {
                    if count_in_outcome {
                        match status {
                            JournalStatus::Aborted => self.outcome.aborted += 1,
                            JournalStatus::Failed => self.outcome.failed += 1,
                            _ => {}
                        }
                    }
                    if let Some((op_ref, audit_outcome, summary, case_tag, msg)) = recovery_audit {
                        self.push_recovery_audit(&op_ref, audit_outcome, summary, case_tag, &msg);
                    }
                }
                DeferredGroupTransition::MarkResumable { .. } => {
                    self.outcome.resumable += 1;
                }
            }
        }

        Ok(())
    }

    /// Removes an empty directory newly created by an incomplete compound group's `CreateDir`
    /// step (`KeepBothRename` conflict directory or `PreReplaceDelete + CreateDir`).
    ///
    /// Strictly safe: relies on `delete_entry_if_unchanged`'s non-empty directory guard so any
    /// directory that already holds a landed child or user file is left untouched (`PreconditionFailed`).
    async fn rollback_empty_created_dir(
        &self,
        side: Side,
        path: &RelPath,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let Some(entry) = ep.stat(path).await? else {
            return Ok(());
        };
        if entry.kind != EntryKind::Directory {
            return Ok(());
        }
        self.verify_lease()?;
        match ep
            .delete_entry_if_unchanged(path, &ExpectedEntryState::from_entry(&entry))
            .await
        {
            Ok(()) | Err(StorageError::PreconditionFailed { .. }) => Ok(()),
            Err(err) => Err(RunnerError::Storage(err)),
        }
    }

    /// Collects baseline paths that were irreversibly removed from their target endpoint by an
    /// unversioned (`VersioningPolicy::PermanentDelete`) `PreReplaceDelete` or `ReplaceSubtree`
    /// step inside an incomplete compound group (`docs/specs/state.md` §7.4).
    ///
    /// Leaving those stale baseline rows in place while the target entry is permanently absent
    /// would cause the next fresh scan to misclassify SumSync's own pre-replace delete as an
    /// independent target deletion (`ModifyDelete` false conflict or silent deletion of source's
    /// replacement under `PreferLeft`/`PreferRight`, violating Invariants I2 & I3).
    async fn collect_irreversible_pre_replace_deletes(
        &self,
        op: &TransferJournalEntry,
        prior_ver: Option<&ActiveVersioning>,
        out: &mut BTreeSet<RelPath>,
    ) -> Result<(), RunnerError> {
        match &op.action {
            Action::Delete {
                side,
                path,
                pre_replace: true,
                ..
            } => {
                if prior_ver.is_none() && self.endpoint(*side).stat(path).await?.is_none() {
                    out.insert(path.clone());
                }
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                let is_unversioned_dir_fallback =
                    prior_ver.is_some() && !self.caps(*target_side).supports_dir_move;
                if prior_ver.is_some() && !is_unversioned_dir_fallback {
                    return Ok(());
                }
                let ep = self.endpoint(*target_side);
                let root_absent = ep.stat(path).await?.is_none();
                if root_absent {
                    out.insert(path.clone());
                    let baseline = {
                        let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                        guard
                            .load_baseline(&self.job.job_id)
                            .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?
                    };
                    for b_path in baseline.keys() {
                        if b_path.is_descendant_of(path) {
                            out.insert(b_path.clone());
                        }
                    }
                }
                for (desc_path, desc_kind) in descendants_deepest_first {
                    if is_unversioned_dir_fallback {
                        // Under `!supports_dir_move` with `MoveToTrashFolder`, files/symlinks are
                        // moved to `.sumsync-versions` while empty directories are deleted directly
                        // via `delete_entry_if_unchanged` (no backup). Forget any confirmed-absent
                        // directory descendant (and all descendants if `root_absent` because no
                        // leaf backups existed to restore).
                        if root_absent
                            || (*desc_kind == EntryKind::Directory
                                && ep.stat(desc_path).await?.is_none())
                        {
                            out.insert(desc_path.clone());
                        }
                    } else if root_absent || ep.stat(desc_path).await?.is_none() {
                        out.insert(desc_path.clone());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Verifies that EVERY step in a compound `action_group_id` has landed on its target
    /// endpoint (Case A) and constructs the full atomic [`BaselineMutation`] list for the group.
    ///
    /// Returns `Ok(None)` if ANY step has not landed (or was externally mutated).
    #[allow(clippy::too_many_lines)]
    async fn try_verify_compound_group_case_a(
        &self,
        members: &[TransferJournalEntry],
    ) -> Result<Option<Vec<BaselineMutation>>, RunnerError> {
        let mut mutations: Vec<BaselineMutation> = Vec::new();
        let mut pending_half_move_deletes: Vec<(Side, RelPath, ExpectedEntryState)> = Vec::new();
        let baseline = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .load_baseline(&self.job.job_id)
                .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?
        };

        // Pre-compute set of paths that have a follow-up Copy/CreateDir/CreateSymlink in this group
        // so Move steps know whether a follow-up op will emit the Upsert for `to`.
        let followup_create_paths: HashSet<(Side, RelPath)> = members
            .iter()
            .filter_map(|m| match &m.action {
                Action::Copy { to, path, .. } => Some((*to, path.clone())),
                Action::CreateDir { side, path, .. } | Action::CreateSymlink { side, path, .. } => {
                    Some((*side, path.clone()))
                }
                _ => None,
            })
            .collect();

        for (idx, m) in members.iter().enumerate() {
            let is_last = idx + 1 == members.len();
            match &m.action {
                Action::ReplaceSubtree {
                    target_side,
                    path,
                    descendants_deepest_first,
                    replacement_kind,
                    ..
                } => {
                    // The old directory must no longer be a Directory (it must be replaced by
                    // `replacement_kind` once the follow-up step landed).
                    let cur = self.endpoint(*target_side).stat(path).await?;
                    if !cur.as_ref().is_some_and(|e| e.kind == *replacement_kind) {
                        return Ok(None);
                    }
                    let mut seen_desc: HashSet<RelPath> = HashSet::new();
                    for (desc_path, _) in descendants_deepest_first {
                        if seen_desc.insert(desc_path.clone()) {
                            mutations.push(BaselineMutation::Delete(desc_path.clone()));
                        }
                    }
                    for b_path in baseline.keys() {
                        if b_path.is_descendant_of(path) && seen_desc.insert(b_path.clone()) {
                            mutations.push(BaselineMutation::Delete(b_path.clone()));
                        }
                    }
                }
                Action::Delete {
                    side,
                    path,
                    pre_replace,
                    ..
                } => {
                    let cur = self.endpoint(*side).stat(path).await?;
                    if !pre_replace && cur.is_some() {
                        return Ok(None);
                    }
                    mutations.push(BaselineMutation::Delete(path.clone()));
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
                    let ep = self.endpoint(*side);
                    let caps = self.caps(*side);
                    let has_followup_at_to = followup_create_paths.contains(&(*side, to.clone()));
                    let has_followup_at_from =
                        followup_create_paths.contains(&(*side, from.clone()));

                    // If this is a final-step `case_only` move with a stranded `.sumsync.case.*`,
                    // complete it in Pre-step; if it's NOT the last step (e.g. grouped case_only +
                    // Copy), a stranded `.sumsync.case.*` means the follow-up Copy could not have landed.
                    if *case_only && !caps.supports_case_only_rename {
                        let case_temp = case_temp_path(from, self.job8, &m.op_id)?;
                        if let Some(temp_entry) = ep.stat(&case_temp).await? {
                            if !is_last {
                                return Ok(None);
                            }
                            if ep.stat(to).await?.is_none()
                                && self
                                    .verify_moved_entry_matches_source(
                                        *side,
                                        m,
                                        from,
                                        &case_temp,
                                        &temp_entry,
                                        expected_source,
                                    )
                                    .await?
                            {
                                self.verify_lease()?;
                                let temp_exp = ExpectedEntryState::from_entry(&temp_entry);
                                if ep
                                    .move_entry_if_unchanged(
                                        &case_temp,
                                        to,
                                        &temp_exp,
                                        &ExpectedEntryState::absent(),
                                    )
                                    .await
                                    .is_err()
                                {
                                    return Ok(None);
                                }
                            } else {
                                return Ok(None);
                            }
                        }
                    }

                    let src_now = ep.stat(from).await?;
                    let dst_now = ep.stat(to).await?;
                    let mut verified_half_move = false;
                    if from != to
                        && *kind == EntryKind::File
                        && !caps.supports_dir_move
                        && !expected_target.exists
                        && !has_followup_at_to
                        && !has_followup_at_from
                        && let (Some(src_entry), Some(dst_entry)) =
                            (src_now.as_ref(), dst_now.as_ref())
                        && entry_matches_pre_state(src_entry, expected_source)
                        && entry_matches_moved_source_mode(
                            dst_entry,
                            expected_source,
                            caps.preserves_mtime,
                        )
                    {
                        let src_hash =
                            compute_entry_hash(ep, from, HashAlgorithm::Blake3, self.cancel)
                                .await?;
                        let dst_hash =
                            compute_entry_hash(ep, to, HashAlgorithm::Blake3, self.cancel).await?;
                        if src_hash == dst_hash {
                            // Defer deleting duplicate `from` until EVERY group member has
                            // passed verification so a failing sibling never mutates endpoints.
                            pending_half_move_deletes.push((
                                *side,
                                from.clone(),
                                ExpectedEntryState::from_entry(src_entry),
                            ));
                            verified_half_move = true;
                        }
                    }
                    let Some(ref dst_entry) = dst_now else {
                        return Ok(None);
                    };

                    if has_followup_at_to {
                        // Grouped `Move(case_only: from -> to) + Copy(to)`:
                        // `from` must be absent; `to` will be verified by the follow-up Copy step!
                        if src_now.is_some() {
                            return Ok(None);
                        }
                        if from != to {
                            mutations.push(BaselineMutation::Delete(from.clone()));
                        }
                    } else if has_followup_at_from {
                        // `KeepBothRename` loser move (`from -> conflict_path`), where winner was
                        // then copied into `from` and loser copied to winner at `to` (`conflict_path`).
                        if !self
                            .verify_moved_entry_matches_source(
                                *side,
                                m,
                                from,
                                to,
                                dst_entry,
                                expected_source,
                            )
                            .await?
                        {
                            return Ok(None);
                        }
                        if *kind == EntryKind::Directory {
                            for old_p in baseline.keys() {
                                if old_p.is_descendant_of(from) {
                                    mutations.push(BaselineMutation::Delete(old_p.clone()));
                                }
                            }
                        }
                    } else {
                        // Normal move inside a group without follow-up at `from` or `to`.
                        if !verified_half_move
                            && (src_now.is_some()
                                || !self
                                    .verify_moved_entry_matches_source(
                                        *side,
                                        m,
                                        from,
                                        to,
                                        dst_entry,
                                        expected_source,
                                    )
                                    .await?)
                        {
                            return Ok(None);
                        }
                        let empty_swaps = HashSet::new();
                        let move_muts = self
                            .build_move_baseline_mutations(
                                *side,
                                from,
                                to,
                                *kind,
                                dst_entry,
                                false,
                                &empty_swaps,
                            )
                            .await?;
                        mutations.extend(move_muts);
                    }
                }
                Action::Copy { from, to, path, .. } => {
                    let target_now = self.endpoint(*to).stat(path).await?;
                    let Some(verified) = self
                        .verify_copy_case_a(m, *to, path, target_now.as_ref())
                        .await?
                    else {
                        return Ok(None);
                    };
                    let entry = self
                        .build_copy_baseline_entry(
                            m,
                            *from,
                            *to,
                            path,
                            &verified.target_entry,
                            verified.verified_hash,
                            self.endpoint(*from),
                        )
                        .await?;
                    mutations.push(BaselineMutation::Upsert(entry));
                }
                Action::CreateDir { side, path, .. } => {
                    let target_now = self.endpoint(*side).stat(path).await?;
                    let Some(ref dir_entry) = target_now else {
                        return Ok(None);
                    };
                    if dir_entry.kind != EntryKind::Directory {
                        return Ok(None);
                    }
                    let dir_muts = self
                        .build_dir_baseline_mutation(m, *side, path, dir_entry)
                        .await?;
                    mutations.extend(dir_muts);
                }
                Action::CreateSymlink {
                    side, path, target, ..
                } => {
                    let target_now = self.endpoint(*side).stat(path).await?;
                    let Some(ref sym_entry) = target_now else {
                        return Ok(None);
                    };
                    if sym_entry.kind != EntryKind::Symlink
                        || sym_entry.symlink_target.as_deref() != Some(target.as_str())
                    {
                        return Ok(None);
                    }
                    let sym_muts = self
                        .build_symlink_baseline_mutation(m, *side, path, target, sym_entry)
                        .await?;
                    mutations.extend(sym_muts);
                }
                Action::RecordBaselineOnly { .. }
                | Action::RefreshFileIdOnly { .. }
                | Action::ForgetBaseline { .. } => {}
            }
        }

        // Execute deferred half-completed non-atomic source deletes only after EVERY step in
        // the group has been verified committable.
        for (del_side, del_from, del_exp) in pending_half_move_deletes {
            self.verify_lease()?;
            match self
                .endpoint(del_side)
                .delete_entry_if_unchanged(&del_from, &del_exp)
                .await
            {
                Ok(()) => {}
                Err(StorageError::PreconditionFailed { .. }) => return Ok(None),
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        Ok(Some(mutations))
    }

    #[allow(clippy::too_many_lines)]
    async fn rollback_incomplete_group_reconcile_op(
        &mut self,
        op: &TransferJournalEntry,
        prior_ver: Option<&ActiveVersioning>,
        prior_group_move_targets: &HashSet<(Side, RelPath)>,
        keep_both_loser_moves: &HashSet<(Side, RelPath)>,
    ) -> Result<DeferredGroupTransition, RunnerError> {
        match &op.action {
            Action::Copy {
                to,
                path,
                expected_target,
                ..
            } => {
                let target_ep = self.endpoint(*to);
                let target_caps = self.caps(*to);
                let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
                let target_now = target_ep.stat(path).await?;

                let allow_rotated_etag =
                    prior_group_move_targets.contains(&(*to, path.clone())) || prior_ver.is_some();
                let matches_pre = self
                    .target_matches_pre_state_with_restore_check(
                        *to,
                        path,
                        target_now.as_ref(),
                        target_pre,
                        allow_rotated_etag,
                        prior_ver,
                        &op.op_id,
                    )
                    .await?;
                let restored_victim = target_pre.exists
                    && target_now.is_none()
                    && self
                        .restore_versioned_victim_no_clobber(*to, prior_ver, &op.op_id, path)
                        .await?;

                if matches_pre || restored_victim {
                    // If `best_effort_restore_victim` already moved the victim back before a prior
                    // crash (rotating `mtime_ms`/`etag`), refresh that side's baseline metadata
                    // consistently before checking `valid_unexpired_session_expiry` (matching
                    // `restore_versioned_victim_no_clobber`; no-op within granularity when
                    // `preserves_mtime == true`).
                    if matches_pre
                        && let Some(tgt) = target_now.as_ref()
                        && !target_matches_pre_state(Some(tgt), target_pre)
                    {
                        self.refresh_baseline_metadata_after_restore(*to, path, tgt)
                            .await?;
                    }
                    if let Some(expires_ms) = self.valid_unexpired_session_expiry(op) {
                        Ok(DeferredGroupTransition::MarkResumable {
                            op: op.clone(),
                            session_expires_ms: expires_ms,
                            last_error: "reconciled incomplete group Case B: preserved resumable session",
                        })
                    } else {
                        self.cleanup_op_temp(*to, path, &op.op_id).await?;
                        Ok(DeferredGroupTransition::Transition {
                            op_id: op.op_id.clone(),
                            status: JournalStatus::Aborted,
                            last_error: "reconciled incomplete group Case B: aborted copy"
                                .to_owned(),
                            count_in_outcome: true,
                            recovery_audit: None,
                        })
                    }
                } else if !target_caps.supports_atomic_rename {
                    if self
                        .verify_copy_case_a(op, *to, path, target_now.as_ref())
                        .await?
                        .is_some()
                    {
                        self.cleanup_op_temp(*to, path, &op.op_id).await?;
                        Ok(DeferredGroupTransition::Transition {
                            op_id: op.op_id.clone(),
                            status: JournalStatus::Aborted,
                            last_error: "reconciled incomplete group Case B: landed copy preserved without baseline commit".to_owned(),
                            count_in_outcome: true,
                            recovery_audit: None,
                        })
                    } else {
                        let restore_outcome = self
                            .restore_non_atomic_backup(
                                *to,
                                prior_ver,
                                &op.op_id,
                                path,
                                target_now.as_ref(),
                            )
                            .await?;
                        self.cleanup_op_temp(*to, path, &op.op_id).await?;
                        match restore_outcome {
                            CaseCRestoreOutcome::Restored => {
                                Ok(DeferredGroupTransition::Transition {
                                    op_id: op.op_id.clone(),
                                    status: JournalStatus::Aborted,
                                    last_error: "reconciled Case C: restored non-atomic overwrite backup from versions folder".to_owned(),
                                    count_in_outcome: true,
                                    recovery_audit: None,
                                })
                            }
                            CaseCRestoreOutcome::RestoredPreservingTarget { preserved_path } => {
                                let msg = format!(
                                    "reconciled Case C: preserved unrecognized target '{path}' at '{preserved_path}' before restoring backup from versions folder"
                                );
                                Ok(DeferredGroupTransition::Transition {
                                    op_id: op.op_id.clone(),
                                    status: JournalStatus::Aborted,
                                    last_error: msg.clone(),
                                    count_in_outcome: true,
                                    recovery_audit: Some((
                                        op.clone(),
                                        AuditOutcome::Conflict,
                                        "startup_reconciliation:case_c_preserved_target",
                                        "case_c_preserved_unrecognized_target",
                                        msg,
                                    )),
                                })
                            }
                            CaseCRestoreOutcome::NotRestored => {
                                let msg = "reconciled Case C: non-atomic overwrite interrupted mid-write with no version backup (PermanentDelete + allow_non_atomic_overwrite); target and baseline left untouched";
                                Ok(DeferredGroupTransition::Transition {
                                    op_id: op.op_id.clone(),
                                    status: JournalStatus::Failed,
                                    last_error: msg.to_owned(),
                                    count_in_outcome: true,
                                    recovery_audit: Some((
                                        op.clone(),
                                        AuditOutcome::Failed,
                                        "startup_reconciliation:case_c_unrecoverable_overwrite",
                                        "case_c_non_atomic_overwrite_no_backup",
                                        msg.to_owned(),
                                    )),
                                })
                            }
                        }
                    }
                } else {
                    self.cleanup_op_temp(*to, path, &op.op_id).await?;
                    Ok(DeferredGroupTransition::Transition {
                        op_id: op.op_id.clone(),
                        status: JournalStatus::Aborted,
                        last_error: "reconciled incomplete group Case B(2): preserved target state"
                            .to_owned(),
                        count_in_outcome: true,
                        recovery_audit: None,
                    })
                }
            }
            Action::Move {
                side,
                from,
                to,
                case_only,
                expected_source,
                expected_target,
                ..
            } => {
                let ep = self.endpoint(*side);
                let caps = self.caps(*side);
                if *case_only && !caps.supports_case_only_rename {
                    let case_temp = case_temp_path(from, self.job8, &op.op_id)?;
                    if let Some(temp_entry) = ep.stat(&case_temp).await? {
                        self.rollback_temp_to_origin_no_clobber(
                            *side,
                            &case_temp,
                            from,
                            &temp_entry,
                            op,
                        )
                        .await?;
                    }
                }
                let is_keep_both_loser =
                    !case_only && keep_both_loser_moves.contains(&(*side, to.clone()));
                self.rollback_completed_group_move(
                    op,
                    *side,
                    &op.op_id,
                    from,
                    to,
                    *case_only,
                    is_keep_both_loser,
                    expected_source,
                )
                .await?;
                let dst_now = ep.stat(to).await?;
                self.restore_or_refresh_victim(
                    *side,
                    prior_ver,
                    &op.op_id,
                    to,
                    expected_target,
                    dst_now.as_ref(),
                )
                .await?;
                Ok(DeferredGroupTransition::Transition {
                    op_id: op.op_id.clone(),
                    status: JournalStatus::Aborted,
                    last_error: "reconciled incomplete group Case B: rolled back move".to_owned(),
                    count_in_outcome: true,
                    recovery_audit: None,
                })
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                self.restore_replace_subtree_no_clobber(
                    *target_side,
                    prior_ver,
                    &op.op_id,
                    path,
                    descendants_deepest_first,
                )
                .await?;
                Ok(DeferredGroupTransition::Transition {
                    op_id: op.op_id.clone(),
                    status: JournalStatus::Aborted,
                    last_error: "reconciled incomplete group Case B: aborted ReplaceSubtree"
                        .to_owned(),
                    count_in_outcome: true,
                    recovery_audit: None,
                })
            }
            Action::Delete {
                side,
                path,
                expected_target,
                ..
            } => {
                let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
                let cur = self.endpoint(*side).stat(path).await?;
                self.restore_or_refresh_victim(
                    *side,
                    prior_ver,
                    &op.op_id,
                    path,
                    target_pre,
                    cur.as_ref(),
                )
                .await?;
                Ok(DeferredGroupTransition::Transition {
                    op_id: op.op_id.clone(),
                    status: JournalStatus::Aborted,
                    last_error: "reconciled incomplete group Case B: aborted pre-replace delete"
                        .to_owned(),
                    count_in_outcome: true,
                    recovery_audit: None,
                })
            }
            Action::CreateSymlink {
                side,
                path,
                expected_target,
                ..
            } => {
                let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
                let sym_now = self.endpoint(*side).stat(path).await?;
                self.restore_or_refresh_victim(
                    *side,
                    prior_ver,
                    &op.op_id,
                    path,
                    target_pre,
                    sym_now.as_ref(),
                )
                .await?;
                Ok(DeferredGroupTransition::Transition {
                    op_id: op.op_id.clone(),
                    status: JournalStatus::Aborted,
                    last_error: "reconciled incomplete group Case B: aborted CreateSymlink"
                        .to_owned(),
                    count_in_outcome: true,
                    recovery_audit: None,
                })
            }
            _ => Ok(DeferredGroupTransition::Transition {
                op_id: op.op_id.clone(),
                status: JournalStatus::Aborted,
                last_error: "reconciled incomplete group Case B: aborted step".to_owned(),
                count_in_outcome: true,
                recovery_audit: None,
            }),
        }
    }

    async fn rollback_incomplete_group_done_prestep(
        &mut self,
        op: &TransferJournalEntry,
        prior_ver: Option<&ActiveVersioning>,
        keep_both_loser_moves: &HashSet<(Side, RelPath)>,
    ) -> Result<(), RunnerError> {
        match &op.action {
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                self.restore_replace_subtree_no_clobber(
                    *target_side,
                    prior_ver,
                    &op.op_id,
                    path,
                    descendants_deepest_first,
                )
                .await?;
            }
            Action::Delete {
                side,
                path,
                expected_target,
                pre_replace: true,
                ..
            } => {
                let target_pre = op.target_pre_state.as_ref().unwrap_or(expected_target);
                let cur = self.endpoint(*side).stat(path).await?;
                self.restore_or_refresh_victim(
                    *side,
                    prior_ver,
                    &op.op_id,
                    path,
                    target_pre,
                    cur.as_ref(),
                )
                .await?;
            }
            Action::Move {
                side,
                from,
                to,
                case_only,
                expected_source,
                ..
            } => {
                let is_keep_both_loser =
                    !case_only && keep_both_loser_moves.contains(&(*side, to.clone()));
                self.rollback_completed_group_move(
                    op,
                    *side,
                    &op.op_id,
                    from,
                    to,
                    *case_only,
                    is_keep_both_loser,
                    expected_source,
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Safely rolls back an already-executed move inside an incomplete compound group
    /// (`Move(case_only)`, `RewriteLeafMove`, or `KeepBothRename` loser move) strictly no-clobber
    /// (`from` must be absent and `to` must still match `expected_source`).
    ///
    /// Propagates non-`PreconditionFailed` storage errors and lease-loss errors so a transient
    /// failure mid-rollback NEVER strands a user file inside `.sumsync.case.*` (I2/I3).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn rollback_completed_group_move(
        &mut self,
        op: &TransferJournalEntry,
        side: Side,
        op_id: &str,
        from: &RelPath,
        to: &RelPath,
        case_only: bool,
        is_keep_both_loser_move: bool,
        expected_source: &ExpectedEntryState,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        let caps = self.caps(side);

        // If a prior interrupted 2-step rollback left the entry staged at `.sumsync.case.*`,
        // finish moving it to `from` (or back to `to` on precondition conflict) first!
        if case_only && !caps.supports_case_only_rename {
            let case_temp = case_temp_path(to, self.job8, op_id)?;
            if let Some(mid) = ep.stat(&case_temp).await? {
                let mid_exp = ExpectedEntryState::from_entry(&mid);
                self.verify_lease()?;
                match ep
                    .move_entry_if_unchanged(
                        &case_temp,
                        from,
                        &mid_exp,
                        &ExpectedEntryState::absent(),
                    )
                    .await
                {
                    Ok(_) => return Ok(()),
                    Err(StorageError::PreconditionFailed { .. }) => {
                        self.verify_lease()?;
                        match ep
                            .move_entry_if_unchanged(
                                &case_temp,
                                to,
                                &mid_exp,
                                &ExpectedEntryState::absent(),
                            )
                            .await
                        {
                            Ok(_) => return Ok(()),
                            Err(StorageError::PreconditionFailed { .. }) => {
                                self.push_recovery_audit(
                                    op,
                                    AuditOutcome::Failed,
                                    "startup_reconciliation:stranded_case_rollback_blocked",
                                    "stranded_case_both_slots_occupied",
                                    "stranded .sumsync.case.* rollback blocked because both original and destination slots are occupied",
                                );
                                return Ok(());
                            }
                            Err(err) => return Err(RunnerError::Storage(err)),
                        }
                    }
                    Err(err) => return Err(RunnerError::Storage(err)),
                }
            }
        }

        if ep.stat(from).await?.is_some() {
            return Ok(());
        }
        let Some(dst_entry) = ep.stat(to).await? else {
            return Ok(());
        };
        if !self
            .verify_moved_entry_matches_source(side, op, from, to, &dst_entry, expected_source)
            .await?
        {
            return Ok(());
        }
        // For `KeepBothRename` loser moves (`path -> conflict_path`), only roll back if `to`
        // has NOT already been copied onto the opposite side. Do NOT apply this guard to
        // `RewriteLeafMove(case_only: false) + Copy` where `side.other()` holds `to` as source.
        if is_keep_both_loser_move && self.endpoint(side.other()).stat(to).await?.is_some() {
            return Ok(());
        }

        let dst_exp = ExpectedEntryState::from_entry(&dst_entry);
        if case_only && !caps.supports_case_only_rename {
            let case_temp = case_temp_path(to, self.job8, op_id)?;
            self.verify_lease()?;
            let mid = match ep
                .move_entry_if_unchanged(to, &case_temp, &dst_exp, &ExpectedEntryState::absent())
                .await
            {
                Ok(entry) => entry,
                Err(StorageError::PreconditionFailed { .. }) => return Ok(()),
                Err(err) => return Err(RunnerError::Storage(err)),
            };
            let mid_exp = ExpectedEntryState::from_entry(&mid);
            self.verify_lease()?;
            match ep
                .move_entry_if_unchanged(&case_temp, from, &mid_exp, &ExpectedEntryState::absent())
                .await
            {
                Ok(_) => Ok(()),
                Err(StorageError::PreconditionFailed { .. }) => {
                    self.verify_lease()?;
                    match ep
                        .move_entry_if_unchanged(
                            &case_temp,
                            to,
                            &mid_exp,
                            &ExpectedEntryState::absent(),
                        )
                        .await
                    {
                        Ok(_) => Ok(()),
                        Err(StorageError::PreconditionFailed { .. }) => {
                            self.push_recovery_audit(
                                op,
                                AuditOutcome::Failed,
                                "startup_reconciliation:stranded_case_rollback_blocked",
                                "stranded_case_both_slots_occupied",
                                "stranded .sumsync.case.* rollback blocked because both original and destination slots are occupied",
                            );
                            Ok(())
                        }
                        Err(err) => Err(RunnerError::Storage(err)),
                    }
                }
                Err(err) => Err(RunnerError::Storage(err)),
            }
        } else {
            self.verify_lease()?;
            match ep
                .move_entry_if_unchanged(to, from, &dst_exp, &ExpectedEntryState::absent())
                .await
            {
                Ok(_) | Err(StorageError::PreconditionFailed { .. }) => Ok(()),
                Err(err) => Err(RunnerError::Storage(err)),
            }
        }
    }

    // =========================================================================
    // Verification, Baseline Reconstruction & Restore Helpers
    // =========================================================================

    /// Checks whether `target_now` still matches `target_pre`, tolerating `etag` rotation caused
    /// by an earlier group `Move` or `exec_copy`'s `move_to_version_folder_fenced` +
    /// `best_effort_restore_victim` cycle. When `ctag` is absent and `etag` was present on
    /// `target_pre`, also verifies target content hash against `baseline_entries` (when present)
    /// so a same-size/same-mtime external edit is never misclassified as an untouched victim.
    #[allow(clippy::too_many_arguments)]
    async fn target_matches_pre_state_with_restore_check(
        &self,
        side: Side,
        path: &RelPath,
        target_now: Option<&FileEntry>,
        target_pre: &ExpectedEntryState,
        allow_rotated_etag: bool,
        prior_ver: Option<&ActiveVersioning>,
        op_id: &str,
    ) -> Result<bool, RunnerError> {
        if target_matches_pre_state(target_now, target_pre) {
            return Ok(true);
        }
        if !allow_rotated_etag || !target_pre.exists {
            return Ok(false);
        }
        // If this op's versioned backup still sits in `.sumsync-versions/<bucket>/<op_id>/<path>`,
        // `best_effort_restore_victim` did NOT move it back to `path` — whatever occupies `path`
        // is either corrupt non-atomic mid-write bytes (Case C) or an external edit (Case B(2))!
        if let Some(ver) = prior_ver {
            let vpath = ver.version_path_for(op_id, path)?;
            if self.endpoint(side).stat(&vpath).await?.is_some() {
                return Ok(false);
            }
        }
        let allow_rotated_mtime = !self.caps(side).preserves_mtime;
        let matches_strict_mtime = target_matches_pre_state_ignoring_etag(target_now, target_pre);
        if !(matches_strict_mtime
            || (allow_rotated_mtime
                && target_matches_pre_state_ignoring_etag_and_mtime(target_now, target_pre)))
        {
            return Ok(false);
        }
        if target_pre.ctag.is_none()
            && (target_pre.etag.is_some() || !matches_strict_mtime)
            && let Some(tgt) = target_now
            && tgt.kind == EntryKind::File
        {
            let baseline = {
                let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .get_baseline_entry(&self.job.job_id, path)
                    .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?
            };
            if let Some(b) = baseline {
                let baseline_matches_pre = b.kind == EntryKind::File
                    && b.etag_on(side) == target_pre.etag.as_deref()
                    && Some(b.size) == target_pre.size
                    && Some(b.mtime_ms_on(side)) == target_pre.mtime_ms;
                // Idempotency across mid-reconciliation crashes: a previous recovery attempt may
                // have already refreshed `baseline_entries` to match the restored live `tgt`
                // before a subsequent step failed or crashed. Still require mandatory
                // `b.hash == actual_hash` verification below (and fail closed if `b.hash` is
                // `None`).
                let baseline_matches_refreshed = !matches_strict_mtime
                    && b.kind == EntryKind::File
                    && Some(b.size) == target_pre.size
                    && b.etag_on(side) == tgt.etag.as_deref()
                    && b.mtime_ms_on(side) == tgt.mtime_ms
                    && b.file_id_on(side) == tgt.file_id.as_deref();
                if baseline_matches_pre || baseline_matches_refreshed {
                    if let Some(expected_hash) = b.hash {
                        let actual_hash = match &tgt.hash {
                            Some(h) if h.alg == expected_hash.alg => h.clone(),
                            _ => {
                                compute_entry_hash(
                                    self.endpoint(side),
                                    path,
                                    expected_hash.alg,
                                    self.cancel,
                                )
                                .await?
                            }
                        };
                        return Ok(actual_hash == expected_hash);
                    }
                    // Without `baseline.hash`, fail closed when `mtime_ms` shifted.
                    if !matches_strict_mtime {
                        return Ok(false);
                    }
                } else if !matches_strict_mtime {
                    // When `mtime_ms` actually shifted, fail closed if baseline does not match
                    // `target_pre`. When `matches_strict_mtime` is true (only `etag` rotated,
                    // e.g., `PreferLeft` overwriting an externally edited target), do NOT fail
                    // closed against a stale baseline.
                    return Ok(false);
                }
            } else if !matches_strict_mtime {
                // No baseline row to verify shifted `mtime_ms` against: fail closed.
                return Ok(false);
            }
        } else if !matches_strict_mtime {
            return Ok(false);
        }
        Ok(true)
    }

    /// Returns `true` iff a live descendant discovered under a swapped directory is eligible to
    /// be recorded in `baseline_entries` under system exclusions, `FilterRules`, and `SymlinkPolicy`.
    fn should_baseline_swap_descendant(
        &self,
        filters: &CompiledFilterRules,
        path: &RelPath,
        moved_child: &FileEntry,
        other_child: Option<&FileEntry>,
    ) -> bool {
        let mut cursor = path.parent();
        while let Some(anc) = cursor {
            if filters.evaluate_path(&anc, EntryKind::Directory) != FilterDecision::Included {
                return false;
            }
            cursor = anc.parent();
        }
        if filters.evaluate(
            path,
            moved_child.kind,
            (moved_child.kind == EntryKind::File).then_some(moved_child.size),
        ) != FilterDecision::Included
        {
            return false;
        }
        if let Some(other) = other_child
            && filters.evaluate(
                path,
                other.kind,
                (other.kind == EntryKind::File).then_some(other.size),
            ) != FilterDecision::Included
        {
            return false;
        }
        if moved_child.kind == EntryKind::Symlink {
            return self.job.config.symlink_policy == SymlinkPolicy::PreserveIfSupported
                && self.left_caps.supports_symlinks
                && self.right_caps.supports_symlinks;
        }
        true
    }

    async fn verify_copy_case_a(
        &self,
        op: &TransferJournalEntry,
        to: Side,
        path: &RelPath,
        target_now: Option<&FileEntry>,
    ) -> Result<Option<CopyCaseAVerified>, RunnerError> {
        let Some(tgt) = target_now else {
            return Ok(None);
        };
        if tgt.kind != EntryKind::File {
            return Ok(None);
        }
        if let Some(exp_size) = op.expected_size
            && tgt.size != exp_size
        {
            return Ok(None);
        }

        if let Some(ref exp_hash) = op.expected_hash {
            let actual_hash = match &tgt.hash {
                Some(h) if h.alg == exp_hash.alg => h.clone(),
                _ => compute_entry_hash(self.endpoint(to), path, exp_hash.alg, self.cancel).await?,
            };
            if actual_hash == *exp_hash {
                return Ok(Some(CopyCaseAVerified {
                    target_entry: tgt.clone(),
                    verified_hash: Some(actual_hash),
                }));
            }
            return Ok(None);
        }

        // Under `StreamHash` / `VerifyReadBack`, `PreCommitHook` persists `expected_hash`
        // strictly BEFORE target commit; without `expected_hash`, Case A cannot be claimed.
        if self.job.config.verify_policy != VerifyPolicy::SizeOnly {
            return Ok(None);
        }

        // `VerifyPolicy::SizeOnly` fallback: require expected_size match, non-equality with
        // `target_pre_state` (if target pre-existed), and matching quantized mtime when preserved.
        if op.expected_size != Some(tgt.size) {
            return Ok(None);
        }
        let target_caps = self.caps(to);
        if let Some(ref pre) = op.target_pre_state
            && pre.exists
            && (entry_matches_pre_state(tgt, pre)
                || (pre.size == Some(tgt.size)
                    && (!target_caps.preserves_mtime || entry_matches_moved_source(tgt, pre))))
        {
            return Ok(None);
        }
        if target_caps.preserves_mtime
            && let Some(src_mt) = op.source_pre_state.as_ref().and_then(|s| s.mtime_ms)
        {
            let gran = target_caps.mtime_granularity_ms.max(1);
            if quantize_mtime(tgt.mtime_ms, gran) != quantize_mtime(src_mt, gran) {
                return Ok(None);
            }
        }

        Ok(Some(CopyCaseAVerified {
            target_entry: tgt.clone(),
            verified_hash: None,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_copy_baseline_entry(
        &self,
        op: &TransferJournalEntry,
        from: Side,
        _to: Side,
        path: &RelPath,
        target_entry: &FileEntry,
        verified_hash: Option<ContentHash>,
        source_ep: &dyn StorageEndpoint,
    ) -> Result<BaselineEntry, RunnerError> {
        // Reconstruct source-side baseline metadata from `op.source_pre_state` so post-crash
        // edits or deletions on `from` are NEVER masked (Invariant I3).
        let source_meta = if let Some(ref pre) = op.source_pre_state {
            if pre.exists {
                SideBaselineMeta {
                    file_id: pre.file_id.clone(),
                    mtime_ms: pre.mtime_ms.unwrap_or(target_entry.mtime_ms),
                    etag: pre.etag.clone(),
                    ctag: pre.ctag.clone(),
                }
            } else {
                fallback_source_meta(
                    source_ep,
                    path,
                    target_entry,
                    verified_hash.as_ref(),
                    self.cancel,
                )
                .await?
            }
        } else {
            fallback_source_meta(
                source_ep,
                path,
                target_entry,
                verified_hash.as_ref(),
                self.cancel,
            )
            .await?
        };

        let target_meta = SideBaselineMeta::from_entry(target_entry);
        let (left_m, right_m) = match from {
            Side::Left => (source_meta, target_meta),
            Side::Right => (target_meta, source_meta),
        };

        Ok(BaselineEntry {
            path: path.clone(),
            kind: EntryKind::File,
            size: target_entry.size,
            left_file_id: left_m.file_id,
            right_file_id: right_m.file_id,
            left_mtime_ms: left_m.mtime_ms,
            right_mtime_ms: right_m.mtime_ms,
            left_etag: left_m.etag,
            right_etag: right_m.etag,
            left_ctag: left_m.ctag,
            right_ctag: right_m.ctag,
            hash: verified_hash,
            symlink_target: None,
            synced_at_ms: self.now_ms,
        })
    }

    async fn build_dir_baseline_mutation(
        &self,
        op: &TransferJournalEntry,
        side: Side,
        path: &RelPath,
        dir_entry: &FileEntry,
    ) -> Result<Vec<BaselineMutation>, RunnerError> {
        let other_meta = if let Some(ref pre) = op.source_pre_state {
            if pre.exists && pre.kind == Some(EntryKind::Directory) {
                Some(SideBaselineMeta {
                    file_id: pre.file_id.clone(),
                    mtime_ms: pre.mtime_ms.unwrap_or(dir_entry.mtime_ms),
                    etag: pre.etag.clone(),
                    ctag: pre.ctag.clone(),
                })
            } else {
                None
            }
        } else {
            self.endpoint(side.other())
                .stat(path)
                .await?
                .filter(|e| e.kind == EntryKind::Directory)
                .map(|e| SideBaselineMeta::from_entry(&e))
        };

        let Some(other_meta) = other_meta else {
            return Ok(Vec::new());
        };
        let target_meta = SideBaselineMeta::from_entry(dir_entry);
        let (left_m, right_m) = match side {
            Side::Left => (target_meta, other_meta),
            Side::Right => (other_meta, target_meta),
        };

        Ok(vec![BaselineMutation::Upsert(BaselineEntry {
            path: path.clone(),
            kind: EntryKind::Directory,
            size: 0,
            left_file_id: left_m.file_id,
            right_file_id: right_m.file_id,
            left_mtime_ms: left_m.mtime_ms,
            right_mtime_ms: right_m.mtime_ms,
            left_etag: left_m.etag,
            right_etag: right_m.etag,
            left_ctag: left_m.ctag,
            right_ctag: right_m.ctag,
            hash: None,
            symlink_target: None,
            synced_at_ms: self.now_ms,
        })])
    }

    async fn build_symlink_baseline_mutation(
        &self,
        op: &TransferJournalEntry,
        side: Side,
        path: &RelPath,
        target: &str,
        sym_entry: &FileEntry,
    ) -> Result<Vec<BaselineMutation>, RunnerError> {
        let other_meta = if let Some(ref pre) = op.source_pre_state {
            if pre.exists && pre.kind == Some(EntryKind::Symlink) {
                Some(SideBaselineMeta {
                    file_id: pre.file_id.clone(),
                    mtime_ms: pre.mtime_ms.unwrap_or(sym_entry.mtime_ms),
                    etag: pre.etag.clone(),
                    ctag: pre.ctag.clone(),
                })
            } else {
                None
            }
        } else {
            self.endpoint(side.other())
                .stat(path)
                .await?
                .filter(|e| {
                    e.kind == EntryKind::Symlink && e.symlink_target.as_deref() == Some(target)
                })
                .map(|e| SideBaselineMeta::from_entry(&e))
        };

        let Some(other_meta) = other_meta else {
            return Ok(Vec::new());
        };
        let target_meta = SideBaselineMeta::from_entry(sym_entry);
        let (left_m, right_m) = match side {
            Side::Left => (target_meta, other_meta),
            Side::Right => (other_meta, target_meta),
        };

        Ok(vec![BaselineMutation::Upsert(BaselineEntry {
            path: path.clone(),
            kind: EntryKind::Symlink,
            size: sym_entry.size,
            left_file_id: left_m.file_id,
            right_file_id: right_m.file_id,
            left_mtime_ms: left_m.mtime_ms,
            right_mtime_ms: right_m.mtime_ms,
            left_etag: left_m.etag,
            right_etag: right_m.etag,
            left_ctag: left_m.ctag,
            right_ctag: right_m.ctag,
            hash: None,
            symlink_target: Some(target.to_owned()),
            synced_at_ms: self.now_ms,
        })])
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn build_move_baseline_mutations(
        &self,
        side: Side,
        orig_from: &RelPath,
        to: &RelPath,
        kind: EntryKind,
        moved_entry: &FileEntry,
        is_swap: bool,
        remaining_swap_origins: &HashSet<(Side, RelPath)>,
    ) -> Result<Vec<BaselineMutation>, RunnerError> {
        let baseline = {
            let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .load_baseline(&self.job.job_id)
                .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?
        };
        let moved_ep = self.endpoint(side);
        let other_ep = self.endpoint(side.other());
        let moved_caps = self.caps(side);
        let other_caps = self.caps(side.other());

        let mut mutations = Vec::new();
        let orig_survives_on_other = other_ep.stat(orig_from).await?.is_some();
        if orig_from != to && (!is_swap || !orig_survives_on_other) {
            mutations.push(BaselineMutation::Delete(orig_from.clone()));
        }

        let other_at_to = other_ep.stat(to).await?;
        let matching_old_base = baseline
            .get(orig_from)
            .filter(|old_base| old_base_matches_moved_entry(old_base, side, moved_entry, is_swap));

        if let Some(old_base) = matching_old_base {
            let remapped = self
                .build_moved_baseline_entry_checked(
                    to,
                    side,
                    Some(moved_entry),
                    other_at_to.as_ref(),
                    old_base,
                    moved_caps,
                    other_caps,
                )
                .await?;
            mutations.push(BaselineMutation::Upsert(remapped));
        } else if let Some(ref other_e) = other_at_to
            && let Some(verified_entry) = self
                .build_verified_pair_baseline_entry(to, side, moved_entry, other_e)
                .await?
        {
            mutations.push(BaselineMutation::Upsert(verified_entry));
        }

        if kind == EntryKind::Directory {
            if is_swap {
                // Delete stale baseline descendants of `orig_from` only if they do NOT survive on
                // `other_ep` (earlier swap leg may have already populated `orig_from` with the
                // other swapped directory's descendants!).
                for old_p in baseline.keys() {
                    if old_p.is_descendant_of(orig_from) && other_ep.stat(old_p).await?.is_none() {
                        mutations.push(BaselineMutation::Delete(old_p.clone()));
                    }
                }
                // Walk LIVE descendants currently under `to` on `moved_ep` so directory swap Leg 2 #2
                // recovers ALL moved children even after Leg 2 #1 already overwrote `baseline[orig_from/*]`!
                // Filter strictly through system exclusions, `job.config.filters`, and `symlink_policy`
                // so excluded/oversized/skipped entries NEVER pollute `baseline_entries`.
                let compiled_filters = self.job.config.validate()?;
                let live_descendants = list_live_descendants(moved_ep, to).await?;
                let live_to_paths: HashSet<RelPath> =
                    live_descendants.iter().map(|(p, _)| p.clone()).collect();
                // Prune stale pre-swap baseline descendants under `to` absent from both sides ONLY
                // when no other active un-reconciled swap group still owns `to` as its `orig_from`
                // (so Leg 2 #1 never wipes Leg 2 #2's intact pre-swap baseline rows!).
                let to_owned_by_pending_swap = remaining_swap_origins.contains(&(side, to.clone()));
                if !to_owned_by_pending_swap {
                    for stale_to_p in baseline.keys() {
                        if stale_to_p.is_descendant_of(to)
                            && !live_to_paths.contains(stale_to_p)
                            && other_ep.stat(stale_to_p).await?.is_none()
                        {
                            mutations.push(BaselineMutation::Delete(stale_to_p.clone()));
                        }
                    }
                }
                for (new_p, moved_child) in live_descendants {
                    let other_child = other_ep.stat(&new_p).await?;
                    if !self.should_baseline_swap_descendant(
                        &compiled_filters,
                        &new_p,
                        &moved_child,
                        other_child.as_ref(),
                    ) {
                        continue;
                    }
                    let orig_candidate = new_p
                        .strip_prefix(to)
                        .map(|rel| orig_from.join_path(&rel))
                        .and_then(|orig_p| baseline.get(&orig_p));
                    let matching_child_base = match orig_candidate {
                        Some(old_desc_base) => {
                            if old_base_matches_moved_entry(old_desc_base, side, &moved_child, true)
                            {
                                Some(old_desc_base)
                            } else if let Some(ref other_c) = other_child {
                                // Also recognize `old_desc_base` when `moved_child` was edited
                                // post-crash via atomic replace (fresh `file_id` on `moved_side`),
                                // while `other_c` STILL matches `old_desc_base` on `side.other()`!
                                let other_fid_ok = match (
                                    old_desc_base.file_id_on(side.other()),
                                    other_c.file_id.as_deref(),
                                ) {
                                    (Some(bf), Some(cf)) => bf == cf,
                                    _ => true,
                                };
                                if other_fid_ok
                                    && self
                                        .side_unchanged_since_baseline_verified(
                                            &new_p,
                                            side.other(),
                                            other_c,
                                            old_desc_base,
                                            other_caps,
                                        )
                                        .await?
                                {
                                    Some(old_desc_base)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    if let Some(old_desc_base) = matching_child_base {
                        let remapped_child = self
                            .build_moved_baseline_entry_checked(
                                &new_p,
                                side,
                                Some(&moved_child),
                                other_child.as_ref(),
                                old_desc_base,
                                moved_caps,
                                other_caps,
                            )
                            .await?;
                        mutations.push(BaselineMutation::Upsert(remapped_child));
                    } else if let Some(ref other_c) = other_child
                        && let Some(verified_child) = self
                            .build_verified_pair_baseline_entry(&new_p, side, &moved_child, other_c)
                            .await?
                    {
                        mutations.push(BaselineMutation::Upsert(verified_child));
                    }
                }
                // Remap/upsert `baseline` descendants of `orig_from` that were deleted post-crash
                // on `moved_side` (absent from `live_to_paths`) whenever `other_ep.stat(&new_p)`
                // still matches `old_desc_base` on `side.other()` so the deletion propagates cleanly
                // on the next scan instead of being silently resurrected (Invariants I2/I3).
                for (old_p, old_desc_base) in &baseline {
                    if !old_p.is_descendant_of(orig_from) {
                        continue;
                    }
                    let Some(rel) = old_p.strip_prefix(orig_from) else {
                        continue;
                    };
                    let new_p = to.join_path(&rel);
                    if live_to_paths.contains(&new_p) {
                        continue;
                    }
                    let Some(other_c) = other_ep.stat(&new_p).await? else {
                        continue;
                    };
                    let other_fid_ok = match (
                        old_desc_base.file_id_on(side.other()),
                        other_c.file_id.as_deref(),
                    ) {
                        (Some(bf), Some(cf)) => bf == cf,
                        _ => true,
                    };
                    if other_fid_ok
                        && self
                            .side_unchanged_since_baseline_verified(
                                &new_p,
                                side.other(),
                                &other_c,
                                old_desc_base,
                                other_caps,
                            )
                            .await?
                    {
                        let remapped_deleted = self
                            .build_moved_baseline_entry_checked(
                                &new_p,
                                side,
                                None,
                                Some(&other_c),
                                old_desc_base,
                                moved_caps,
                                other_caps,
                            )
                            .await?;
                        mutations.push(BaselineMutation::Upsert(remapped_deleted));
                    }
                }
            } else {
                for (old_p, old_desc_base) in &baseline {
                    if !old_p.is_descendant_of(orig_from) {
                        continue;
                    }
                    mutations.push(BaselineMutation::Delete(old_p.clone()));
                    if let Some(rel) = old_p.strip_prefix(orig_from) {
                        let new_p = to.join_path(&rel);
                        // Remap & upsert `old_desc_base` at `new_p` EVEN IF `moved_child` was
                        // deleted post-crash on `moved_side` (so the next scan propagates the
                        // deletion instead of resurrecting it!) and only update `moved_side`
                        // metadata when `moved_child` is verified unchanged since `old_desc_base`
                        // (so post-crash edits on `moved_side` are never masked, I2/I3!).
                        let moved_child = moved_ep.stat(&new_p).await?;
                        let other_child = other_ep.stat(&new_p).await?;
                        let remapped_child = self
                            .build_moved_baseline_entry_checked(
                                &new_p,
                                side,
                                moved_child.as_ref(),
                                other_child.as_ref(),
                                old_desc_base,
                                moved_caps,
                                other_caps,
                            )
                            .await?;
                        mutations.push(BaselineMutation::Upsert(remapped_child));
                    }
                }
            }
        }
        Ok(mutations)
    }

    /// Remaps `old_base` to `new_path`, updating EACH side's metadata (`file_id`, `mtime_ms`,
    /// `etag`, `ctag`) ONLY when that side's live entry is verified unchanged relative to
    /// `old_base` (checking live content hash when `old_base.hash` is present and `ctag` is absent
    /// so post-crash same-size edits on EITHER side are never masked, and keeping `old_base`'s
    /// pre-crash metadata when a child was edited or deleted post-crash, I2/I3).
    #[allow(clippy::too_many_arguments)]
    async fn build_moved_baseline_entry_checked(
        &self,
        new_path: &RelPath,
        moved_side: Side,
        moved_entry: Option<&FileEntry>,
        other_at_new: Option<&FileEntry>,
        old_base: &BaselineEntry,
        moved_caps: &EndpointCapabilities,
        other_caps: &EndpointCapabilities,
    ) -> Result<BaselineEntry, RunnerError> {
        let mut entry = old_base.clone();
        entry.path = new_path.clone();
        entry.synced_at_ms = self.now_ms;

        if let Some(moved_e) = moved_entry
            && self
                .side_unchanged_since_baseline_verified(
                    new_path, moved_side, moved_e, old_base, moved_caps,
                )
                .await?
        {
            apply_side_meta(&mut entry, moved_side, moved_e);
        }
        if let Some(other_e) = other_at_new
            && self
                .side_unchanged_since_baseline_verified(
                    new_path,
                    moved_side.other(),
                    other_e,
                    old_base,
                    other_caps,
                )
                .await?
        {
            apply_side_meta(&mut entry, moved_side.other(), other_e);
        }

        Ok(entry)
    }

    async fn side_unchanged_since_baseline_verified(
        &self,
        path: &RelPath,
        side: Side,
        live_e: &FileEntry,
        old_base: &BaselineEntry,
        caps: &EndpointCapabilities,
    ) -> Result<bool, RunnerError> {
        if !side_metadata_unchanged_since_baseline(live_e, old_base, side, caps) {
            return Ok(false);
        }
        if live_e.kind == EntryKind::File
            && let Some(ref base_hash) = old_base.hash
        {
            // If `ctag` was not present on both `old_base` and `live_e`, verify live content
            // hash so a same-size/same-mtime post-crash edit is never masked!
            let ctag_confirmed = old_base.ctag_on(side).is_some() && live_e.ctag.is_some();
            if !ctag_confirmed {
                let actual_hash = match live_e.hash.as_ref() {
                    Some(h) if h.alg == base_hash.alg => h.clone(),
                    _ => {
                        compute_entry_hash(self.endpoint(side), path, base_hash.alg, self.cancel)
                            .await?
                    }
                };
                return Ok(actual_hash == *base_hash);
            }
        }
        Ok(true)
    }

    /// Builds a verified [`BaselineEntry`] directly from live `(moved_entry, other_entry)` when
    /// the pre-move baseline row at `orig_from` was already overwritten or deleted (e.g., by an
    /// earlier completed leg of a swap cycle). Returns `Ok(None)` if the two sides have diverged
    /// (preventing post-crash edits on `other_side` from being silently masked).
    async fn build_verified_pair_baseline_entry(
        &self,
        path: &RelPath,
        moved_side: Side,
        moved_entry: &FileEntry,
        other_entry: &FileEntry,
    ) -> Result<Option<BaselineEntry>, RunnerError> {
        if moved_entry.kind != other_entry.kind {
            return Ok(None);
        }
        let verified_hash = match moved_entry.kind {
            EntryKind::Directory => None,
            EntryKind::Symlink => {
                if moved_entry.symlink_target != other_entry.symlink_target {
                    return Ok(None);
                }
                None
            }
            EntryKind::File => {
                if moved_entry.size != other_entry.size {
                    return Ok(None);
                }
                let moved_caps = self.caps(moved_side);
                let other_caps = self.caps(moved_side.other());
                let alg = moved_caps
                    .common_hash_algorithm(other_caps)
                    .unwrap_or(HashAlgorithm::Blake3);
                let h_moved = match &moved_entry.hash {
                    Some(h) if h.alg == alg => h.clone(),
                    _ => {
                        compute_entry_hash(self.endpoint(moved_side), path, alg, self.cancel)
                            .await?
                    }
                };
                let h_other = match &other_entry.hash {
                    Some(h) if h.alg == alg => h.clone(),
                    _ => {
                        compute_entry_hash(
                            self.endpoint(moved_side.other()),
                            path,
                            alg,
                            self.cancel,
                        )
                        .await?
                    }
                };
                if h_moved != h_other {
                    return Ok(None);
                }
                Some(h_moved)
            }
        };

        let (left_e, right_e) = match moved_side {
            Side::Left => (moved_entry, other_entry),
            Side::Right => (other_entry, moved_entry),
        };
        Ok(Some(BaselineEntry {
            path: path.clone(),
            kind: left_e.kind,
            size: if left_e.kind == EntryKind::Directory {
                0
            } else {
                left_e.size
            },
            left_file_id: left_e.file_id.clone(),
            right_file_id: right_e.file_id.clone(),
            left_mtime_ms: left_e.mtime_ms,
            right_mtime_ms: right_e.mtime_ms,
            left_etag: left_e.etag.clone(),
            right_etag: right_e.etag.clone(),
            left_ctag: left_e.ctag.clone(),
            right_ctag: right_e.ctag.clone(),
            hash: verified_hash,
            symlink_target: if left_e.kind == EntryKind::Symlink {
                left_e
                    .symlink_target
                    .clone()
                    .or_else(|| right_e.symlink_target.clone())
            } else {
                None
            },
            synced_at_ms: self.now_ms,
        }))
    }

    async fn rollback_temp_to_origin_no_clobber(
        &mut self,
        side: Side,
        temp_path: &RelPath,
        orig_path: &RelPath,
        temp_entry: &FileEntry,
        op: &TransferJournalEntry,
    ) -> Result<(), RunnerError> {
        let ep = self.endpoint(side);
        if ep.stat(orig_path).await?.is_none() {
            self.verify_lease()?;
            let temp_exp = ExpectedEntryState::from_entry(temp_entry);
            match ep
                .move_entry_if_unchanged(
                    temp_path,
                    orig_path,
                    &temp_exp,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(StorageError::PreconditionFailed { .. }) => {}
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }
        // Original slot is occupied: leave staging entry safely untouched (never clobber).
        self.push_recovery_audit(
            op,
            AuditOutcome::Failed,
            "startup_reconciliation:stranded_staging_entry_preserved",
            "stranded_staging_origin_occupied",
            "stranded .sumsync.swap.*/.sumsync.case.* entry could not roll back because original path is occupied",
        );
        Ok(())
    }

    async fn refresh_baseline_metadata_after_restore(
        &self,
        side: Side,
        path: &RelPath,
        restored: &FileEntry,
    ) -> Result<(), RunnerError> {
        let _ = refresh_baseline_metadata_after_restore(
            self.store,
            self.lease_monitor,
            self.emitter,
            &self.job.job_id,
            side,
            self.endpoint(side),
            path,
            restored,
            self.now_ms,
            self.cancel,
        )
        .await?;
        Ok(())
    }

    async fn restore_or_refresh_victim(
        &self,
        side: Side,
        prior_ver: Option<&ActiveVersioning>,
        op_id: &str,
        path: &RelPath,
        target_pre: &ExpectedEntryState,
        target_now: Option<&FileEntry>,
    ) -> Result<(), RunnerError> {
        if !target_pre.exists {
            return Ok(());
        }
        match target_now {
            None => {
                let _ = self
                    .restore_versioned_victim_no_clobber(side, prior_ver, op_id, path)
                    .await?;
            }
            Some(tgt) if !target_matches_pre_state(Some(tgt), target_pre) => {
                let matches_restored = self
                    .target_matches_pre_state_with_restore_check(
                        side,
                        path,
                        Some(tgt),
                        target_pre,
                        prior_ver.is_some(),
                        prior_ver,
                        op_id,
                    )
                    .await?;
                if matches_restored {
                    self.refresh_baseline_metadata_after_restore(side, path, tgt)
                        .await?;
                }
            }
            Some(_) => {}
        }
        Ok(())
    }

    async fn restore_versioned_victim_no_clobber(
        &self,
        side: Side,
        prior_ver: Option<&ActiveVersioning>,
        op_id: &str,
        path: &RelPath,
    ) -> Result<bool, RunnerError> {
        let Some(ver) = prior_ver else {
            return Ok(false);
        };
        let ep = self.endpoint(side);
        let vpath = ver.version_path_for(op_id, path)?;
        let Some(v_entry) = ep.stat(&vpath).await? else {
            return Ok(false);
        };
        if ep.stat(path).await?.is_some() {
            return Ok(false);
        }
        if let Some(parent) = path.parent() {
            self.verify_lease()?;
            ep.create_dir_all(&parent).await?;
        }
        self.verify_lease()?;
        let v_exp = ExpectedEntryState::from_entry(&v_entry);
        match ep
            .move_entry_if_unchanged(&vpath, path, &v_exp, &ExpectedEntryState::absent())
            .await
        {
            Ok(restored) => {
                self.refresh_baseline_metadata_after_restore(side, path, &restored)
                    .await?;
                Ok(true)
            }
            Err(StorageError::PreconditionFailed { .. }) => Ok(false),
            Err(err) => Err(RunnerError::Storage(err)),
        }
    }

    async fn restore_replace_subtree_no_clobber(
        &self,
        side: Side,
        prior_ver: Option<&ActiveVersioning>,
        op_id: &str,
        path: &RelPath,
        descendants_deepest_first: &[(RelPath, EntryKind)],
    ) -> Result<bool, RunnerError> {
        let Some(ver) = prior_ver else {
            return Ok(false);
        };
        // Fast path (`supports_dir_move == true`): entire directory was moved to `vpath`.
        // MUST return directly (never falling through into leaf restoration) so an occupied
        // replacement/external directory at `path` never has archived files pulled into it
        // out of `.sumsync-versions` (`docs/specs/state.md` §7.4).
        if self.caps(side).supports_dir_move {
            let restored = self
                .restore_versioned_victim_no_clobber(side, Some(ver), op_id, path)
                .await?;
            let ep = self.endpoint(side);
            let should_refresh_descendants = !self.caps(side).preserves_mtime
                && if restored {
                    true
                } else {
                    let dir_vpath = ver.version_path_for(op_id, path)?;
                    ep.stat(&dir_vpath).await?.is_none()
                        && ep
                            .stat(path)
                            .await?
                            .is_some_and(|e| e.kind == EntryKind::Directory)
                };
            if should_refresh_descendants {
                for (desc_path, desc_kind) in descendants_deepest_first {
                    if *desc_kind != EntryKind::Directory
                        && let Some(entry) = ep.stat(desc_path).await?
                    {
                        self.refresh_baseline_metadata_after_restore(side, desc_path, &entry)
                            .await?;
                    }
                }
            }
            return Ok(restored);
        }

        // Fallback path (`supports_dir_move == false`): leaf entries were versioned individually.
        // Only bail out when `path` is occupied by a non-Directory entry (e.g. a landed replacement
        // or external file); if `ReplaceSubtree` crashed mid-loop while `path` is STILL a Directory,
        // we MUST restore the already-versioned leaf files back into `path` no-clobber (I2/I3)!
        let ep = self.endpoint(side);
        let root_now = ep.stat(path).await?;
        if root_now
            .as_ref()
            .is_some_and(|e| e.kind != EntryKind::Directory)
        {
            return Ok(false);
        }
        let mut any_leaf_backup = false;
        for (desc_path, desc_kind) in descendants_deepest_first {
            if *desc_kind != EntryKind::Directory {
                let vpath = ver.version_path_for(op_id, desc_path)?;
                if ep.stat(&vpath).await?.is_some() {
                    any_leaf_backup = true;
                    break;
                }
            }
        }
        if !any_leaf_backup {
            // Idempotency across mid-reconciliation crashes on `!preserves_mtime`: attempt 1 may
            // have moved every leaf backup back and crashed before refreshing all baseline rows.
            if !self.caps(side).preserves_mtime
                && root_now
                    .as_ref()
                    .is_some_and(|e| e.kind == EntryKind::Directory)
            {
                for (desc_path, desc_kind) in descendants_deepest_first {
                    if *desc_kind != EntryKind::Directory
                        && let Some(entry) = ep.stat(desc_path).await?
                    {
                        self.refresh_baseline_metadata_after_restore(side, desc_path, &entry)
                            .await?;
                    }
                }
            }
            return Ok(false);
        }

        if root_now.is_none() {
            self.verify_lease()?;
            ep.create_dir_all(path).await?;
        }
        for (desc_path, desc_kind) in descendants_deepest_first.iter().rev() {
            if *desc_kind == EntryKind::Directory {
                if ep.stat(desc_path).await?.is_none() {
                    self.verify_lease()?;
                    ep.create_dir_all(desc_path).await?;
                }
            } else {
                let restored_leaf = self
                    .restore_versioned_victim_no_clobber(side, Some(ver), op_id, desc_path)
                    .await?;
                if !restored_leaf && !self.caps(side).preserves_mtime {
                    let vpath = ver.version_path_for(op_id, desc_path)?;
                    if ep.stat(&vpath).await?.is_none()
                        && let Some(entry) = ep.stat(desc_path).await?
                    {
                        self.refresh_baseline_metadata_after_restore(side, desc_path, &entry)
                            .await?;
                    }
                }
            }
        }
        Ok(true)
    }

    async fn restore_non_atomic_backup(
        &self,
        side: Side,
        prior_ver: Option<&ActiveVersioning>,
        op_id: &str,
        path: &RelPath,
        corrupt_target: Option<&FileEntry>,
    ) -> Result<CaseCRestoreOutcome, RunnerError> {
        let Some(ver) = prior_ver else {
            return Ok(CaseCRestoreOutcome::NotRestored);
        };
        let ep = self.endpoint(side);
        let vpath = ver.version_path_for(op_id, path)?;
        let Some(v_entry) = ep.stat(&vpath).await? else {
            return Ok(CaseCRestoreOutcome::NotRestored);
        };

        // Preserve any unrecognized live target (`v2` partial or concurrent external write `v3`)
        // into a collision-free versions slot instead of deleting it (issue #131, I2/I3/I4).
        let mut preserved_target: Option<(RelPath, FileEntry)> = None;
        if let Some(corrupt) = corrupt_target {
            let preserve_ver = ActiveVersioning::for_restore_backup(
                &ver.folder_name,
                self.now_ms,
                &format!("case-c-{}", Uuid::new_v4()),
            );
            let preserve_op_id = Uuid::new_v4().to_string();
            let preserve_dest = preserve_ver.version_path_for(&preserve_op_id, path)?;
            if let Some(parent) = preserve_dest.parent() {
                self.verify_lease()?;
                ep.create_dir_all(&parent).await?;
            }
            self.verify_lease()?;
            let corrupt_exp = ExpectedEntryState::from_entry(corrupt);
            match ep
                .move_entry_if_unchanged(
                    path,
                    &preserve_dest,
                    &corrupt_exp,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                Ok(moved) => {
                    warn!(
                        path = %path,
                        preserved_at = %preserve_dest,
                        "Case C preserved unrecognized target in versions folder before restoring backup"
                    );
                    preserved_target = Some((preserve_dest, moved));
                }
                Err(StorageError::PreconditionFailed { .. }) => {
                    warn!(
                        path = %path,
                        "Case C unrecognized target changed concurrently during restore; keeping backup safe"
                    );
                    return Ok(CaseCRestoreOutcome::NotRestored);
                }
                Err(err) => return Err(RunnerError::Storage(err)),
            }
        }

        if let Some(parent) = path.parent() {
            self.verify_lease()?;
            ep.create_dir_all(&parent).await?;
        }
        self.verify_lease()?;
        let v_exp = ExpectedEntryState::from_entry(&v_entry);
        match ep
            .move_entry_if_unchanged(&vpath, path, &v_exp, &ExpectedEntryState::absent())
            .await
        {
            Ok(restored) => {
                self.refresh_baseline_metadata_after_restore(side, path, &restored)
                    .await?;
                if let Some((preserved_path, _)) = preserved_target {
                    Ok(CaseCRestoreOutcome::RestoredPreservingTarget { preserved_path })
                } else {
                    Ok(CaseCRestoreOutcome::Restored)
                }
            }
            Err(StorageError::PreconditionFailed { .. }) => {
                // Best-effort no-clobber rollback of the preserved unrecognized target if the
                // slot is still vacant so nothing is stranded unnecessarily.
                if let Some((preserved_path, moved_entry)) = preserved_target
                    && self.verify_lease().is_ok()
                {
                    let moved_exp = ExpectedEntryState::from_entry(&moved_entry);
                    let _ = ep
                        .move_entry_if_unchanged(
                            &preserved_path,
                            path,
                            &moved_exp,
                            &ExpectedEntryState::absent(),
                        )
                        .await;
                }
                Ok(CaseCRestoreOutcome::NotRestored)
            }
            Err(err) => Err(RunnerError::Storage(err)),
        }
    }

    /// Verifies that a post-move entry matches `expected_source`, relaxing exact `mtime_ms`
    /// equality on `!preserves_mtime` endpoints (e.g. S3 `CopyObject` resets `LastModified`)
    /// by verifying content hash instead (issue #131, I3).
    async fn verify_moved_entry_matches_source(
        &self,
        side: Side,
        op: &TransferJournalEntry,
        from: &RelPath,
        to: &RelPath,
        actual: &FileEntry,
        expected_source: &ExpectedEntryState,
    ) -> Result<bool, RunnerError> {
        let caps = self.caps(side);
        if !entry_matches_moved_source_mode(actual, expected_source, caps.preserves_mtime) {
            return Ok(false);
        }
        if !caps.preserves_mtime
            && actual.kind == EntryKind::File
            && expected_source
                .mtime_ms
                .is_some_and(|mt| actual.mtime_ms != mt)
        {
            let expected_hash = if let Some(h) = op.expected_hash.clone() {
                Some(h)
            } else {
                let guard = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .get_baseline_entry(&self.job.job_id, from)
                    .map_err(|err| self.lease_monitor.map_state_err(err, self.emitter))?
                    .and_then(|b| b.hash)
            };
            let Some(exp_hash) = expected_hash else {
                // Fail closed when `!preserves_mtime` reset `LastModified` and no reference hash
                // is available to confirm content identity.
                return Ok(false);
            };
            let actual_hash = match &actual.hash {
                Some(h) if h.alg == exp_hash.alg => h.clone(),
                _ => compute_entry_hash(self.endpoint(side), to, exp_hash.alg, self.cancel).await?,
            };
            return Ok(actual_hash == exp_hash);
        }
        Ok(true)
    }
}

enum CaseCRestoreOutcome {
    NotRestored,
    Restored,
    RestoredPreservingTarget { preserved_path: RelPath },
}

enum DeferredGroupTransition {
    Transition {
        op_id: String,
        status: JournalStatus,
        last_error: String,
        count_in_outcome: bool,
        recovery_audit: Option<(
            TransferJournalEntry,
            AuditOutcome,
            &'static str,
            &'static str,
            String,
        )>,
    },
    MarkResumable {
        op: TransferJournalEntry,
        session_expires_ms: i64,
        last_error: &'static str,
    },
}

struct CopyCaseAVerified {
    target_entry: FileEntry,
    verified_hash: Option<ContentHash>,
}

struct SideBaselineMeta {
    file_id: Option<String>,
    mtime_ms: i64,
    etag: Option<String>,
    ctag: Option<String>,
}

impl SideBaselineMeta {
    fn from_entry(entry: &FileEntry) -> Self {
        Self {
            file_id: entry.file_id.clone(),
            mtime_ms: entry.mtime_ms,
            etag: entry.etag.clone(),
            ctag: entry.ctag.clone(),
        }
    }
}

async fn fallback_source_meta(
    source_ep: &dyn StorageEndpoint,
    path: &RelPath,
    target_entry: &FileEntry,
    verified_hash: Option<&ContentHash>,
    cancel: &CancellationToken,
) -> Result<SideBaselineMeta, RunnerError> {
    if let Some(src_now) = source_ep.stat(path).await?
        && src_now.kind == EntryKind::File
        && src_now.size == target_entry.size
    {
        let hash_ok = match verified_hash {
            Some(vh) => {
                let actual = match src_now.hash.as_ref() {
                    Some(sh) if sh.alg == vh.alg => sh.clone(),
                    _ => compute_entry_hash(source_ep, path, vh.alg, cancel).await?,
                };
                actual == *vh
            }
            None => true,
        };
        if hash_ok {
            return Ok(SideBaselineMeta::from_entry(&src_now));
        }
    }
    Ok(SideBaselineMeta {
        file_id: None,
        mtime_ms: target_entry.mtime_ms,
        etag: None,
        ctag: None,
    })
}

fn apply_side_meta(entry: &mut BaselineEntry, side: Side, live_e: &FileEntry) {
    match side {
        Side::Left => {
            entry.left_file_id.clone_from(&live_e.file_id);
            entry.left_mtime_ms = live_e.mtime_ms;
            entry.left_etag.clone_from(&live_e.etag);
            entry.left_ctag.clone_from(&live_e.ctag);
        }
        Side::Right => {
            entry.right_file_id.clone_from(&live_e.file_id);
            entry.right_mtime_ms = live_e.mtime_ms;
            entry.right_etag.clone_from(&live_e.etag);
            entry.right_ctag.clone_from(&live_e.ctag);
        }
    }
}

fn side_metadata_unchanged_since_baseline(
    live_e: &FileEntry,
    old_base: &BaselineEntry,
    side: Side,
    caps: &EndpointCapabilities,
) -> bool {
    if live_e.kind != old_base.kind {
        return false;
    }
    if live_e.kind == EntryKind::Directory {
        return true;
    }
    if live_e.kind == EntryKind::Symlink {
        return live_e.symlink_target == old_base.symlink_target;
    }
    if live_e.size != old_base.size {
        return false;
    }
    let gran = caps.mtime_granularity_ms.max(1);
    if quantize_mtime(live_e.mtime_ms, gran) != quantize_mtime(old_base.mtime_ms_on(side), gran) {
        return false;
    }
    if let (Some(base_ctag), Some(cur_ctag)) = (old_base.ctag_on(side), live_e.ctag.as_deref())
        && base_ctag != cur_ctag
    {
        return false;
    }
    if let (Some(base_hash), Some(cur_hash)) = (old_base.hash.as_ref(), live_e.hash.as_ref())
        && base_hash.alg == cur_hash.alg
        && base_hash.value != cur_hash.value
    {
        return false;
    }
    true
}

fn is_swap_group(members: &[TransferJournalEntry]) -> bool {
    members.iter().any(|m| {
        matches!(
            &m.action,
            Action::Move { from, to, .. } if is_swap_temp_path(from) || is_swap_temp_path(to)
        )
    })
}

pub(crate) fn is_swap_temp_path(path: &RelPath) -> bool {
    path.segments().any(|seg| seg.starts_with(SWAP_PREFIX))
}

fn case_temp_path(base_path: &RelPath, job8: &str, op_id: &str) -> Result<RelPath, RunnerError> {
    let temp_name = case_file_name(job8, op_id);
    let temp_seg = RelPath::from_segments([temp_name.as_str()])?;
    Ok(match base_path.parent() {
        Some(parent) => parent.join_path(&temp_seg),
        None => temp_seg,
    })
}

fn swap_group_origin(members: &[TransferJournalEntry]) -> Option<(Side, RelPath)> {
    members.iter().find_map(|m| match &m.action {
        Action::Move { side, from, to, .. } if is_swap_temp_path(to) => Some((*side, from.clone())),
        _ => None,
    })
}

fn old_base_matches_moved_entry(
    old_base: &BaselineEntry,
    moved_side: Side,
    moved_entry: &FileEntry,
    is_swap: bool,
) -> bool {
    if old_base.kind != moved_entry.kind {
        return false;
    }
    if let (Some(base_fid), Some(cur_fid)) = (
        old_base.file_id_on(moved_side),
        moved_entry.file_id.as_deref(),
    ) {
        // Matching stable `file_id` + `kind` unambiguously identifies `old_base` as this entry's
        // pre-move baseline even if `moved_entry` was edited post-crash (changed size/ctag),
        // letting `build_moved_baseline_entry_checked` preserve pre-crash `moved_side` metadata!
        return base_fid == cur_fid;
    }
    if is_swap {
        // Without `file_id` during a swap (for any EntryKind, including equal-size files on
        // `!supports_file_id` endpoints), `baseline[orig_from]` cannot be distinguished from an
        // entry written by an earlier completed swap leg; verify directly against `other_at_to`.
        return false;
    }
    if moved_entry.kind != EntryKind::Directory {
        if old_base.size != moved_entry.size {
            return false;
        }
        if let (Some(base_ctag), Some(cur_ctag)) =
            (old_base.ctag_on(moved_side), moved_entry.ctag.as_deref())
            && base_ctag != cur_ctag
        {
            return false;
        }
    }
    moved_entry.kind != EntryKind::Symlink || old_base.symlink_target == moved_entry.symlink_target
}

async fn list_live_descendants(
    endpoint: &dyn StorageEndpoint,
    root_dir: &RelPath,
) -> Result<Vec<(RelPath, FileEntry)>, RunnerError> {
    match endpoint.scan(None).await? {
        ScanResult::Full { snapshot, .. } => Ok(snapshot
            .entries
            .into_iter()
            .filter(|(p, _)| p.is_descendant_of(root_dir))
            .collect()),
        ScanResult::Delta(batch) if batch.is_full_reset => {
            let root = endpoint.probe_root().await?;
            let snapshot = crate::planner::snapshot_from_scan(
                endpoint.id(),
                &root,
                ScanResult::Delta(batch),
                None,
            )?;
            Ok(snapshot
                .entries
                .into_iter()
                .filter(|(p, _)| p.is_descendant_of(root_dir))
                .collect())
        }
        ScanResult::Delta(_) => Ok(Vec::new()),
    }
}

fn target_matches_pre_state(actual: Option<&FileEntry>, pre: &ExpectedEntryState) -> bool {
    if !pre.exists {
        return actual.is_none();
    }
    actual.is_some_and(|entry| entry_matches_pre_state(entry, pre))
}

/// Safely refreshes ONLY `side`'s endpoint-assigned metadata (`mtime_ms`, `file_id`, `etag`,
/// `ctag`) on an existing `baseline_entries` row during **Startup Reconciliation** after
/// restoring a versioned victim back to `path` (upholding **I3** on `!preserves_mtime` /
/// ETag-rotating backends such as S3 & WebDAV while preserving **I4a** — incomplete transfers
/// in `executor.rs` NEVER call this function).
///
/// Safety guarantees:
/// - No-op when no baseline row exists, `baseline.kind != restored.kind`, or (for files)
///   `baseline.size != restored.size`.
/// - For `EntryKind::Symlink`: requires `baseline.symlink_target == restored.symlink_target`.
/// - No-op (zero extra I/O) when `side`'s metadata fields already match `restored`.
/// - For `EntryKind::File` whose metadata shifted: **fails closed (`Ok(false)`) when
///   `baseline.hash` is `None` or mismatches** (never refreshes file baseline metadata without
///   verified cryptographic content equality — **I2**).
/// - Re-verifies the fenced lease strictly before mutating SQLite (**I12**), leaving `kind`,
///   `size`, `hash`, `symlink_target`, and the opposite side's fields untouched.
#[allow(clippy::too_many_arguments)]
async fn refresh_baseline_metadata_after_restore(
    store: &Arc<Mutex<StateStore>>,
    lease_monitor: &LeaseMonitor,
    emitter: &EventEmitter,
    job_id: &str,
    side: Side,
    endpoint: &dyn StorageEndpoint,
    path: &RelPath,
    restored: &FileEntry,
    now_ms: i64,
    cancel: &CancellationToken,
) -> Result<bool, RunnerError> {
    let existing = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get_baseline_entry(job_id, path)
            .map_err(|err| lease_monitor.map_state_err(err, emitter))?
    };
    let Some(mut baseline) = existing else {
        return Ok(false);
    };
    if baseline.kind != restored.kind {
        return Ok(false);
    }
    if restored.kind == EntryKind::File && baseline.size != restored.size {
        return Ok(false);
    }
    if restored.kind == EntryKind::Symlink && baseline.symlink_target != restored.symlink_target {
        return Ok(false);
    }

    let caps = endpoint.capabilities();
    let gran = i64::try_from(caps.mtime_granularity_ms).unwrap_or(1_000);
    // On `preserves_mtime == true` endpoints where `mtime_ms` did not shift beyond granularity,
    // `compare_metadata_fallback` already agrees cleanly — avoid unnecessary baseline churn
    // (preserving exact baseline equality on ETag-rotating `preserves_mtime` backends).
    if caps.preserves_mtime && (restored.mtime_ms - baseline.mtime_ms_on(side)).abs() <= gran {
        return Ok(false);
    }

    let changed = baseline.mtime_ms_on(side) != restored.mtime_ms
        || baseline.file_id_on(side) != restored.file_id.as_deref()
        || baseline.etag_on(side) != restored.etag.as_deref()
        || baseline.ctag_on(side) != restored.ctag.as_deref();
    if !changed {
        return Ok(false);
    }

    if restored.kind == EntryKind::File {
        let Some(expected_hash) = baseline.hash.clone() else {
            return Ok(false);
        };
        let actual_hash = match &restored.hash {
            Some(h) if h.alg == expected_hash.alg => h.clone(),
            _ => compute_entry_hash(endpoint, path, expected_hash.alg, cancel).await?,
        };
        if actual_hash != expected_hash {
            warn!(
                path = %path,
                side = ?side,
                "restored victim hash does not match baseline.hash; leaving baseline metadata unchanged"
            );
            return Ok(false);
        }
    }

    match side {
        Side::Left => {
            baseline.left_mtime_ms = restored.mtime_ms;
            baseline.left_file_id.clone_from(&restored.file_id);
            baseline.left_etag.clone_from(&restored.etag);
            baseline.left_ctag.clone_from(&restored.ctag);
        }
        Side::Right => {
            baseline.right_mtime_ms = restored.mtime_ms;
            baseline.right_file_id.clone_from(&restored.file_id);
            baseline.right_etag.clone_from(&restored.etag);
            baseline.right_ctag.clone_from(&restored.ctag);
        }
    }
    baseline.synced_at_ms = now_ms;

    lease_monitor.verify(store, emitter)?;
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .upsert_baseline_entry(lease_monitor.lease(), &baseline)
        .map_err(|err| lease_monitor.map_state_err(err, emitter))?;
    Ok(true)
}

fn target_matches_pre_state_ignoring_etag(
    actual: Option<&FileEntry>,
    pre: &ExpectedEntryState,
) -> bool {
    if !pre.exists {
        return actual.is_none();
    }
    actual.is_some_and(|entry| entry_matches_moved_source(entry, pre))
}

fn target_matches_pre_state_ignoring_etag_and_mtime(
    actual: Option<&FileEntry>,
    pre: &ExpectedEntryState,
) -> bool {
    if !pre.exists {
        return actual.is_none();
    }
    actual.is_some_and(|entry| {
        if let Some(k) = pre.kind
            && entry.kind != k
        {
            return false;
        }
        if entry.kind != EntryKind::Directory
            && let Some(sz) = pre.size
            && entry.size != sz
        {
            return false;
        }
        if let Some(ref fid) = pre.file_id
            && entry.file_id.as_deref() != Some(fid.as_str())
        {
            return false;
        }
        if let Some(ref ctag) = pre.ctag
            && entry.ctag.as_deref() != Some(ctag.as_str())
        {
            return false;
        }
        true
    })
}

fn entry_matches_pre_state(actual: &FileEntry, pre: &ExpectedEntryState) -> bool {
    if !pre.exists {
        return false;
    }
    if let Some(k) = pre.kind
        && actual.kind != k
    {
        return false;
    }
    if actual.kind != EntryKind::Directory {
        if let Some(sz) = pre.size
            && actual.size != sz
        {
            return false;
        }
        if let Some(mt) = pre.mtime_ms
            && actual.mtime_ms != mt
        {
            return false;
        }
    }
    if let Some(ref fid) = pre.file_id
        && actual.file_id.as_deref() != Some(fid.as_str())
    {
        return false;
    }
    if pre.etag.is_some()
        && !crate::executor::etag_matches_or_graduated(pre.etag.as_deref(), actual.etag.as_deref())
    {
        return false;
    }
    if let Some(ref ctag) = pre.ctag
        && actual.ctag.as_deref() != Some(ctag.as_str())
    {
        return false;
    }
    true
}

/// Verifies a post-move entry against `expected_source`, intentionally ignoring `etag` because
/// renaming rotates `etag` on cloud and `MemoryEndpoint` backends while preserving `kind`,
/// `size`/`mtime_ms` (for non-directories), `file_id`, and `ctag`.
fn entry_matches_moved_source(actual: &FileEntry, expected_source: &ExpectedEntryState) -> bool {
    entry_matches_moved_source_mode(actual, expected_source, true)
}

/// Like [`entry_matches_moved_source`], relaxing exact `mtime_ms` equality when
/// `preserves_mtime` is `false` (callers MUST verify content hash for files when `mtime_ms`
/// differs — see `ReconcileCtx::verify_moved_entry_matches_source`).
fn entry_matches_moved_source_mode(
    actual: &FileEntry,
    expected_source: &ExpectedEntryState,
    preserves_mtime: bool,
) -> bool {
    if !expected_source.exists {
        return false;
    }
    if let Some(k) = expected_source.kind
        && actual.kind != k
    {
        return false;
    }
    if actual.kind != EntryKind::Directory {
        if let Some(sz) = expected_source.size
            && actual.size != sz
        {
            return false;
        }
        if preserves_mtime
            && let Some(mt) = expected_source.mtime_ms
            && actual.mtime_ms != mt
        {
            return false;
        }
    }
    if let Some(ref fid) = expected_source.file_id
        && actual.file_id.as_deref() != Some(fid.as_str())
    {
        return false;
    }
    if let Some(ref ctag) = expected_source.ctag
        && actual.ctag.as_deref() != Some(ctag.as_str())
    {
        return false;
    }
    true
}

fn quantize_mtime(mtime_ms: i64, granularity_ms: u64) -> i64 {
    let gran = i64::try_from(granularity_ms).unwrap_or(1).max(1);
    if gran <= 1 {
        mtime_ms
    } else {
        mtime_ms.div_euclid(gran).saturating_mul(gran)
    }
}

async fn compute_entry_hash(
    endpoint: &dyn StorageEndpoint,
    path: &RelPath,
    alg: HashAlgorithm,
    cancel: &CancellationToken,
) -> Result<ContentHash, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    match endpoint.compute_hash(path, alg).await {
        Ok(h) => Ok(h),
        Err(StorageError::Unsupported { .. }) => {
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
                        "failed reading '{path}' during reconciliation hash check: {err}"
                    )))
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hasher.finalize())
        }
        Err(err) => Err(RunnerError::Storage(err)),
    }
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
