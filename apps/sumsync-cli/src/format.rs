//! Human-readable and structured JSON formatting for `sumsync-cli`.

use std::fmt::Write as _;

use serde::Serialize;
use sumsync_model::{
    Action, ConflictKind, DiffPlan, EntryKind, ExecutionEvent, FileEntry, HashAlgorithm,
    JournalStatus, RelPath, Side, SyncMode,
};
use sumsync_runner::{
    ConflictChoice, ConflictListOutcome, ConflictResolveOutcome, ConflictSelection, EndpointConfig,
    SyncOutcome, VersionListOutcome, VersionRestoreOutcome,
};
use sumsync_state::{JobRecord, RunAuditEvent, SyncRun, TransferJournalEntry};

/// Structured JSON payload for `sumsync job show --json`, `job create --json`, and `job update --json`.
#[derive(Debug, Serialize)]
pub struct JobShowReport {
    pub job: JobRecord,
    pub left_uri: String,
    pub right_uri: String,
    pub baseline_entries: usize,
    pub latest_run: Option<SyncRun>,
}

/// Structured JSON payload for `sumsync job delete --json`.
#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobDeleteReport {
    pub job_id: String,
    pub job_name: String,
    pub deleted: bool,
    pub endpoint_files_touched: bool,
    pub baseline_entries_removed: usize,
    pub sync_runs_removed: usize,
    pub discarded_recovery_entries: usize,
    pub forced: bool,
    pub lock_file_removed: bool,
}

/// Summary counts derived from a [`DiffPlan`].
#[derive(Debug, Serialize)]
pub struct PlanSummary {
    pub actions: usize,
    pub copies: usize,
    pub moves: usize,
    pub deletes: usize,
    pub directories: usize,
    pub replace_subtrees: usize,
    pub baseline_updates: usize,
    pub conflicts: usize,
    pub issues: usize,
    pub safety_violations: usize,
    pub unchanged: usize,
}

/// Structured JSON payload for `sumsync plan --json` and `sumsync sync --dry-run --json`.
#[derive(Debug, Serialize)]
pub struct PlanReport {
    pub job_id: String,
    pub job_name: String,
    pub mode: SyncMode,
    pub dry_run: bool,
    pub summary: PlanSummary,
    pub plan: DiffPlan,
}

/// Secret-hygiene-safe transfer journal DTO for `sumsync audit --json` (omits encrypted
/// `upload_session_url_enc` blobs so session envelopes never leave the state database).
#[derive(Debug, Serialize)]
pub struct AuditJournalRow {
    pub op_index: u64,
    pub op_id: String,
    pub action_group_id: Option<String>,
    pub resumed_from_op_id: Option<String>,
    pub rel_path: RelPath,
    pub status: JournalStatus,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

impl From<TransferJournalEntry> for AuditJournalRow {
    fn from(entry: TransferJournalEntry) -> Self {
        Self {
            op_index: entry.op_index,
            op_id: entry.op_id,
            action_group_id: entry.action_group_id,
            resumed_from_op_id: entry.resumed_from_op_id,
            rel_path: entry.rel_path,
            status: entry.status,
            bytes_transferred: entry.bytes_transferred,
            total_bytes: entry.total_bytes,
            last_error: entry.last_error,
            updated_at_ms: entry.updated_at_ms,
        }
    }
}

/// Structured JSON payload for `sumsync audit <run-id> --json`.
#[derive(Debug, Serialize)]
pub struct AuditReport {
    pub run: SyncRun,
    pub events: Vec<RunAuditEvent>,
    pub journal: Vec<AuditJournalRow>,
}

pub fn summarize_plan(plan: &DiffPlan) -> PlanSummary {
    let mut copies = 0usize;
    let mut moves = 0usize;
    let mut deletes = 0usize;
    let mut directories = 0usize;
    let mut replace_subtrees = 0usize;
    let mut baseline_updates = 0usize;

    for action in &plan.actions {
        match action {
            Action::Copy { .. } | Action::CreateSymlink { .. } => copies += 1,
            Action::Move { .. } => moves += 1,
            Action::Delete { .. } => deletes += 1,
            Action::CreateDir { .. } => directories += 1,
            Action::ReplaceSubtree { .. } => replace_subtrees += 1,
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => baseline_updates += 1,
        }
    }

    PlanSummary {
        actions: plan.actions.len(),
        copies,
        moves,
        deletes,
        directories,
        replace_subtrees,
        baseline_updates,
        conflicts: plan.conflicts.len(),
        issues: plan.issues.len(),
        safety_violations: plan.safety_violations.len(),
        unchanged: plan.unchanged_count,
    }
}

pub fn endpoint_uri_display(endpoint_json: &str) -> String {
    EndpointConfig::from_json(endpoint_json)
        .map_or_else(|_| endpoint_json.to_owned(), |cfg| cfg.display_uri())
}

pub fn format_job_list(jobs: &[JobRecord]) -> String {
    if jobs.is_empty() {
        return "No sync jobs configured.\n".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24} {:<10} {:<36} LEFT -> RIGHT",
        "NAME", "MODE", "JOB ID"
    );
    for job in jobs {
        let left = endpoint_uri_display(&job.left_endpoint_json);
        let right = endpoint_uri_display(&job.right_endpoint_json);
        let _ = writeln!(
            out,
            "{:<24} {:<10} {:<36} {} -> {}",
            job.name,
            mode_label(job.config.mode),
            job.job_id,
            left,
            right
        );
    }
    out
}

pub fn format_job_show(report: &JobShowReport) -> String {
    let job = &report.job;
    let mut out = String::new();
    let _ = writeln!(out, "Job:              {}", job.name);
    let _ = writeln!(out, "ID:               {}", job.job_id);
    let _ = writeln!(out, "Mode:             {}", mode_label(job.config.mode));
    let _ = writeln!(out, "Left:             {}", report.left_uri);
    let _ = writeln!(out, "Right:            {}", report.right_uri);
    let _ = writeln!(out, "Compare:          {:?}", job.config.compare_method);
    let _ = writeln!(out, "Conflict policy:  {:?}", job.config.conflict_policy);
    let _ = writeln!(out, "Symlink policy:   {:?}", job.config.symlink_policy);
    let _ = writeln!(out, "Verify policy:    {:?}", job.config.verify_policy);
    let _ = writeln!(out, "Versioning:       {:?}", job.config.versioning);
    let _ = writeln!(out, "Safety:           {:?}", job.config.safety);
    let _ = writeln!(out, "Filters:          {:?}", job.config.filters);
    let _ = writeln!(out, "Baseline entries: {}", report.baseline_entries);
    if let Some(ref run) = report.latest_run {
        let _ = writeln!(
            out,
            "Latest run:       {} (status={}, copied={}, moved={}, deleted={}, conflicts={})",
            run.run_id,
            run.status.as_str(),
            run.counters.files_copied,
            run.counters.files_moved,
            run.counters.files_deleted,
            run.counters.conflicts_count
        );
    } else {
        let _ = writeln!(out, "Latest run:       none");
    }
    out
}

pub fn format_job_delete(report: &JobDeleteReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Deleted sync job '{}' (id={}).",
        report.job_name, report.job_id
    );
    let _ = writeln!(
        out,
        "  SQLite metadata removed: baseline_entries={}, sync_runs={}, discarded_recovery_entries={}",
        report.baseline_entries_removed,
        report.sync_runs_removed,
        report.discarded_recovery_entries
    );
    let _ = writeln!(
        out,
        "  Endpoint files on Left/Right and '.sumsync-versions' snapshots were left untouched."
    );
    out
}

pub fn format_plan_report(report: &PlanReport) -> String {
    let mut out = String::new();
    let header = if report.dry_run {
        "Dry-Run Plan"
    } else {
        "Plan"
    };
    let _ = writeln!(
        out,
        "{header} for '{}' ({}, mode={}):",
        report.job_name,
        report.job_id,
        mode_label(report.mode)
    );
    let s = &report.summary;
    let _ = writeln!(
        out,
        "  Summary: {} action(s) [copy={}, move={}, delete={}, mkdir={}, replace_subtree={}, baseline={}], {} conflict(s), {} issue(s), {} safety violation(s), {} unchanged",
        s.actions,
        s.copies,
        s.moves,
        s.deletes,
        s.directories,
        s.replace_subtrees,
        s.baseline_updates,
        s.conflicts,
        s.issues,
        s.safety_violations,
        s.unchanged
    );

    if !report.plan.actions.is_empty() {
        let _ = writeln!(out, "\nPlanned Actions:");
        for (idx, action) in report.plan.actions.iter().enumerate() {
            let _ = writeln!(out, "  [{idx}] {}", describe_action(action));
        }
    }

    if !report.plan.conflicts.is_empty() {
        let _ = writeln!(out, "\nConflicts:");
        for conflict in &report.plan.conflicts {
            let _ = writeln!(out, "  ! {} ({:?})", conflict.path, conflict.kind);
        }
    }

    if !report.plan.issues.is_empty() {
        let _ = writeln!(out, "\nPlan Issues:");
        for issue in &report.plan.issues {
            let _ = writeln!(
                out,
                "  ! [{:?}/{:?}] {:?}",
                issue.severity, issue.scope, issue.kind
            );
        }
    }

    if !report.plan.safety_violations.is_empty() {
        let _ = writeln!(
            out,
            "\nSafety Violations (will block sync unless resolved/overridden):"
        );
        for violation in &report.plan.safety_violations {
            let _ = writeln!(out, "  ! {violation:?}");
        }
    }

    out
}

pub fn format_sync_outcome(job_name: &str, outcome: &SyncOutcome) -> String {
    let run = &outcome.run;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Sync '{}' finished: run_id={} status={} fencing_token={}",
        job_name,
        run.run_id,
        run.status.as_str(),
        run.fencing_token
    );
    let _ = writeln!(
        out,
        "  copied={} moved={} deleted={} conflicts={} unchanged={} bytes={}",
        run.counters.files_copied,
        run.counters.files_moved,
        run.counters.files_deleted,
        run.counters.conflicts_count,
        run.counters.unchanged_count,
        run.counters.bytes_transferred
    );
    if outcome.actions_skipped_concurrent > 0 || outcome.actions_failed > 0 {
        let _ = writeln!(
            out,
            "  skipped_concurrent={} failed={}",
            outcome.actions_skipped_concurrent, outcome.actions_failed
        );
    }
    if outcome.versions_pruned > 0 {
        let _ = writeln!(out, "  pruned_version_buckets={}", outcome.versions_pruned);
    }
    if outcome.history_runs_pruned > 0 {
        let _ = writeln!(out, "  pruned_history_runs={}", outcome.history_runs_pruned);
    }
    if let Some(ref err) = run.error_summary {
        let _ = writeln!(out, "  error_summary={err}");
    }
    out
}

pub fn format_audit_report(report: &AuditReport) -> String {
    let run = &report.run;
    let mut out = String::new();
    let _ = writeln!(out, "Run ID:            {}", run.run_id);
    let _ = writeln!(out, "Job ID:            {}", run.job_id);
    let _ = writeln!(out, "Status:            {}", run.status.as_str());
    let _ = writeln!(out, "Fencing token:     {}", run.fencing_token);
    let _ = writeln!(out, "Started (ms):      {}", run.started_at_ms);
    if let Some(finished) = run.finished_at_ms {
        let _ = writeln!(out, "Finished (ms):     {finished}");
    }
    let _ = writeln!(
        out,
        "Counters:          copied={} moved={} deleted={} conflicts={} unchanged={} bytes={}",
        run.counters.files_copied,
        run.counters.files_moved,
        run.counters.files_deleted,
        run.counters.conflicts_count,
        run.counters.unchanged_count,
        run.counters.bytes_transferred
    );
    if let Some(ref err) = run.error_summary {
        let _ = writeln!(out, "Error summary:     {err}");
    }

    if report.events.is_empty() {
        let _ = writeln!(out, "\nAudit Events: (none)");
    } else {
        let _ = writeln!(out, "\nAudit Events ({}):", report.events.len());
        for ev in &report.events {
            let summary = ev.action_summary.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "  #{:<4} [{:?}] {} | {:?} | {}",
                ev.seq, ev.outcome, ev.rel_path, ev.decision_reason, summary
            );
        }
    }

    out
}

pub fn format_conflict_list(outcome: &ConflictListOutcome) -> String {
    let mut out = String::new();
    let Some(ref run) = outcome.run else {
        let _ = writeln!(
            out,
            "No sync runs recorded for job '{}' (id={}); 0 conflicts.",
            outcome.job_name, outcome.job_id
        );
        return out;
    };

    if outcome.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "No unresolved conflicts for job '{}' (id={}) in run {} (status={}).",
            outcome.job_name,
            outcome.job_id,
            run.run_id,
            run.status.as_str()
        );
        return out;
    }

    let _ = writeln!(
        out,
        "Unresolved conflicts for '{}' (id={}, run_id={}, status={}): {} conflict(s)",
        outcome.job_name,
        outcome.job_id,
        run.run_id,
        run.status.as_str(),
        outcome.conflicts.len()
    );

    for conflict in &outcome.conflicts {
        let kind_label = conflict
            .kind
            .as_ref()
            .map_or_else(|| format!("{:?}", conflict.reason), format_conflict_kind);
        let _ = writeln!(out, "\n  ! {} [{}]", conflict.path, kind_label);
        let _ = writeln!(
            out,
            "      left:  {}",
            format_file_entry_metadata(conflict.left.as_ref())
        );
        let _ = writeln!(
            out,
            "      right: {}",
            format_file_entry_metadata(conflict.right.as_ref())
        );
    }

    out
}

pub fn format_conflict_resolve(outcome: &ConflictResolveOutcome) -> String {
    let run = &outcome.run;
    let target_label = match &outcome.selection {
        ConflictSelection::Path(path) => path.as_str().to_owned(),
        ConflictSelection::All => "--all".to_owned(),
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Conflict resolution '{}' finished: target={} choose={} run_id={} status={} fencing_token={}",
        outcome.job_name,
        target_label,
        outcome.choice.as_cli_str(),
        run.run_id,
        run.status.as_str(),
        run.fencing_token
    );
    let _ = writeln!(
        out,
        "  selected={} resolved={} unresolved_selected={} remaining_conflicts={}",
        outcome.selected_conflicts.len(),
        outcome.resolved_paths.len(),
        outcome.unresolved_selected_paths.len(),
        outcome.remaining_conflicts.len()
    );
    let _ = writeln!(
        out,
        "  copied={} moved={} deleted={} bytes={}",
        run.counters.files_copied,
        run.counters.files_moved,
        run.counters.files_deleted,
        run.counters.bytes_transferred
    );
    if outcome.actions_skipped_concurrent > 0 || outcome.actions_failed > 0 {
        let _ = writeln!(
            out,
            "  skipped_concurrent={} failed={}",
            outcome.actions_skipped_concurrent, outcome.actions_failed
        );
    }
    if outcome.versions_pruned > 0 {
        let _ = writeln!(out, "  pruned_version_buckets={}", outcome.versions_pruned);
    }
    if outcome.history_runs_pruned > 0 {
        let _ = writeln!(out, "  pruned_history_runs={}", outcome.history_runs_pruned);
    }
    if !outcome.resolved_paths.is_empty() {
        let _ = writeln!(out, "\nResolved:");
        for path in &outcome.resolved_paths {
            let _ = writeln!(out, "  + {path}");
        }
    }
    if !outcome.unresolved_selected_paths.is_empty() {
        let hint = if outcome.choice == ConflictChoice::Newer {
            " (preserved untouched; e.g. equal-mtime tie or modify/delete — re-run with --choose left|right|keep-both)"
        } else {
            " (remained unresolved)"
        };
        let _ = writeln!(out, "\nUnresolved Selected{hint}:");
        for path in &outcome.unresolved_selected_paths {
            let _ = writeln!(out, "  ! {path}");
        }
    }
    if !outcome.remaining_conflicts.is_empty() {
        let _ = writeln!(
            out,
            "\nRemaining Conflicts ({}):",
            outcome.remaining_conflicts.len()
        );
        for conflict in &outcome.remaining_conflicts {
            let _ = writeln!(
                out,
                "  ! {} [{}]",
                conflict.path,
                format_conflict_kind(&conflict.kind)
            );
        }
    }
    if let Some(ref err) = run.error_summary {
        let _ = writeln!(out, "  error_summary={err}");
    }
    out
}

pub fn format_version_list(outcome: &VersionListOutcome) -> String {
    let mut out = String::new();
    let mut filters = Vec::new();
    if let Some(side) = outcome.side_filter {
        filters.push(format!("side={}", side_label(side)));
    }
    if let Some(ref path) = outcome.path_filter {
        filters.push(format!("path={path}"));
    }
    let filter_note = if filters.is_empty() {
        String::new()
    } else {
        format!(" [{}]", filters.join(", "))
    };

    if outcome.snapshots.is_empty() {
        let _ = writeln!(
            out,
            "No version snapshots found for job '{}' (id={}, folder={}){filter_note}.",
            outcome.job_name, outcome.job_id, outcome.version_folder
        );
        return out;
    }

    let _ = writeln!(
        out,
        "Version snapshots for '{}' (id={}, folder={}){filter_note}: {} snapshot(s)",
        outcome.job_name,
        outcome.job_id,
        outcome.version_folder,
        outcome.snapshots.len()
    );
    let _ = writeln!(
        out,
        "{:<19} {:<6} {:<9} {:>10}  {:<36}  {:<36}  PATH",
        "TIMESTAMP (UTC)", "SIDE", "KIND", "SIZE", "RUN ID", "OP ID"
    );
    for snap in &outcome.snapshots {
        let _ = writeln!(
            out,
            "{:<19} {:<6} {:<9} {:>10}  {:<36}  {:<36}  {}",
            snap.timestamp,
            side_label(snap.side),
            kind_label(snap.kind),
            snap.size,
            snap.run_id,
            snap.op_id,
            snap.rel_path
        );
    }
    out
}

pub fn format_version_restore(outcome: &VersionRestoreOutcome) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Restored '{}' on {} for job '{}' (id={}).",
        outcome.snapshot.rel_path,
        side_label(outcome.side),
        outcome.job_name,
        outcome.job_id
    );
    let _ = writeln!(
        out,
        "  snapshot:    {} run_id={} op_id={}",
        outcome.snapshot.timestamp, outcome.snapshot.run_id, outcome.snapshot.op_id
    );
    let _ = writeln!(out, "  restored_to: {}", outcome.restored_to);
    let _ = writeln!(out, "  bytes:       {}", outcome.bytes_written);
    if let Some(ref hash) = outcome.verified_hash {
        let alg = match hash.alg {
            HashAlgorithm::Blake3 => "blake3",
            HashAlgorithm::QuickXor => "quick_xor",
            HashAlgorithm::Sha256 => "sha256",
        };
        let _ = writeln!(out, "  verified:    {alg}:{} (VerifyReadBack)", hash.value);
    }
    if let Some(ref preserved) = outcome.preserved_existing_path {
        let _ = writeln!(
            out,
            "  overwritten: prior destination preserved at {preserved}"
        );
    }
    let _ = writeln!(
        out,
        "  history:     original snapshot remains intact in '{}'",
        outcome.version_folder
    );
    out
}

const fn side_label(side: Side) -> &'static str {
    match side {
        Side::Left => "left",
        Side::Right => "right",
    }
}

const fn kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink => "symlink",
    }
}

fn format_conflict_kind(kind: &ConflictKind) -> String {
    match kind {
        ConflictKind::BothCreatedDifferent => "both_created_different".to_owned(),
        ConflictKind::BothModified => "both_modified".to_owned(),
        ConflictKind::ModifyDelete { modified_side } => {
            format!("modify_delete (modified={modified_side:?})")
        }
        ConflictKind::TypeMismatch {
            left_kind,
            right_kind,
        } => format!("type_mismatch (left={left_kind:?}, right={right_kind:?})"),
        ConflictKind::DeleteModifySubtree { deleted_side } => {
            format!("delete_modify_subtree (deleted={deleted_side:?})")
        }
    }
}

fn format_file_entry_metadata(entry: Option<&FileEntry>) -> String {
    let Some(entry) = entry else {
        return "(absent)".to_owned();
    };
    let kind_str = match entry.kind {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink => "symlink",
    };
    let mut parts = vec![format!("kind={kind_str}")];
    if entry.kind == EntryKind::File {
        parts.push(format!("size={}", entry.size));
    }
    parts.push(format!("mtime_ms={}", entry.mtime_ms));
    if let Some(ref hash) = entry.hash {
        let alg = match hash.alg {
            HashAlgorithm::Blake3 => "blake3",
            HashAlgorithm::QuickXor => "quick_xor",
            HashAlgorithm::Sha256 => "sha256",
        };
        parts.push(format!("hash={alg}:{}", hash.value));
    }
    if let Some(ref target) = entry.symlink_target {
        parts.push(format!("target={target}"));
    }
    parts.join(" ")
}

pub fn format_execution_event(event: &ExecutionEvent) -> Option<String> {
    match event {
        ExecutionEvent::LockAcquired {
            job_id,
            fencing_token,
        } => Some(format!(
            "[lock] acquired job={job_id} fencing_token={fencing_token}"
        )),
        ExecutionEvent::LeaseLost {
            job_id,
            fencing_token,
        } => Some(format!(
            "[lock] LEASE LOST job={job_id} fencing_token={fencing_token}"
        )),
        ExecutionEvent::ReconciliationStarted {
            interrupted_run_id,
            pending_ops,
        } => Some(format!(
            "[reconcile] recovering interrupted run={interrupted_run_id} pending_ops={pending_ops}"
        )),
        ExecutionEvent::ReconciliationCompleted {
            reconciled,
            resumable,
            aborted,
            failed,
        } => Some(format!(
            "[reconcile] done reconciled={reconciled} resumable={resumable} aborted={aborted} failed={failed}"
        )),
        ExecutionEvent::ScanProgress {
            side,
            entries_scanned,
        } => Some(format!("[scan] {side:?}: {entries_scanned} entries")),
        ExecutionEvent::PlanReady {
            actions,
            conflicts,
            issues,
            safety_violations,
        } => Some(format!(
            "[plan] actions={actions} conflicts={conflicts} issues={issues} safety_violations={safety_violations}"
        )),
        ExecutionEvent::ActionStarted { .. } | ExecutionEvent::TransferProgress { .. } => None,
        ExecutionEvent::ActionCompleted { op_index, path, .. } => {
            Some(format!("[op #{op_index}] completed {path}"))
        }
        ExecutionEvent::SkippedConcurrentModification { side, path, .. } => Some(format!(
            "[warn] skipped concurrent modification on {side:?}: {path}"
        )),
        ExecutionEvent::VerificationFailed { path, reason, .. } => {
            Some(format!("[error] verification failed on {path}: {reason}"))
        }
        ExecutionEvent::SafetyBlocked { violations } => {
            if violations.is_empty() {
                Some("[blocked] safety/plan guardrails prevented execution".to_owned())
            } else {
                Some(format!(
                    "[blocked] safety guardrails triggered ({} violation(s))",
                    violations.len()
                ))
            }
        }
        ExecutionEvent::RunFinished {
            run_id,
            status,
            files_copied,
            files_moved,
            files_deleted,
            conflicts,
        } => Some(format!(
            "[done] run={run_id} status={status} copied={files_copied} moved={files_moved} deleted={files_deleted} conflicts={conflicts}"
        )),
    }
}

fn mode_label(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::TwoWay => "two-way",
        SyncMode::Mirror => "mirror",
        SyncMode::Update => "update",
    }
}

fn describe_action(action: &Action) -> String {
    match action {
        Action::CreateDir { side, path, .. } => format!("MKDIR  {side:?}: {path}"),
        Action::CreateSymlink {
            side, path, target, ..
        } => format!("SYMLNK {side:?}: {path} -> {target}"),
        Action::Copy { from, to, path, .. } => format!("COPY   {from:?} -> {to:?}: {path}"),
        Action::Move {
            side,
            from,
            to,
            case_only,
            ..
        } => {
            if *case_only {
                format!("CASE   {side:?}: {from} -> {to}")
            } else {
                format!("MOVE   {side:?}: {from} -> {to}")
            }
        }
        Action::Delete {
            side,
            path,
            pre_replace,
            ..
        } => {
            if *pre_replace {
                format!("PRE-RM {side:?}: {path}")
            } else {
                format!("DELETE {side:?}: {path}")
            }
        }
        Action::ReplaceSubtree {
            target_side,
            path,
            descendants_deepest_first,
            ..
        } => format!(
            "REPLAC {target_side:?}: {path} ({} descendants)",
            descendants_deepest_first.len()
        ),
        Action::RecordBaselineOnly { path } => format!("BASE   record {path}"),
        Action::RefreshFileIdOnly { path } => format!("BASE   refresh file_id {path}"),
        Action::ForgetBaseline { path } => format!("BASE   forget {path}"),
    }
}

/// Structured JSON payload for `sumsync auth login onedrive --json` (contains ZERO secrets).
#[derive(Debug, Serialize)]
pub struct AuthLoginReport {
    pub provider: String,
    pub account_name: String,
    pub flow: String,
    pub tenant: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub secret_backend: String,
    pub authenticated: bool,
    pub access_token_expires_at_ms: i64,
}

/// Structured JSON payload for `sumsync auth logout onedrive --json`.
#[derive(Debug, Serialize)]
pub struct AuthLogoutReport {
    pub provider: String,
    pub account_name: String,
    pub secret_backend: String,
    pub token_removed: bool,
    pub metadata_removed: bool,
}

/// Per-account status entry for `sumsync auth status --json` (contains ZERO secrets).
#[derive(Debug, Serialize)]
pub struct AuthAccountStatus {
    pub provider: String,
    pub name: String,
    pub tenant: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub secret_backend: String,
    pub token_status: String,
    pub authenticated: bool,
    pub last_authenticated_at_ms: i64,
    pub access_token_expires_at_ms: i64,
}

/// Structured JSON payload for `sumsync auth status --json`.
#[derive(Debug, Serialize)]
pub struct AuthStatusReport {
    pub secret_backend: String,
    pub secret_store_error: Option<String>,
    pub accounts: Vec<AuthAccountStatus>,
}

/// Formats human-readable output for `sumsync auth login onedrive`.
pub fn format_auth_login(report: &AuthLoginReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Authenticated {} account '{}' via {}.",
        report.provider, report.account_name, report.flow
    );
    let _ = writeln!(out, "  Tenant:         {}", report.tenant);
    let _ = writeln!(out, "  Client ID:      {}", report.client_id);
    let _ = writeln!(out, "  Scopes:         {}", report.scopes.join(" "));
    let _ = writeln!(out, "  Secret backend: {}", report.secret_backend);
    out
}

/// Formats human-readable output for `sumsync auth logout onedrive`.
pub fn format_auth_logout(report: &AuthLogoutReport) -> String {
    if report.token_removed || report.metadata_removed {
        format!(
            "Signed out of {} account '{}' (secret_backend={}, token_removed={}, metadata_removed={}).\n",
            report.provider,
            report.account_name,
            report.secret_backend,
            report.token_removed,
            report.metadata_removed
        )
    } else {
        format!(
            "No stored credentials or metadata found for {} account '{}' (secret_backend={}).\n",
            report.provider, report.account_name, report.secret_backend
        )
    }
}

/// Formats human-readable output for `sumsync auth status`.
pub fn format_auth_status(report: &AuthStatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Secret backend: {}", report.secret_backend);
    if let Some(err) = &report.secret_store_error {
        let _ = writeln!(out, "Secret store warning: {err}");
    }
    if report.accounts.is_empty() {
        let _ = writeln!(out, "No authenticated accounts configured.");
        return out;
    }

    let _ = writeln!(
        out,
        "{:<10} {:<16} {:<16} {:<16} SCOPES",
        "PROVIDER", "ACCOUNT", "TENANT", "STATUS"
    );
    for acc in &report.accounts {
        let _ = writeln!(
            out,
            "{:<10} {:<16} {:<16} {:<16} {}",
            acc.provider,
            acc.name,
            acc.tenant,
            acc.token_status,
            acc.scopes.join(" ")
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use sumsync_model::{Action, DiffPlan, RelPath, SyncMode};

    use super::{PlanReport, format_plan_report, summarize_plan};

    #[test]
    fn plan_summary_counts_baseline_only_actions() {
        let plan = DiffPlan {
            actions: vec![
                Action::RefreshFileIdOnly {
                    path: RelPath::new("docs/SPEC.md").unwrap(),
                },
                Action::RecordBaselineOnly {
                    path: RelPath::new("docs/ARCHITECTURE.md").unwrap(),
                },
                Action::ForgetBaseline {
                    path: RelPath::new("old.txt").unwrap(),
                },
            ],
            decisions: Vec::new(),
            conflicts: Vec::new(),
            issues: Vec::new(),
            safety_violations: Vec::new(),
            hash_requests: Vec::new(),
            unchanged_count: 115,
        };

        let summary = summarize_plan(&plan);
        assert_eq!(summary.actions, 3);
        assert_eq!(summary.copies, 0);
        assert_eq!(summary.moves, 0);
        assert_eq!(summary.deletes, 0);
        assert_eq!(summary.directories, 0);
        assert_eq!(summary.replace_subtrees, 0);
        assert_eq!(summary.baseline_updates, 3);
        assert_eq!(
            summary.copies
                + summary.moves
                + summary.deletes
                + summary.directories
                + summary.replace_subtrees
                + summary.baseline_updates,
            summary.actions
        );

        let report = PlanReport {
            job_id: "job-1".to_owned(),
            job_name: "sumsync-test".to_owned(),
            mode: SyncMode::TwoWay,
            dry_run: true,
            summary,
            plan,
        };
        let rendered = format_plan_report(&report);
        assert!(rendered.contains(
            "Summary: 3 action(s) [copy=0, move=0, delete=0, mkdir=0, replace_subtree=0, baseline=3], 0 conflict(s), 0 issue(s), 0 safety violation(s), 115 unchanged"
        ));
    }
}
