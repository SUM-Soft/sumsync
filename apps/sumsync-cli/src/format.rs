//! Human-readable and structured JSON formatting for `sumsync-cli`.

use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;
use sumsync_model::{
    Action, ConflictKind, DiffPlan, EntryKind, ExecutionEvent, FileEntry, HashAlgorithm,
    JournalStatus, RelPath, Side, SyncMode,
};
use sumsync_remote::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_MAX_RETRIES};
use sumsync_runner::{
    ConflictChoice, ConflictListOutcome, ConflictResolveOutcome, ConflictSelection, EndpointConfig,
    ScanCounts, SyncOutcome, VersionListOutcome, VersionRestoreHistoryOutcome,
    VersionRestoreOutcome,
};
use sumsync_state::{
    JobRecord, RunAuditEvent, SyncRun, TransferJournalEntry, VersionRestoreRecord,
};

use crate::remote_store::{KnownHostsPolicy, RemoteConfig, RemoteProfileRecord, SftpAuthMethod};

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
    pub version_restores_removed: usize,
    pub discarded_recovery_entries: usize,
    pub forced: bool,
    pub lock_file_removed: bool,
}

/// Converts a monotonic [`Duration`] to whole milliseconds, saturating at [`u64::MAX`]
/// so absurd elapsed times can never overflow the CLI's JSON DTOs.
pub fn duration_to_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Formats a monotonic [`Duration`] as a compact, at-most-two-unit, **truncating** human-
/// readable string (never rounding, so `59.9s` stays `59s` instead of carrying to `60s`):
///
/// | Range | Format | Example |
/// |---|---|---|
/// | `< 1s` | `{ms}ms` | `850ms` |
/// | `1s .. < 60s` | `{s}s` | `42s` |
/// | `1m .. < 1h` | `{m}m {s:02}s` | `2m 10s` |
/// | `1h .. < 1d` | `{h}h {m:02}m` | `1h 03m` |
/// | `>= 1d` | `{d}d {h:02}h` | `1d 01h` |
pub fn format_duration(duration: Duration) -> String {
    let total_ms = duration.as_millis();
    if total_ms < 1_000 {
        return format!("{total_ms}ms");
    }

    let total_secs = total_ms / 1_000;
    if total_secs < 60 {
        return format!("{total_secs}s");
    }

    let total_mins = total_secs / 60;
    if total_mins < 60 {
        return format!("{total_mins}m {:02}s", total_secs % 60);
    }

    let total_hours = total_secs / 3_600;
    if total_hours < 24 {
        return format!("{total_hours}h {:02}m", total_mins % 60);
    }

    let total_days = total_secs / 86_400;
    format!("{total_days}d {:02}h", total_hours % 24)
}

/// Per-phase monotonic elapsed times for a `sumsync plan` / `sumsync sync` run. Phases that
/// did not run (e.g. no startup reconciliation, or execution blocked at the safety gate) are
/// omitted from `--json` output via `skip_serializing_if`.
#[derive(Debug, Clone, Default, Serialize)]
#[allow(clippy::struct_field_names)]
pub struct PhaseTimings {
    /// `ReconciliationStarted` -> `ReconciliationCompleted` (only when reconciliation ran).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconcile_ms: Option<u64>,
    /// Lock/reconciliation end (or command start) -> second `ScanProgress` event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_ms: Option<u64>,
    /// Second `ScanProgress` event -> `PlanReady`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_ms: Option<u64>,
    /// `PlanReady` -> `RunFinished` (omitted when blocked at the safety gate or aborted
    /// before execution began).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execute_ms: Option<u64>,
}

impl PhaseTimings {
    /// Renders the phases that ran as `reconcile=<dur> scan=<dur> plan=<dur> execute=<dur>`
    /// (`=`-joined, space-separated) for the stdout summary lines, or `None` when no phase
    /// was measured.
    pub fn human_breakdown(&self) -> Option<String> {
        self.render_breakdown("=", " ")
    }

    /// Renders the phases that ran as `reconcile <dur>, scan <dur>, plan <dur>, execute <dur>`
    /// (space-separated, comma-joined) for the `[done]` progress line and `[aborted]` stderr
    /// footer, or `None` when no phase was measured.
    pub fn human_breakdown_spaced(&self) -> Option<String> {
        self.render_breakdown(" ", ", ")
    }

    fn render_breakdown(&self, assign: &str, join: &str) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(ms) = self.reconcile_ms {
            parts.push(format!(
                "reconcile{assign}{}",
                format_duration(Duration::from_millis(ms))
            ));
        }
        if let Some(ms) = self.scan_ms {
            parts.push(format!(
                "scan{assign}{}",
                format_duration(Duration::from_millis(ms))
            ));
        }
        if let Some(ms) = self.plan_ms {
            parts.push(format!(
                "plan{assign}{}",
                format_duration(Duration::from_millis(ms))
            ));
        }
        if let Some(ms) = self.execute_ms {
            parts.push(format!(
                "execute{assign}{}",
                format_duration(Duration::from_millis(ms))
            ));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(join))
        }
    }
}

/// Total monotonic run duration plus per-phase timings for one `plan`/`sync` invocation.
#[derive(Debug, Clone, Default)]
pub struct RunTimings {
    /// Total elapsed monotonic time from run start to completion or error termination.
    pub duration_ms: u64,
    /// Per-phase breakdown (`None` entries mark phases that did not run).
    pub timings: PhaseTimings,
}

/// Structured JSON payload for `sumsync sync --json`. Wraps the runner's [`SyncOutcome`]
/// verbatim via `#[serde(flatten)]` (preserving every existing top-level key) and appends
/// the CLI-only additive `duration_ms` / `timings` fields.
#[derive(Debug, Serialize)]
pub struct SyncReport {
    #[serde(flatten)]
    pub outcome: SyncOutcome,
    pub duration_ms: u64,
    pub timings: PhaseTimings,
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
    /// Additive per-side scan summary (issue #103): planner-visible entries scanned and
    /// the subset excluded by user `FilterRules`, straight from the runner's
    /// `PlanOutcome::left_scan_counts` / `right_scan_counts`.
    pub scan: PlanScanReport,
    pub duration_ms: u64,
    pub timings: PhaseTimings,
}

/// Per-side scan counts rendered under the additive `scan` key of `PlanReport`.
#[derive(Debug, Clone, Serialize)]
pub struct PlanScanReport {
    pub left: ScanCounts,
    pub right: ScanCounts,
}

impl PlanScanReport {
    /// Renders `Left 421141 (420814 excluded by filters), Right 325` for the concise
    /// `Scanned:` summary line, omitting the parenthetical on sides with zero exclusions.
    fn human_summary(&self) -> String {
        format!(
            "Left {}{}, Right {}{}",
            self.left.entries_scanned,
            excluded_suffix(self.left.entries_excluded),
            self.right.entries_scanned,
            excluded_suffix(self.right.entries_excluded)
        )
    }
}

fn excluded_suffix(entries_excluded: usize) -> String {
    if entries_excluded == 0 {
        String::new()
    } else {
        format!(" ({entries_excluded} excluded by filters)")
    }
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
        "  SQLite metadata removed: baseline_entries={}, sync_runs={}, version_restores={}, discarded_recovery_entries={}",
        report.baseline_entries_removed,
        report.sync_runs_removed,
        report.version_restores_removed,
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
        "{header} for '{}' ({}, mode={}) [duration={}]:",
        report.job_name,
        report.job_id,
        mode_label(report.mode),
        format_duration(Duration::from_millis(report.duration_ms))
    );
    // Line order follows docs/specs/cli.md §11.7: the concise scan summary line comes
    // first, then the intact `Summary: ...` line, then `Timings: ...`.
    let _ = writeln!(out, "  Scanned: {}", report.scan.human_summary());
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
    if let Some(breakdown) = report.timings.human_breakdown() {
        let _ = writeln!(out, "  Timings: {breakdown}");
    }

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

pub fn format_sync_outcome(job_name: &str, outcome: &SyncOutcome, timings: &RunTimings) -> String {
    let run = &outcome.run;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Sync '{}' finished: run_id={} status={} fencing_token={} duration={}",
        job_name,
        run.run_id,
        run.status.as_str(),
        run.fencing_token,
        format_duration(Duration::from_millis(timings.duration_ms))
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
    if let Some(breakdown) = timings.timings.human_breakdown() {
        let _ = writeln!(out, "  timings: {breakdown}");
    }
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
    let _ = writeln!(out, "  restore_id:  {}", outcome.restore_id);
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

pub fn format_version_restore_history(outcome: &VersionRestoreHistoryOutcome) -> String {
    if outcome.restore_id_filter.is_some()
        && let Some(rec) = outcome.restores.first()
    {
        return format_version_restore_detail(&outcome.job_name, rec);
    }

    let mut out = String::new();
    let mut filters = Vec::new();
    if let Some(side) = outcome.side_filter {
        filters.push(format!("side={}", side_label(side)));
    }
    if let Some(ref path) = outcome.path_filter {
        filters.push(format!("path={path}"));
    }
    if let Some(status) = outcome.status_filter {
        filters.push(format!("status={}", status.as_str()));
    }
    if let Some(limit) = outcome.limit {
        filters.push(format!("limit={limit}"));
    }
    let filter_note = if filters.is_empty() {
        String::new()
    } else {
        format!(" [{}]", filters.join(", "))
    };

    if outcome.restores.is_empty() {
        let _ = writeln!(
            out,
            "No version restore history found for job '{}' (id={}){filter_note}.",
            outcome.job_name, outcome.job_id
        );
        return out;
    }

    let _ = writeln!(
        out,
        "Version restore history for '{}' (id={}){filter_note}: {} restore(s)",
        outcome.job_name,
        outcome.job_id,
        outcome.restores.len()
    );
    let _ = writeln!(
        out,
        "{:<19} {:<9} {:<6} {:<11} {:>10}  {:<36}  {:<36}  PATH",
        "TIMESTAMP (UTC)", "STATUS", "SIDE", "OVERWRITTEN", "BYTES", "SOURCE RUN ID", "RESTORE ID"
    );
    for rec in &outcome.restores {
        let path_display = if rec.source_rel_path == rec.dest_rel_path {
            rec.dest_rel_path.to_string()
        } else {
            format!("{} -> {}", rec.source_rel_path, rec.dest_rel_path)
        };
        let _ = writeln!(
            out,
            "{:<19} {:<9} {:<6} {:<11} {:>10}  {:<36}  {:<36}  {}",
            format_utc_timestamp_ms(rec.started_at_ms),
            rec.status.as_str(),
            side_label(rec.side),
            if rec.overwritten { "yes" } else { "no" },
            rec.bytes_written,
            rec.source_run_id,
            rec.restore_id,
            path_display,
        );
    }
    out
}

fn format_version_restore_detail(job_name: &str, rec: &VersionRestoreRecord) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Restore ID:              {}", rec.restore_id);
    let _ = writeln!(
        out,
        "Job:                     {} ({})",
        job_name, rec.job_id
    );
    let _ = writeln!(out, "Status:                  {}", rec.status.as_str());
    let _ = writeln!(out, "Side:                    {}", side_label(rec.side));
    let _ = writeln!(out, "Version folder:          {}", rec.version_folder);
    let _ = writeln!(out, "Source path:             {}", rec.source_rel_path);
    let _ = writeln!(out, "Source run ID:           {}", rec.source_run_id);
    let _ = writeln!(out, "Source op ID:            {}", rec.source_op_id);
    let _ = writeln!(
        out,
        "Source timestamp (ms):   {} ({} UTC)",
        rec.source_timestamp_ms,
        format_utc_timestamp_ms(rec.source_timestamp_ms)
    );
    let _ = writeln!(out, "Destination path:        {}", rec.dest_rel_path);
    let _ = writeln!(out, "Overwritten:             {}", rec.overwritten);
    let _ = writeln!(
        out,
        "Preserved existing path: {}",
        rec.preserved_existing_path
            .as_ref()
            .map_or("none", RelPath::as_str)
    );
    let _ = writeln!(out, "Bytes written:           {}", rec.bytes_written);
    let verified_hash_str = rec.verified_hash.as_ref().map_or_else(
        || "none".to_owned(),
        |h| {
            let alg = match h.alg {
                HashAlgorithm::Blake3 => "blake3",
                HashAlgorithm::QuickXor => "quick_xor",
                HashAlgorithm::Sha256 => "sha256",
            };
            format!("{alg}:{}", h.value)
        },
    );
    let _ = writeln!(out, "Verified hash:           {verified_hash_str}");
    let _ = writeln!(
        out,
        "Journal run ID:          {}",
        rec.journal_run_id.as_deref().unwrap_or("none")
    );
    let _ = writeln!(
        out,
        "Started (ms):            {} ({} UTC)",
        rec.started_at_ms,
        format_utc_timestamp_ms(rec.started_at_ms)
    );
    let _ = writeln!(
        out,
        "Finished (ms):           {} ({} UTC)",
        rec.finished_at_ms,
        format_utc_timestamp_ms(rec.finished_at_ms)
    );
    let _ = writeln!(
        out,
        "Error summary:           {}",
        rec.error_summary.as_deref().unwrap_or("none")
    );
    out
}

fn format_utc_timestamp_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's exact Gregorian civil_from_days conversion.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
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
            in_progress: true, ..
        }
        | ExecutionEvent::ActionStarted { .. }
        | ExecutionEvent::TransferProgress { .. }
        | ExecutionEvent::ResumeHashProgress { .. }
        | ExecutionEvent::ActionCancelled { .. } => None,
        ExecutionEvent::ScanProgress {
            side,
            entries_scanned,
            entries_excluded,
            in_progress: false,
        } => {
            // Zero exclusions keep the existing clean format; excluded entries are
            // surfaced as a trailing parenthetical so users can see how much of the
            // scanned count is user-filtered content (issue #103).
            Some(format!(
                "[scan] {side:?}: {entries_scanned} entries{}",
                excluded_suffix(*entries_excluded)
            ))
        }
        ExecutionEvent::PlanReady {
            actions,
            conflicts,
            issues,
            safety_violations,
            ..
        } => Some(format!(
            "[plan] actions={actions} conflicts={conflicts} issues={issues} safety_violations={safety_violations}"
        )),
        ExecutionEvent::ActionFailed { op_index, path, .. } => {
            Some(format!("[error] op #{op_index} failed: {path}"))
        }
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
        ExecutionEvent::CancellationDraining { in_flight } => {
            if *in_flight == 0 {
                None
            } else if *in_flight == 1 {
                Some("[cancel] Waiting for 1 in-flight operation to finish...".to_owned())
            } else {
                Some(format!(
                    "[cancel] Waiting for {in_flight} in-flight operation(s) to finish..."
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

// ============================================================================
// `sumsync remote` reports (ZERO secrets in any output)
// ============================================================================

/// Structured JSON payload for `sumsync remote add <protocol> --json` (contains ZERO secrets).
#[derive(Debug, Serialize)]
pub struct RemoteAddReport {
    pub name: String,
    pub protocol: String,
    pub secret_backend: String,
    pub secret_stored: bool,
    /// Configured per-profile connect timeout in seconds (omitted when using the 30s default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u64>,
    /// Configured per-profile request / idle-read timeout in seconds (omitted when using the
    /// backend default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
    /// Configured per-profile maximum retry attempts (omitted when using the default of 3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// One-line human-readable summary of the non-secret configuration.
    pub summary: String,
}

/// Structured JSON payload for `sumsync remote show --json` (contains ZERO secrets).
#[derive(Debug, Serialize)]
pub struct RemoteShowReport {
    #[serde(flatten)]
    pub record: RemoteProfileRecord,
    /// Effective connect timeout in seconds (configured `connect_timeout_secs`, or the 30s default).
    pub effective_connect_timeout_secs: u64,
    /// Effective per-request / idle-read timeout in seconds (configured `request_timeout_secs`,
    /// or the backend default: `30s` for SFTP/SMB, `60s` for WebDAV/S3).
    pub effective_request_timeout_secs: u64,
    /// Effective maximum retry attempts (configured `max_retries`, or the default of 3).
    pub effective_max_retries: u32,
}

/// Structured JSON payload for `sumsync remote test --json` (contains ZERO secrets).
#[derive(Debug, Serialize)]
pub struct RemoteTestReport {
    pub name: String,
    pub protocol: String,
    pub secret_backend: String,
    /// `"present"` when all required secrets for the profile exist in the `SecretStore`,
    /// otherwise `"missing"` (with the offending field names in `missing_secret_fields`).
    pub secret_status: String,
    pub missing_secret_fields: Vec<String>,
    /// `true` when the protocol backend executed `probe_root()` connectivity and capability
    /// probing (`true` for all supported remote backends: SFTP, WebDAV, S3, and SMB2/3).
    pub backend_implemented: bool,
    /// Connectivity/capability probe payload for `sumsync remote test --json`
    /// (`docs/specs/remote.md` §8.2.3). Always serialized (stable JSON schema for consumers).
    pub probe: Option<RemoteProbeReport>,
    pub message: String,
}

/// Connectivity/capability probe payload for `sumsync remote test --json`
/// (`docs/specs/remote.md` §8.2.3). Populated by implemented protocol backends.
#[derive(Debug, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RemoteProbeReport {
    pub reachable: bool,
    pub case_folding: String,
    pub supports_atomic_rename: bool,
    pub preserves_mtime: bool,
    pub supports_server_side_move: bool,
    pub supports_dir_move: bool,
    pub supports_symlinks: bool,
}

/// Structured JSON payload for `sumsync remote remove --json`.
#[derive(Debug, Serialize)]
pub struct RemoteRemoveReport {
    pub name: String,
    pub protocol: String,
    pub secret_backend: String,
    pub secrets_removed: usize,
    pub metadata_removed: bool,
    pub forced: bool,
    /// Jobs referencing this profile at removal time (empty unless `--force` was needed).
    pub referencing_jobs: Vec<String>,
}

/// Formats human-readable output for `sumsync remote add <protocol>`.
pub fn format_remote_add(report: &RemoteAddReport) -> String {
    format!(
        "Added {protocol} remote profile '{name}' (secret_backend={backend}, secret_stored={stored}).\n  {summary}\n",
        protocol = report.protocol,
        name = report.name,
        backend = report.secret_backend,
        stored = report.secret_stored,
        summary = report.summary,
    )
}

/// Formats human-readable output for `sumsync remote list`.
pub fn format_remote_list(remotes: &[RemoteProfileRecord]) -> String {
    if remotes.is_empty() {
        return "No remote profiles configured.\n".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<20} {:<8} {:<16} SUMMARY",
        "NAME", "PROTOCOL", "SECRETS"
    );
    for record in remotes {
        let _ = writeln!(
            out,
            "{:<20} {:<8} {:<16} {}",
            record.name,
            record.protocol,
            record.secret_backend,
            remote_config_summary(&record.config),
        );
    }
    out
}

/// Formats human-readable output for `sumsync remote show`.
#[allow(clippy::too_many_lines)]
pub fn format_remote_show(record: &RemoteProfileRecord) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Remote profile '{}' ({}):",
        record.name, record.protocol
    );
    let _ = writeln!(out, "  Name:            {}", record.name);
    let _ = writeln!(out, "  Protocol:        {}", record.protocol);
    let _ = writeln!(out, "  Secret backend:  {}", record.secret_backend);
    let _ = writeln!(out, "  Created at (ms): {}", record.created_at_ms);
    match record.connect_timeout_secs {
        Some(secs) => {
            let _ = writeln!(out, "  Connect timeout: {secs}s");
        }
        None => {
            let _ = writeln!(
                out,
                "  Connect timeout: {DEFAULT_CONNECT_TIMEOUT_SECS}s (default)"
            );
        }
    }
    match record.request_timeout_secs {
        Some(secs) => {
            let _ = writeln!(out, "  Request timeout: {secs}s");
        }
        None => {
            let _ = writeln!(
                out,
                "  Request timeout: {}s (default)",
                record.default_request_timeout_secs()
            );
        }
    }
    match record.max_retries {
        Some(count) => {
            let _ = writeln!(out, "  Max retries:     {count}");
        }
        None => {
            let _ = writeln!(out, "  Max retries:     {DEFAULT_MAX_RETRIES} (default)");
        }
    }
    match &record.config {
        RemoteConfig::Sftp(c) => {
            let _ = writeln!(out, "  Host:            {}:{}", c.host, c.port);
            let _ = writeln!(out, "  Username:        {}", c.username);
            let _ = writeln!(
                out,
                "  Auth method:     {}",
                sftp_auth_method_label(c.auth_method)
            );
            if let Some(path) = &c.private_key_path {
                let _ = writeln!(out, "  Private key:     {path}");
            }
            let _ = writeln!(
                out,
                "  Base path:       {}",
                c.base_path.as_deref().unwrap_or("(root)")
            );
            let _ = writeln!(
                out,
                "  Known hosts:     {} ({})",
                known_hosts_policy_label(c.known_hosts_policy),
                c.known_hosts_path
                    .as_deref()
                    .unwrap_or("<state_dir>/known_hosts")
            );
        }
        RemoteConfig::WebDav(c) => {
            let _ = writeln!(out, "  Endpoint URL:    {}", c.endpoint_url);
            let _ = writeln!(
                out,
                "  Username:        {}",
                c.username.as_deref().unwrap_or("(anonymous)")
            );
            let _ = writeln!(
                out,
                "  Base path:       {}",
                c.base_path.as_deref().unwrap_or("(root)")
            );
            let _ = writeln!(out, "  Insecure HTTP:   {}", c.allow_insecure_http);
        }
        RemoteConfig::S3(c) => {
            let _ = writeln!(out, "  Bucket:          {}", c.bucket);
            let _ = writeln!(out, "  Region:          {}", c.region);
            let _ = writeln!(
                out,
                "  Endpoint URL:    {}",
                c.endpoint_url.as_deref().unwrap_or("(AWS default)")
            );
            let _ = writeln!(
                out,
                "  Base prefix:     {}",
                c.base_prefix.as_deref().unwrap_or("(root)")
            );
            let _ = writeln!(out, "  Access key ID:   {}", c.access_key_id);
            let _ = writeln!(out, "  Path style:      {}", c.path_style);
            let _ = writeln!(out, "  Insecure HTTP:   {}", c.allow_insecure_http);
        }
        RemoteConfig::Smb(c) => {
            let _ = writeln!(out, "  Host:            {}:{}", c.host, c.port);
            let _ = writeln!(out, "  Share:           {}", c.share);
            let _ = writeln!(out, "  Username:        {}", c.username);
            let _ = writeln!(
                out,
                "  Domain:          {}",
                c.domain.as_deref().unwrap_or("(none)")
            );
            let _ = writeln!(
                out,
                "  Base path:       {}",
                c.base_path.as_deref().unwrap_or("(root)")
            );
            let _ = writeln!(out, "  Encryption:      {}", c.require_encryption);
            let _ = writeln!(out, "  Signing:         {}", c.require_signing);
        }
    }
    out
}

/// Formats human-readable output for `sumsync remote test`.
pub fn format_remote_test(report: &RemoteTestReport) -> String {
    format!(
        "Remote profile '{}' ({}): secret_backend={backend}, secrets={status}.\n  {message}\n",
        report.name,
        report.protocol,
        backend = report.secret_backend,
        status = report.secret_status,
        message = report.message,
    )
}

/// Formats human-readable output for `sumsync remote remove`.
pub fn format_remote_remove(report: &RemoteRemoveReport) -> String {
    let mut out = format!(
        "Removed {} remote profile '{}' (secret_backend={backend}, secrets_removed={secrets}, metadata_removed={metadata}).\n",
        report.protocol,
        report.name,
        backend = report.secret_backend,
        secrets = report.secrets_removed,
        metadata = report.metadata_removed,
    );
    if report.forced && !report.referencing_jobs.is_empty() {
        let _ = writeln!(
            out,
            "  WARNING: --force deleted a profile still referenced by job(s): {}.",
            report.referencing_jobs.join(", ")
        );
    }
    out
}

/// Returns a one-line human-readable summary of non-secret remote configuration.
pub fn remote_config_summary(config: &RemoteConfig) -> String {
    match config {
        RemoteConfig::Sftp(c) => format!(
            "{}:{} user={} auth={} base_path={}",
            c.host,
            c.port,
            c.username,
            sftp_auth_method_label(c.auth_method),
            c.base_path.as_deref().unwrap_or("(root)"),
        ),
        RemoteConfig::WebDav(c) => format!(
            "{} user={} base_path={} insecure_http={}",
            c.endpoint_url,
            c.username.as_deref().unwrap_or("(anonymous)"),
            c.base_path.as_deref().unwrap_or("(root)"),
            c.allow_insecure_http,
        ),
        RemoteConfig::S3(c) => format!(
            "bucket={} region={} endpoint={} prefix={} access_key_id={} path_style={} insecure_http={}",
            c.bucket,
            c.region,
            c.endpoint_url.as_deref().unwrap_or("(AWS default)"),
            c.base_prefix.as_deref().unwrap_or("(root)"),
            c.access_key_id,
            c.path_style,
            c.allow_insecure_http,
        ),
        RemoteConfig::Smb(c) => format!(
            "{}:{} share={} user={} domain={} base_path={} encryption={} signing={}",
            c.host,
            c.port,
            c.share,
            c.username,
            c.domain.as_deref().unwrap_or("(none)"),
            c.base_path.as_deref().unwrap_or("(root)"),
            c.require_encryption,
            c.require_signing,
        ),
    }
}

fn sftp_auth_method_label(method: SftpAuthMethod) -> &'static str {
    match method {
        SftpAuthMethod::KeyFile => "key_file",
        SftpAuthMethod::SshAgent => "ssh_agent",
        SftpAuthMethod::Password => "password",
    }
}

fn known_hosts_policy_label(policy: KnownHostsPolicy) -> &'static str {
    match policy {
        KnownHostsPolicy::Strict => "strict",
        KnownHostsPolicy::AcceptNew => "accept_new",
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sumsync_model::{Action, DiffPlan, ExecutionEvent, RelPath, Side, SyncMode};

    use super::{
        PhaseTimings, PlanReport, PlanScanReport, duration_to_ms, format_duration,
        format_execution_event, format_plan_report, summarize_plan,
    };

    fn scan_counts(scanned: usize, excluded: usize) -> sumsync_runner::ScanCounts {
        sumsync_runner::ScanCounts {
            entries_scanned: scanned,
            entries_excluded: excluded,
        }
    }

    // Exact millisecond boundaries are asserted deliberately, so suboptimal-unit
    // construction (`Duration::from_millis` for whole seconds) is expected here.
    #[allow(clippy::duration_suboptimal_units)]
    #[test]
    fn format_duration_covers_exact_unit_boundaries() {
        assert_eq!(format_duration(Duration::from_millis(0)), "0ms");
        assert_eq!(format_duration(Duration::from_millis(1)), "1ms");
        assert_eq!(format_duration(Duration::from_millis(850)), "850ms");
        assert_eq!(format_duration(Duration::from_millis(999)), "999ms");
        assert_eq!(format_duration(Duration::from_millis(1_000)), "1s");
        assert_eq!(format_duration(Duration::from_millis(42_000)), "42s");
        assert_eq!(format_duration(Duration::from_millis(59_999)), "59s");
        assert_eq!(format_duration(Duration::from_millis(60_000)), "1m 00s");
        assert_eq!(format_duration(Duration::from_millis(130_000)), "2m 10s");
        assert_eq!(format_duration(Duration::from_millis(3_599_000)), "59m 59s");
        assert_eq!(format_duration(Duration::from_millis(3_600_000)), "1h 00m");
        assert_eq!(format_duration(Duration::from_millis(3_780_000)), "1h 03m");
        assert_eq!(format_duration(Duration::from_millis(86_400_000)), "1d 00h");
        assert_eq!(format_duration(Duration::from_millis(90_000_000)), "1d 01h");

        // Sub-millisecond truncation and absurd durations never panic and never round up.
        assert_eq!(format_duration(Duration::from_nanos(999_999)), "0ms");
        assert!(format_duration(Duration::MAX).ends_with('h'));
    }

    #[test]
    fn duration_to_ms_truncates_and_saturates() {
        assert_eq!(duration_to_ms(Duration::from_millis(42)), 42);
        assert_eq!(duration_to_ms(Duration::from_nanos(1_999_999)), 1);
        // `Duration::MAX` still fits in `u64` milliseconds, but the saturating conversion
        // guarantees JSON DTOs never overflow regardless of the platform.
        assert!(duration_to_ms(Duration::MAX) > 0);
        assert!(duration_to_ms(Duration::from_millis(u64::MAX)) > 0);
    }

    #[test]
    fn phase_timings_human_breakdown_skips_phases_that_did_not_run() {
        let timings = PhaseTimings {
            reconcile_ms: None,
            scan_ms: Some(112_000),
            plan_ms: Some(400),
            execute_ms: None,
        };
        // stdout summary lines use `=`-joined, space-separated parts.
        assert_eq!(
            timings.human_breakdown().as_deref(),
            Some("scan=1m 52s plan=400ms")
        );
        // `[done]` progress line and `[aborted]` footer use space-separated, comma-joined.
        assert_eq!(
            timings.human_breakdown_spaced().as_deref(),
            Some("scan 1m 52s, plan 400ms")
        );

        let all = PhaseTimings {
            reconcile_ms: Some(200),
            scan_ms: Some(1_500),
            plan_ms: Some(300),
            execute_ms: Some(1_100),
        };
        assert_eq!(
            all.human_breakdown().as_deref(),
            Some("reconcile=200ms scan=1s plan=300ms execute=1s")
        );
        assert_eq!(
            all.human_breakdown_spaced().as_deref(),
            Some("reconcile 200ms, scan 1s, plan 300ms, execute 1s")
        );

        assert_eq!(PhaseTimings::default().human_breakdown(), None);
        assert_eq!(PhaseTimings::default().human_breakdown_spaced(), None);
    }

    #[test]
    fn phase_timings_json_omits_absent_phases() {
        let timings = PhaseTimings {
            reconcile_ms: None,
            scan_ms: Some(2_000),
            plan_ms: Some(400),
            execute_ms: None,
        };
        let json = serde_json::to_value(&timings).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "scan_ms": 2_000, "plan_ms": 400 })
        );
    }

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
            scan: PlanScanReport {
                left: scan_counts(421_141, 420_814),
                right: scan_counts(325, 0),
            },
            duration_ms: 112_400,
            timings: PhaseTimings {
                reconcile_ms: None,
                scan_ms: Some(112_000),
                plan_ms: Some(400),
                execute_ms: None,
            },
        };
        let rendered = format_plan_report(&report);
        assert!(rendered.contains(
            "Summary: 3 action(s) [copy=0, move=0, delete=0, mkdir=0, replace_subtree=0, baseline=3], 0 conflict(s), 0 issue(s), 0 safety violation(s), 115 unchanged"
        ));
        assert!(
            rendered.contains(
                "Dry-Run Plan for 'sumsync-test' (job-1, mode=two-way) [duration=1m 52s]:"
            )
        );
        // Issue #103: concise per-side scan summary; sides with zero exclusions omit the
        // parenthetical while the existing `Summary: ...` line stays intact.
        assert!(
            rendered.contains("  Scanned: Left 421141 (420814 excluded by filters), Right 325")
        );
        assert!(rendered.contains("  Timings: scan=1m 52s plan=400ms"));
        // Line order is pinned to docs/specs/cli.md §11.7: `Scanned:` precedes the intact
        // `Summary:` line, which precedes `Timings:`.
        let scanned_pos = rendered
            .find("  Scanned: Left 421141")
            .expect("missing Scanned line");
        let summary_pos = rendered
            .find("  Summary: 3 action(s)")
            .expect("missing Summary line");
        let timings_pos = rendered
            .find("  Timings: scan=")
            .expect("missing Timings line");
        assert!(
            scanned_pos < summary_pos && summary_pos < timings_pos,
            "expected Scanned < Summary < Timings line order, got offsets {scanned_pos}/{summary_pos}/{timings_pos}"
        );

        // Both sides with zero exclusions render without any parentheticals.
        let report_zero = PlanReport {
            scan: PlanScanReport {
                left: scan_counts(325, 0),
                right: scan_counts(7, 0),
            },
            ..report
        };
        let rendered_zero = format_plan_report(&report_zero);
        assert!(rendered_zero.contains("  Scanned: Left 325, Right 7"));
        assert!(!rendered_zero.contains("excluded by filters"));
    }

    #[test]
    fn scan_progress_lines_omit_parenthetical_when_nothing_is_excluded() {
        // Zero exclusions: unchanged clean format.
        let ev = ExecutionEvent::ScanProgress {
            side: Side::Right,
            entries_scanned: 325,
            entries_excluded: 0,
            in_progress: false,
        };
        assert_eq!(
            format_execution_event(&ev).as_deref(),
            Some("[scan] Right: 325 entries")
        );

        // Excluded entries: trailing parenthetical with the exact user-excluded count.
        let ev = ExecutionEvent::ScanProgress {
            side: Side::Left,
            entries_scanned: 421_141,
            entries_excluded: 420_814,
            in_progress: false,
        };
        assert_eq!(
            format_execution_event(&ev).as_deref(),
            Some("[scan] Left: 421141 entries (420814 excluded by filters)")
        );

        // All planner-visible entries excluded (e.g. include-only job): still reported.
        let ev = ExecutionEvent::ScanProgress {
            side: Side::Left,
            entries_scanned: 4,
            entries_excluded: 4,
            in_progress: false,
        };
        assert_eq!(
            format_execution_event(&ev).as_deref(),
            Some("[scan] Left: 4 entries (4 excluded by filters)")
        );
    }

    #[test]
    fn plan_report_scan_json_fields_are_additive() {
        let plan = DiffPlan {
            actions: Vec::new(),
            decisions: Vec::new(),
            conflicts: Vec::new(),
            issues: Vec::new(),
            safety_violations: Vec::new(),
            hash_requests: Vec::new(),
            unchanged_count: 0,
        };
        let report = PlanReport {
            job_id: "job-1".to_owned(),
            job_name: "sumsync-test".to_owned(),
            mode: SyncMode::TwoWay,
            dry_run: true,
            summary: summarize_plan(&plan),
            plan,
            scan: PlanScanReport {
                left: scan_counts(421_141, 420_814),
                right: scan_counts(325, 0),
            },
            duration_ms: 0,
            timings: PhaseTimings::default(),
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["scan"],
            serde_json::json!({
                "left": { "entries_scanned": 421_141, "entries_excluded": 420_814 },
                "right": { "entries_scanned": 325, "entries_excluded": 0 },
            })
        );
        // Existing top-level keys remain unchanged and additive.
        for key in [
            "job_id",
            "job_name",
            "mode",
            "dry_run",
            "summary",
            "plan",
            "duration_ms",
            "timings",
        ] {
            assert!(json.get(key).is_some(), "missing top-level key {key}");
        }
    }

    #[test]
    fn cancellation_draining_formats_singular_plural_and_omits_zero() {
        assert_eq!(
            format_execution_event(&ExecutionEvent::CancellationDraining { in_flight: 0 }),
            None
        );
        assert_eq!(
            format_execution_event(&ExecutionEvent::CancellationDraining { in_flight: 1 })
                .as_deref(),
            Some("[cancel] Waiting for 1 in-flight operation to finish...")
        );
        assert_eq!(
            format_execution_event(&ExecutionEvent::CancellationDraining { in_flight: 4 })
                .as_deref(),
            Some("[cancel] Waiting for 4 in-flight operation(s) to finish...")
        );
    }
}
