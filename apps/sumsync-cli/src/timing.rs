//! Monotonic phase-timing collection for `sumsync plan` / `sumsync sync` runs.
//!
//! All durations are measured with [`Instant`] (never wall-clock `SystemTime`), so NTP steps,
//! manual clock adjustments, or DST transitions can never produce negative or skewed values.
//! [`PhaseTracker`] is a pure, injectable state machine (every observation takes an explicit
//! `now: Instant`) so unit tests stay fast and deterministic; [`RunTimingObserver`] wires it
//! into a [`sumsync_runner::EventEmitter`] for production runs.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sumsync_model::ExecutionEvent;
use sumsync_runner::EventEmitter;
use tokio::task::JoinHandle;

use crate::progress::{self, ProgressState, RenderMode};

use crate::format::{
    PhaseTimings, RunTimings, duration_to_ms, format_duration, format_execution_event,
};

/// Event-driven monotonic phase tracker for a single `plan`/`sync` run.
///
/// Phase boundaries follow the `ExecutionEvent` stream emitted by `sumsync-runner`:
///
/// | Phase | Measured interval |
/// |---|---|
/// | `reconcile` | `ReconciliationStarted` -> `ReconciliationCompleted` |
/// | `scan` | end of `ReconciliationCompleted` (else `LockAcquired`, else command start) -> second `ScanProgress` |
/// | `plan` | second `ScanProgress` -> `PlanReady` |
/// | `execute` | `PlanReady` -> `RunFinished` (omitted when blocked at the safety gate or aborted before execution began) |
#[derive(Debug)]
pub struct PhaseTracker {
    started_at: Instant,
    lock_acquired_at: Option<Instant>,
    reconcile_start: Option<Instant>,
    reconcile_end: Option<Instant>,
    scan_progress_count: usize,
    scan_end: Option<Instant>,
    plan_ready_at: Option<Instant>,
    safety_blocked: bool,
    action_observed: bool,
    entered_execution: bool,
    finished_at: Option<Instant>,
}

impl PhaseTracker {
    /// Creates a tracker whose total-duration clock starts at `started_at`.
    pub fn new(started_at: Instant) -> Self {
        Self {
            started_at,
            lock_acquired_at: None,
            reconcile_start: None,
            reconcile_end: None,
            scan_progress_count: 0,
            scan_end: None,
            plan_ready_at: None,
            safety_blocked: false,
            action_observed: false,
            entered_execution: false,
            finished_at: None,
        }
    }

    /// Records one [`ExecutionEvent`] observed at monotonic instant `now` and returns the
    /// human-readable progress lines to print on `stderr` (empty when the event carries no
    /// progress text or when the caller suppresses output).
    pub fn handle(&mut self, event: &ExecutionEvent, now: Instant) -> Vec<String> {
        // Scan heartbeats neither close the scan phase nor produce permanent lines.
        if matches!(
            event,
            ExecutionEvent::ScanProgress {
                in_progress: true,
                ..
            }
        ) {
            return Vec::new();
        }
        self.record_state(event, now);

        let mut lines = Vec::new();
        match event {
            ExecutionEvent::ScanProgress { .. } => {
                if let Some(line) = format_execution_event(event) {
                    lines.push(line);
                }
                // Both parallel `ScanProgress` events (Left then Right) are emitted
                // back-to-back after the concurrent scans finish; the second one closes the
                // combined parallel scan phase (probe_root + Left/Right scan + delta merge).
                if self.scan_progress_count == 2
                    && let Some(scan) = self.scan_duration()
                {
                    lines.push(format!("[scan] complete ({})", format_duration(scan)));
                }
            }
            ExecutionEvent::ReconciliationCompleted { .. } => {
                if let Some(mut line) = format_execution_event(event) {
                    if let Some(reconcile) = self.reconcile_duration() {
                        let _ = write!(line, " ({})", format_duration(reconcile));
                    }
                    lines.push(line);
                }
            }
            ExecutionEvent::PlanReady { .. } => {
                if let Some(mut line) = format_execution_event(event) {
                    if let Some(plan) = self.plan_duration() {
                        let _ = write!(line, " ({})", format_duration(plan));
                    }
                    lines.push(line);
                }
            }
            ExecutionEvent::RunFinished {
                run_id,
                status,
                files_copied,
                files_moved,
                files_deleted,
                conflicts,
            } => {
                let mut line = format!(
                    "[done] run={run_id} status={status} copied={files_copied} moved={files_moved} deleted={files_deleted} conflicts={conflicts} duration={}",
                    format_duration(now.saturating_duration_since(self.started_at))
                );
                if let Some(breakdown) = self.phase_timings(now).human_breakdown_spaced() {
                    let _ = write!(line, " ({breakdown})");
                }
                lines.push(line);
            }
            other => {
                if let Some(line) = format_execution_event(other) {
                    lines.push(line);
                }
            }
        }
        lines
    }

    /// Computes total elapsed time and per-phase timings as of monotonic instant `now`
    /// (or the `RunFinished` observation, whichever is the true run end).
    pub fn finish(&self, now: Instant) -> RunTimings {
        let end = self.finished_at.unwrap_or(now);
        RunTimings {
            duration_ms: duration_to_ms(end.saturating_duration_since(self.started_at)),
            timings: self.phase_timings(now),
        }
    }

    /// Formats the `[aborted] elapsed=<dur> (<phases that completed>)` stderr footer printed
    /// when a run terminates with an error before completion.
    pub fn aborted_footer(&self, now: Instant) -> String {
        let end = self.finished_at.unwrap_or(now);
        let elapsed = end.saturating_duration_since(self.started_at);
        match self.phase_timings(now).human_breakdown_spaced() {
            Some(breakdown) => format!(
                "[aborted] elapsed={} ({breakdown})",
                format_duration(elapsed)
            ),
            None => format!("[aborted] elapsed={}", format_duration(elapsed)),
        }
    }

    /// Snapshot of the per-phase monotonic durations as of `now`.
    pub fn phase_timings(&self, now: Instant) -> PhaseTimings {
        PhaseTimings {
            reconcile_ms: self.reconcile_duration().map(duration_to_ms),
            scan_ms: self.scan_duration().map(duration_to_ms),
            plan_ms: self.plan_duration().map(duration_to_ms),
            execute_ms: self.execute_duration(now).map(duration_to_ms),
        }
    }

    /// Base instant for the combined parallel scan phase: end of startup reconciliation when
    /// it ran, otherwise the lock acquisition (`sync`), otherwise the command start (`plan`).
    fn scan_base(&self) -> Instant {
        self.reconcile_end
            .or(self.lock_acquired_at)
            .unwrap_or(self.started_at)
    }

    fn reconcile_duration(&self) -> Option<Duration> {
        let start = self.reconcile_start?;
        let end = self.reconcile_end?;
        Some(end.saturating_duration_since(start))
    }

    fn scan_duration(&self) -> Option<Duration> {
        let end = self.scan_end?;
        Some(end.saturating_duration_since(self.scan_base()))
    }

    fn plan_duration(&self) -> Option<Duration> {
        let end = self.plan_ready_at?;
        let start = self.scan_end?;
        Some(end.saturating_duration_since(start))
    }

    fn execute_duration(&self, now: Instant) -> Option<Duration> {
        let start = self.plan_ready_at?;
        // Blocked at the safety gate, or aborted/cancelled before any action began: the
        // execute phase did not run and is omitted. A `completed` (or Phase-4 `failed`)
        // run has entered execution even when the failure surfaces before any
        // `ActionStarted` event fires.
        if self.safety_blocked || (!self.action_observed && !self.entered_execution) {
            return None;
        }
        let end = self.finished_at.unwrap_or(now);
        Some(end.saturating_duration_since(start))
    }

    fn record_state(&mut self, event: &ExecutionEvent, now: Instant) {
        match event {
            ExecutionEvent::LockAcquired { .. } => {
                self.lock_acquired_at.get_or_insert(now);
            }
            ExecutionEvent::ReconciliationStarted { .. } => {
                self.reconcile_start.get_or_insert(now);
            }
            ExecutionEvent::ReconciliationCompleted { .. } => {
                self.reconcile_end = Some(now);
            }
            ExecutionEvent::ScanProgress { .. } => {
                self.scan_progress_count += 1;
                if self.scan_progress_count == 2 {
                    self.scan_end = Some(now);
                }
            }
            ExecutionEvent::PlanReady { .. } => {
                self.plan_ready_at = Some(now);
            }
            ExecutionEvent::SafetyBlocked { .. } => {
                self.safety_blocked = true;
            }
            ExecutionEvent::ActionStarted { .. }
            | ExecutionEvent::ActionCompleted { .. }
            | ExecutionEvent::TransferProgress { .. }
            | ExecutionEvent::ResumeHashProgress { .. }
            | ExecutionEvent::SkippedConcurrentModification { .. }
            | ExecutionEvent::ActionFailed { .. }
            | ExecutionEvent::ActionCancelled { .. }
            | ExecutionEvent::VerificationFailed { .. } => {
                self.action_observed = true;
            }
            ExecutionEvent::RunFinished { status, .. } => {
                self.finished_at = Some(now);
                // `RunStatus::Failed` after `PlanReady` only occurs in Phase 4 (execution),
                // so both terminal statuses count as having entered the execute phase even
                // when the failure surfaces before any `ActionStarted` event (e.g., deferred
                // resumable adoption failing during journal preparation).
                self.entered_execution = status == "completed" || status == "failed";
            }
            ExecutionEvent::LeaseLost { .. } | ExecutionEvent::CancellationDraining { .. } => {}
        }
    }
}

#[derive(Debug)]
struct Observed {
    tracker: PhaseTracker,
    progress: ProgressState,
    mode: RenderMode,
    drawn_at: Option<Instant>,
    printed_at: Instant,
    closed: bool,
}

impl Observed {
    fn observe(&mut self, event: &ExecutionEvent, now: Instant) {
        let lines = self.tracker.handle(event, now);
        if matches!(event, ExecutionEvent::RunFinished { .. }) {
            if !self.closed
                && self.mode == RenderMode::Plain
                && let Some(summary) = self.progress.summary(now)
            {
                progress::eprint_line(&format!("[progress] {summary}"));
            }
            self.close();
        }
        self.progress.observe(event, now);
        let mut printed = false;
        if progress::shows_line(self.mode, event) {
            for line in lines {
                progress::eprint_line(&line);
                printed = true;
            }
        }
        if printed
            || self
                .drawn_at
                .is_none_or(|at| now.saturating_duration_since(at) >= progress::BAR_INTERVAL)
        {
            self.draw(now);
        }
    }

    fn draw(&mut self, now: Instant) {
        if self.mode == RenderMode::Bar
            && !self.closed
            && let Some(status) = self
                .progress
                .status_within(now, progress::terminal_columns())
        {
            progress::draw_status(&status);
            self.drawn_at = Some(now);
        }
    }

    fn tick(&mut self, now: Instant) {
        if self.closed {
            return;
        }
        self.progress.sample(now);
        if self.mode == RenderMode::Plain
            && now.saturating_duration_since(self.printed_at) >= progress::PLAIN_INTERVAL
            && let Some(status) = self.progress.status(now)
        {
            progress::eprint_line(&format!("[progress] {status}"));
            self.printed_at = now;
        }
        self.draw(now);
    }

    fn close(&mut self) {
        if !self.closed && self.mode == RenderMode::Bar {
            progress::clear_status();
        }
        self.closed = true;
    }
}

fn lock(observed: &Mutex<Observed>) -> MutexGuard<'_, Observed> {
    observed.lock().unwrap_or_else(PoisonError::into_inner)
}

/// CLI-side observer wrapping a [`PhaseTracker`] and the progress renderer in an
/// [`EventEmitter`] callback.
///
/// Timing collection is always active (so `--json` runs still report `duration_ms` /
/// `timings`); what reaches `stderr` is decided by the [`RenderMode`].
#[derive(Debug)]
pub struct RunTimingObserver {
    observed: Arc<Mutex<Observed>>,
    ticker: Option<JoinHandle<()>>,
}

impl RunTimingObserver {
    /// Creates an observer whose monotonic clock starts at `started_at`. `executes` is
    /// `false` for `plan` / `--dry-run`. Must be called within a Tokio runtime for the
    /// time-driven modes.
    pub fn new(started_at: Instant, mode: RenderMode, executes: bool) -> Self {
        let observed = Arc::new(Mutex::new(Observed {
            tracker: PhaseTracker::new(started_at),
            progress: ProgressState::new(started_at, executes),
            mode,
            drawn_at: None,
            printed_at: started_at,
            closed: false,
        }));
        let ticker = matches!(mode, RenderMode::Plain | RenderMode::Bar).then(|| {
            let observed = Arc::clone(&observed);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(progress::BAR_INTERVAL);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    interval.tick().await;
                    lock(&observed).tick(Instant::now());
                }
            })
        });
        Self { observed, ticker }
    }

    /// Returns an [`EventEmitter`] that records phase timings for every [`ExecutionEvent`]
    /// and renders progress to `stderr`.
    pub fn emitter(&self) -> EventEmitter {
        let observed = Arc::clone(&self.observed);
        EventEmitter::from_callback(move |event| {
            lock(&observed).observe(&event, Instant::now());
        })
    }

    /// Clears the status line and finalizes the run at the current monotonic instant,
    /// returning the total duration and per-phase timings for the summary / JSON DTOs.
    pub fn finish(&self) -> RunTimings {
        let mut observed = lock(&self.observed);
        observed.close();
        observed.tracker.finish(Instant::now())
    }

    /// Clears the status line and formats the `[aborted] elapsed=...` stderr footer for runs
    /// that terminate with an error before completion (only printed in human-readable mode).
    pub fn aborted_footer(&self) -> String {
        let mut observed = lock(&self.observed);
        observed.close();
        observed.tracker.aborted_footer(Instant::now())
    }
}

impl Drop for RunTimingObserver {
    fn drop(&mut self) {
        if let Some(ticker) = self.ticker.take() {
            ticker.abort();
        }
        lock(&self.observed).close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use sumsync_model::{ExecutionEvent, RelPath, Side};

    use super::PhaseTracker;

    /// Single fixed monotonic reference point shared by every offset in every test. Every
    /// `instant_at` value is derived from this one instant (never a fresh `Instant::now()`
    /// per call), so exact-millisecond assertions are immune to OS scheduling jitter between
    /// helper invocations.
    fn base() -> Instant {
        static BASE: OnceLock<Instant> = OnceLock::new();
        *BASE.get_or_init(Instant::now)
    }

    /// Builds a deterministic monotonic instant `offset_ms` after the fixed reference point.
    fn instant_at(offset_ms: u64) -> Instant {
        base() + Duration::from_millis(offset_ms)
    }

    fn scan(side: Side, entries: usize) -> ExecutionEvent {
        ExecutionEvent::ScanProgress {
            side,
            entries_scanned: entries,
            entries_excluded: 0,
            in_progress: false,
        }
    }

    fn action_started(op_index: usize, path: &str) -> ExecutionEvent {
        ExecutionEvent::ActionStarted {
            op_index,
            op_id: format!("op-{op_index}"),
            path: RelPath::new(path).unwrap(),
        }
    }

    fn run_finished(status: &str) -> ExecutionEvent {
        ExecutionEvent::RunFinished {
            run_id: "run-1".to_owned(),
            status: status.to_owned(),
            files_copied: 1,
            files_moved: 0,
            files_deleted: 0,
            conflicts: 0,
        }
    }

    #[test]
    fn normal_plan_records_combined_scan_and_plan_phases() {
        let mut tracker = PhaseTracker::new(instant_at(0));

        // `plan` emits both ScanProgress events back-to-back after the concurrent scans
        // finish, then PlanReady; no lock, reconciliation, or RunFinished events fire.
        let lines = tracker.handle(&scan(Side::Left, 421_141), instant_at(500));
        assert!(lines.iter().any(|l| l == "[scan] Left: 421141 entries"));

        let lines = tracker.handle(&scan(Side::Right, 325), instant_at(2_000));
        assert!(lines.iter().any(|l| l == "[scan] Right: 325 entries"));
        assert!(lines.iter().any(|l| l == "[scan] complete (2s)"));

        let lines = tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 2,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(2_400),
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "[plan] actions=2 conflicts=0 issues=0 safety_violations=0 (400ms)")
        );

        let timings = tracker.finish(instant_at(2_400));
        assert_eq!(timings.duration_ms, 2_400);
        assert_eq!(timings.timings.reconcile_ms, None);
        assert_eq!(timings.timings.scan_ms, Some(2_000));
        assert_eq!(timings.timings.plan_ms, Some(400));
        assert_eq!(timings.timings.execute_ms, None);
    }

    #[test]
    fn normal_sync_records_lock_scan_plan_and_execute_phases() {
        let mut tracker = PhaseTracker::new(instant_at(0));

        let lines = tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 2,
            },
            instant_at(100),
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "[lock] acquired job=job-1 fencing_token=2")
        );

        // No reconciliation ran: the scan phase starts at lock acquisition.
        tracker.handle(&scan(Side::Left, 10), instant_at(600));
        let lines = tracker.handle(&scan(Side::Right, 3), instant_at(1_600));
        assert!(lines.iter().any(|l| l == "[scan] complete (1s)"));

        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 1,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(1_900),
        );
        tracker.handle(&action_started(0, "notes.txt"), instant_at(2_000));

        let lines = tracker.handle(&run_finished("completed"), instant_at(3_000));
        assert!(lines.iter().any(|l| l.contains(
            "[done] run=run-1 status=completed copied=1 moved=0 deleted=0 conflicts=0 duration=3s"
        )));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("(scan 1s, plan 300ms, execute 1s)"))
        );

        let timings = tracker.finish(instant_at(3_000));
        assert_eq!(timings.duration_ms, 3_000);
        assert_eq!(timings.timings.reconcile_ms, None);
        assert_eq!(timings.timings.scan_ms, Some(1_500));
        assert_eq!(timings.timings.plan_ms, Some(300));
        assert_eq!(timings.timings.execute_ms, Some(1_100));
    }

    #[test]
    fn sync_with_reconciliation_measures_reconcile_and_offsets_scan() {
        let mut tracker = PhaseTracker::new(instant_at(0));

        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(50),
        );

        let lines = tracker.handle(
            &ExecutionEvent::ReconciliationStarted {
                interrupted_run_id: "prev-run".to_owned(),
                pending_ops: 2,
            },
            instant_at(60),
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("[reconcile] recovering interrupted run=prev-run"))
        );

        let lines = tracker.handle(
            &ExecutionEvent::ReconciliationCompleted {
                reconciled: 2,
                resumable: 0,
                aborted: 0,
                failed: 0,
            },
            instant_at(260),
        );
        assert!(lines.iter().any(|l| {
            l.contains("[reconcile] done reconciled=2 resumable=0 aborted=0 failed=0 (200ms)")
        }));

        // Scan phase starts at ReconciliationCompleted, not at lock acquisition.
        tracker.handle(&scan(Side::Left, 10), instant_at(700));
        tracker.handle(&scan(Side::Right, 3), instant_at(1_200));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 1,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(1_400),
        );
        tracker.handle(
            &ExecutionEvent::ActionCompleted {
                op_index: 0,
                op_id: "op-0".to_owned(),
                path: RelPath::new("notes.txt").unwrap(),
            },
            instant_at(1_500),
        );
        tracker.handle(&run_finished("completed"), instant_at(1_800));

        let timings = tracker.finish(instant_at(1_800));
        assert_eq!(timings.duration_ms, 1_800);
        assert_eq!(timings.timings.reconcile_ms, Some(200));
        assert_eq!(timings.timings.scan_ms, Some(940));
        assert_eq!(timings.timings.plan_ms, Some(200));
        assert_eq!(timings.timings.execute_ms, Some(400));
    }

    #[test]
    fn safety_blocked_run_omits_execute_phase() {
        let mut tracker = PhaseTracker::new(instant_at(0));

        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(100),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(600));
        tracker.handle(&scan(Side::Right, 3), instant_at(1_100));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 2,
                conflicts: 0,
                issues: 0,
                safety_violations: 2,
                total_bytes: 0,
            },
            instant_at(1_500),
        );

        let lines = tracker.handle(
            &ExecutionEvent::SafetyBlocked {
                violations: Vec::new(),
            },
            instant_at(1_600),
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("[blocked] safety/plan guardrails prevented execution"))
        );

        // The runner still finalizes the run record (status=aborted) after SafetyBlocked.
        tracker.handle(&run_finished("aborted"), instant_at(1_700));

        let timings = tracker.finish(instant_at(1_700));
        assert_eq!(timings.duration_ms, 1_700);
        assert_eq!(timings.timings.scan_ms, Some(1_000));
        assert_eq!(timings.timings.plan_ms, Some(400));
        assert_eq!(timings.timings.execute_ms, None);

        let footer = tracker.aborted_footer(instant_at(1_700));
        assert_eq!(footer, "[aborted] elapsed=1s (scan 1s, plan 400ms)");
        assert!(!footer.contains("execute"));
    }

    #[test]
    fn early_abort_reports_elapsed_without_spurious_phases() {
        // Cancellation/lease loss during scanning: no PlanReady, no RunFinished.
        let mut tracker = PhaseTracker::new(instant_at(0));
        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(20),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(100));
        tracker.handle(&scan(Side::Right, 3), instant_at(300));

        let timings = tracker.finish(instant_at(600));
        assert_eq!(timings.duration_ms, 600);
        assert_eq!(timings.timings.scan_ms, Some(280));
        assert_eq!(timings.timings.plan_ms, None);
        assert_eq!(timings.timings.execute_ms, None);
        assert_eq!(
            tracker.aborted_footer(instant_at(600)),
            "[aborted] elapsed=600ms (scan 280ms)"
        );

        // Abort before the tracker even observed a lock: only the elapsed time is known.
        let bare = PhaseTracker::new(instant_at(0));
        assert_eq!(
            bare.aborted_footer(instant_at(150)),
            "[aborted] elapsed=150ms"
        );
    }

    #[test]
    fn abort_after_actions_started_counts_partial_execute_phase() {
        let mut tracker = PhaseTracker::new(instant_at(0));
        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(100),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(200));
        tracker.handle(&scan(Side::Right, 3), instant_at(400));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 3,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(500),
        );
        tracker.handle(&action_started(0, "notes.txt"), instant_at(550));

        // Run terminated via Err (Cancelled/LeaseLost) without RunFinished.
        let footer = tracker.aborted_footer(instant_at(900));
        assert_eq!(
            footer,
            "[aborted] elapsed=900ms (scan 300ms, plan 100ms, execute 400ms)"
        );
    }

    #[test]
    fn phase4_failure_without_action_events_still_counts_execute_phase() {
        let mut tracker = PhaseTracker::new(instant_at(0));
        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(100),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(200));
        tracker.handle(&scan(Side::Right, 3), instant_at(400));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 1,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(500),
        );

        // Phase 4 can fail before any `ActionStarted` event fires (e.g., deferred resumable
        // adoption failing during journal preparation); `RunStatus::Failed` after `PlanReady`
        // only occurs in Phase 4, so the execute phase must still be reported.
        tracker.handle(&run_finished("failed"), instant_at(900));

        let timings = tracker.finish(instant_at(900));
        assert_eq!(timings.duration_ms, 900);
        assert_eq!(timings.timings.plan_ms, Some(100));
        assert_eq!(timings.timings.execute_ms, Some(400));
    }

    #[test]
    fn aborted_run_without_actions_omits_execute_phase() {
        let mut tracker = PhaseTracker::new(instant_at(0));
        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(100),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(200));
        tracker.handle(&scan(Side::Right, 3), instant_at(400));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 0,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(500),
        );
        // Cancellation between PlanReady and execution start.
        tracker.handle(&run_finished("aborted"), instant_at(600));

        let timings = tracker.finish(instant_at(600));
        assert_eq!(timings.timings.plan_ms, Some(100));
        assert_eq!(timings.timings.execute_ms, None);
    }

    #[test]
    fn cancellation_draining_does_not_affect_phase_timings_and_emits_stderr_line() {
        let mut tracker = PhaseTracker::new(instant_at(0));
        tracker.handle(
            &ExecutionEvent::LockAcquired {
                job_id: "job-1".to_owned(),
                fencing_token: 1,
            },
            instant_at(100),
        );
        tracker.handle(&scan(Side::Left, 10), instant_at(200));
        tracker.handle(&scan(Side::Right, 3), instant_at(300));
        tracker.handle(
            &ExecutionEvent::PlanReady {
                actions: 10,
                conflicts: 0,
                issues: 0,
                safety_violations: 0,
                total_bytes: 0,
            },
            instant_at(400),
        );
        tracker.handle(&action_started(0, "a.bin"), instant_at(450));
        let lines = tracker.handle(
            &ExecutionEvent::CancellationDraining { in_flight: 3 },
            instant_at(500),
        );
        assert_eq!(
            lines,
            vec!["[cancel] Waiting for 3 in-flight operation(s) to finish...".to_owned()]
        );
        let timings = tracker.finish(instant_at(600));
        assert_eq!(timings.timings.execute_ms, Some(200));
    }
}
