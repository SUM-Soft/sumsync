//! Live progress rendering for `sumsync sync` / `plan` (`docs/specs/cli.md` §11.7).
//!
//! [`ProgressState`] is a pure accumulator over [`ExecutionEvent`]s (every observation takes an
//! explicit `now`), and the module-level writer functions own the single transient status line
//! on `stderr` so that permanent lines never garble it.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IsTerminal, Write as _};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sumsync_model::{ExecutionEvent, Side};

use crate::cli::ProgressArg;
use crate::format::format_duration;

/// Redraw interval of the interactive status line.
pub const BAR_INTERVAL: Duration = Duration::from_millis(200);
/// Interval between line-based progress updates.
pub const PLAIN_INTERVAL: Duration = Duration::from_secs(10);
const MIN_RATE_SPAN: Duration = Duration::from_millis(500);
/// Smoothing time constant of the byte rates and the overlap share.
const SMOOTHING: Duration = Duration::from_secs(20);
/// Longest time without a byte that counts against the bandwidth until longer gaps have been
/// seen, and the most a stall beyond the usual gap adds.
const MAX_SILENCE: Duration = Duration::from_secs(20);
/// Gaps between bytes remembered to tell the normal pace of chunked uploads from a stall.
const RECENT_GAPS: usize = 4;
/// Uninterrupted streaming after which it is booked without waiting for it to end, unless it may
/// still be the read of one chunk.
const CONTINUOUS_SPAN: Duration = Duration::from_secs(5);
/// History covered by the operation rates, and the fewest completion groups it keeps.
const OPS_HORIZON: Duration = Duration::from_secs(60);
const MIN_MARKS: usize = 5;
/// Completions this close together count as one group.
const GROUP_SPAN: Duration = Duration::from_secs(1);
/// Smallest file whose transfer is bandwidth-bound rather than latency-bound.
const BULK_BYTES: u64 = 1024 * 1024;
/// Share of recent bulk time with a bulk file awaiting completion at 100% above which
/// end-to-end bulk completion throughput is preferred over streaming throughput.
const BULK_COMMIT_SHARE: f64 = 0.1;
const DEFAULT_COLUMNS: usize = 80;
/// Columns a compacted status line keeps free for the active file on narrow terminals.
const MIN_FILE_WIDTH: usize = 10;
/// Time without byte progress after which the displayed operation shows how long it waits.
const STALL_AFTER: Duration = Duration::from_secs(3);

/// How progress is rendered for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderMode {
    /// `--json`: nothing on `stderr`.
    Silent,
    /// `--progress never`: only warnings, errors, safety, lease, and cancellation lines.
    Never,
    /// Permanent lines only; no `\r` or ANSI sequences.
    Plain,
    /// In-place status line on a terminal.
    Bar,
}

/// What kind of `stderr` progress would be written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StderrKind {
    /// Not a terminal, or `--non-interactive`.
    NonInteractive,
    /// A terminal with `TERM=dumb`.
    DumbTerminal,
    Terminal,
}

/// Resolves `--progress` against the environment. [`RenderMode::Bar`] requires an interactive
/// `stderr`, whatever was requested.
pub fn resolve_mode(requested: ProgressArg, json: bool, stderr: StderrKind) -> RenderMode {
    if json {
        return RenderMode::Silent;
    }
    match (requested, stderr) {
        (ProgressArg::Never, _) => RenderMode::Never,
        (ProgressArg::Bar, StderrKind::Terminal | StderrKind::DumbTerminal)
        | (ProgressArg::Auto, StderrKind::Terminal) => RenderMode::Bar,
        (ProgressArg::Auto | ProgressArg::Bar | ProgressArg::Plain, _) => RenderMode::Plain,
    }
}

/// [`resolve_mode`] against the current process environment.
pub fn mode_from_env(requested: ProgressArg, json: bool, non_interactive: bool) -> RenderMode {
    let stderr = if non_interactive || !io::stderr().is_terminal() {
        StderrKind::NonInteractive
    } else if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
        StderrKind::DumbTerminal
    } else {
        StderrKind::Terminal
    };
    resolve_mode(requested, json, stderr)
}

/// Whether the permanent line rendered for `event` is printed in `mode`. Per-operation
/// completion lines are replaced by the aggregate progress indicator.
pub fn shows_line(mode: RenderMode, event: &ExecutionEvent) -> bool {
    match mode {
        RenderMode::Silent => false,
        RenderMode::Never => matches!(
            event,
            ExecutionEvent::LeaseLost { .. }
                | ExecutionEvent::SkippedConcurrentModification { .. }
                | ExecutionEvent::VerificationFailed { .. }
                | ExecutionEvent::ActionFailed { .. }
                | ExecutionEvent::SafetyBlocked { .. }
                | ExecutionEvent::CancellationDraining { .. }
        ),
        RenderMode::Plain | RenderMode::Bar => !matches!(
            event,
            ExecutionEvent::ActionCompleted { .. } | ExecutionEvent::ActionCancelled { .. }
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Reconcile,
    Scan,
    Plan,
    Sync,
    Done,
}

#[derive(Debug)]
struct ActiveOp {
    op_id: String,
    path: String,
    transferred: u64,
    total: u64,
    /// `(bytes_hashed, resume_offset)` from re-reading a resumed upload's prefix until its first
    /// new bytes.
    hashing: Option<(u64, u64)>,
    /// Already-uploaded prefix from a resumed upload; excluded from throughput metrics.
    resumed: u64,
    /// When the operation started or last moved bytes.
    moved_at: Instant,
}

impl ActiveOp {
    /// An operation of unknown size is not bulk.
    fn is_bulk(&self) -> bool {
        self.total >= BULK_BYTES
    }

    fn waiting(&self, now: Instant) -> Option<Duration> {
        let idle = now.saturating_duration_since(self.moved_at);
        (idle >= STALL_AFTER).then_some(idle)
    }
}

/// Amount per second over the time it was fed: the plain average at first, then exponentially
/// forgetting what is older than about [`SMOOTHING`].
#[derive(Debug, Clone, Default)]
struct Average {
    secs: f64,
    amount: f64,
}

impl Average {
    fn add(&mut self, elapsed: Duration, amount: f64) {
        self.secs += elapsed.as_secs_f64();
        self.amount += amount;
        let limit = SMOOTHING.as_secs_f64();
        if self.secs > limit {
            self.amount *= limit / self.secs;
            self.secs = limit;
        }
    }

    fn rate(&self) -> Option<f64> {
        (self.secs >= MIN_RATE_SPAN.as_secs_f64()).then_some(self.amount / self.secs)
    }
}

/// Operation rate measured from one completion group to another, so that workers finishing in
/// batches do not make it oscillate between batches.
#[derive(Debug, Clone)]
struct OpsMeter {
    /// The totals now.
    total: Mark,
    /// The totals at the start and after each completion group.
    marks: VecDeque<Mark>,
    group_started: Option<Duration>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Mark {
    clock: Duration,
    ops: usize,
    /// Part of `clock` that was operation overhead rather than bulk transfer alone.
    overhead: Duration,
}

impl Default for OpsMeter {
    fn default() -> Self {
        Self {
            total: Mark::default(),
            marks: VecDeque::from([Mark::default()]),
            group_started: None,
        }
    }
}

impl OpsMeter {
    fn open_group(&self) -> Option<Duration> {
        self.group_started
            .filter(|&at| self.total.clock.saturating_sub(at) < GROUP_SPAN)
    }

    fn add(&mut self, elapsed: Duration, overhead: Duration, ops: usize) {
        self.total.clock += elapsed;
        self.total.overhead += overhead;
        if ops == 0 {
            return;
        }
        self.total.ops += ops;
        if self.open_group().is_some() {
            self.marks.pop_back();
        } else {
            self.group_started = Some(self.total.clock);
        }
        self.marks.push_back(self.total);
        while self.marks.len() > MIN_MARKS
            && self.total.clock.saturating_sub(self.marks[1].clock) >= OPS_HORIZON
        {
            self.marks.pop_front();
        }
    }

    /// [`Self::rate`], but `None` while the very first group is still arriving.
    fn settled_rate(&self) -> Option<f64> {
        let first_group_open = self.marks.len() == 2 && self.open_group().is_some();
        self.rate().filter(|_| !first_group_open)
    }

    /// The ends of the measured span and the number of finished groups in it, or `None` while
    /// only the totals can be measured.
    fn span(&self) -> Option<(Mark, Mark, usize)> {
        // A group that is still arriving would be measured as a fraction of its size.
        let closed = self.marks.len() - usize::from(self.open_group().is_some());
        let last = self.marks[closed.saturating_sub(1)];
        (closed >= 2 && last.clock >= GROUP_SPAN).then(|| (self.marks[0], last, closed))
    }

    /// Share of the measured span that was operation overhead.
    fn overhead_share(&self) -> f64 {
        let (first, last) = self.span().map_or_else(
            || (Mark::default(), self.total),
            |(first, last, _)| (first, last),
        );
        let overhead = last.overhead.saturating_sub(first.overhead);
        if overhead < MIN_RATE_SPAN {
            return 0.0;
        }
        overhead.as_secs_f64() / last.clock.saturating_sub(first.clock).as_secs_f64()
    }

    #[allow(clippy::cast_precision_loss)]
    fn rate(&self) -> Option<f64> {
        if self.total.clock < MIN_RATE_SPAN {
            return None;
        }
        let Some((first, last, closed)) = self.span() else {
            return Some(self.total.ops as f64 / self.total.clock.as_secs_f64());
        };
        let longest_gap = self
            .marks
            .iter()
            .zip(self.marks.iter().skip(1))
            .take(closed - 1)
            .map(|(a, b)| b.clock.saturating_sub(a.clock))
            .max()
            .unwrap_or_default();
        // Silence well beyond the usual gap between groups is a slowdown.
        let overdue = self
            .open_group()
            .unwrap_or(self.total.clock)
            .saturating_sub(last.clock)
            .saturating_sub(longest_gap * 2);
        let span = last.clock.saturating_sub(first.clock) + overdue;
        Some((last.ops - first.ops) as f64 / span.as_secs_f64())
    }
}

/// What finished and moved, split into small and bulk files.
#[derive(Debug, Clone, Copy, Default)]
struct ByClass {
    small_ops: usize,
    /// Summed sizes of the finished files of each class.
    small_size: u64,
    bulk_size: u64,
    /// Summed sizes of successfully completed bulk files (excludes failed/skipped/cancelled).
    bulk_completed_size: u64,
    /// Bytes sent for bulk files; only grows, so a retried stream counts again.
    bulk_moved: u64,
}

/// Bulk bytes reported in quick succession, booked in `bandwidth` together with the time they
/// took: a chunked upload reports a whole chunk at once after waiting for the previous one.
#[derive(Debug, Clone, Copy, Default)]
struct Burst {
    time: Duration,
    bytes: u64,
    /// Time over which the reports arrived, apart from a measured wait before the first.
    span: Duration,
    /// The wait before these bytes was booked as overhead.
    unseen_wait: bool,
    /// How much of the wait before these bytes was a stall beyond the usual gap.
    stall: Duration,
}

impl Burst {
    /// Whether `bytes` over `time` measure anything once a wait follows. Bytes reported at once
    /// after an unmeasured wait do not: the next burst is booked with the wait after them.
    fn is_measured(self) -> bool {
        !self.unseen_wait || self.span >= GROUP_SPAN
    }
}

/// Per-operation active bulk duration and pre-/post-100% silence.
#[derive(Debug, Clone, Copy, Default)]
struct BulkOpTime {
    /// Fair-share active bulk seconds accumulated by this operation (excess pre-100% and
    /// post-100% stalls capped to `max(MAX_SILENCE, usual_gap)`).
    secs: f64,
    /// Continuous time this operation has gone without advancing bytes while `< 100%`.
    stream_silent: Duration,
    /// Continuous time this operation has spent at 100% awaiting commit/upload completion.
    commit_silent: Duration,
}

/// Throughput measurements of the sync phase.
///
/// Bandwidth is measured from the bytes of bulk files while they are in flight, per-operation
/// overhead over the time not spent on bulk files alone. How often both ran at once decides how
/// the two resulting durations combine.
#[derive(Debug, Clone)]
struct Estimator {
    at: Instant,
    done_ops: usize,
    new_bytes: u64,
    by_class: ByClass,
    /// Time the bulk transfers in flight have gone without moving a byte; not yet counted in
    /// `bandwidth`.
    silent: Duration,
    gaps: [Duration; RECENT_GAPS],
    /// Bulk bytes not yet folded into `bandwidth`.
    burst: Option<Burst>,
    /// Time and bytes of the uninterrupted streaming since the last wait.
    streamed: Duration,
    streamed_bytes: u64,
    /// Bytes streamed between the last two waits, the size a chunk can be expected to have.
    chunk: u64,
    /// All completions over elapsed time.
    ops: OpsMeter,
    /// Small completions over the overhead time.
    small: OpsMeter,
    small_at: Option<Instant>,
    bytes: Average,
    bandwidth: Average,
    /// Per-operation fair-share active bulk time and commit-wait silence.
    bulk_ops: HashMap<String, BulkOpTime>,
    /// Fair-share bulk seconds accumulated by completions at the current timestamp, flushed
    /// together with `bulk_pending_bytes` so concurrent completions scale identically.
    bulk_pending_secs: f64,
    /// Completed newly transferred bulk bytes accumulated at the current timestamp.
    bulk_pending_bytes: u64,
    /// Successfully completed newly transferred bulk bytes over fair-share active bulk time
    /// (including capped post-100% commit/upload waits).
    bulk_e2e: Average,
    /// Share of bulk time during which at least one bulk file was at 100% awaiting completion.
    bulk_at_100_share: Average,
    /// Share of the overhead time during which a bulk file was in flight too.
    overlap: Average,
}

impl Estimator {
    fn new(now: Instant) -> Self {
        Self {
            at: now,
            done_ops: 0,
            new_bytes: 0,
            by_class: ByClass::default(),
            silent: Duration::ZERO,
            gaps: [Duration::ZERO; RECENT_GAPS],
            burst: None,
            streamed: Duration::ZERO,
            streamed_bytes: 0,
            chunk: 0,
            ops: OpsMeter::default(),
            small: OpsMeter::default(),
            small_at: None,
            bytes: Average::default(),
            bandwidth: Average::default(),
            bulk_ops: HashMap::new(),
            bulk_pending_secs: 0.0,
            bulk_pending_bytes: 0,
            bulk_e2e: Average::default(),
            bulk_at_100_share: Average::default(),
            overlap: Average::default(),
        }
    }

    /// Credits `elapsed` across all active non-hashing bulk operations that are still within
    /// their silence cap (`elapsed / uncapped_count`), capping excess pre-100% and post-100%
    /// stalls beyond `max(MAX_SILENCE, usual_gap)`.
    #[allow(clippy::cast_precision_loss)]
    fn accrue_bulk_ops(&mut self, elapsed: Duration, active: &[ActiveOp]) {
        if elapsed.is_zero() {
            return;
        }
        let limit = MAX_SILENCE.max(self.usual_gap());
        let mut updates: Vec<(&str, Duration)> = Vec::new();
        for op in active {
            if op.hashing.is_some() || !op.is_bulk() {
                continue;
            }
            let entry = self.bulk_ops.entry(op.op_id.clone()).or_default();
            let prev = if op.transferred >= op.total {
                entry.stream_silent = Duration::ZERO;
                entry.commit_silent
            } else {
                entry.commit_silent = Duration::ZERO;
                entry.stream_silent
            };
            let next = prev + elapsed;
            if op.transferred >= op.total {
                entry.commit_silent = next;
            } else {
                entry.stream_silent = next;
            }
            let counted = next.min(limit).saturating_sub(prev.min(limit));
            if !counted.is_zero() {
                updates.push((op.op_id.as_str(), counted));
            }
        }
        if updates.is_empty() {
            return;
        }
        let share = 1.0 / updates.len() as f64;
        for (op_id, counted) in updates {
            if let Some(entry) = self.bulk_ops.get_mut(op_id) {
                entry.secs += counted.as_secs_f64() * share;
            }
        }
    }

    /// Resets per-operation pre-100% silence after byte progress advances.
    fn reset_bulk_stream_silence(&mut self, op_id: &str) {
        if let Some(entry) = self.bulk_ops.get_mut(op_id) {
            entry.stream_silent = Duration::ZERO;
        }
    }

    /// Resets both pre-100% and post-100% silence when an operation returns to re-hashing.
    fn reset_bulk_op_silence(&mut self, op_id: &str) {
        if let Some(entry) = self.bulk_ops.get_mut(op_id) {
            entry.stream_silent = Duration::ZERO;
            entry.commit_silent = Duration::ZERO;
        }
    }

    /// Drops tracking for an active bulk operation that failed, cancelled, or was skipped.
    fn drop_bulk_op(&mut self, op_id: &str) {
        self.bulk_ops.remove(op_id);
    }

    /// Records a successfully completed bulk operation's fair-share active time and newly
    /// transferred byte count into the pending batch for the current timestamp.
    fn complete_bulk_op(&mut self, op_id: &str, new_bytes: u64) {
        if let Some(op_time) = self.bulk_ops.remove(op_id)
            && new_bytes > 0
        {
            self.bulk_pending_secs += op_time.secs;
            self.bulk_pending_bytes = self.bulk_pending_bytes.saturating_add(new_bytes);
            if op_time.commit_silent >= GROUP_SPAN {
                let limit = MAX_SILENCE.max(self.usual_gap());
                self.remember_gap(op_time.commit_silent.min(limit));
            }
        }
    }

    /// Books the time since the previous call to `activity`. `first_bulk_bytes` credits bytes
    /// of a bulk file that was not yet known to be one during that time.
    #[allow(clippy::cast_precision_loss)]
    fn account(
        &mut self,
        now: Instant,
        activity: Activity,
        first_bulk_bytes: bool,
        done_ops: usize,
        new_bytes: u64,
        by_class: ByClass,
    ) {
        let elapsed = now.saturating_duration_since(self.at);
        let ops = done_ops.saturating_sub(self.done_ops);
        let small_ops = by_class.small_ops.saturating_sub(self.by_class.small_ops);
        // A retried stream lowers the count; what it sends again is counted again.
        let bytes = new_bytes.saturating_sub(self.new_bytes);
        let bulk_bytes = by_class.bulk_moved.saturating_sub(self.by_class.bulk_moved);
        self.at = self.at.max(now);
        self.done_ops = done_ops;
        self.new_bytes = new_bytes;
        self.by_class = by_class;
        self.bytes.add(elapsed, bytes as f64);

        // Flush any bulk completion batch accumulated at the previous timestamp before booking
        // new completions, so simultaneous completions scale together as one sample.
        if elapsed > Duration::ZERO && self.bulk_pending_bytes > 0 {
            self.bulk_e2e.add(
                Duration::from_secs_f64(self.bulk_pending_secs),
                self.bulk_pending_bytes as f64,
            );
            self.bulk_pending_secs = 0.0;
            self.bulk_pending_bytes = 0;
        }

        if activity.bulk() {
            let at_100 = if activity.bulk_at_100 {
                elapsed.as_secs_f64()
            } else {
                0.0
            };
            self.bulk_at_100_share.add(elapsed, at_100);
        }

        // Streaming silence is strictly isolated from post-100% commit-wait silence so neither
        // leaks into the other's burst/gap tracking.
        if !activity.bulk_streaming {
            self.fold_burst();
            (self.streamed, self.streamed_bytes) = (Duration::ZERO, 0);
            self.silent = Duration::ZERO;
            if first_bulk_bytes {
                self.bandwidth.add(Duration::ZERO, bulk_bytes as f64);
            } else if bulk_bytes > 0 {
                self.burst = Some(Burst {
                    unseen_wait: true,
                    span: elapsed,
                    ..Burst::default()
                });
            }
        } else if bulk_bytes == 0 {
            self.silent += elapsed;
        } else {
            self.add_bulk(elapsed, bulk_bytes);
        }

        let other = if activity.other {
            elapsed
        } else {
            Duration::ZERO
        };
        self.ops.add(elapsed, other, ops);
        self.small.add(other, Duration::ZERO, small_ops);
        if small_ops > 0 {
            self.small_at = Some(self.at);
        }
        let shared = if activity.bulk() {
            other.as_secs_f64()
        } else {
            0.0
        };
        self.overlap.add(other, shared);
    }

    /// Books bytes of a bulk file, and the time since the previous ones, to the current burst.
    fn add_bulk(&mut self, elapsed: Duration, bytes: u64) {
        // A stall counts only up to the limit.
        let gap = self.silent + elapsed;
        let counted = elapsed + self.silent.min(MAX_SILENCE.max(self.usual_gap()));
        let stall = self
            .silent
            .saturating_sub(self.usual_gap())
            .min(MAX_SILENCE);
        self.silent = Duration::ZERO;
        let waited = gap >= GROUP_SPAN;
        if waited {
            self.fold_burst();
            self.remember_gap(gap);
            self.chunk = self.streamed_bytes;
            (self.streamed, self.streamed_bytes) = (Duration::ZERO, 0);
            self.burst = Some(Burst {
                stall,
                ..Burst::default()
            });
        }
        self.streamed_bytes = self.streamed_bytes.saturating_add(bytes);
        let burst = self.burst.get_or_insert_default();
        burst.time += counted;
        burst.bytes = burst.bytes.saturating_add(bytes);
        if !waited {
            burst.span += gap;
            let span = burst.span;
            self.streamed += gap;
            if self.streamed >= self.longest_gap() {
                self.gaps = [Duration::ZERO; RECENT_GAPS];
            }
            // Reading a chunk from a slow source takes long too: keep it with the wait before
            // it for as long as it may still be one chunk.
            let past_chunk = self.streamed_bytes > self.chunk.saturating_add(self.chunk / 4);
            if span >= CONTINUOUS_SPAN && (past_chunk || self.longest_gap().is_zero()) {
                self.fold_burst();
            }
        }
    }

    /// Ends the current burst, keeping what it measures.
    #[allow(clippy::cast_precision_loss)]
    fn fold_burst(&mut self) {
        if let Some(burst) = self.burst.take()
            && burst.is_measured()
        {
            self.bandwidth.add(burst.time, burst.bytes as f64);
        }
    }

    fn remember_gap(&mut self, gap: Duration) {
        self.gaps.rotate_left(1);
        self.gaps[RECENT_GAPS - 1] = gap;
    }

    fn longest_gap(&self) -> Duration {
        self.gaps.iter().copied().max().unwrap_or_default()
    }

    /// The bandwidth including the current burst if that is measured. A burst still arriving
    /// after a wait is left out: part of it would be measured against all of the wait.
    #[allow(clippy::cast_precision_loss)]
    fn current_bandwidth(&self) -> Average {
        let mut before = self.bandwidth.clone();
        let Some(burst) = self.burst.filter(|burst| burst.is_measured()) else {
            return before;
        };
        let mut with = before.clone();
        with.add(burst.time, burst.bytes as f64);
        if self.silent >= GROUP_SPAN {
            return with;
        }
        let complete =
            burst.span >= self.longest_gap().max(GROUP_SPAN) || burst.bytes >= self.chunk;
        let known = before.rate().is_some();
        before.add(burst.stall, 0.0);
        // Part of a burst that lowers the rate no further than the stall did is no harm.
        if complete || (known && with.rate() >= before.rate()) {
            with
        } else {
            before
        }
    }

    /// The longest gap between bytes that is still the normal pace, going by the recent ones.
    fn usual_gap(&self) -> Duration {
        self.longest_gap() * 3 / 2
    }

    /// Time the remaining operations take beside their bulk bytes. While small files are
    /// completing at a known rate, only that rate counts and the bulk files still to come are
    /// left to the bandwidth. Otherwise every operation is charged its recent share of overhead,
    /// or all of its time while there is no bandwidth to account for the bytes.
    #[allow(clippy::cast_precision_loss)]
    fn overhead_secs(
        &self,
        remaining_ops: f64,
        remaining_bytes: u64,
        has_transfer: bool,
    ) -> Option<f64> {
        let small_rate = self
            .small_at
            .filter(|&at| self.at.saturating_duration_since(at) < SMOOTHING)
            .and_then(|_| self.small.settled_rate())
            .filter(|&rate| rate > 0.0);
        let Some(small_rate) = small_rate else {
            let share = if has_transfer {
                self.ops.overhead_share()
            } else {
                1.0
            };
            let rate = self.ops.settled_rate().filter(|&rate| rate > 0.0)?;
            return Some(remaining_ops * share / rate);
        };
        let ByClass {
            small_ops,
            small_size,
            bulk_size,
            ..
        } = self.by_class;
        let bulk_ops = self.done_ops.saturating_sub(small_ops);
        let mut remaining_bulk = 0.0;
        if bulk_ops > 0 {
            let small_mean = small_size as f64 / small_ops.max(1) as f64;
            let bulk_mean = bulk_size as f64 / bulk_ops as f64;
            let by_bytes = (remaining_bytes as f64 - remaining_ops * small_mean).max(0.0)
                / (bulk_mean - small_mean);
            // Files much larger than those seen must not explain away the small ones.
            let by_share = remaining_ops * bulk_ops as f64 / self.done_ops as f64;
            remaining_bulk = by_bytes.min(by_share);
        }
        Some((remaining_ops - remaining_bulk) / small_rate)
    }

    /// Throughput used for `remaining_bytes / bandwidth` in [`Self::eta`]. Prefers end-to-end
    /// bulk completion throughput when streaming bandwidth is unavailable or when bulk transfers
    /// spend a material share of time at 100% awaiting commit/upload completion.
    #[allow(clippy::cast_precision_loss)]
    fn effective_bandwidth(&self) -> Average {
        let mut streaming = self.current_bandwidth();
        let usual = self.usual_gap();
        let stream_stall = self.silent.saturating_sub(usual).min(MAX_SILENCE);
        let commit_silent = self
            .bulk_ops
            .values()
            .map(|op| op.commit_silent)
            .max()
            .unwrap_or(Duration::ZERO);
        let commit_stall = commit_silent.saturating_sub(usual).min(MAX_SILENCE);
        let mut e2e = self.bulk_e2e.clone();
        if self.bulk_pending_bytes > 0 {
            e2e.add(
                Duration::from_secs_f64(self.bulk_pending_secs),
                self.bulk_pending_bytes as f64,
            );
        }
        let streaming_known = streaming.rate().is_some();
        let e2e_known = e2e.rate().is_some();
        let commit_heavy = self
            .bulk_at_100_share
            .rate()
            .is_some_and(|share| share >= BULK_COMMIT_SHARE);
        let stall = commit_stall.max(stream_stall);
        if e2e_known && (!streaming_known || commit_heavy) {
            e2e.add(stall, 0.0);
            e2e
        } else {
            // Only apply commit_stall once streaming bandwidth is already measured so an
            // unmeasured `< MIN_RATE_SPAN` accumulator is not promoted during a commit wait.
            let applied = if streaming_known { stall } else { stream_stall };
            streaming.add(applied, 0.0);
            streaming
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn eta(&self, remaining_ops: usize, remaining_bytes: u64) -> Option<Duration> {
        self.ops.rate()?;
        // A silence beyond the usual gap lowers the rate, by a bounded factor.
        let bandwidth = self.effective_bandwidth();
        let transfer = bandwidth
            .rate()
            .filter(|&rate| rate > 0.0 && remaining_bytes > 0)
            .map(|rate| remaining_bytes as f64 / rate);
        let overhead =
            self.overhead_secs(remaining_ops as f64, remaining_bytes, transfer.is_some());
        let secs = match (overhead, transfer) {
            (None, None) => return None,
            // In sequence the two durations add up; side by side the longer one decides.
            (Some(overhead), Some(transfer)) => {
                let overlap = self.overlap.rate().unwrap_or(0.0).clamp(0.0, 1.0);
                overhead.max(transfer) + (1.0 - overlap) * overhead.min(transfer)
            }
            (overhead, transfer) => overhead.or(transfer).unwrap_or(0.0),
        };
        Duration::try_from_secs_f64(secs).ok()
    }
}

/// What the active operations spend time on. None while only resumed prefixes are re-read.
#[derive(Debug, Clone, Copy)]
struct Activity {
    /// A bulk file is still reading/streaming bytes (`transferred < total`).
    bulk_streaming: bool,
    /// A bulk file is at 100% awaiting commit/upload completion.
    bulk_at_100: bool,
    /// Something else than bulk transfers is going on: a small file, or idling.
    other: bool,
}

impl Activity {
    /// Whether any bulk file is in flight (including while awaiting commit/upload completion).
    fn bulk(self) -> bool {
        self.bulk_streaming || self.bulk_at_100
    }
}

/// Aggregated progress of one run.
#[derive(Debug)]
pub struct ProgressState {
    executes: bool,
    phase: Phase,
    phase_started: Instant,
    pending_reconcile: usize,
    scanned: [usize; 2],
    scans_finished: usize,
    total_ops: usize,
    done_ops: usize,
    total_bytes: u64,
    done_bytes: u64,
    /// Part of `done_bytes` uploaded by an earlier run; excluded from the byte rate.
    resumed_bytes: u64,
    by_class: ByClass,
    /// In-flight operations, most recently active last.
    active: Vec<ActiveOp>,
    indices: HashMap<String, usize>,
    /// Present from the start of the sync phase.
    estimator: Option<Estimator>,
}

impl ProgressState {
    /// `executes` is `false` for `plan` / `--dry-run`, which end at `PlanReady`.
    pub fn new(now: Instant, executes: bool) -> Self {
        Self {
            executes,
            phase: Phase::Idle,
            phase_started: now,
            pending_reconcile: 0,
            scanned: [0; 2],
            scans_finished: 0,
            total_ops: 0,
            done_ops: 0,
            total_bytes: 0,
            done_bytes: 0,
            resumed_bytes: 0,
            by_class: ByClass::default(),
            active: Vec::new(),
            indices: HashMap::new(),
            estimator: None,
        }
    }

    fn enter(&mut self, phase: Phase, now: Instant) {
        if self.phase != phase {
            self.phase = phase;
            self.phase_started = now;
        }
    }

    pub fn observe(&mut self, event: &ExecutionEvent, now: Instant) {
        let before = self.activity();
        // Credit elapsed time to the bulk operations that were active before this event.
        if let Some(estimator) = &mut self.estimator {
            let elapsed = now.saturating_duration_since(estimator.at);
            estimator.accrue_bulk_ops(elapsed, &self.active);
        }
        // An operation whose first bytes waited since its start has that wait, transfer
        // included, booked as overhead already; counting the bytes again would inflate the
        // bandwidth.
        let waited = matches!(event, ExecutionEvent::TransferProgress { op_id, .. }
            if self.indices.get(op_id).is_some_and(|&index| self.active[index].moved_at < now));
        let finished = match event {
            ExecutionEvent::ActionCompleted { op_id, .. } => Some((op_id.as_str(), true)),
            ExecutionEvent::ActionFailed { op_id, .. }
            | ExecutionEvent::SkippedConcurrentModification { op_id, .. }
            | ExecutionEvent::ActionCancelled { op_id, .. } => Some((op_id.as_str(), false)),
            _ => None,
        };
        let completed_bulk_id = finished.filter(|&(_, ok)| ok).map(|(id, _)| id);
        let prev_completed_size = self.by_class.bulk_completed_size;
        if let Some(estimator) = &mut self.estimator {
            match event {
                ExecutionEvent::ResumeHashProgress { op_id, .. } => {
                    estimator.reset_bulk_op_silence(op_id);
                }
                ExecutionEvent::TransferProgress {
                    op_id,
                    bytes_transferred,
                    ..
                } if self
                    .indices
                    .get(op_id)
                    .is_some_and(|&index| self.active[index].transferred != *bytes_transferred) =>
                {
                    estimator.reset_bulk_stream_silence(op_id);
                }
                _ => {}
            }
            if let Some((op_id, false)) = finished {
                estimator.drop_bulk_op(op_id);
            }
        }
        self.apply(event, now);
        // Elapsed time belongs to what ran before the event.
        let first_bulk_bytes = !waited && self.activity().bulk_streaming;
        self.account(now, before, first_bulk_bytes);
        if let Some(op_id) = completed_bulk_id
            && let Some(estimator) = &mut self.estimator
        {
            let new_bytes = self
                .by_class
                .bulk_completed_size
                .saturating_sub(prev_completed_size);
            estimator.complete_bulk_op(op_id, new_bytes);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply(&mut self, event: &ExecutionEvent, now: Instant) {
        match event {
            ExecutionEvent::LockAcquired { .. }
            | ExecutionEvent::ReconciliationCompleted { .. } => self.enter(Phase::Scan, now),
            ExecutionEvent::ReconciliationStarted { pending_ops, .. } => {
                self.pending_reconcile = *pending_ops;
                self.enter(Phase::Reconcile, now);
            }
            ExecutionEvent::ScanProgress {
                side,
                entries_scanned,
                in_progress,
                ..
            } => {
                self.enter(Phase::Scan, now);
                self.scanned[usize::from(*side == Side::Right)] = *entries_scanned;
                if !in_progress {
                    self.scans_finished += 1;
                    if self.scans_finished == 2 {
                        self.enter(Phase::Plan, now);
                    }
                }
            }
            ExecutionEvent::PlanReady {
                actions,
                total_bytes,
                ..
            } => {
                self.total_ops = *actions;
                self.total_bytes = *total_bytes;
                if self.executes {
                    self.enter(Phase::Sync, now);
                    self.estimator = Some(Estimator::new(now));
                } else {
                    self.enter(Phase::Done, now);
                }
            }
            ExecutionEvent::ActionStarted { op_id, path, .. } => {
                self.active_op(op_id, path.as_str(), now);
            }
            ExecutionEvent::TransferProgress {
                op_id,
                path,
                bytes_transferred,
                total_bytes,
            } => {
                let mut op = self.take_op(op_id, path.as_str(), now);
                if *bytes_transferred != op.transferred {
                    op.moved_at = now;
                }
                // A retried stream restarts from a lower offset.
                self.done_bytes = self
                    .done_bytes
                    .saturating_sub(op.transferred)
                    .saturating_add(*bytes_transferred);
                if *bytes_transferred < op.resumed {
                    op.resumed = *bytes_transferred;
                }
                op.total = *total_bytes;
                if op.is_bulk() {
                    self.by_class.bulk_moved = self
                        .by_class
                        .bulk_moved
                        .saturating_add(bytes_transferred.saturating_sub(op.transferred));
                }
                op.transferred = *bytes_transferred;
                op.hashing = None;
                self.push_op(op);
            }
            ExecutionEvent::ResumeHashProgress {
                op_id,
                path,
                bytes_hashed,
                resume_offset,
                total_bytes,
            } => {
                let mut op = self.take_op(op_id, path.as_str(), now);
                op.moved_at = now;
                op.total = *total_bytes;
                // Kept until the first new bytes, so that those are treated like the first
                // bytes of any other file.
                op.hashing = Some((*bytes_hashed, *resume_offset));
                if bytes_hashed >= resume_offset {
                    let delta = resume_offset.saturating_sub(op.transferred);
                    self.done_bytes = self
                        .done_bytes
                        .saturating_sub(op.transferred)
                        .saturating_add(*resume_offset);
                    self.resumed_bytes = self.resumed_bytes.saturating_add(delta);
                    op.resumed = op.resumed.saturating_add(delta).min(*resume_offset);
                    op.transferred = *resume_offset;
                }
                self.push_op(op);
            }
            ExecutionEvent::ActionCompleted { op_id, .. } => {
                let op = self.remove_op(op_id);
                if let Some(op) = &op {
                    let unreported = op.total.saturating_sub(op.transferred);
                    self.done_bytes = self.done_bytes.saturating_add(unreported);
                    if op.is_bulk() {
                        self.by_class.bulk_moved =
                            self.by_class.bulk_moved.saturating_add(unreported);
                        self.by_class.bulk_completed_size = self
                            .by_class
                            .bulk_completed_size
                            .saturating_add(op.total.saturating_sub(op.resumed));
                    }
                }
                self.finish_op(op.as_ref());
            }
            ExecutionEvent::ActionFailed { op_id, .. }
            | ExecutionEvent::SkippedConcurrentModification { op_id, .. } => {
                let op = self.remove_op(op_id);
                self.finish_op(op.as_ref());
            }
            ExecutionEvent::ActionCancelled { op_id, .. } => {
                self.remove_op(op_id);
            }
            ExecutionEvent::RunFinished { .. } => self.enter(Phase::Done, now),
            ExecutionEvent::LeaseLost { .. }
            | ExecutionEvent::VerificationFailed { .. }
            | ExecutionEvent::SafetyBlocked { .. }
            | ExecutionEvent::CancellationDraining { .. } => {}
        }
    }

    fn finish_op(&mut self, op: Option<&ActiveOp>) {
        self.done_ops += 1;
        let size = op.map_or(0, |op| op.total);
        let by_class = &mut self.by_class;
        if op.is_some_and(ActiveOp::is_bulk) {
            by_class.bulk_size = by_class.bulk_size.saturating_add(size);
        } else {
            by_class.small_ops += 1;
            by_class.small_size = by_class.small_size.saturating_add(size);
        }
    }

    fn active_op(&mut self, op_id: &str, path: &str, now: Instant) {
        let op = self.take_op(op_id, path, now);
        self.push_op(op);
    }

    fn take_op(&mut self, op_id: &str, path: &str, now: Instant) -> ActiveOp {
        self.remove_op(op_id).unwrap_or_else(|| ActiveOp {
            op_id: op_id.to_owned(),
            path: path.to_owned(),
            transferred: 0,
            total: 0,
            hashing: None,
            resumed: 0,
            moved_at: now,
        })
    }

    fn push_op(&mut self, op: ActiveOp) {
        self.indices.insert(op.op_id.clone(), self.active.len());
        self.active.push(op);
    }

    fn remove_op(&mut self, op_id: &str) -> Option<ActiveOp> {
        let index = self.indices.remove(op_id)?;
        let op = self.active.remove(index);
        for later in &self.active[index..] {
            if let Some(slot) = self.indices.get_mut(&later.op_id) {
                *slot -= 1;
            }
        }
        Some(op)
    }

    /// Records a throughput sample; call periodically.
    pub fn sample(&mut self, now: Instant) {
        if self.phase != Phase::Sync {
            return;
        }
        if let Some(estimator) = &mut self.estimator {
            let elapsed = now.saturating_duration_since(estimator.at);
            estimator.accrue_bulk_ops(elapsed, &self.active);
        }
        let activity = self.activity();
        self.account(now, activity, false);
    }

    fn account(&mut self, now: Instant, activity: Activity, first_bulk_bytes: bool) {
        let (done_ops, new_bytes) = (self.done_ops, self.new_bytes());
        let by_class = self.by_class;
        if let Some(estimator) = &mut self.estimator {
            estimator.account(
                now,
                activity,
                first_bulk_bytes,
                done_ops,
                new_bytes,
                by_class,
            );
        }
    }

    fn activity(&self) -> Activity {
        let mut running = self
            .active
            .iter()
            .filter(|op| op.hashing.is_none())
            .peekable();
        let hashing_only = !self.active.is_empty() && running.peek().is_none();
        let (mut bulk_streaming, mut bulk_at_100, mut small) = (false, false, false);
        for op in running {
            if !op.is_bulk() {
                small = true;
            } else if op.transferred < op.total {
                bulk_streaming = true;
            } else {
                bulk_at_100 = true;
            }
        }
        let bulk = bulk_streaming || bulk_at_100;
        Activity {
            bulk_streaming,
            bulk_at_100,
            other: !hashing_only && (small || !bulk),
        }
    }

    /// The measurements including the time since the last event or sample.
    fn estimate(&self, now: Instant) -> Option<Estimator> {
        let mut estimator = self.estimator.clone()?;
        let elapsed = now.saturating_duration_since(estimator.at);
        estimator.accrue_bulk_ops(elapsed, &self.active);
        estimator.account(
            now,
            self.activity(),
            false,
            self.done_ops,
            self.new_bytes(),
            self.by_class,
        );
        Some(estimator)
    }

    /// Smoothed `(ops/s, bytes/s)`.
    fn rates(&self, now: Instant) -> Option<(f64, f64)> {
        let estimator = self.estimate(now)?;
        Some((estimator.ops.rate()?, estimator.bytes.rate()?))
    }

    fn new_bytes(&self) -> u64 {
        self.done_bytes.saturating_sub(self.resumed_bytes)
    }

    fn eta(&self, now: Instant) -> Option<Duration> {
        self.estimate(now)?.eta(
            self.total_ops.saturating_sub(self.done_ops),
            self.total_bytes.saturating_sub(self.done_bytes),
        )
    }

    /// Current status text without control characters, or `None` when there is nothing to show.
    pub fn status(&self, now: Instant) -> Option<String> {
        let elapsed = format_duration(now.saturating_duration_since(self.phase_started));
        let [left, right] = self.scanned;
        match self.phase {
            Phase::Idle | Phase::Done => None,
            Phase::Reconcile => Some(format!(
                "reconcile | {} pending ops | {elapsed}",
                self.pending_reconcile
            )),
            Phase::Scan => Some(format!(
                "scan | Left {left}, Right {right} entries | {elapsed}"
            )),
            Phase::Plan => Some(format!(
                "plan | comparing {left} + {right} entries | {elapsed}"
            )),
            Phase::Sync => Some(self.sync_status(now)),
        }
    }

    fn sync_status(&self, now: Instant) -> String {
        let done = self.done_ops.min(self.total_ops);
        let mut parts = vec![format!(
            "sync {done}/{} ({})",
            self.total_ops,
            format_percent(done, self.total_ops)
        )];
        if self.total_bytes > 0 {
            parts.push(format!(
                "{}/{}",
                format_bytes(self.done_bytes.min(self.total_bytes)),
                format_bytes(self.total_bytes)
            ));
        }
        if let Some((ops_rate, byte_rate)) = self.rates(now) {
            parts.push(format!("{ops_rate:.1} ops/s {}", format_rate(byte_rate)));
        }
        parts.push(match self.eta(now) {
            Some(eta) if done < self.total_ops => format!("ETA {}", format_duration(eta)),
            _ => "ETA --".to_owned(),
        });
        if let Some(op) = self.active.last() {
            let waiting = op.waiting(now).map_or_else(String::new, |idle| {
                format!(" waiting {}", format_wait(idle))
            });
            let file = if let Some((hashed, offset)) = op.hashing {
                format!(" hashing {}", format_percent(hashed, offset))
            } else if op.total > 0 {
                format!(
                    " {}",
                    format_percent(op.transferred.min(op.total), op.total)
                )
            } else {
                String::new()
            };
            parts.push(format!(
                "{} active:{file}{waiting} {}",
                self.active.len(),
                sanitize(&op.path)
            ));
        }
        parts.join(" | ")
    }

    /// [`Self::status`] for a status line of `columns` cells: a sync line that does not fit
    /// is compacted so that the phase, counts, ETA and active workers stay visible.
    pub fn status_within(&self, now: Instant, columns: usize) -> Option<String> {
        let full = self.status(now)?;
        if self.phase != Phase::Sync || width(&full) <= columns {
            return Some(full);
        }
        Some(self.compact_sync_status(now, columns))
    }

    fn compact_sync_status(&self, now: Instant, columns: usize) -> String {
        let done = self.done_ops.min(self.total_ops);
        let mut head = format!("sync {done}/{}", self.total_ops);
        let eta = match self.eta(now) {
            Some(eta) if done < self.total_ops => {
                format!("ETA {}", format_duration(eta).replace(' ', ""))
            }
            _ => "ETA --".to_owned(),
        };
        let mut active = self
            .active
            .last()
            .map(|_| format!("{} active", self.active.len()));
        let mut progress = self
            .active
            .last()
            .map_or_else(String::new, |op| match op.hashing {
                Some((hashed, offset)) => format!(" hash {}%", percent_floor(hashed, offset)),
                None if op.total > 0 => format!(" {}%", percent_floor(op.transferred, op.total)),
                None => String::new(),
            });
        let waiting = self.active.last().and_then(|op| op.waiting(now));
        let mut waiting =
            waiting.map(|idle| format!(" wait {}", format_wait(idle).replace(' ', "")));
        let mut bytes = (self.total_bytes > 0).then(|| {
            let done = compact_bytes(self.done_bytes.min(self.total_bytes));
            let total = compact_bytes(self.total_bytes);
            let unit = total.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
            let done = done.strip_suffix(unit).unwrap_or(&done);
            format!("{done}/{total}")
        });
        let rates = self.rates(now);
        let ops_rate = rates.map(|(ops, _)| {
            let precision = usize::from(ops < 100.0);
            format!("{ops:.precision$}op/s")
        });
        let byte_rate = rates
            .filter(|_| self.total_bytes > 0)
            .map(|(_, bytes)| format!("{}/s", compact_bytes(round_bytes(bytes))));

        let wide = columns >= DEFAULT_COLUMNS - 1;
        let mandatory: usize = width(&head)
            + [&bytes, &ops_rate, &byte_rate, &Some(eta.clone()), &active]
                .into_iter()
                .flatten()
                .map(|field| 1 + width(field))
                .sum::<usize>()
            + waiting.as_ref().map_or(0, String::len);
        if (wide || waiting.is_some()) && mandatory + progress.len() > columns {
            progress.clear();
        }
        if wide && mandatory > columns {
            active = active.map(|_| format!("{}act", self.active.len()));
            waiting = waiting.map(|wait| wait.replacen(" wait ", " w", 1));
            bytes = bytes.map(|_| bytes_in_total_unit(self.done_bytes, self.total_bytes));
        }
        progress.push_str(waiting.as_deref().unwrap_or_default());
        let mut used = width(&head) + 1 + width(&eta) + active.as_ref().map_or(0, |a| 1 + a.len());

        // Optional fields are added, most important first, while they fit. From the default
        // width up, all metrics take precedence over room for the file name.
        let file_room = if active.is_some() && !wide {
            MIN_FILE_WIDTH
        } else {
            0
        };
        let reserved = progress.len() + file_room;
        let mut fit_optional = |field: Option<String>| {
            field.filter(|field| {
                let fits = used + 1 + width(field) + reserved <= columns;
                if fits {
                    used += 1 + width(field);
                }
                fits
            })
        };
        let byte_rate = fit_optional(byte_rate);
        let ops_rate = fit_optional(ops_rate);
        let bytes = fit_optional(bytes);
        let percent = format!(" {}%", done * 100 / self.total_ops.max(1));
        let percent_room = progress.len() + active.as_ref().map_or(0, |_| MIN_FILE_WIDTH);
        if used + percent.len() + percent_room <= columns {
            head.push_str(&percent);
        }

        let mut line = [Some(head), bytes, ops_rate, byte_rate, Some(eta), active]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("|");
        if let Some(op) = self.active.last() {
            line.push_str(&progress);
            let name = sanitize(op.path.rsplit('/').next().unwrap_or(&op.path));
            let room = columns.saturating_sub(width(&line) + 1);
            if width(&name) <= room {
                line.push(' ');
                line.push_str(&name);
            } else if room > 2 {
                line.push_str(" ..");
                line.push_str(tail(&name, room - 2));
            }
        }
        line
    }

    /// Final aggregate line of an executed run, for line-based output.
    pub fn summary(&self, now: Instant) -> Option<String> {
        (self.phase == Phase::Sync && self.total_ops > 0).then(|| self.sync_status(now))
    }
}

#[allow(clippy::cast_precision_loss)]
fn format_percent<T: TryInto<u64>>(done: T, total: T) -> String {
    let done = done.try_into().unwrap_or(u64::MAX);
    let total = total.try_into().unwrap_or(u64::MAX);
    let percent = if total == 0 {
        100.0
    } else {
        done as f64 * 100.0 / total as f64
    };
    format!("{percent:.1}%")
}

/// Binary-unit byte count, e.g. `512 B`, `1.5 MiB`.
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = "KiB";
    for next in ["MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    format!("{value:.1} {unit}")
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn round_bytes(bytes: f64) -> u64 {
    bytes.round() as u64
}

fn format_rate(bytes_per_second: f64) -> String {
    format!("{}/s", format_bytes(round_bytes(bytes_per_second)))
}

/// [`format_bytes`] without the space, and without decimals from `100` up.
fn compact_bytes(bytes: u64) -> String {
    let text = format_bytes(bytes);
    let Some((value, unit)) = text.split_once(' ') else {
        return text;
    };
    let value = match value.split_once('.') {
        Some((integer, _)) if integer.len() >= 3 => integer,
        _ => value,
    };
    format!("{value}{unit}")
}

/// `done/total` with both values in the unit of `total`, so the pair never needs two units.
#[allow(clippy::cast_precision_loss)]
fn bytes_in_total_unit(done: u64, total: u64) -> String {
    let total_text = compact_bytes(total);
    let unit = total_text.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    let shift = match unit {
        "KiB" => 10,
        "MiB" => 20,
        "GiB" => 30,
        "TiB" => 40,
        _ => 0,
    };
    let done = done.min(total) as f64 / (1_u64 << shift) as f64;
    let precision = usize::from(shift > 0 && done < 100.0);
    format!("{done:.precision$}/{total_text}")
}

/// [`format_duration`] that keeps seconds past an hour, so a stall visibly keeps ticking.
fn format_wait(idle: Duration) -> String {
    let secs = idle.as_secs();
    match (secs / 3600, secs / 60 % 60, secs % 60) {
        (0, 0, secs) => format!("{secs}s"),
        (0, mins, secs) => format!("{mins}m {secs:02}s"),
        (hours, mins, secs) => format!("{hours}h {mins:02}m {secs:02}s"),
    }
}

/// Replaces control characters so file names cannot inject terminal sequences.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn percent_floor(done: u64, total: u64) -> u64 {
    done.min(total).saturating_mul(100) / total.max(1)
}

/// Conservatively counts every non-ASCII character as two cells.
fn cells(c: char) -> usize {
    if c.is_ascii() { 1 } else { 2 }
}

fn width(text: &str) -> usize {
    text.chars().map(cells).sum()
}

/// Longest suffix of `text` that fits `columns`.
fn tail(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let start = text
        .char_indices()
        .rev()
        .take_while(|&(_, c)| {
            used += cells(c);
            used <= columns
        })
        .last()
        .map_or(text.len(), |(index, _)| index);
    &text[start..]
}

/// Truncates to `columns` so the status line never wraps. Returns the text and its estimated
/// width.
fn fit(text: &str, columns: usize) -> (&str, usize) {
    let mut used = 0;
    for (index, c) in text.char_indices() {
        if used + cells(c) > columns {
            return (&text[..index], used);
        }
        used += cells(c);
    }
    (text, used)
}

/// Width of the transient status line currently on `stderr` (`0` when none).
static DRAWN_WIDTH: Mutex<usize> = Mutex::new(0);

fn drawn_width() -> MutexGuard<'static, usize> {
    DRAWN_WIDTH.lock().unwrap_or_else(PoisonError::into_inner)
}

fn erase(out: &mut impl io::Write, drawn: &mut usize) {
    if *drawn > 0 {
        // Padding beyond a shrunken terminal would wrap.
        let width = (*drawn).min(terminal_columns());
        let _ = write!(out, "\r{:width$}\r", "");
        *drawn = 0;
    }
}

/// Prints a permanent `stderr` line, first erasing any transient status line.
pub fn eprint_line(line: &str) {
    let line: String = line
        .split_inclusive(['\n', '\t'])
        .map(|part| {
            let text = part.trim_end_matches(['\n', '\t']);
            sanitize(text) + &part[text.len()..]
        })
        .collect();
    let mut drawn = drawn_width();
    let mut out = io::stderr().lock();
    erase(&mut out, &mut drawn);
    let _ = writeln!(out, "{line}");
}

/// Usable status-line width: the current width of the `stderr` terminal, else `$COLUMNS` or
/// the default, minus the cursor cell.
pub fn terminal_columns() -> usize {
    terminal_size::terminal_size_of(io::stderr())
        .map(|(width, _)| usize::from(width.0))
        .or_else(|| {
            std::env::var("COLUMNS")
                .ok()
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(DEFAULT_COLUMNS)
        .saturating_sub(1)
}

/// Redraws the transient status line in place.
pub fn draw_status(status: &str) {
    let columns = terminal_columns();
    let (text, width) = fit(status, columns);
    let mut drawn = drawn_width();
    let mut out = io::stderr().lock();
    let padding = (*drawn).min(columns).saturating_sub(width);
    let _ = write!(out, "\r{text}{:padding$}", "");
    let _ = out.flush();
    *drawn = width + padding;
}

/// Erases the transient status line, if any.
pub fn clear_status() {
    let mut drawn = drawn_width();
    erase(&mut io::stderr().lock(), &mut drawn);
}

#[cfg(test)]
mod tests {
    use sumsync_model::RelPath;

    use super::*;

    fn path(value: &str) -> RelPath {
        RelPath::new(value).unwrap()
    }

    fn plan_ready(actions: usize, total_bytes: u64) -> ExecutionEvent {
        ExecutionEvent::PlanReady {
            actions,
            conflicts: 0,
            issues: 0,
            safety_violations: 0,
            total_bytes,
        }
    }

    fn transfer(op_id: &str, bytes_transferred: u64, total_bytes: u64) -> ExecutionEvent {
        ExecutionEvent::TransferProgress {
            op_id: op_id.to_owned(),
            path: path("big.bin"),
            bytes_transferred,
            total_bytes,
        }
    }

    #[test]
    fn mode_resolution_only_allows_the_bar_on_an_interactive_stderr() {
        use ProgressArg::{Auto, Bar, Never, Plain};
        use StderrKind::{DumbTerminal, NonInteractive, Terminal};
        let resolve = |arg, stderr| resolve_mode(arg, false, stderr);

        assert_eq!(resolve(Auto, Terminal), RenderMode::Bar);
        for arg in [Auto, Bar, Plain] {
            assert_eq!(resolve(arg, NonInteractive), RenderMode::Plain);
        }
        assert_eq!(resolve(Plain, Terminal), RenderMode::Plain);
        assert_eq!(resolve(Never, Terminal), RenderMode::Never);
        assert_eq!(resolve(Auto, DumbTerminal), RenderMode::Plain);
        assert_eq!(resolve(Bar, DumbTerminal), RenderMode::Bar);
        assert_eq!(resolve_mode(Bar, true, Terminal), RenderMode::Silent);
    }

    #[test]
    fn byte_formatting_uses_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn sync_status_reports_counts_bytes_rates_and_eta() {
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(4, 8 * 1024 * 1024), start);
        state.observe(&transfer("a", 2 * 1024 * 1024, 4 * 1024 * 1024), start);
        state.observe(
            &ExecutionEvent::ActionFailed {
                op_index: 1,
                op_id: "b".to_owned(),
                path: path("b"),
            },
            start,
        );
        let later = start + Duration::from_secs(2);
        state.sample(later);

        assert_eq!(
            state.status(later).unwrap(),
            "sync 1/4 (25.0%) | 2.0 MiB/8.0 MiB | 0.5 ops/s 1.0 MiB/s | ETA 6s | 1 active: 50.0% big.bin"
        );

        // Completion credits the bytes the last throttled progress event did not report.
        state.observe(
            &ExecutionEvent::ActionCompleted {
                op_index: 0,
                op_id: "a".to_owned(),
                path: path("big.bin"),
            },
            later,
        );
        assert!(
            state
                .status(later)
                .unwrap()
                .starts_with("sync 2/4 (50.0%) | 4.0 MiB/8.0 MiB")
        );
    }

    #[test]
    fn action_cancelled_clears_active_without_incrementing_done_ops() {
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(16, 16 * 1024), start);
        for i in 0..16 {
            let op_id = format!("op-{i}");
            let p = path(&format!("file_{i}.bin"));
            state.observe(
                &ExecutionEvent::ActionStarted {
                    op_index: i,
                    op_id: op_id.clone(),
                    path: p.clone(),
                },
                start,
            );
        }
        assert_eq!(state.active.len(), 16);
        assert!(state.status(start).unwrap().contains("16 active"));

        for i in 0..16 {
            let cancel_ev = ExecutionEvent::ActionCancelled {
                op_index: i,
                op_id: format!("op-{i}"),
                path: path(&format!("file_{i}.bin")),
            };
            assert!(!shows_line(RenderMode::Bar, &cancel_ev));
            assert!(!shows_line(RenderMode::Plain, &cancel_ev));
            assert!(!shows_line(RenderMode::Never, &cancel_ev));
            assert!(!shows_line(RenderMode::Silent, &cancel_ev));
            state.observe(&cancel_ev, start);
            let remaining = 15 - i;
            state.observe(
                &ExecutionEvent::CancellationDraining {
                    in_flight: remaining,
                },
                start,
            );
            assert_eq!(state.active.len(), remaining);
            assert_eq!(state.done_ops, 0);
        }
        assert!(!state.status(start).unwrap().contains("active"));
    }

    #[test]
    fn narrow_status_keeps_eta_active_workers_and_file_name() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(99_999, 999 * GIB), start);
        for index in 0..16 {
            state.observe(
                &ExecutionEvent::TransferProgress {
                    op_id: format!("op{index}"),
                    path: path("a/very/deeply/nested/directory/tree/holiday-video.mp4"),
                    bytes_transferred: GIB,
                    total_bytes: 4 * GIB,
                },
                start,
            );
        }
        let later = start + Duration::from_secs(2);
        state.sample(later);

        let line = state.status_within(later, 79).unwrap();
        assert!(width(&line) <= 79, "{line}");
        for field in [
            "sync 0/99999",
            "/999GiB",
            "0.0op/s",
            "GiB/s",
            "ETA ",
            "16 active",
            "25% ..",
            ".mp4",
        ] {
            assert!(line.contains(field), "{field}: {line}");
        }
        let narrow = state.status_within(later, 50).unwrap();
        assert!(width(&narrow) <= 50, "{narrow}");
        assert!(
            narrow.starts_with("sync ") && narrow.contains("ETA ") && narrow.contains("16 active"),
            "{narrow}"
        );
        let stalled = state
            .status_within(start + Duration::from_secs(75), 79)
            .unwrap();
        assert!(width(&stalled) <= 79, "{stalled}");
        for field in ["sync ", "op/s", "/s|ETA ", "16 active 25% wait 1m15s"] {
            assert!(stalled.contains(field), "{field}: {stalled}");
        }
    }

    #[test]
    fn default_width_keeps_all_metrics_of_a_large_stalled_run() {
        const MIB: u64 = 1024 * 1024;
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(999_999, 1023 * 1024 * MIB), start);
        for index in 0..16 {
            state.observe(&transfer(&format!("op{index}"), MIB, 2 * MIB), start);
        }
        state.done_ops = 123_456;

        for (done_bytes, secs, expected) in [
            (
                1000 * MIB,
                4,
                "sync 123456/999999|1.0/1023GiB|30864op/s|250MiB/s|ETA 1h09m|16act w4s",
            ),
            (
                128 * 1024 * MIB,
                3_605,
                "sync 123456/999999|128/1023GiB|34.2op/s|36.4MiB/s|ETA 7h00m|16act w1h00m05s",
            ),
        ] {
            state.done_bytes = done_bytes;
            state.by_class.bulk_moved = done_bytes;
            let line = state
                .status_within(start + Duration::from_secs(secs), 79)
                .unwrap();
            assert!(width(&line) <= 79, "{line}");
            assert!(line.starts_with(expected), "{line}");
        }
    }

    #[test]
    fn an_operation_without_byte_progress_shows_a_ticking_wait() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(1, 100), start);
        state.observe(&transfer("a", 100, 100), at(1));
        let status = |secs| state.status(at(secs)).unwrap();

        assert!(!status(3).contains("waiting"), "{}", status(3));
        assert!(status(4).contains("100.0% waiting 3s big.bin"));
        assert!(status(66).contains("100.0% waiting 1m 05s big.bin"));
        assert!(status(3_606).contains("waiting 1h 00m 05s "));
        assert!(status(90_002).contains("waiting 25h 00m 01s "));

        state.observe(&transfer("a", 50, 100), at(70));
        assert!(!state.status(at(71)).unwrap().contains("waiting"));
    }

    #[test]
    fn resumed_prefix_counts_as_done_but_not_as_throughput() {
        const MIB: u64 = 1024 * 1024;
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(1, 100 * MIB), start);
        let hashed = |bytes_hashed| ExecutionEvent::ResumeHashProgress {
            op_id: "a".to_owned(),
            path: path("big.bin"),
            bytes_hashed,
            resume_offset: 60 * MIB,
            total_bytes: 100 * MIB,
        };
        state.observe(&hashed(30 * MIB), start);
        assert!(
            state
                .status(start)
                .unwrap()
                .contains("0 B/100.0 MiB | ETA -- | 1 active: hashing 50.0% big.bin")
        );
        state.observe(&hashed(60 * MIB), start);
        state.observe(&transfer("a", 62 * MIB, 100 * MIB), start);
        let later = start + Duration::from_secs(2);
        state.sample(later);
        let status = state.status(later).unwrap();
        assert!(status.contains("62.0 MiB/100.0 MiB"), "{status}");
        assert!(status.contains("1.0 MiB/s | ETA 38s"), "{status}");
    }

    #[test]
    fn eta_is_unknown_before_any_throughput() {
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(2, 0), start);
        assert_eq!(state.status(start).unwrap(), "sync 0/2 (0.0%) | ETA --");
    }

    #[test]
    fn scan_heartbeats_keep_the_scan_phase_until_both_final_counts() {
        let start = Instant::now();
        let mut state = ProgressState::new(start, false);
        let scan = |side, entries_scanned, in_progress| ExecutionEvent::ScanProgress {
            side,
            entries_scanned,
            entries_excluded: 0,
            in_progress,
        };
        state.observe(&scan(Side::Left, 10, true), start);
        state.observe(&scan(Side::Right, 20, true), start);
        assert_eq!(
            state.status(start + Duration::from_secs(3)).unwrap(),
            "scan | Left 10, Right 20 entries | 3s"
        );
        state.observe(&scan(Side::Left, 11, false), start);
        state.observe(&scan(Side::Right, 21, false), start);
        assert!(state.status(start).unwrap().starts_with("plan |"));
        state.observe(&plan_ready(1, 0), start);
        assert_eq!(state.status(start), None);
    }

    #[test]
    fn status_text_never_carries_control_characters() {
        let start = Instant::now();
        let mut state = ProgressState::new(start, true);
        state.observe(&plan_ready(1, 0), start);
        state.observe(
            &ExecutionEvent::ActionStarted {
                op_index: 0,
                op_id: "a".to_owned(),
                path: path("evil\r\u{1b}[2Jname"),
            },
            start,
        );
        let status = state.status(start).unwrap();
        assert!(!status.chars().any(char::is_control), "{status:?}");
    }

    #[test]
    fn fit_truncates_to_the_terminal_width() {
        assert_eq!(fit("abcdef", 4), ("abcd", 4));
        assert_eq!(fit("ab漢字", 5), ("ab漢", 4));
    }

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;

    /// Drives a [`ProgressState`] the way the CLI does: events plus a sample every 200 ms.
    struct Run {
        state: ProgressState,
        start: Instant,
        ticks: u64,
        next_op: usize,
        /// ETA in seconds after each tick.
        etas: Vec<Option<f64>>,
    }

    impl Run {
        fn new(actions: usize, total_bytes: u64) -> Self {
            let start = Instant::now();
            let mut state = ProgressState::new(start, true);
            state.observe(&plan_ready(actions, total_bytes), start);
            Self {
                state,
                start,
                ticks: 0,
                next_op: 0,
                etas: Vec::new(),
            }
        }

        fn now(&self) -> Instant {
            self.start + Duration::from_millis(self.ticks * 200)
        }

        fn tick(&mut self) {
            self.ticks += 1;
            let now = self.now();
            self.state.sample(now);
            self.record_eta();
        }

        fn record_eta(&mut self) {
            let eta = self.state.eta(self.now());
            self.etas.push(eta.map(|eta| eta.as_secs_f64()));
        }

        fn start_ops(&mut self, count: usize) -> Vec<String> {
            let ids: Vec<_> = (self.next_op..self.next_op + count)
                .map(|index| index.to_string())
                .collect();
            self.next_op += count;
            for op_id in &ids {
                self.observe(&ExecutionEvent::ActionStarted {
                    op_index: 0,
                    op_id: op_id.clone(),
                    path: path("file"),
                });
            }
            ids
        }

        fn observe(&mut self, event: &ExecutionEvent) {
            let now = self.now();
            self.state.observe(event, now);
        }

        fn complete(&mut self, op_id: &str) {
            self.observe(&ExecutionEvent::ActionCompleted {
                op_index: 0,
                op_id: op_id.to_owned(),
                path: path("file"),
            });
        }

        /// 16 workers finishing together every `ticks`; files report 100% `commit` ticks
        /// before they complete.
        fn batches(&mut self, count: usize, ticks: u64, size: u64, commit: u64) {
            for _ in 0..count {
                let ids = self.start_ops(16);
                for tick in 0..ticks {
                    if tick + commit == ticks && size > 0 {
                        for op_id in &ids {
                            self.observe(&transfer(op_id, size, size));
                        }
                    }
                    self.tick();
                }
                for op_id in &ids {
                    self.complete(op_id);
                }
            }
        }

        /// One file streaming at `per_tick` bytes, then `commit` ticks until completion.
        fn stream(&mut self, size: u64, per_tick: u64, commit: u64) {
            let op_id = self.start_ops(1).remove(0);
            let mut sent = 0;
            while sent < size {
                sent = size.min(sent + per_tick);
                self.streaming_tick(&[transfer(&op_id, sent, size)]);
            }
            for _ in 0..commit {
                self.tick();
            }
            self.complete(&op_id);
        }

        /// One 10 MiB chunk of an upload after `offset`: read within `read` ticks, then sent
        /// until `period` ticks have passed.
        fn chunk(&mut self, op_id: &str, offset: u64, size: u64, read: u64, period: u64) {
            for part in 1..=read {
                self.streaming_tick(&[transfer(op_id, offset + 10 * MIB * part / read, size)]);
            }
            for _ in read..period {
                self.tick();
            }
        }

        /// One tick of continuous streaming, reported as the runner does: every 256 KiB,
        /// spread over the tick, and never at 0 bytes. A report of 0 bytes, or of fewer than
        /// before, restarts that stream.
        fn streaming_tick(&mut self, events: &[ExecutionEvent]) {
            let mut sent: HashMap<&str, u64> = HashMap::new();
            let mut reports = HashMap::<&str, Vec<ExecutionEvent>>::new();
            for event in events {
                let ExecutionEvent::TransferProgress {
                    op_id,
                    bytes_transferred,
                    total_bytes,
                    ..
                } = event
                else {
                    panic!("not a transfer: {event:?}");
                };
                let base = sent.entry(op_id).or_insert_with(|| {
                    let index = self.state.indices.get(op_id);
                    index.map_or(0, |&index| self.state.active[index].transferred)
                });
                if *bytes_transferred < *base || *bytes_transferred == 0 {
                    *base = 0;
                }
                while *base < *bytes_transferred {
                    *base = (*base + 256 * KIB).min(*bytes_transferred);
                    let report = transfer(op_id, *base, *total_bytes);
                    reports.entry(op_id).or_default().push(report);
                }
            }
            let mut timed = Vec::new();
            for stream in reports.into_values() {
                let count = u32::try_from(stream.len()).unwrap();
                for (number, report) in (1..).zip(stream) {
                    timed.push((Duration::from_millis(200) * number / count, report));
                }
            }
            timed.sort_by_key(|&(offset, _)| offset);
            let tick_start = self.now();
            self.ticks += 1;
            for (offset, report) in timed {
                self.state.observe(&report, tick_start + offset);
            }
            self.state.sample(self.now());
            self.record_eta();
        }

        /// A tick whose estimate already includes the bytes that arrived during it.
        fn progress_tick(&mut self, event: &ExecutionEvent) {
            self.ticks += 1;
            self.observe(event);
            self.record_eta();
        }

        /// Asserts every ETA from tick `from` on lies within `bounds` seconds and differs from
        /// the previous one by at most `max_jump` of it.
        fn assert_etas(&self, from: usize, bounds: (f64, f64), max_jump: f64) {
            let mut previous: Option<f64> = None;
            for (tick, eta) in self.etas.iter().enumerate().skip(from) {
                let eta = eta.unwrap_or_else(|| panic!("no ETA at tick {tick}"));
                assert!(
                    (bounds.0..=bounds.1).contains(&eta),
                    "tick {tick}: ETA {eta} outside {bounds:?}"
                );
                if let Some(previous) = previous {
                    assert!(
                        (eta - previous).abs() <= previous * max_jump,
                        "tick {tick}: ETA jumped from {previous} to {eta}"
                    );
                }
                previous = Some(eta);
            }
        }
    }

    #[test]
    fn small_file_prefix_is_not_extrapolated_over_the_large_byte_total() {
        let mut run = Run::new(20_050, 20_000 * 2 * KIB + 500 * MIB);
        run.batches(20, 25, 2 * KIB, 2);
        // 3.2 op/s: 20 050 operations take 6 266 s.
        run.assert_etas(30, (5_900.0, 6_300.0), 0.01);
        assert!(run.etas[..25].iter().all(Option::is_none));

        let prefix_end = run.etas.len();
        for _ in 0..5 {
            run.stream(10 * MIB, 2 * MIB, 2);
        }
        // Bandwidth becomes known and adds 500 MiB at 10 MiB/s.
        run.assert_etas(prefix_end, (5_900.0, 6_350.0), 0.02);
    }

    #[test]
    fn batches_further_apart_than_a_few_seconds_keep_eta_and_rates_steady() {
        // 12 s and 24 s between batches.
        for ticks in [60, 120] {
            let mut run = Run::new(1_600, 1_600 * 2 * KIB);
            run.batches(12, ticks, 2 * KIB, 2);
            let period = f64::from(u32::try_from(ticks).unwrap()) / 5.0;
            let total = 100.0 * period;
            let first = usize::try_from(ticks).unwrap() + 5;
            run.assert_etas(first, (total * 0.85, total), 0.02);
            let (ops_rate, byte_rate) = run.state.rates(run.now()).unwrap();
            assert!(
                (ops_rate * period - 16.0).abs() < 1.0,
                "{ops_rate} {period}"
            );
            assert!(byte_rate > 1_000.0, "{byte_rate}");
        }
    }

    #[test]
    fn commit_waits_after_full_transfer_do_not_disturb_the_eta() {
        let mut run = Run::new(3_200, 3_200 * 2 * KIB);
        // Files sit at 100% for 8 of the 10 s of each batch.
        run.batches(20, 50, 2 * KIB, 40);
        // 1.6 op/s for the remaining 2 880 operations and more.
        run.assert_etas(55, (1_750.0, 2_000.0), 0.011);
        let (_, byte_rate) = run.state.rates(run.now()).unwrap();
        assert!(byte_rate > 1_000.0, "{byte_rate}");

        let mut run = Run::new(40, 40 * 20 * MIB);
        for _ in 0..10 {
            run.stream(20 * MIB, 2 * MIB, 40);
        }
        // 2 s streaming plus 8 s commit per file, 30 files left at the end.
        run.assert_etas(100, (280.0, 420.0), 0.11);
    }

    #[test]
    fn large_file_streaming_has_an_accurate_eta_and_follows_a_lasting_slowdown() {
        let mut run = Run::new(10, 1_000 * MIB);
        for _ in 0..3 {
            run.stream(100 * MIB, 2 * MIB, 0);
        }
        for (tick, eta) in run.etas.iter().enumerate().skip(5) {
            let elapsed = f64::from(u32::try_from(tick + 1).unwrap()) / 5.0;
            let remaining = 100.0 - elapsed;
            assert!((eta.unwrap() - remaining).abs() < 1.0, "tick {tick}");
        }

        // 10 MiB/s drops to 1 MiB/s: after 100 s the estimate reflects it.
        run.stream(100 * MIB, MIB / 5, 0);
        let eta = *run.etas.last().unwrap();
        assert!((500.0..=640.0).contains(&eta.unwrap()), "{eta:?}");
    }

    #[test]
    fn metadata_only_operations_have_an_op_based_eta() {
        let mut run = Run::new(1_000, 0);
        run.batches(20, 10, 0, 0);
        // 8 op/s.
        for (tick, eta) in run.etas.iter().enumerate().skip(15) {
            let done = (tick + 1) / 10 * 16;
            let remaining = f64::from(u32::try_from(1_000 - done).unwrap()) / 8.0;
            assert!((eta.unwrap() - remaining).abs() < 2.5, "tick {tick}");
        }
    }

    fn seconds(value: u64) -> f64 {
        f64::from(u32::try_from(value).unwrap())
    }

    /// One large file streaming from the first tick while 15 other workers finish 15 files of
    /// 2 KiB every `period` ticks. `per_tick(tick)` is the large file's progress. Returns the
    /// run and the true remaining `(small, bulk)` seconds after each tick, at 10 MiB/s.
    fn overlapping(
        small_files: usize,
        large: u64,
        period: u64,
        ticks: u64,
        per_tick: impl Fn(u64) -> u64,
    ) -> (Run, Vec<(f64, f64)>) {
        let mut run = Run::new(small_files + 1, small_files as u64 * 2 * KIB + large);
        let big = run.start_ops(1).remove(0);
        let mut small = run.start_ops(15);
        let mut sent = 0;
        let mut done = 0;
        let mut remaining = Vec::new();
        for tick in 1..=ticks {
            sent += per_tick(tick);
            run.ticks += 1;
            run.observe(&transfer(&big, sent, large));
            if tick % period == 0 {
                for op_id in &small {
                    run.observe(&transfer(op_id, 2 * KIB, 2 * KIB));
                    run.complete(op_id);
                }
                done += 15;
                small = run.start_ops(15);
            }
            run.state.sample(run.now());
            run.record_eta();
            let small_secs = seconds((small_files - done) as u64 * period) / 15.0 / 5.0;
            let bulk_secs = seconds((large - sent) / MIB) / 10.0;
            remaining.push((small_secs, bulk_secs));
        }
        (run, remaining)
    }

    #[test]
    fn small_files_beside_a_stalled_bulk_transfer_do_not_become_its_bandwidth() {
        // 10 MiB/s, but nothing from 30 s to 330 s. 15 small files per second throughout.
        let stalled = |tick: u64| (150..1_650).contains(&tick);
        let (run, remaining) = overlapping(9_000, 3_000 * MIB, 5, 2_100, |tick| {
            if stalled(tick) { 0 } else { 2 * MIB }
        });
        run.assert_etas(25, (100.0, 800.0), 0.05);
        for (tick, (eta, &(small, bulk))) in run.etas.iter().zip(&remaining).enumerate().skip(25) {
            let (eta, truth) = (eta.unwrap(), small.max(bulk));
            // The stall raises the estimate by less than a factor of three.
            assert!(
                eta > truth * 0.95 && eta < truth * 2.8,
                "tick {tick}: {eta} {truth}"
            );
        }
        // 60 s after the transfer resumes the estimate is accurate again.
        let (eta, &(small, bulk)) = (run.etas[1_949].unwrap(), &remaining[1_949]);
        assert!(
            (eta - small.max(bulk)).abs() < small.max(bulk) * 0.15,
            "{eta}"
        );
    }

    #[test]
    fn overlapping_bulk_and_small_work_is_not_added_up_or_ignored() {
        // Small files dominate (20 000 at 15/s), then the bulk file does (3 000 MiB).
        for (small_files, large) in [(20_000, 1_000 * MIB), (1_500, 3_000 * MIB)] {
            let (run, remaining) = overlapping(small_files, large, 5, 450, |_| 2 * MIB);
            for (tick, (eta, &(small, bulk))) in
                run.etas.iter().zip(&remaining).enumerate().skip(15)
            {
                let (eta, truth) = (eta.unwrap(), small.max(bulk));
                assert!(
                    (eta - truth).abs() < truth * 0.05,
                    "tick {tick}: {eta} {truth}"
                );
            }
            run.assert_etas(15, (1.0, 1_400.0), 0.02);
        }
    }

    #[test]
    fn bulk_completions_do_not_inflate_the_small_file_rate() {
        // 15 small files every 5 s beside four streams of 4 MiB files, 10 MiB/s together and
        // one completion every 0.4 s. Small files dominate the first case, bulk files the second.
        for (small_files, bulk_files) in [(1_500, 750), (900, 1_250)] {
            let mut run = Run::new(
                small_files + bulk_files,
                small_files as u64 * 2 * KIB + bulk_files as u64 * 4 * MIB,
            );
            let mut big = run.start_ops(4);
            let mut small = run.start_ops(15);
            let mut done = 0;
            let mut remaining = Vec::new();
            for tick in 1..=600 {
                run.ticks += 1;
                for (stream, op_id) in (0..).zip(&mut big) {
                    let eighths = (tick + 2 * stream) % 8 + 1;
                    run.observe(&transfer(op_id, eighths * MIB / 2, 4 * MIB));
                    if eighths == 8 {
                        run.complete(op_id);
                        *op_id = run.start_ops(1).remove(0);
                    }
                }
                if tick % 25 == 0 {
                    for op_id in &small {
                        run.observe(&transfer(op_id, 2 * KIB, 2 * KIB));
                        run.complete(op_id);
                    }
                    done += 15;
                    small = run.start_ops(15);
                }
                run.state.sample(run.now());
                run.record_eta();
                let small_secs = seconds((small_files - done) as u64) / 3.0;
                let bulk_secs = seconds(bulk_files as u64 * 4 - tick * 2) / 10.0;
                remaining.push(small_secs.max(bulk_secs));
            }
            for (tick, (eta, &truth)) in run.etas.iter().zip(&remaining).enumerate().skip(50) {
                let eta = eta.unwrap();
                assert!(
                    (eta - truth).abs() < truth * 0.1,
                    "tick {tick}: {eta} {truth}"
                );
            }
        }
    }

    #[test]
    fn retried_small_files_do_not_hide_the_bulk_bytes() {
        let mut run = Run::new(16, 1_000 * MIB + 15 * 512 * KIB);
        let big = run.start_ops(1).remove(0);
        let small = run.start_ops(15);
        for tick in 1..=300 {
            // Every small stream restarts and sends more than the bulk file does.
            let mut events = vec![transfer(&big, tick * 2 * MIB, 1_000 * MIB)];
            for op_id in &small {
                events.push(transfer(op_id, 0, 512 * KIB));
                events.push(transfer(op_id, 500 * KIB, 512 * KIB));
            }
            run.streaming_tick(&events);
            if tick < 5 {
                continue;
            }
            let truth = seconds(1_000 - tick * 2) / 10.0;
            let eta = run.etas.last().unwrap().unwrap();
            assert!(
                (eta - truth).abs() < truth * 0.02 + 0.1,
                "tick {tick}: {eta} {truth}"
            );
        }
    }

    #[test]
    fn slow_chunked_uploads_count_the_whole_gap_between_reports() {
        const CHUNKS: u64 = 40;
        for period in [40, 300] {
            let total = CHUNKS * 10 * MIB;
            let mut run = Run::new(1, total);
            let op_id = run.start_ops(1).remove(0);
            for chunk in 1..=12 {
                for _ in 1..period * 5 {
                    run.tick();
                }
                run.progress_tick(&transfer(&op_id, chunk * 10 * MIB, total));
                if chunk >= 4 {
                    let truth = seconds((CHUNKS - chunk) * period);
                    let eta = run.etas.last().unwrap().unwrap();
                    assert!(
                        (eta - truth).abs() < truth * 0.1,
                        "period {period}, chunk {chunk}: {eta} {truth}"
                    );
                }
            }
            // The estimate holds between reports instead of treating each gap as a stall.
            let from = usize::try_from(period * 5 * 6).unwrap();
            let truth = seconds((CHUNKS - 6) * period);
            run.assert_etas(from, (truth * 0.7, truth * 1.1), 0.05);
        }
    }

    /// The runner reports every 256 KiB, and a chunked upload reads a whole chunk before it
    /// sends it: 40 reports arrive together, then none until the chunk is sent.
    #[test]
    fn bursts_of_reports_do_not_hide_the_wait_for_each_chunk() {
        const CHUNKS: u64 = 40;
        const STEP: u64 = 256 * KIB;
        for period in [40, 300] {
            let total = CHUNKS * 10 * MIB;
            let mut run = Run::new(1, total);
            let op_id = run.start_ops(1).remove(0);
            let mut sent = 0;
            for chunk in 1..=12 {
                // Reading the chunk takes 0.8 s.
                for _ in 0..4 {
                    run.ticks += 1;
                    for _ in 0..10 {
                        sent += STEP;
                        run.observe(&transfer(&op_id, sent, total));
                    }
                    run.record_eta();
                }
                for _ in 4..period * 5 {
                    run.tick();
                }
                if chunk >= 5 {
                    let truth = seconds((CHUNKS - chunk) * period);
                    let from = run.etas.len() - usize::try_from(period * 5).unwrap();
                    run.assert_etas(from, (truth * 0.9, truth * 1.1), 0.1);
                }
            }

            // Once streaming is continuous the long gaps age out, and a silence counts again.
            for _ in 0..period * 5 + 100 {
                sent += STEP / 2;
                run.progress_tick(&transfer(&op_id, sent, total));
            }
            let streaming = run.etas.last().unwrap().unwrap();
            for _ in 0..200 {
                run.tick();
            }
            let stalled = run.etas.last().unwrap().unwrap();
            assert!(stalled > streaming * 1.3, "{streaming} {stalled}");
        }
    }

    /// A file of one chunk is read at memory speed and then sent while it sits at 100%: the
    /// read speed must not become bandwidth; its completed end-to-end duration (read + upload
    /// wait) does. A fast download is measured by its completion throughput.
    #[test]
    fn single_chunk_uploads_do_not_turn_their_read_speed_into_bandwidth() {
        let mut run = Run::new(7, 60 * MIB + 1_000 * MIB);
        for _ in 0..6 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, 10 * MIB, 10 * MIB)]);
            for _ in 0..199 {
                run.tick();
            }
            run.complete(&op_id);
        }

        // 100 chunks of 10 MiB at 40 s each.
        let op_id = run.start_ops(1).remove(0);
        for chunk in 1..=8 {
            run.streaming_tick(&[transfer(&op_id, chunk * 10 * MIB, 1_000 * MIB)]);
            for _ in 0..199 {
                run.tick();
            }
            let eta = run.etas.last().unwrap().unwrap();
            let truth = seconds((100 - chunk) * 40);
            if chunk == 1 || chunk >= 4 {
                assert!(
                    (eta - truth).abs() < truth * 0.1,
                    "chunk {chunk}: {eta} {truth}"
                );
            }
        }

        // 5 MiB files downloaded in one tick each.
        let mut run = Run::new(200, 200 * 5 * MIB);
        for file in 1..=100 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, 5 * MIB, 5 * MIB)]);
            run.complete(&op_id);
            if file >= 25 {
                let truth = seconds(200 - file) / 5.0;
                let eta = run.etas.last().unwrap().unwrap();
                assert!(
                    (eta - truth).abs() < truth * 0.1,
                    "file {file}: {eta} {truth}"
                );
            }
        }
    }

    /// The first chunk of a file is read at disk speed, which must not show in the estimate at
    /// any redraw, whether the bandwidth is known already or not.
    #[test]
    fn the_first_chunk_read_of_a_file_does_not_move_the_eta() {
        // Chunks of each earlier file (a single one measures no bandwidth), seconds per chunk,
        // and ticks a read takes.
        let cases: [(&[u64], u64, u64); 6] = [
            (&[6], 40, 1),
            (&[6], 200, 1),
            (&[6, 1, 1], 40, 4),
            (&[], 40, 3),
            (&[], 40, 4),
            (&[1, 1, 1], 40, 4),
        ];
        for (earlier, period, read) in cases {
            let bytes = earlier.iter().sum::<u64>() * 10 * MIB + 1_000 * MIB;
            let mut run = Run::new(earlier.len() + 1, bytes);
            for &chunks in earlier {
                let op_id = run.start_ops(1).remove(0);
                for chunk in 0..chunks {
                    run.chunk(
                        &op_id,
                        chunk * 10 * MIB,
                        chunks * 10 * MIB,
                        read,
                        period * 5,
                    );
                }
                run.complete(&op_id);
            }
            let from = run.etas.len();
            let before = run.state.eta(run.now()).map(|eta| eta.as_secs_f64());
            assert_eq!(before.is_none(), earlier.is_empty());
            let op_id = run.start_ops(1).remove(0);
            run.chunk(&op_id, 0, 1_000 * MIB, read, period * 5);
            for (tick, &eta) in run.etas[from..].iter().take(10).enumerate() {
                let steady = match (before, eta) {
                    (Some(before), Some(eta)) => (eta - before).abs() < before * 0.05,
                    (before, eta) => before == eta,
                };
                assert!(
                    steady,
                    "{earlier:?}, {period} s, {read} ticks: {before:?}, {eta:?} at tick {tick}"
                );
            }
        }
    }

    #[test]
    fn part_of_a_chunk_is_not_the_first_bandwidth_measured() {
        let mut run = Run::new(1, 1_000 * MIB);
        let op_id = run.start_ops(1).remove(0);
        run.chunk(&op_id, 0, 1_000 * MIB, 4, 200);
        run.chunk(&op_id, 10 * MIB, 1_000 * MIB, 4, 200);
        // Known once the second chunk has been read, and steady from then on.
        assert!(run.etas[..203].iter().all(Option::is_none));
        run.assert_etas(204, (1_800.0, 2_200.0), 0.05);
    }

    #[test]
    fn the_first_chunk_read_after_a_resume_does_not_move_the_eta() {
        for earlier in [0, 6] {
            let mut run = Run::new(
                1 + usize::from(earlier > 0),
                earlier * 10 * MIB + 1_000 * MIB,
            );
            if earlier > 0 {
                let op_id = run.start_ops(1).remove(0);
                for chunk in 0..earlier {
                    run.chunk(&op_id, chunk * 10 * MIB, earlier * 10 * MIB, 1, 200);
                }
                run.complete(&op_id);
            }

            let op_id = run.start_ops(1).remove(0);
            for quarter in 1..=4 {
                run.tick();
                run.observe(&ExecutionEvent::ResumeHashProgress {
                    op_id: op_id.clone(),
                    path: path("file"),
                    bytes_hashed: quarter * 125 * MIB,
                    resume_offset: 500 * MIB,
                    total_bytes: 1_000 * MIB,
                });
            }
            let from = run.etas.len();
            run.chunk(&op_id, 500 * MIB, 1_000 * MIB, 1, 200);
            if earlier == 0 {
                assert!(run.etas.iter().all(Option::is_none));
            } else {
                // 490 MiB at 10 MiB per 40 s (~1,960 s; ±10% accounts for strict MAX_SILENCE
                // capping on the first unknown 40 s chunk of the earlier 6-chunk file).
                run.assert_etas(from, (1_760.0, 2_100.0), 0.05);
            }
        }
    }

    #[test]
    fn the_first_small_completions_do_not_hide_the_other_small_files() {
        // 4 MiB files at 10 MiB/s beside 15 small files every 10 s.
        let mut run = Run::new(1_600, 100 * 4 * MIB + 1_500 * 2 * KIB);
        let mut big = run.start_ops(1).remove(0);
        let mut small = run.start_ops(15);
        for tick in 1..=100 {
            let half = (tick - 1) % 2 + 1;
            run.streaming_tick(&[transfer(&big, half * 2 * MIB, 4 * MIB)]);
            if half == 2 {
                run.complete(&big);
                big = run.start_ops(1).remove(0);
            }
            if tick % 50 == 0 {
                for op_id in &small {
                    run.observe(&transfer(op_id, 2 * KIB, 2 * KIB));
                    run.complete(op_id);
                }
                small = run.start_ops(15);
            }
        }
        // The small files take 1 000 s, which the first 15 of them make known within 1 s.
        run.assert_etas(45, (600.0, 1_100.0), 0.6);
    }

    /// 10 MiB read in 24 s from a slow source, reported every 600 ms, then 300 s to send it.
    #[test]
    fn a_slow_chunk_read_does_not_age_out_the_upload_gap() {
        const CHUNKS: u64 = 40;
        let total = CHUNKS * 10 * MIB;
        let mut run = Run::new(1, total);
        let op_id = run.start_ops(1).remove(0);
        let mut sent = 0;
        for chunk in 1..=10 {
            let from = run.etas.len();
            for _ in 0..40 {
                run.tick();
                run.tick();
                sent += 256 * KIB;
                run.streaming_tick(&[transfer(&op_id, sent, total)]);
            }
            for _ in 0..1_500 {
                run.tick();
            }
            if chunk >= 5 {
                let low = seconds((CHUNKS - chunk) * 324);
                let high = seconds((CHUNKS - chunk + 1) * 324);
                run.assert_etas(from, (low * 0.9, high * 1.1), 0.1);
            }
        }
    }

    #[test]
    fn the_silence_of_a_failed_bulk_transfer_is_not_held_against_later_work() {
        let mut run = Run::new(322, 1_100 * MIB + 320 * 2 * KIB);
        let failed = run.start_ops(1).remove(0);
        for step in 1..=25 {
            run.progress_tick(&transfer(&failed, step * 2 * MIB, 100 * MIB));
        }
        for _ in 0..1_500 {
            run.tick();
        }
        run.observe(&ExecutionEvent::ActionFailed {
            op_index: 0,
            op_id: failed,
            path: path("file"),
        });

        // 16 small files per second, then 1 000 MiB at 10 MiB/s.
        let small_from = run.etas.len();
        run.batches(20, 5, 2 * KIB, 2);
        // 50 MiB of the failed file stay in the byte total.
        run.assert_etas(small_from + 10, (105.0, 135.0), 0.05);
        let big = run.start_ops(1).remove(0);
        for step in 1..=100 {
            run.progress_tick(&transfer(&big, step * 2 * MIB, 1_000 * MIB));
            let truth = seconds(1_000 - step * 2) / 10.0;
            let eta = run.etas.last().unwrap().unwrap();
            assert!(
                (truth..truth + 25.0).contains(&eta),
                "step {step}: {eta} {truth}"
            );
        }
    }

    #[test]
    fn a_stale_small_rate_does_not_price_the_bulk_files_after_it() {
        // 0.1 op/s of metadata operations, then 10 MiB files one at a time at 10 MiB/s.
        let mut run = Run::new(1_010, 1_000 * 10 * MIB);
        for _ in 0..10 {
            let op_id = run.start_ops(1).remove(0);
            for _ in 0..50 {
                run.tick();
            }
            run.complete(&op_id);
        }
        for file in 1..=200 {
            let op_id = run.start_ops(1).remove(0);
            run.observe(&transfer(&op_id, 0, 10 * MIB));
            for step in 1..=5 {
                run.progress_tick(&transfer(&op_id, step * 2 * MIB, 10 * MIB));
            }
            run.complete(&op_id);
            if file >= 90 {
                let truth = seconds(1_000 - file);
                let eta = run.etas.last().unwrap().unwrap();
                assert!(
                    (eta - truth).abs() < truth * 0.1,
                    "file {file}: {eta} {truth}"
                );
            }
        }
    }

    #[test]
    fn a_retried_stream_does_not_distort_the_eta() {
        let mut run = Run::new(1, 1_000 * MIB);
        let op_id = run.start_ops(1).remove(0);
        for step in (1..=100).chain(1..=100) {
            run.streaming_tick(&[transfer(&op_id, step * 2 * MIB, 1_000 * MIB)]);
        }
        // 10 MiB/s throughout; the restart only adds the 200 MiB to send again.
        for (tick, eta) in run.etas.iter().enumerate().skip(5) {
            let sent = u32::try_from((tick % 100 + 1) * 2).unwrap();
            let remaining = f64::from(1_000 - sent) / 10.0;
            assert!(
                (eta.unwrap() - remaining).abs() < remaining * 0.02,
                "tick {tick}"
            );
        }
    }

    /// Issue #175: ~200 small files (~11 MiB) followed by 24 x 8-13 MiB files uploaded with
    /// concurrency 4 where local reads reach 100% rapidly and each upload spends 2-4 s waiting
    /// in post-read commit/upload wait. ETA must stay close to actual remaining wall time
    /// instead of collapsing to ~2 s.
    #[test]
    fn buffered_bulk_uploads_after_small_files_track_remaining_wall_time() {
        const SMALL_FILES: usize = 200;
        const SMALL_SIZE: u64 = 56 * KIB;
        // Post-read commit/upload wait per file in ticks (2-4 s at 200 ms/tick).
        const WAIT_TICKS: [u64; 4] = [10, 15, 20, 15];
        let bulk_sizes: [u64; 24] = std::array::from_fn(|i| (8 + (i % 6) as u64) * MIB);
        let total_bulk: u64 = bulk_sizes.iter().sum();
        let total_bytes = SMALL_FILES as u64 * SMALL_SIZE + total_bulk;
        let mut run = Run::new(SMALL_FILES + bulk_sizes.len(), total_bytes);

        // 200 small files in 50 batches of 4 (~8 ops/s, 25 s).
        for _ in 0..50 {
            let ids = run.start_ops(4);
            for _ in 0..2 {
                run.tick();
            }
            for op_id in &ids {
                run.observe(&transfer(op_id, SMALL_SIZE, SMALL_SIZE));
            }
            run.tick();
            for op_id in &ids {
                run.complete(op_id);
            }
        }

        // 24 bulk files (~252 MiB total), 4 active at a time over a steady ~3.5 MiB/s uplink
        // (each wave takes ~11-13 s total). Files <= 8 MiB read straight to 100% and spend
        // 2-4 s in post-read commit wait; files > 8 MiB read 8 MiB, wait for part 1, read the
        // tail to 100%, and spend 2-4 s in post-read commit/upload wait.
        let mut checkpoints: Vec<(u64, u64, Option<f64>)> = Vec::new();
        for (wave_idx, wave) in bulk_sizes.chunks(4).enumerate() {
            let ids = run.start_ops(4);
            let mut sent = [0_u64; 4];
            let mut stage_done = [false; 4];
            let wave_bytes: u64 = wave.iter().sum();
            let wave_ticks = (wave_bytes * 5) / (3_584 * KIB);
            let wave_wait = WAIT_TICKS[wave_idx % WAIT_TICKS.len()];
            let part1_wait = wave_ticks.saturating_sub(2 + wave_wait);

            let mut events = Vec::new();
            for (i, &size) in wave.iter().enumerate() {
                sent[i] = size.min(8 * MIB);
                events.push(transfer(&ids[i], sent[i], size));
                stage_done[i] = sent[i] == size;
            }
            run.streaming_tick(&events);
            for _ in 0..part1_wait {
                run.tick();
            }

            let mut tail_events = Vec::new();
            for (i, &size) in wave.iter().enumerate() {
                if !stage_done[i] {
                    sent[i] = size;
                    tail_events.push(transfer(&ids[i], sent[i], size));
                }
            }
            if tail_events.is_empty() {
                run.tick();
            } else {
                run.streaming_tick(&tail_events);
            }

            for _ in 0..wave_wait {
                run.tick();
            }
            for op_id in &ids {
                run.complete(op_id);
            }
            run.record_eta();
            let done_bulk: u64 = bulk_sizes[..(wave_idx + 1) * 4].iter().sum();
            checkpoints.push((run.ticks - 1, done_bulk, *run.etas.last().unwrap()));
        }

        let finish_tick = run.ticks;
        for &(tick, done_bulk, eta) in &checkpoints[..checkpoints.len() - 1] {
            let actual_remaining = seconds(finish_tick - tick - 1) / 5.0;
            let eta = eta.unwrap_or_else(|| panic!("missing ETA after {done_bulk} bytes"));
            assert!(
                eta >= actual_remaining * 0.8 && eta <= actual_remaining * 1.25,
                "after {} MiB (tick {tick}): ETA {eta:.1}s vs actual remaining {actual_remaining:.1}s",
                done_bulk / MIB
            );
            assert!(
                eta > 5.0,
                "ETA collapsed to {eta:.1}s with {actual_remaining:.1}s left"
            );
        }
    }

    #[test]
    fn single_concurrency_buffered_bulk_uploads_track_end_to_end_eta() {
        // Both with a small-file prefix and without one.
        for small_files in [0_usize, 200] {
            const BULK_FILES: usize = 12;
            const FILE_SIZE: u64 = 8 * MIB;
            const SMALL_SIZE: u64 = 4 * KIB;
            const WAIT_TICKS: u64 = 15; // 3.0 s commit/PUT wait after 0.2 s local read
            let total_bytes = small_files as u64 * SMALL_SIZE + BULK_FILES as u64 * FILE_SIZE;
            let mut run = Run::new(small_files + BULK_FILES, total_bytes);

            for _ in 0..(small_files / 4) {
                let ids = run.start_ops(4);
                run.tick();
                for op_id in &ids {
                    run.observe(&transfer(op_id, SMALL_SIZE, SMALL_SIZE));
                }
                run.tick();
                for op_id in &ids {
                    run.complete(op_id);
                }
            }

            let ticks_per_file = 1 + WAIT_TICKS;
            for file in 1..=BULK_FILES {
                let op_id = run.start_ops(1).remove(0);
                run.streaming_tick(&[transfer(&op_id, FILE_SIZE, FILE_SIZE)]);
                for _ in 0..WAIT_TICKS {
                    run.tick();
                }
                run.complete(&op_id);
                if (2..BULK_FILES).contains(&file) {
                    let truth = seconds((BULK_FILES - file) as u64 * ticks_per_file) / 5.0;
                    let eta = run.etas.last().unwrap().unwrap();
                    assert!(
                        (eta - truth).abs() < truth * 0.25 + 2.0,
                        "small_files={small_files}, file={file}: eta={eta:.1}s truth={truth:.1}s"
                    );
                }
            }
        }
    }

    #[test]
    fn mixed_concurrent_small_and_buffered_bulk_uploads_do_not_double_count() {
        // 2 workers on small files (2 every 1.0 s) alongside 2 workers on buffered 8 MiB
        // single-PUTs (0.2 s read + 2.8 s commit wait = 3.0 s/file each, 2 every 3.0 s).
        const SMALL_FILES: usize = 600;
        const BULK_FILES: usize = 40;
        const SMALL_SIZE: u64 = 2 * KIB;
        const BULK_SIZE: u64 = 8 * MIB;
        let mut run = Run::new(
            SMALL_FILES + BULK_FILES,
            SMALL_FILES as u64 * SMALL_SIZE + BULK_FILES as u64 * BULK_SIZE,
        );
        let mut small_done = 0;
        let mut bulk_done = 0;
        let mut big = run.start_ops(2);
        let mut small = run.start_ops(2);

        for tick in 1..=300 {
            let phase = (tick - 1) % 15;
            if phase == 0 {
                let events: Vec<_> = big
                    .iter()
                    .map(|id| transfer(id, BULK_SIZE, BULK_SIZE))
                    .collect();
                run.streaming_tick(&events);
            } else {
                run.tick();
            }
            if phase == 14 {
                for id in &big {
                    run.complete(id);
                }
                bulk_done += 2;
                big = run.start_ops(2);
            }
            if tick % 5 == 0 {
                for id in &small {
                    run.observe(&transfer(id, SMALL_SIZE, SMALL_SIZE));
                    run.complete(id);
                }
                small_done += 2;
                small = run.start_ops(2);
            }
            if tick >= 60 && tick % 15 == 0 {
                let small_left = seconds((SMALL_FILES - small_done) as u64) / 2.0;
                let bulk_left = seconds((BULK_FILES - bulk_done) as u64) * 1.5;
                let truth = small_left.max(bulk_left);
                let eta = run.etas.last().unwrap().unwrap();
                assert!(
                    eta >= truth * 0.75 && eta <= truth * 1.25,
                    "tick {tick}: eta={eta:.1}s truth={truth:.1}s (small={small_left:.1}s bulk={bulk_left:.1}s)"
                );
            }
        }
    }

    #[test]
    fn stall_failure_cancel_and_skip_during_commit_wait_clean_up_properly() {
        const FILE_SIZE: u64 = 8 * MIB;
        for outcome in ["fail", "cancel", "skip"] {
            let mut run = Run::new(20, 20 * FILE_SIZE);
            // Establish a healthy baseline: 2 files, each 0.2 s read + 2.8 s commit wait.
            for _ in 0..2 {
                let op_id = run.start_ops(1).remove(0);
                run.streaming_tick(&[transfer(&op_id, FILE_SIZE, FILE_SIZE)]);
                for _ in 0..14 {
                    run.tick();
                }
                run.complete(&op_id);
            }
            let baseline_eta = run.etas.last().unwrap().unwrap();

            // Next file hits 100% and stalls for 60 s: ETA rises by a bounded factor.
            let stalled = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&stalled, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..300 {
                run.tick();
            }
            let stalled_eta = run.etas.last().unwrap().unwrap();
            assert!(
                stalled_eta > baseline_eta && stalled_eta < baseline_eta * 6.0,
                "{outcome}: baseline={baseline_eta:.1}s stalled={stalled_eta:.1}s"
            );

            let done_before = run.state.done_ops;
            match outcome {
                "fail" => run.observe(&ExecutionEvent::ActionFailed {
                    op_index: 0,
                    op_id: stalled,
                    path: path("file"),
                }),
                "cancel" => run.observe(&ExecutionEvent::ActionCancelled {
                    op_index: 0,
                    op_id: stalled,
                    path: path("file"),
                }),
                "skip" => run.observe(&ExecutionEvent::SkippedConcurrentModification {
                    op_id: stalled,
                    path: path("file"),
                    side: Side::Left,
                }),
                _ => unreachable!(),
            }
            if outcome == "cancel" {
                assert_eq!(run.state.done_ops, done_before);
            } else {
                assert_eq!(run.state.done_ops, done_before + 1);
            }
            assert_eq!(
                run.state.by_class.bulk_completed_size,
                2 * FILE_SIZE,
                "{outcome}: unsuccessful op must not add to bulk_completed_size"
            );

            // Subsequent healthy file must not inherit the dropped stall silence.
            let next = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&next, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..14 {
                run.tick();
            }
            run.complete(&next);
            let recovered_eta = run.etas.last().unwrap().unwrap();
            assert!(
                recovered_eta <= baseline_eta * 1.15,
                "{outcome}: recovered={recovered_eta:.1}s baseline={baseline_eta:.1}s"
            );
        }
    }

    #[test]
    fn resumed_buffered_bulk_upload_excludes_resumed_prefix_from_e2e_rate() {
        // 1) 92 MiB resumed + 8 MiB newly uploaded in 3 s (0.2 s read + 2.8 s commit wait).
        //    Only the 8 MiB new payload counts toward bulk_e2e (~2.67 MiB/s), never 100 MiB.
        let mut run = Run::new(3, 100 * MIB + 100 * MIB + 80 * MIB);
        let op_id = run.start_ops(1).remove(0);
        run.observe(&ExecutionEvent::ResumeHashProgress {
            op_id: op_id.clone(),
            path: path("big.bin"),
            bytes_hashed: 92 * MIB,
            resume_offset: 92 * MIB,
            total_bytes: 100 * MIB,
        });
        run.tick();
        run.streaming_tick(&[transfer(&op_id, 100 * MIB, 100 * MIB)]);
        for _ in 0..14 {
            run.tick();
        }
        run.complete(&op_id);
        assert_eq!(run.state.by_class.bulk_completed_size, 8 * MIB);

        // 2) 100% resumed file adds 0 bytes to bulk_completed_size.
        let full_resumed = run.start_ops(1).remove(0);
        run.observe(&ExecutionEvent::ResumeHashProgress {
            op_id: full_resumed.clone(),
            path: path("done.bin"),
            bytes_hashed: 100 * MIB,
            resume_offset: 100 * MIB,
            total_bytes: 100 * MIB,
        });
        run.complete(&full_resumed);
        assert_eq!(run.state.by_class.bulk_completed_size, 8 * MIB);
        run.record_eta();

        // Remaining 80 MiB at ~2.67 MiB/s is ~30 s (would collapse to ~2.4 s if 100 MiB counted).
        let eta = run.etas.last().unwrap().unwrap();
        assert!((24.0..=36.0).contains(&eta), "eta={eta:.1}s");

        // 3) Retry restarting from 0 clamps op.resumed so re-uploaded bytes count in full.
        let mut retry_run = Run::new(1, 10 * MIB);
        let retried = retry_run.start_ops(1).remove(0);
        retry_run.observe(&ExecutionEvent::ResumeHashProgress {
            op_id: retried.clone(),
            path: path("retry.bin"),
            bytes_hashed: 8 * MIB,
            resume_offset: 8 * MIB,
            total_bytes: 10 * MIB,
        });
        retry_run.observe(&transfer(&retried, 0, 10 * MIB));
        retry_run.streaming_tick(&[transfer(&retried, 10 * MIB, 10 * MIB)]);
        retry_run.complete(&retried);
        assert_eq!(retry_run.state.by_class.bulk_completed_size, 10 * MIB);
    }

    #[test]
    fn new_bulk_file_starting_while_another_waits_at_100_does_not_leak_silence() {
        // Part A: File A waits 5 s at 100%. File B starts and reads a 10 MiB first chunk in
        // 0.2 s (< 1 s). File A's commit silence must not leak into streaming `add_bulk()`.
        let mut run = Run::new(2, 8 * MIB + 1_000 * MIB);
        let a = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&a, 8 * MIB, 8 * MIB)]);
        for _ in 0..25 {
            run.tick();
        }
        assert_eq!(run.state.estimator.as_ref().unwrap().silent, Duration::ZERO);

        let b = run.start_ops(1).remove(0);
        run.tick(); // File B started, waiting 200 ms before its first report.
        run.streaming_tick(&[transfer(&b, 10 * MIB, 1_000 * MIB)]);
        let est = run.state.estimator.as_ref().unwrap();
        assert!(
            est.current_bandwidth().rate().is_none(),
            "disk-speed first chunk must not be booked as streaming bandwidth: {:?}",
            est.current_bandwidth().rate()
        );
        // Silence stayed strictly on File A's commit_silent, not streaming `silent`.
        assert_eq!(est.silent, Duration::ZERO);

        // Part B: A failed stream's 60 s silence must not leak into `remember_gap` when a
        // concurrent file sitting at 100% completes.
        let mut run = Run::new(3, 100 * MIB + 8 * MIB + 100 * MIB);
        let committed = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&committed, 8 * MIB, 8 * MIB)]);
        let stalled_stream = run.start_ops(1).remove(0);
        run.progress_tick(&transfer(&stalled_stream, 2 * MIB, 100 * MIB));
        for _ in 0..300 {
            run.tick();
        }
        run.observe(&ExecutionEvent::ActionFailed {
            op_index: 0,
            op_id: stalled_stream,
            path: path("stalled.bin"),
        });
        run.complete(&committed);
        let est = run.state.estimator.as_ref().unwrap();
        assert!(
            est.usual_gap() <= MAX_SILENCE * 3 / 2,
            "failed stream silence leaked into usual_gap: {:?}",
            est.usual_gap()
        );
        // The streaming silence tracker must be cleared once the stream failed.
        assert_eq!(est.silent, Duration::ZERO);
    }

    #[test]
    fn long_completed_commit_wait_stall_caps_excess_silence_and_recovers() {
        const FILE_SIZE: u64 = 8 * MIB;
        let mut run = Run::new(20, 20 * FILE_SIZE);
        // 3 healthy files: 0.2 s read + 2.8 s commit wait = 3.0 s each (~2.67 MiB/s).
        for _ in 0..3 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..14 {
                run.tick();
            }
            run.complete(&op_id);
        }
        run.record_eta();
        let baseline_eta = run.etas.last().unwrap().unwrap();

        // 1 file stalls at 100% for 300 s and eventually completes: excess beyond
        // max(MAX_SILENCE, usual_gap) = 20 s must be capped out of bulk_e2e and usual_gap.
        let stalled = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&stalled, FILE_SIZE, FILE_SIZE)]);
        for _ in 0..1_500 {
            run.tick();
        }
        run.complete(&stalled);
        run.record_eta();
        let after_stall_eta = run.etas.last().unwrap().unwrap();
        // Without capping, 8 MiB / 300 s would push ETA past 1,500 s.
        assert!(
            after_stall_eta < baseline_eta * 5.0,
            "uncapped stall crushed ETA: baseline={baseline_eta:.1}s after_stall={after_stall_eta:.1}s"
        );
        let usual = run.state.estimator.as_ref().unwrap().usual_gap();
        assert!(
            usual <= MAX_SILENCE * 3 / 2,
            "transient stall poisoned usual_gap: {usual:?}"
        );

        // Next 8 healthy files (24 s > 20 s smoothing window) recover cleanly toward ~2.67 MiB/s.
        for _ in 0..8 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..14 {
                run.tick();
            }
            run.complete(&op_id);
        }
        run.record_eta();
        let recovered_eta = run.etas.last().unwrap().unwrap();
        let truth = seconds(8 * 3);
        assert!(
            (recovered_eta - truth).abs() < truth * 0.25,
            "recovered={recovered_eta:.1}s truth={truth:.1}s"
        );
    }

    #[test]
    fn staggered_concurrent_large_and_small_bulk_uploads_do_not_spike_e2e_rate() {
        // Case A: 4 x 100 MiB uploads sharing a 4 MiB/s uplink, starting/finishing 1 s apart
        // with a 3 s commit wait at 100% (so bulk_at_100_share >= 0.1).
        let mut run = Run::new(8, 8 * 100 * MIB);
        let mut ops: Vec<(String, u64, u64)> = Vec::new(); // (id, started_tick, done_bytes)
        let mut remaining_to_start = 4_usize;
        for tick in 0..530_u64 {
            if remaining_to_start > 0 && tick % 5 == 0 {
                let id = run.start_ops(1).remove(0);
                ops.push((id, tick, 0));
                remaining_to_start -= 1;
            }
            let mut events = Vec::new();
            for (id, started, done) in &mut ops {
                let age = tick - *started;
                // 97 s streaming (~485 ticks) at 1 MiB/s each (4 MiB/s combined), then 3 s commit.
                let target = ((age * 100 * MIB) / 485).min(100 * MIB);
                if target > *done {
                    *done = target;
                    events.push(transfer(id, *done, 100 * MIB));
                }
            }
            if events.is_empty() {
                run.tick();
            } else {
                run.streaming_tick(&events);
            }
            let mut completed_ids = Vec::new();
            ops.retain(|(id, started, _)| {
                if tick - *started >= 500 {
                    completed_ids.push(id.clone());
                    false
                } else {
                    true
                }
            });
            for id in &completed_ids {
                run.complete(id);
                run.record_eta();
                let eta = run.etas.last().unwrap().unwrap();
                // 4..7 files left (~400..700 MiB at 4 MiB/s = 100..175 s); never spikes down.
                assert!(
                    (90.0..=220.0).contains(&eta),
                    "tick {tick}: staggered completion spiked ETA to {eta:.1}s"
                );
            }
        }

        // Case B: 500 MiB upload completing 1 s after a concurrent 8 MiB buffered upload
        // over a steady 4 MiB/s uplink (2 MiB/s each while overlapping, 4 MiB/s alone).
        let mut run = Run::new(3, 500 * MIB + 8 * MIB + 400 * MIB);
        let big = run.start_ops(1).remove(0);
        // 123 s alone (492 MiB at 4 MiB/s = 615 ticks).
        let mut big_sent = 0_u64;
        for _ in 0..615 {
            big_sent += 800 * KIB; // ~4 MiB/s per 200 ms tick
            run.progress_tick(&transfer(&big, big_sent.min(500 * MIB), 500 * MIB));
        }
        // Small 8 MiB buffered file runs alongside the last 8 MiB of the 500 MiB file (4 s).
        let small = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&small, 8 * MIB, 8 * MIB)]);
        for _ in 0..19 {
            big_sent = (big_sent + 400 * KIB).min(500 * MIB);
            run.progress_tick(&transfer(&big, big_sent, 500 * MIB));
        }
        run.complete(&small);
        for _ in 0..5 {
            run.tick();
        }
        run.complete(&big);
        run.record_eta();
        // Remaining 400 MiB at 4 MiB/s = 100 s (never collapsing to ~20 s!).
        let eta = run.etas.last().unwrap().unwrap();
        assert!((80.0..=125.0).contains(&eta), "eta={eta:.1}s");
    }

    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn completed_multipart_upload_with_pre_100_stall_caps_excess_silence() {
        // 3 healthy 12 MiB 2-part uploads (~3.0 s each = 4 MiB/s).
        let mut run = Run::new(20, 20 * 12 * MIB);
        for _ in 0..3 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, 8 * MIB, 12 * MIB)]);
            for _ in 0..9 {
                run.tick();
            }
            run.streaming_tick(&[transfer(&op_id, 12 * MIB, 12 * MIB)]);
            for _ in 0..4 {
                run.tick();
            }
            run.complete(&op_id);
        }
        run.record_eta();
        let baseline_eta = run.etas.last().unwrap().unwrap();

        // Next 12 MiB upload stalls for 300 s between part 1 and part 2, then finishes.
        let stalled = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&stalled, 8 * MIB, 12 * MIB)]);
        for _ in 0..1_500 {
            run.tick();
        }
        run.streaming_tick(&[transfer(&stalled, 12 * MIB, 12 * MIB)]);
        for _ in 0..4 {
            run.tick();
        }
        run.complete(&stalled);
        run.record_eta();
        let after_stall_eta = run.etas.last().unwrap().unwrap();
        // Excess silence beyond max(20 s, usual_gap) must be capped (not 300 s -> ~4,800 s).
        assert!(
            after_stall_eta < 400.0,
            "uncapped pre-100% stall crushed ETA: baseline={baseline_eta:.1}s after_stall={after_stall_eta:.1}s"
        );
        // Verify bulk_e2e itself capped the pre-100% stall instead of absorbing 300 s.
        let mut e2e = run.state.estimator.as_ref().unwrap().bulk_e2e.clone();
        let est = run.state.estimator.as_ref().unwrap();
        if est.bulk_pending_bytes > 0 {
            e2e.add(
                Duration::from_secs_f64(est.bulk_pending_secs),
                est.bulk_pending_bytes as f64,
            );
        }
        let e2e_rate = e2e.rate().unwrap();
        assert!(
            e2e_rate > 1.0 * MIB as f64,
            "uncapped pre-100% stall crushed bulk_e2e: {:.2} MiB/s",
            e2e_rate / MIB as f64
        );
    }

    #[test]
    fn resume_hash_progress_clears_stale_commit_wait_silence() {
        let mut run = Run::new(10, 10 * 8 * MIB);
        // Establish healthy 3 s baseline (~2.67 MiB/s).
        for _ in 0..2 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, 8 * MIB, 8 * MIB)]);
            for _ in 0..14 {
                run.tick();
            }
            run.complete(&op_id);
        }
        run.record_eta();
        let baseline_eta = run.etas.last().unwrap().unwrap();

        // File stalls at 100% for 60 s, then returns to ResumeHashProgress (re-hashing).
        let op_id = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&op_id, 8 * MIB, 8 * MIB)]);
        for _ in 0..300 {
            run.tick();
        }
        assert!(run.etas.last().unwrap().unwrap() > baseline_eta * 1.5);

        run.observe(&ExecutionEvent::ResumeHashProgress {
            op_id: op_id.clone(),
            path: path("retry.bin"),
            bytes_hashed: 4 * MIB,
            resume_offset: 4 * MIB,
            total_bytes: 8 * MIB,
        });
        run.record_eta();
        let est = run.state.estimator.as_ref().unwrap();
        assert_eq!(est.bulk_ops[&op_id].commit_silent, Duration::ZERO);
        assert_eq!(est.bulk_ops[&op_id].stream_silent, Duration::ZERO);
        // Stale stall penalty must be cleared immediately while re-hashing.
        let during_hash_eta = run.etas.last().unwrap().unwrap();
        assert!(
            during_hash_eta <= baseline_eta * 1.15,
            "stale commit stall persisted during re-hash: baseline={baseline_eta:.1}s during={during_hash_eta:.1}s"
        );
    }

    #[test]
    fn hung_workers_past_cap_do_not_inflate_healthy_bulk_worker_rate() {
        const FILE_SIZE: u64 = 8 * MIB;
        let mut run = Run::new(20, 20 * FILE_SIZE);
        // 3 workers hang at 100% well past MAX_SILENCE (20 s).
        let hung = run.start_ops(3);
        let events: Vec<_> = hung
            .iter()
            .map(|id| transfer(id, FILE_SIZE, FILE_SIZE))
            .collect();
        run.streaming_tick(&events);
        for _ in 0..120 {
            run.tick();
        }

        // 1 healthy worker completes 6 x 8 MiB files, 3.0 s each (~2.67 MiB/s true rate).
        for _ in 0..6 {
            let healthy = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&healthy, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..14 {
                run.tick();
            }
            run.complete(&healthy);
        }
        // Fail the 3 hung workers.
        for id in hung {
            run.observe(&ExecutionEvent::ActionFailed {
                op_index: 0,
                op_id: id,
                path: path("hung.bin"),
            });
        }
        run.record_eta();
        // Remaining 11 files x 8 MiB = 88 MiB at 2.67 MiB/s -> 33 s.
        // Without excluding capped workers from the divisor, rate would inflate up to 4x (~8 s).
        let eta = run.etas.last().unwrap().unwrap();
        assert!(
            (24.0..=45.0).contains(&eta),
            "hung workers inflated healthy rate: eta={eta:.1}s (expected ~33.0s)"
        );
    }

    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn completed_stall_with_zero_longest_gap_caps_excess_silence() {
        // Case A: fast buffered bulk uploads with < 1 s commit waits (longest_gap stays zero).
        let mut run = Run::new(20, 20 * 8 * MIB);
        for _ in 0..3 {
            let op_id = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&op_id, 8 * MIB, 8 * MIB)]);
            for _ in 0..3 {
                run.tick();
            }
            run.complete(&op_id);
        }
        assert_eq!(
            run.state.estimator.as_ref().unwrap().longest_gap(),
            Duration::ZERO
        );

        let stalled = run.start_ops(1).remove(0);
        run.streaming_tick(&[transfer(&stalled, 8 * MIB, 8 * MIB)]);
        for _ in 0..1_500 {
            run.tick();
        }
        run.complete(&stalled);
        run.record_eta();
        let est = run.state.estimator.as_ref().unwrap();
        let mut e2e = est.bulk_e2e.clone();
        if est.bulk_pending_bytes > 0 {
            e2e.add(
                Duration::from_secs_f64(est.bulk_pending_secs),
                est.bulk_pending_bytes as f64,
            );
        }
        // 8 MiB capped to 20 s = 0.4 MiB/s minimum (uncapped 300 s would drop to ~0.026 MiB/s).
        let e2e_rate = e2e.rate().unwrap();
        assert!(
            e2e_rate > 0.35 * MIB as f64,
            "uncapped stall with zero longest_gap crushed bulk_e2e: {:.3} MiB/s",
            e2e_rate / MIB as f64
        );

        // Case B: after continuous streaming clears `gaps`, a completed 300 s post-100% stall
        // is still capped to MAX_SILENCE.
        let mut run = Run::new(5, 5 * 20 * MIB);
        let streamer = run.start_ops(1).remove(0);
        for step in 1..=20 {
            run.progress_tick(&transfer(&streamer, step * MIB, 20 * MIB));
        }
        for _ in 0..1_500 {
            run.tick();
        }
        run.complete(&streamer);
        run.record_eta();
        let est = run.state.estimator.as_ref().unwrap();
        let mut e2e = est.bulk_e2e.clone();
        if est.bulk_pending_bytes > 0 {
            e2e.add(
                Duration::from_secs_f64(est.bulk_pending_secs),
                est.bulk_pending_bytes as f64,
            );
        }
        // 20 MiB over ~24 s (4 s stream + 20 s cap) ~= 0.83 MiB/s (uncapped 304 s ~= 0.066 MiB/s).
        let e2e_rate = e2e.rate().unwrap();
        assert!(
            e2e_rate > 0.5 * MIB as f64,
            "uncapped stall after continuous streaming crushed bulk_e2e: {:.3} MiB/s",
            e2e_rate / MIB as f64
        );
    }

    #[test]
    fn hung_workers_with_fast_commit_waits_do_not_inflate_healthy_rate() {
        const FILE_SIZE: u64 = 8 * MIB;
        let mut run = Run::new(20, 20 * FILE_SIZE);
        // 3 workers hang at 100% well past MAX_SILENCE (20 s) while longest_gap() is zero.
        let hung = run.start_ops(3);
        let events: Vec<_> = hung
            .iter()
            .map(|id| transfer(id, FILE_SIZE, FILE_SIZE))
            .collect();
        run.streaming_tick(&events);
        for _ in 0..120 {
            run.tick();
        }
        assert_eq!(
            run.state.estimator.as_ref().unwrap().longest_gap(),
            Duration::ZERO
        );

        // 1 healthy worker completes 6 x 8 MiB files with 0.8 s (< GROUP_SPAN) commit waits
        // (1.0 s total each = 8.0 MiB/s true rate).
        for _ in 0..6 {
            let healthy = run.start_ops(1).remove(0);
            run.streaming_tick(&[transfer(&healthy, FILE_SIZE, FILE_SIZE)]);
            for _ in 0..4 {
                run.tick();
            }
            run.complete(&healthy);
        }
        for id in hung {
            run.observe(&ExecutionEvent::ActionFailed {
                op_index: 0,
                op_id: id,
                path: path("hung.bin"),
            });
        }
        run.record_eta();
        // Remaining 11 files x 8 MiB = 88 MiB at 8.0 MiB/s -> 11 s.
        // Without capping hung workers when longest_gap() is zero, rate inflates up to 4x (~2.75 s).
        let eta = run.etas.last().unwrap().unwrap();
        assert!(
            (8.0..=16.0).contains(&eta),
            "hung workers inflated healthy rate with zero longest_gap: eta={eta:.1}s (expected ~11.0s)"
        );
    }

    #[test]
    fn first_streaming_bulk_file_stall_at_100_lowers_eta_bounded() {
        // 10 x 100 MiB files. The very first bulk file streams steadily at 10 MiB/s (so
        // streaming_known == true while e2e_known == false), then hangs at 100% awaiting commit.
        let mut run = Run::new(10, 10 * 100 * MIB);
        let first = run.start_ops(1).remove(0);
        for step in 1..=50 {
            run.progress_tick(&transfer(&first, step * 2 * MIB, 100 * MIB));
        }
        let before_stall = run.etas.last().unwrap().unwrap();
        assert!((85.0..=95.0).contains(&before_stall), "{before_stall:.1}s");

        // Hang at 100% for 60 s: ETA must rise (not stay frozen) by a bounded factor.
        for _ in 0..300 {
            run.tick();
        }
        let during_stall = run.etas.last().unwrap().unwrap();
        assert!(
            during_stall > before_stall * 1.5 && during_stall < before_stall * 4.0,
            "before={before_stall:.1}s during={during_stall:.1}s"
        );
    }
}
