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
const RATE_WINDOW: Duration = Duration::from_secs(5);
const MIN_RATE_SPAN: Duration = Duration::from_millis(500);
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
        RenderMode::Plain | RenderMode::Bar => {
            !matches!(event, ExecutionEvent::ActionCompleted { .. })
        }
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
    /// `(bytes_hashed, resume_offset)` while a resumed upload's prefix is re-read.
    hashing: Option<(u64, u64)>,
    /// When the operation started or last moved bytes.
    moved_at: Instant,
}

impl ActiveOp {
    fn waiting(&self, now: Instant) -> Option<Duration> {
        let idle = now.saturating_duration_since(self.moved_at);
        (idle >= STALL_AFTER).then_some(idle)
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
    /// In-flight operations, most recently active last.
    active: Vec<ActiveOp>,
    indices: HashMap<String, usize>,
    /// `(instant, done_ops, newly transferred bytes)` samples covering [`RATE_WINDOW`].
    samples: VecDeque<(Instant, usize, u64)>,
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
            active: Vec::new(),
            indices: HashMap::new(),
            samples: VecDeque::new(),
        }
    }

    fn enter(&mut self, phase: Phase, now: Instant) {
        if self.phase != phase {
            self.phase = phase;
            self.phase_started = now;
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn observe(&mut self, event: &ExecutionEvent, now: Instant) {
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
                    self.samples.push_back((now, 0, 0));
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
                op.transferred = *bytes_transferred;
                op.total = *total_bytes;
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
                if bytes_hashed < resume_offset {
                    op.hashing = Some((*bytes_hashed, *resume_offset));
                } else {
                    op.hashing = None;
                    self.done_bytes = self
                        .done_bytes
                        .saturating_sub(op.transferred)
                        .saturating_add(*resume_offset);
                    self.resumed_bytes = self
                        .resumed_bytes
                        .saturating_add(resume_offset.saturating_sub(op.transferred));
                    op.transferred = *resume_offset;
                }
                self.push_op(op);
            }
            ExecutionEvent::ActionCompleted { op_id, .. } => {
                if let Some(op) = self.remove_op(op_id) {
                    self.done_bytes = self
                        .done_bytes
                        .saturating_add(op.total.saturating_sub(op.transferred));
                }
                self.done_ops += 1;
            }
            ExecutionEvent::ActionFailed { op_id, .. }
            | ExecutionEvent::SkippedConcurrentModification { op_id, .. } => {
                self.remove_op(op_id);
                self.done_ops += 1;
            }
            ExecutionEvent::RunFinished { .. } => self.enter(Phase::Done, now),
            ExecutionEvent::LeaseLost { .. }
            | ExecutionEvent::VerificationFailed { .. }
            | ExecutionEvent::SafetyBlocked { .. }
            | ExecutionEvent::CancellationDraining { .. } => {}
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
        self.samples
            .push_back((now, self.done_ops, self.new_bytes()));
        // Keep one sample at or beyond the window edge as the rate baseline.
        while self.samples.len() > 2
            && now.saturating_duration_since(self.samples[1].0) >= RATE_WINDOW
        {
            self.samples.pop_front();
        }
    }

    /// `(ops/s, bytes/s)` over the rolling window.
    #[allow(clippy::cast_precision_loss)]
    fn rates(&self, now: Instant) -> Option<(f64, f64)> {
        let &(at, ops, bytes) = self.samples.front()?;
        let span = now.saturating_duration_since(at);
        if span < MIN_RATE_SPAN {
            return None;
        }
        let secs = span.as_secs_f64();
        Some((
            self.done_ops.saturating_sub(ops) as f64 / secs,
            self.new_bytes().saturating_sub(bytes) as f64 / secs,
        ))
    }

    fn new_bytes(&self) -> u64 {
        self.done_bytes.saturating_sub(self.resumed_bytes)
    }

    #[allow(clippy::cast_precision_loss)]
    fn eta(&self, now: Instant) -> Option<Duration> {
        let (ops_rate, byte_rate) = self.rates(now)?;
        let remaining_bytes = self.total_bytes.saturating_sub(self.done_bytes);
        let secs = if remaining_bytes > 0 && byte_rate > 0.0 {
            remaining_bytes as f64 / byte_rate
        } else if ops_rate > 0.0 {
            self.total_ops.saturating_sub(self.done_ops) as f64 / ops_rate
        } else {
            return None;
        };
        Duration::try_from_secs_f64(secs).ok()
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
}
