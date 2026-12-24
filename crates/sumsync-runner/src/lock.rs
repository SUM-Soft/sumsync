//! Two-layer single-host mutual exclusion (`docs/specs/state.md` §7.3):
//!
//! 1. **Layer 1 — Kernel-Enforced OS Exclusive Lock (`fs4`):**
//!    Acquires `flock(LOCK_EX | LOCK_NB)` on POSIX / `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK |
//!    LOCKFILE_FAIL_IMMEDIATELY)` on Windows on `<canonical_db_dir>/locks/<job_id>.lock`
//!    (`0600` on Unix; protected owner-only DACL on Windows) **before** touching SQLite `job_locks`.
//! 2. **Layer 2 — SQLite Monotonic `fencing_token` Lease + Heartbeat:**
//!    Acquires `job_locks` via [`StateStore::acquire_lease`], starts a periodic heartbeat task
//!    (`lease_ttl_ms / 3`), and self-fences via [`CancellationToken`] +
//!    [`ExecutionEvent::LeaseLost`] both when `heartbeat_lease` returns [`StateError::LeaseLost`]
//!    and when persistent transient errors prevent a successful refresh for `>= lease_ttl_ms`.
//! 3. **Release Order:** Stop heartbeat -> clear SQLite `owner_id = NULL` (preserving monotonic
//!    `fencing_token`) -> unlock & drop OS file lock (never unlinking the lock file).

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs4::{FileExt, TryLockError};
use sumsync_model::ExecutionEvent;
use sumsync_state::{JobLease, StateError, StateStore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::RunnerError;
use crate::events::EventEmitter;

/// Layer-1 kernel-enforced OS exclusive lock backed by `fs4` (`flock` / `LockFileEx`).
#[derive(Debug)]
pub struct OsJobLock {
    path: PathBuf,
    file: File,
}

impl OsJobLock {
    /// Acquires a non-blocking exclusive OS file lock for `job_id` inside `locks_dir`.
    ///
    /// Returns [`RunnerError::JobAlreadyRunning`] immediately if another process or open handle
    /// currently holds the exclusive lock.
    pub fn acquire(locks_dir: &Path, job_id: &str) -> Result<Self, RunnerError> {
        ensure_owner_only_dir(locks_dir)?;
        let canonical_dir = fs::canonicalize(locks_dir).map_err(|source| RunnerError::Io {
            path: locks_dir.to_path_buf(),
            source,
        })?;

        let lock_file_name = safe_lock_filename(job_id);
        let lock_path = canonical_dir.join(lock_file_name);

        let (file, existed) = sumsync_state::permissions::open_owner_only_lock_file(&lock_path)
            .map_err(|source| RunnerError::Io {
                path: lock_path.clone(),
                source,
            })?;

        match FileExt::try_lock(&file) {
            Ok(()) => {
                // Harden any pre-existing lock file (and guarantee umask-proof 0600 on Unix) only
                // after acquiring the exclusive lock so contending callers never mutate an active
                // holder's lock file metadata.
                if existed || cfg!(unix) {
                    sumsync_state::permissions::restrict_open_file_permissions(&file).map_err(
                        |source| RunnerError::Io {
                            path: lock_path.clone(),
                            source,
                        },
                    )?;
                }
                Ok(Self {
                    path: lock_path,
                    file,
                })
            }
            Err(TryLockError::WouldBlock) => Err(RunnerError::JobAlreadyRunning {
                job_id: job_id.to_owned(),
            }),
            Err(TryLockError::Error(err)) if err.kind() == ErrorKind::WouldBlock => {
                Err(RunnerError::JobAlreadyRunning {
                    job_id: job_id.to_owned(),
                })
            }
            Err(TryLockError::Error(source)) => Err(RunnerError::Io {
                path: lock_path,
                source,
            }),
        }
    }

    /// Resolves `<canonical_db_dir>/locks` for a file-backed SQLite state database path,
    /// creating the parent directory with owner-only permissions (`0700` on Unix; protected
    /// owner-only DACL on Windows) if needed.
    pub fn locks_dir_for_db(db_path: &Path) -> Result<PathBuf, RunnerError> {
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_owner_only_dir(parent)?;
        let canonical_db_dir = fs::canonicalize(parent).map_err(|source| RunnerError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        Ok(canonical_db_dir.join("locks"))
    }

    /// Acquires the Layer-1 OS exclusive lock for `job_id` using `store`'s backing DB path,
    /// returning `Ok(None)` for in-memory databases.
    pub fn acquire_for_store(
        store: &StateStore,
        job_id: &str,
    ) -> Result<Option<Self>, RunnerError> {
        let Some(db_path) = store.db_path() else {
            return Ok(None);
        };
        let locks_dir = Self::locks_dir_for_db(db_path)?;
        Self::acquire(&locks_dir, job_id).map(Some)
    }

    /// Returns the canonical path of the held OS lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Releases the OS exclusive lock, closes the file handle, and removes the lock file
    /// from disk (ignoring [`ErrorKind::NotFound`]).
    ///
    /// Call this **only** after the job row has been permanently deleted from SQLite (or
    /// confirmed absent) so no active sync can race against lock file removal.
    pub fn unlock_and_remove(self) -> Result<(), RunnerError> {
        let path = self.path.clone();
        // Explicitly drop `self` first so `FileExt::unlock` runs and the handle is closed
        // before unlinking (required on Windows to remove the file cleanly).
        drop(self);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(source) => Err(RunnerError::Io { path, source }),
        }
    }
}

impl Drop for OsJobLock {
    fn drop(&mut self) {
        // Release the OS lock via fs4 without unlinking the file.
        let _ = FileExt::unlock(&self.file);
    }
}

/// Shared, race-free monitor for an active [`JobLease`], coordinating heartbeat self-fencing,
/// synchronous pre-mutation lease verification, [`CancellationToken`] cancellation, and
/// guaranteed single emission of [`ExecutionEvent::LeaseLost`].
#[derive(Debug, Clone)]
pub(crate) struct LeaseMonitor {
    lease: JobLease,
    lease_lost: Arc<Mutex<Option<(String, i64)>>>,
    event_emitted: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl LeaseMonitor {
    fn new(lease: JobLease, cancel: CancellationToken) -> Self {
        Self {
            lease,
            lease_lost: Arc::new(Mutex::new(None)),
            event_emitted: Arc::new(AtomicBool::new(false)),
            cancel,
        }
    }

    /// Returns the active SQLite [`JobLease`].
    pub(crate) fn lease(&self) -> &JobLease {
        &self.lease
    }

    /// Returns `Some((job_id, fencing_token))` if self-fencing or synchronous verification
    /// has already observed lease loss.
    pub(crate) fn lost_lease(&self) -> Option<(String, i64)> {
        self.lease_lost
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records lease loss, cancels the run's [`CancellationToken`] immediately to self-fence
    /// in-flight work, and emits [`ExecutionEvent::LeaseLost`] at most once across all tasks.
    pub(crate) fn mark_lost(&self, job_id: String, fencing_token: i64, emitter: &EventEmitter) {
        {
            let mut lost_guard = self
                .lease_lost
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if lost_guard.is_none() {
                *lost_guard = Some((job_id.clone(), fencing_token));
            }
        }
        self.cancel.cancel();
        if !self.event_emitted.swap(true, Ordering::AcqRel) {
            emitter.emit(ExecutionEvent::LeaseLost {
                job_id,
                fencing_token,
            });
        }
    }

    /// Maps a [`StateError`] from a fenced SQLite operation into [`RunnerError`], recording
    /// self-fencing (`CancellationToken` + single [`ExecutionEvent::LeaseLost`]) on
    /// [`StateError::LeaseLost`].
    pub(crate) fn map_state_err(&self, err: StateError, emitter: &EventEmitter) -> RunnerError {
        match err {
            StateError::LeaseLost {
                job_id,
                fencing_token,
            } => {
                self.mark_lost(job_id.clone(), fencing_token, emitter);
                RunnerError::LeaseLost {
                    job_id,
                    fencing_token,
                }
            }
            other => RunnerError::State(other),
        }
    }

    /// Verifies that this run has neither self-fenced nor been superseded in SQLite
    /// `(job_id, owner_id, fencing_token)` immediately before an endpoint mutation or
    /// versioning step (Invariant I12).
    pub(crate) fn verify(
        &self,
        store: &Arc<Mutex<StateStore>>,
        emitter: &EventEmitter,
    ) -> Result<(), RunnerError> {
        if let Some((job_id, fencing_token)) = self.lost_lease() {
            return Err(RunnerError::LeaseLost {
                job_id,
                fencing_token,
            });
        }

        let res = {
            let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.verify_lease(&self.lease)
        };
        match res {
            Ok(()) => Ok(()),
            Err(StateError::LeaseLost {
                job_id,
                fencing_token,
            }) => {
                self.mark_lost(job_id.clone(), fencing_token, emitter);
                Err(RunnerError::LeaseLost {
                    job_id,
                    fencing_token,
                })
            }
            Err(other) => Err(RunnerError::State(other)),
        }
    }
}

/// Active two-layer lock guard holding Layer-1 [`OsJobLock`] (for file-backed DBs or explicit
/// `locks_dir`), Layer-2 SQLite [`JobLease`], and the background heartbeat task.
#[derive(Debug)]
pub(crate) struct FencedJobLock {
    os_lock: Option<OsJobLock>,
    monitor: LeaseMonitor,
    heartbeat_stop: CancellationToken,
    heartbeat_task: Option<JoinHandle<()>>,
    released: bool,
}

impl FencedJobLock {
    /// Acquires Layer-1 OS exclusive lock FIRST, then Layer-2 SQLite monotonic `fencing_token`
    /// lease SECOND, emits [`ExecutionEvent::LockAcquired`], and spawns the lease heartbeat loop.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn acquire(
        store: &Arc<Mutex<StateStore>>,
        locks_dir_override: Option<&Path>,
        job_id: &str,
        lease_ttl_ms: i64,
        now_ms: i64,
        run_cancel: &CancellationToken,
        emitter: &EventEmitter,
    ) -> Result<Self, RunnerError> {
        let resolved_locks_dir = resolve_locks_dir(store, locks_dir_override)?;

        // Layer 1: OS exclusive process lock acquired FIRST.
        let os_lock = match resolved_locks_dir {
            Some(ref dir) => Some(OsJobLock::acquire(dir, job_id)?),
            None => None,
        };

        // Layer 2: SQLite monotonic fencing-token lease acquired SECOND.
        let owner_id = generate_owner_id();
        let lease = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .acquire_lease(job_id, &owner_id, lease_ttl_ms, now_ms)
                .map_err(RunnerError::from_state)?
        };

        emitter.emit(ExecutionEvent::LockAcquired {
            job_id: lease.job_id.clone(),
            fencing_token: lease.fencing_token,
        });

        let monitor = LeaseMonitor::new(lease, run_cancel.clone());
        let heartbeat_stop = CancellationToken::new();
        let heartbeat_task = spawn_heartbeat(
            Arc::clone(store),
            monitor.clone(),
            heartbeat_stop.clone(),
            emitter.clone(),
        );

        Ok(Self {
            os_lock,
            monitor,
            heartbeat_stop,
            heartbeat_task: Some(heartbeat_task),
            released: false,
        })
    }

    /// Returns a cloneable [`LeaseMonitor`] for pre-mutation and pre-commit lease checks.
    pub(crate) fn monitor(&self) -> LeaseMonitor {
        self.monitor.clone()
    }

    /// Releases Layer 2 (stopping heartbeat and clearing SQLite `owner_id = NULL`) strictly BEFORE
    /// dropping Layer 1 ([`OsJobLock`]), per `docs/specs/state.md` §7.3.
    ///
    /// Returns `(recorded_lease_loss, release_result)` where `recorded_lease_loss` is sampled
    /// **after** joining the heartbeat task so callers never race with a late heartbeat tick.
    pub(crate) async fn release(
        mut self,
        store: &Arc<Mutex<StateStore>>,
    ) -> (Option<(String, i64)>, Result<(), RunnerError>) {
        self.heartbeat_stop.cancel();
        if let Some(handle) = self.heartbeat_task.take() {
            let _ = handle.await;
        }
        let recorded_lease_loss = self.monitor.lost_lease();

        let release_res = {
            let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
            guard.release_lease(self.monitor.lease())
        };

        // Drop OS lock AFTER SQLite release completes.
        drop(self.os_lock.take());
        self.released = true;

        let mapped_res = match release_res {
            Ok(()) => Ok(()),
            Err(StateError::LeaseLost {
                job_id,
                fencing_token,
            }) => Err(RunnerError::LeaseLost {
                job_id,
                fencing_token,
            }),
            Err(other) => Err(RunnerError::State(other)),
        };

        (recorded_lease_loss, mapped_res)
    }
}

impl Drop for FencedJobLock {
    fn drop(&mut self) {
        if !self.released {
            self.heartbeat_stop.cancel();
            if let Some(handle) = self.heartbeat_task.take() {
                handle.abort();
            }
            drop(self.os_lock.take());
        }
    }
}

fn spawn_heartbeat(
    store: Arc<Mutex<StateStore>>,
    monitor: LeaseMonitor,
    stop: CancellationToken,
    emitter: EventEmitter,
) -> JoinHandle<()> {
    let lease = monitor.lease().clone();
    spawn_heartbeat_with_fn(monitor, stop, emitter, move |now_ms| {
        let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.heartbeat_lease(&lease, now_ms)
    })
}

fn spawn_heartbeat_with_fn<F>(
    monitor: LeaseMonitor,
    stop: CancellationToken,
    emitter: EventEmitter,
    heartbeat_fn: F,
) -> JoinHandle<()>
where
    F: Fn(i64) -> Result<(), StateError> + Send + Sync + 'static,
{
    let lease_ttl_ms = monitor.lease().lease_ttl_ms.max(1);
    let interval =
        Duration::from_millis(u64::try_from((lease_ttl_ms / 3).max(10)).unwrap_or(10_000));
    let ttl = Duration::from_millis(u64::try_from(lease_ttl_ms).unwrap_or(30_000));
    let heartbeat_fn = Arc::new(heartbeat_fn);

    tokio::spawn(async move {
        let mut last_refresh = Instant::now();
        let mut next_tick = last_refresh + interval;
        loop {
            let wake_at = next_tick.min(last_refresh + ttl);
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep_until(wake_at) => {
                    if stop.is_cancelled() {
                        break;
                    }
                    let attempt_started = Instant::now();
                    let stall_elapsed = attempt_started.saturating_duration_since(last_refresh);
                    if stall_elapsed >= ttl {
                        self_fence_heartbeat(
                            &monitor,
                            &emitter,
                            stall_elapsed,
                            "lease heartbeat scheduling stall exceeded lease_ttl_ms; self-fencing",
                        );
                        break;
                    }

                    let remaining = ttl.saturating_sub(stall_elapsed);
                    let now_ms = current_unix_ms();
                    let hb_fn = Arc::clone(&heartbeat_fn);
                    let mut blocking_task = tokio::task::spawn_blocking(move || hb_fn(now_ms));

                    let timed_res = tokio::select! {
                        () = stop.cancelled() => break,
                        res = tokio::time::timeout(remaining, &mut blocking_task) => res,
                    };
                    if stop.is_cancelled() {
                        break;
                    }
                    if !handle_heartbeat_result(
                        timed_res,
                        &monitor,
                        &emitter,
                        &mut last_refresh,
                        attempt_started,
                        remaining,
                        ttl,
                    ) {
                        break;
                    }
                    next_tick = Instant::now() + interval;
                }
            }
        }
    })
}

fn self_fence_heartbeat(
    monitor: &LeaseMonitor,
    emitter: &EventEmitter,
    elapsed: Duration,
    msg: &'static str,
) {
    let lease = monitor.lease();
    tracing::error!(
        job_id = %lease.job_id,
        fencing_token = lease.fencing_token,
        elapsed_ms = elapsed.as_millis(),
        lease_ttl_ms = lease.lease_ttl_ms,
        "{msg}"
    );
    monitor.mark_lost(lease.job_id.clone(), lease.fencing_token, emitter);
}

fn handle_heartbeat_result(
    timed_res: Result<
        Result<Result<(), StateError>, tokio::task::JoinError>,
        tokio::time::error::Elapsed,
    >,
    monitor: &LeaseMonitor,
    emitter: &EventEmitter,
    last_refresh: &mut Instant,
    attempt_started: Instant,
    remaining: Duration,
    ttl: Duration,
) -> bool {
    match timed_res {
        Ok(Ok(Ok(()))) => {
            let elapsed_after = Instant::now().saturating_duration_since(*last_refresh);
            if elapsed_after >= ttl {
                self_fence_heartbeat(
                    monitor,
                    emitter,
                    elapsed_after,
                    "lease heartbeat succeeded only after lease_ttl_ms elapsed; self-fencing",
                );
                return false;
            }
            *last_refresh = attempt_started;
            true
        }
        Ok(Ok(Err(StateError::LeaseLost {
            job_id,
            fencing_token,
        }))) => {
            monitor.mark_lost(job_id, fencing_token, emitter);
            false
        }
        Ok(Ok(Err(err))) => {
            let elapsed = last_refresh.elapsed();
            let lease = monitor.lease();
            if elapsed >= ttl {
                tracing::error!(
                    job_id = %lease.job_id,
                    fencing_token = lease.fencing_token,
                    elapsed_ms = elapsed.as_millis(),
                    lease_ttl_ms = lease.lease_ttl_ms,
                    error = %err,
                    "persistent transient lease heartbeat errors exceeded lease_ttl_ms; self-fencing"
                );
                monitor.mark_lost(lease.job_id.clone(), lease.fencing_token, emitter);
                return false;
            }
            tracing::warn!(
                job_id = %lease.job_id,
                fencing_token = lease.fencing_token,
                elapsed_ms = elapsed.as_millis(),
                lease_ttl_ms = lease.lease_ttl_ms,
                error = %err,
                "transient lease heartbeat error"
            );
            true
        }
        Ok(Err(join_err)) => {
            let lease = monitor.lease();
            tracing::error!(
                job_id = %lease.job_id,
                fencing_token = lease.fencing_token,
                error = %join_err,
                "lease heartbeat blocking task failed; self-fencing"
            );
            monitor.mark_lost(lease.job_id.clone(), lease.fencing_token, emitter);
            false
        }
        Err(_timeout) => {
            let lease = monitor.lease();
            tracing::error!(
                job_id = %lease.job_id,
                fencing_token = lease.fencing_token,
                lease_ttl_ms = lease.lease_ttl_ms,
                remaining_ms = remaining.as_millis(),
                "lease heartbeat timed out waiting for SQLite; self-fencing"
            );
            monitor.mark_lost(lease.job_id.clone(), lease.fencing_token, emitter);
            false
        }
    }
}

fn resolve_locks_dir(
    store: &Arc<Mutex<StateStore>>,
    override_dir: Option<&Path>,
) -> Result<Option<PathBuf>, RunnerError> {
    if let Some(dir) = override_dir {
        return Ok(Some(dir.to_path_buf()));
    }
    let db_path_opt = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.db_path().map(Path::to_path_buf)
    };
    let Some(db_path) = db_path_opt else {
        return Ok(None);
    };
    OsJobLock::locks_dir_for_db(&db_path).map(Some)
}

fn safe_lock_filename(job_id: &str) -> String {
    if !job_id.is_empty()
        && job_id.len() <= 128
        && job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        format!("{job_id}.lock")
    } else {
        let digest = blake3::hash(job_id.as_bytes()).to_hex();
        format!("job-{digest}.lock")
    }
}

fn generate_owner_id() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "localhost".to_owned());
    let pid = std::process::id();
    format!("{host}:{pid}:{}", Uuid::new_v4())
}

fn ensure_owner_only_dir(dir: &Path) -> Result<(), RunnerError> {
    sumsync_state::permissions::ensure_owner_only_dir(dir).map_err(|source| RunnerError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

pub(crate) fn current_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn acquire_for_store_returns_none_for_in_memory_db() {
        let store = StateStore::open_in_memory().unwrap();
        let lock = OsJobLock::acquire_for_store(&store, "job-in-mem").unwrap();
        assert!(lock.is_none());
    }

    #[test]
    fn unlock_and_remove_cleans_lock_file_and_tolerates_missing() {
        let root = std::env::temp_dir().join(format!("sumsync-lock-test-{}", Uuid::new_v4()));
        let db_path = root.join("state.db");
        let store = StateStore::open(&db_path).unwrap();

        let lock = OsJobLock::acquire_for_store(&store, "job-clean")
            .unwrap()
            .expect("file-backed store must acquire OS lock");
        let lock_path = lock.path().to_path_buf();
        assert!(lock_path.exists());

        lock.unlock_and_remove().unwrap();
        assert!(!lock_path.exists());

        let lock2 = OsJobLock::acquire_for_store(&store, "job-clean")
            .unwrap()
            .expect("re-acquire after unlock_and_remove must succeed");
        lock2.unlock_and_remove().unwrap();
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn persistent_transient_heartbeat_errors_self_fence_after_lease_ttl() {
        // Use a CI-safe TTL (450ms -> 150ms interval) so loaded runners and coarse OS timers
        // (e.g. Windows 15.6ms tick + concurrent spawn_blocking scheduling) cannot cause the
        // very first attempt to overrun the entire TTL window before a second retry runs.
        let lease = JobLease {
            job_id: "job-transient".to_owned(),
            owner_id: "host:1:owner".to_owned(),
            fencing_token: 7,
            acquired_at_ms: 1_000,
            lease_ttl_ms: 450,
        };
        let cancel = CancellationToken::new();
        let monitor = LeaseMonitor::new(lease, cancel.clone());
        let stop = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let emitter = EventEmitter::from_channel(tx);
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = Arc::clone(&attempts);

        let handle = spawn_heartbeat_with_fn(monitor.clone(), stop.clone(), emitter, move |_| {
            attempts_cb.fetch_add(1, Ordering::AcqRel);
            Err(StateError::InvalidArgument(
                "simulated transient DB error".to_owned(),
            ))
        });

        tokio::time::timeout(Duration::from_secs(3), cancel.cancelled())
            .await
            .expect("heartbeat must self-fence within lease_ttl_ms");
        handle.await.unwrap();

        assert!(attempts.load(Ordering::Acquire) >= 2);
        assert_eq!(monitor.lost_lease(), Some(("job-transient".to_owned(), 7)));
        let mut lease_lost_events = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ExecutionEvent::LeaseLost {
                    ref job_id,
                    fencing_token: 7
                } if job_id == "job-transient"
            ) {
                lease_lost_events += 1;
            }
        }
        assert_eq!(lease_lost_events, 1);
    }

    #[tokio::test]
    async fn transient_heartbeat_error_recovering_before_ttl_does_not_self_fence() {
        // Use a CI-safe TTL (450ms -> 150ms interval) and synchronize on the 3rd attempt
        // (`n == 2`) so the test proves attempt 1's recovery actually reset `last_refresh`
        // without relying on a fragile wall-clock sleep.
        let lease = JobLease {
            job_id: "job-recover".to_owned(),
            owner_id: "host:1:owner".to_owned(),
            fencing_token: 3,
            acquired_at_ms: 1_000,
            lease_ttl_ms: 450,
        };
        let cancel = CancellationToken::new();
        let monitor = LeaseMonitor::new(lease, cancel.clone());
        let stop = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let emitter = EventEmitter::from_channel(tx);
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = Arc::clone(&attempts);
        let post_recovery = Arc::new(tokio::sync::Notify::new());
        let post_recovery_cb = Arc::clone(&post_recovery);

        let handle = spawn_heartbeat_with_fn(monitor.clone(), stop.clone(), emitter, move |_| {
            let n = attempts_cb.fetch_add(1, Ordering::AcqRel);
            if n == 0 {
                Err(StateError::InvalidArgument(
                    "single transient glitch".to_owned(),
                ))
            } else {
                if n == 2 {
                    post_recovery_cb.notify_one();
                }
                Ok(())
            }
        });

        tokio::time::timeout(Duration::from_secs(3), post_recovery.notified())
            .await
            .expect("heartbeat must recover and continue past the initial error");
        stop.cancel();
        handle.await.unwrap();

        assert!(attempts.load(Ordering::Acquire) >= 2);
        assert!(!cancel.is_cancelled());
        assert!(monitor.lost_lease().is_none());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn persistent_transient_heartbeat_errors_do_not_overshoot_non_divisible_ttl() {
        // 910ms is not divisible by 3 (interval = 303ms, 3 ticks = 909ms < 910ms).
        // Without deadline capping, self-fencing would wait for Tick 4 (~1212ms).
        // With deadline capping, it must self-fence promptly right at the 910ms deadline.
        // Scaled up from 310ms so the 302ms gap before Tick 4 tolerates Windows CI jitter.
        let lease = JobLease {
            job_id: "job-deadline".to_owned(),
            owner_id: "host:1:owner".to_owned(),
            fencing_token: 9,
            acquired_at_ms: 1_000,
            lease_ttl_ms: 910,
        };
        let cancel = CancellationToken::new();
        let monitor = LeaseMonitor::new(lease, cancel.clone());
        let stop = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let emitter = EventEmitter::from_channel(tx);

        let started = Instant::now();
        let handle = spawn_heartbeat_with_fn(monitor.clone(), stop.clone(), emitter, |_| {
            Err(StateError::InvalidArgument(
                "persistent transient DB error".to_owned(),
            ))
        });

        tokio::time::timeout(Duration::from_secs(3), cancel.cancelled())
            .await
            .expect("heartbeat must self-fence promptly at lease_ttl_ms");
        let elapsed = started.elapsed();
        handle.await.unwrap();

        assert!(
            elapsed < Duration::from_millis(1_120),
            "heartbeat overshot lease_ttl_ms (910ms) into a 4th interval (~1212ms): elapsed={elapsed:?}"
        );
        assert_eq!(monitor.lost_lease(), Some(("job-deadline".to_owned(), 9)));
        let mut lease_lost_events = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ExecutionEvent::LeaseLost {
                    fencing_token: 9,
                    ..
                }
            ) {
                lease_lost_events += 1;
            }
        }
        assert_eq!(lease_lost_events, 1);
    }

    #[tokio::test]
    async fn blocking_heartbeat_exceeding_ttl_self_fences_within_ttl() {
        let lease = JobLease {
            job_id: "job-blocking".to_owned(),
            owner_id: "host:1:owner".to_owned(),
            fencing_token: 11,
            acquired_at_ms: 1_000,
            lease_ttl_ms: 210,
        };
        let cancel = CancellationToken::new();
        let monitor = LeaseMonitor::new(lease, cancel.clone());
        let stop = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let emitter = EventEmitter::from_channel(tx);
        let entered = Arc::new(AtomicBool::new(false));
        let entered_cb = Arc::clone(&entered);
        let release_gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release_gate_cb = Arc::clone(&release_gate);

        let started = Instant::now();
        let handle = spawn_heartbeat_with_fn(monitor.clone(), stop.clone(), emitter, move |_| {
            entered_cb.store(true, Ordering::Release);
            // Block until the test verifies self-fencing completed while this call is still stuck.
            let (lock, cvar) = &*release_gate_cb;
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = cvar.wait_timeout_while(guard, Duration::from_secs(5), |released| !*released);
            Ok(())
        });

        tokio::time::timeout(Duration::from_secs(3), cancel.cancelled())
            .await
            .expect("heartbeat blocking longer than lease_ttl_ms must self-fence");
        let elapsed = started.elapsed();
        handle.await.unwrap();

        assert!(
            entered.load(Ordering::Acquire),
            "blocking heartbeat callback should have started before TTL elapsed"
        );
        assert!(
            elapsed < Duration::from_millis(600),
            "heartbeat must self-fence promptly at TTL instead of waiting for blocked DB call: elapsed={elapsed:?}"
        );
        assert_eq!(monitor.lost_lease(), Some(("job-blocking".to_owned(), 11)));
        let mut lease_lost_events = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ExecutionEvent::LeaseLost {
                    fencing_token: 11,
                    ..
                }
            ) {
                lease_lost_events += 1;
            }
        }
        assert_eq!(lease_lost_events, 1);

        // Unblock the detached `spawn_blocking` thread cleanly now that assertions passed.
        let (lock, cvar) = &*release_gate;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn scheduling_stall_exceeding_ttl_before_ok_self_fences() {
        let lease = JobLease {
            job_id: "job-stall".to_owned(),
            owner_id: "host:1:owner".to_owned(),
            fencing_token: 12,
            acquired_at_ms: 1_000,
            lease_ttl_ms: 120,
        };
        let cancel = CancellationToken::new();
        let monitor = LeaseMonitor::new(lease, cancel.clone());
        let stop = CancellationToken::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let emitter = EventEmitter::from_channel(tx);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);

        let handle = spawn_heartbeat_with_fn(monitor.clone(), stop.clone(), emitter, move |_| {
            calls_cb.fetch_add(1, Ordering::AcqRel);
            Ok(())
        });

        // Let the heartbeat task run its initial poll (`last_refresh = Instant::now()` + sleep_until).
        tokio::task::yield_now().await;
        // Simulate a real scheduling stall comfortably longer than `lease_ttl_ms` (120ms)
        // on the runtime thread (even accounting for coarse OS sleep granularity).
        std::thread::sleep(Duration::from_millis(200));
        handle.await.unwrap();

        assert!(
            cancel.is_cancelled(),
            "scheduling stall >= lease_ttl_ms must self-fence even when heartbeat_fn returns Ok(())"
        );
        assert_eq!(
            calls.load(Ordering::Acquire),
            0,
            "stalled heartbeat past TTL should self-fence without calling DB"
        );
        assert_eq!(monitor.lost_lease(), Some(("job-stall".to_owned(), 12)));
        let mut lease_lost_events = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if matches!(
                ev,
                ExecutionEvent::LeaseLost {
                    fencing_token: 12,
                    ..
                }
            ) {
                lease_lost_events += 1;
            }
        }
        assert_eq!(lease_lost_events, 1);
    }
}
