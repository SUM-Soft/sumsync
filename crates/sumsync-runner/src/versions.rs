//! Collision-free version snapshot enumeration (`list_job_versions`, `list_endpoint_versions`)
//! and atomic, read-back-verified snapshot restore (`restore_job_version`,
//! `restore_endpoint_version`) (`docs/specs/cli.md` §11.4, `docs/specs/runner.md` §8.4).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sumsync_model::policy::{DEFAULT_VERSIONS_FOLDER, SYSTEM_TEMP_PREFIXES};
use sumsync_model::{
    Action, ContentHash, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, JournalStatus, RelPath, Side, SymlinkPolicy, VerifyPolicy, VersioningPolicy,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, JobLease, JobRecord, NewJournalEntry, NewVersionRestore, RestoreStatus,
    RunStatus, StateError, StateStore, SyncRunCounters, VersionRestoreFilter, VersionRestoreRecord,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, StorageEndpoint, StorageError,
};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::endpoint_config::EndpointConfig;
use crate::error::RunnerError;
use crate::events::EventEmitter;
use crate::executor::resolve_job;
use crate::lock::{OsJobLock, current_unix_ms};
use crate::stream::{HashingProgressStream, StreamHashState};
use crate::versioning::{
    ActiveVersioning, is_symlink_or_reparse, move_to_version_folder, parse_run_bucket,
    resolve_version_folder_name,
};

/// Single preserved version snapshot discovered under
/// `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionSnapshot {
    /// UTC timestamp string (`YYYY-MM-DD_HH-MM-SS`) from the run bucket directory name.
    pub timestamp: String,
    /// UTC Unix epoch timestamp in milliseconds parsed from the run bucket (second precision).
    pub timestamp_ms: i64,
    /// Run identifier (`<run_id>` or `restore-<uuid>`) from the run bucket directory name.
    pub run_id: String,
    /// Collision-free operation identifier directory containing this snapshot.
    pub op_id: String,
    /// Endpoint side (`left` or `right`) where this snapshot is stored.
    pub side: Side,
    /// Original canonical NFC relative path of the versioned entry.
    pub rel_path: RelPath,
    /// Entry kind (`file`, `directory`, or `symlink`).
    pub kind: EntryKind,
    /// File size in bytes (`0` for empty directories and symlinks).
    pub size: u64,
    /// Preserved entry modification time in Unix epoch milliseconds.
    pub mtime_ms: i64,
}

/// Options controlling [`list_job_versions`] and [`list_endpoint_versions`].
#[derive(Debug, Clone, Default)]
pub struct ListVersionsOptions {
    /// Optional endpoint side filter (`left` or `right`); scans both sides when `None`.
    pub side: Option<Side>,
    /// Optional canonical relative path filter (matches exact path or strict descendants).
    pub path: Option<RelPath>,
    /// Cooperative cancellation token (e.g. wired to `SIGINT`/`SIGTERM`).
    pub cancel: CancellationToken,
}

/// Result returned by [`list_job_versions`] and [`list_endpoint_versions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionListOutcome {
    pub job_id: String,
    pub job_name: String,
    /// Version root directory name scanned (e.g. `.sumsync-versions`).
    pub version_folder: String,
    pub side_filter: Option<Side>,
    pub path_filter: Option<RelPath>,
    /// Preserved snapshots ordered newest-first.
    pub snapshots: Vec<VersionSnapshot>,
}

/// Options controlling [`restore_job_version`] and [`restore_endpoint_version`].
#[derive(Debug, Clone)]
pub struct RestoreVersionOptions {
    /// Original canonical relative path of the snapshot to restore.
    pub rel_path: RelPath,
    /// Optional endpoint side (`left` or `right`). Required when matching snapshots exist on both sides.
    pub side: Option<Side>,
    /// Optional sync run ID filter.
    pub run_id: Option<String>,
    /// Optional operation ID filter.
    pub op_id: Option<String>,
    /// Optional alternate destination relative path (defaults to `rel_path`).
    pub to: Option<RelPath>,
    /// When `true`, preserves an existing destination entry into a fresh collision-free version
    /// slot before overwriting. When `false`, fails closed if the destination already exists.
    pub overwrite: bool,
    /// Optional explicit directory for Layer-1 OS lock files (defaults to `<db_dir>/locks`).
    pub locks_dir_override: Option<PathBuf>,
    /// Optional deterministic timestamp override (Unix epoch ms) for `--overwrite` backup slots.
    pub now_ms_override: Option<i64>,
    /// Cooperative cancellation token (e.g. wired to `SIGINT`/`SIGTERM`).
    pub cancel: CancellationToken,
}

impl RestoreVersionOptions {
    /// Creates default no-clobber restore options for `rel_path`.
    pub fn new(rel_path: RelPath) -> Self {
        Self {
            rel_path,
            side: None,
            run_id: None,
            op_id: None,
            to: None,
            overwrite: false,
            locks_dir_override: None,
            now_ms_override: None,
            cancel: CancellationToken::new(),
        }
    }

    /// Validates `--run-id`, `--op-id`, and default reserved destination paths upfront before
    /// acquiring locks or touching disk.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if let Some(ref run_id) = self.run_id {
            validate_single_segment("--run-id", run_id)?;
        }
        if let Some(ref op_id) = self.op_id {
            validate_single_segment("--op-id", op_id)?;
        }
        ensure_destination_not_reserved_basic(self.destination_path(), DEFAULT_VERSIONS_FOLDER)?;
        Ok(())
    }

    fn destination_path(&self) -> &RelPath {
        self.to.as_ref().unwrap_or(&self.rel_path)
    }
}

/// Summary returned by [`restore_job_version`] and [`restore_endpoint_version`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRestoreOutcome {
    /// Persisted UUID primary key in SQLite `version_restores` for this restore.
    pub restore_id: String,
    pub job_id: String,
    pub job_name: String,
    /// Version root directory name used (e.g. `.sumsync-versions`).
    pub version_folder: String,
    /// Endpoint side (`left` or `right`) where the snapshot was restored.
    pub side: Side,
    /// Snapshot metadata that was restored (the original remains intact in `version_folder`).
    pub snapshot: VersionSnapshot,
    /// Destination relative path written on `side`.
    pub restored_to: RelPath,
    /// Number of bytes written and verified via [`VerifyPolicy::VerifyReadBack`].
    pub bytes_written: u64,
    /// Content hash verified via disk read-back prior to atomic rename.
    pub verified_hash: Option<ContentHash>,
    /// `true` if an existing entry at `restored_to` was preserved before overwriting.
    pub overwritten: bool,
    /// Relative path inside `version_folder` where the prior destination was preserved.
    pub preserved_existing_path: Option<RelPath>,
    /// Always `true` on success; restoring copies from the snapshot without removing or mutating it.
    pub original_snapshot_intact: bool,
}

/// Options controlling [`list_version_restore_history`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListVersionRestoreHistoryOptions {
    /// Optional endpoint side filter (`left` or `right`).
    pub side: Option<Side>,
    /// Optional canonical relative path filter (matches records where `source_rel_path` or
    /// `dest_rel_path` equals this path or is a strict segment-boundary descendant).
    pub path: Option<RelPath>,
    /// Optional terminal status filter (`completed`, `aborted`, or `failed`).
    pub status: Option<RestoreStatus>,
    /// Optional cap on returned records newest-first (`>= 1` when `Some`).
    pub limit: Option<usize>,
    /// Optional single restore record UUID (mutually exclusive with list-only filters
    /// `side`, `path`, `status`, and `limit`).
    pub restore_id: Option<String>,
}

impl ListVersionRestoreHistoryOptions {
    /// Validates option combinations upfront before querying SQLite.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if let Some(limit) = self.limit
            && limit == 0
        {
            return Err(RunnerError::InvalidFlags("--limit must be >= 1".to_owned()));
        }
        if let Some(ref restore_id) = self.restore_id {
            if restore_id.trim().is_empty() {
                return Err(RunnerError::InvalidFlags(
                    "--restore-id must not be empty".to_owned(),
                ));
            }
            if self.side.is_some()
                || self.path.is_some()
                || self.status.is_some()
                || self.limit.is_some()
            {
                return Err(RunnerError::InvalidFlags(
                    "--restore-id cannot be combined with --side, --path, --status, or --limit"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Result returned by [`list_version_restore_history`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRestoreHistoryOutcome {
    pub job_id: String,
    pub job_name: String,
    pub side_filter: Option<Side>,
    pub path_filter: Option<RelPath>,
    pub status_filter: Option<RestoreStatus>,
    pub limit: Option<usize>,
    pub restore_id_filter: Option<String>,
    /// Persisted restore records ordered newest-first (or the single matched record when
    /// `restore_id_filter` is `Some`).
    pub restores: Vec<VersionRestoreRecord>,
}

/// Read-only query of persisted version snapshot restore history (`version_restores`) for a job
/// (`docs/specs/cli.md` §11.4, `docs/specs/runner.md` §8.4).
///
/// Resolves `name_or_id` by unique job name first, then `job_id`, without acquiring locks,
/// creating lock files, or opening storage endpoints, OS keyrings, or secret vaults.
pub fn list_version_restore_history(
    store: &StateStore,
    name_or_id: &str,
    options: &ListVersionRestoreHistoryOptions,
) -> Result<VersionRestoreHistoryOutcome, RunnerError> {
    options.validate()?;
    let job = resolve_job(store, name_or_id)?;

    let restores = if let Some(ref restore_id) = options.restore_id {
        let Some(record) = store.get_version_restore(restore_id)? else {
            return Err(RunnerError::RestoreNotFound(restore_id.clone()));
        };
        if record.job_id != job.job_id {
            return Err(RunnerError::RestoreJobMismatch {
                restore_id: restore_id.clone(),
                expected_job_id: job.job_id,
                actual_job_id: record.job_id,
            });
        }
        vec![record]
    } else {
        let filter = VersionRestoreFilter {
            side: options.side,
            path: options.path.clone(),
            status: options.status,
            limit: options.limit,
        };
        store.list_version_restores(&job.job_id, &filter)?
    };

    Ok(VersionRestoreHistoryOutcome {
        job_id: job.job_id,
        job_name: job.name,
        side_filter: options.side,
        path_filter: options.path.clone(),
        status_filter: options.status,
        limit: options.limit,
        restore_id_filter: options.restore_id.clone(),
        restores,
    })
}

#[derive(Debug, Clone)]
struct OrderedSnapshot {
    snapshot: VersionSnapshot,
    run_bucket: String,
    clamped_started_at_ms: i64,
    run_fencing_token: Option<i64>,
    journal_op_index: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
enum PathMatchMode<'a> {
    Any,
    ExactOrDescendant(&'a RelPath),
    Exact(&'a RelPath),
}

impl PathMatchMode<'_> {
    fn matches(self, candidate: &RelPath) -> bool {
        match self {
            Self::Any => true,
            Self::ExactOrDescendant(filter) => {
                candidate == filter || candidate.is_descendant_of(filter)
            }
            Self::Exact(target) => candidate == target,
        }
    }

    fn should_descend(self, dir_rel: &RelPath) -> bool {
        match self {
            Self::Any => true,
            Self::ExactOrDescendant(filter) => {
                dir_rel == filter
                    || dir_rel.is_descendant_of(filter)
                    || filter.is_descendant_of(dir_rel)
            }
            Self::Exact(target) => dir_rel == target || target.is_descendant_of(dir_rel),
        }
    }
}

/// Read-only listing of collision-free version snapshots for a persisted local sync job
/// (`docs/specs/cli.md` §11.4).
///
/// Resolves `name_or_id` by unique job name first, then `job_id`, without acquiring locks or
/// creating lock files. Enforces strict canonical-root and symlink containment while scanning.
pub fn list_job_versions(
    store: &StateStore,
    name_or_id: &str,
    options: &ListVersionsOptions,
) -> Result<VersionListOutcome, RunnerError> {
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    let job = resolve_job(store, name_or_id)?;
    let version_folder = resolve_nfc_version_folder(&job.config.versioning)?;

    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let path_mode = options
        .path
        .as_ref()
        .map_or(PathMatchMode::Any, PathMatchMode::ExactOrDescendant);

    let mut raw_snapshots = Vec::new();
    for side in sides_to_scan(options.side) {
        let cfg = match side {
            Side::Left => &left_cfg,
            Side::Right => &right_cfg,
        };
        let local_root = cfg.local_path().ok_or_else(|| {
            RunnerError::UnsupportedEndpoint(mixed_endpoint_unsupported_message(
                "listing",
                side,
                &cfg.display_uri(),
                &left_cfg,
                &right_cfg,
            ))
        })?;
        let side_snaps =
            scan_local_version_root(local_root, &version_folder, side, None, None, path_mode)?;
        raw_snapshots.extend(side_snaps);
    }

    let ordered = annotate_and_sort_snapshots(store, &job.job_id, raw_snapshots)?;
    let snapshots = ordered.into_iter().map(|entry| entry.snapshot).collect();

    Ok(VersionListOutcome {
        job_id: job.job_id,
        job_name: job.name,
        version_folder,
        side_filter: options.side,
        path_filter: options.path.clone(),
        snapshots,
    })
}

/// Lists collision-free version snapshots directly from arbitrary [`StorageEndpoint`] instances
/// (local, OneDrive, SFTP, SMB, S3, WebDAV, or `MemoryEndpoint`) by walking **only**
/// `<version_folder>` via [`StorageEndpoint::stat`] and [`StorageEndpoint::list_dir`].
pub async fn list_endpoint_versions(
    store: &Mutex<StateStore>,
    job: &JobRecord,
    left: Option<&dyn StorageEndpoint>,
    right: Option<&dyn StorageEndpoint>,
    options: &ListVersionsOptions,
) -> Result<VersionListOutcome, RunnerError> {
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    let version_folder = resolve_nfc_version_folder(&job.config.versioning)?;

    let path_mode = options
        .path
        .as_ref()
        .map_or(PathMatchMode::Any, PathMatchMode::ExactOrDescendant);

    let mut raw_snapshots = Vec::new();
    for side in sides_to_scan(options.side) {
        if options.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let ep = match side {
            Side::Left => left,
            Side::Right => right,
        };
        if let Some(endpoint) = ep {
            let side_snaps = scan_endpoint_version_root(
                endpoint,
                &version_folder,
                side,
                None,
                None,
                path_mode,
                &options.cancel,
            )
            .await?;
            raw_snapshots.extend(side_snaps);
        }
    }

    let ordered = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        annotate_and_sort_snapshots(&guard, &job.job_id, raw_snapshots)?
    };
    let snapshots = ordered.into_iter().map(|entry| entry.snapshot).collect();

    Ok(VersionListOutcome {
        job_id: job.job_id.clone(),
        job_name: job.name.clone(),
        version_folder,
        side_filter: options.side,
        path_filter: options.path.clone(),
        snapshots,
    })
}

/// Atomically restores a preserved version snapshot for a persisted local sync job
/// (`docs/specs/cli.md` §11.4).
///
/// Acquires Layer-1 [`OsJobLock`] (`locks/<job_id>.lock`), verifies no active SQLite `job_locks`
/// lease is held, enforces ambiguity/containment/no-clobber guards, preserves any overwritten
/// destination into a fresh collision-free version slot (rolling back cleanly on write error),
/// and restores via [`StorageEndpoint::write_stream`] with [`VerifyPolicy::VerifyReadBack`] while
/// keeping the original snapshot intact.
#[allow(clippy::too_many_lines)]
pub async fn restore_job_version(
    store: Arc<Mutex<StateStore>>,
    name_or_id: &str,
    options: RestoreVersionOptions,
) -> Result<VersionRestoreOutcome, RunnerError> {
    options.validate()?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let resolved = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        resolve_job(&guard, name_or_id)?
    };
    let resolved_version_folder = resolve_nfc_version_folder(&resolved.config.versioning)?;
    ensure_destination_not_reserved_basic(options.destination_path(), &resolved_version_folder)?;

    // Layer 1: acquire the job's kernel-enforced OS exclusive lock BEFORE scanning or modifying
    // endpoints. Dropped cleanly on return/error without unlinking the lock file while the job exists.
    let os_lock = acquire_os_lock(
        &store,
        options.locks_dir_override.as_deref(),
        &resolved.job_id,
    )?;

    // Re-read the job row under the OS lock and verify no active SQLite lease exists.
    let job = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(job) = guard.get_job(&resolved.job_id)? else {
            drop(guard);
            if let Some(lock) = os_lock {
                let _ = lock.unlock_and_remove();
            }
            return Err(RunnerError::JobNotFound(name_or_id.to_owned()));
        };
        check_no_active_lease_locked(&guard, &job.job_id)?;
        job
    };

    let version_folder = resolve_nfc_version_folder(&job.config.versioning)?;
    ensure_destination_not_reserved_basic(options.destination_path(), &version_folder)?;

    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    // Scan local version roots (on requested side or both) with strict canonical-root & symlink
    // containment off the async executor thread.
    let mut raw_matches = Vec::new();
    for side in sides_to_scan(options.side) {
        if options.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let cfg = match side {
            Side::Left => &left_cfg,
            Side::Right => &right_cfg,
        };
        let local_root = cfg
            .local_path()
            .ok_or_else(|| {
                RunnerError::UnsupportedEndpoint(mixed_endpoint_unsupported_message(
                    "restore",
                    side,
                    &cfg.display_uri(),
                    &left_cfg,
                    &right_cfg,
                ))
            })?
            .to_path_buf();
        let vf = version_folder.clone();
        let run_id_filter = options.run_id.clone();
        let op_id_filter = options.op_id.clone();
        let rel_path_target = options.rel_path.clone();

        let side_snaps = tokio::task::spawn_blocking(move || {
            scan_local_version_root(
                &local_root,
                &vf,
                side,
                run_id_filter.as_deref(),
                op_id_filter.as_deref(),
                PathMatchMode::Exact(&rel_path_target),
            )
        })
        .await
        .map_err(|err| {
            RunnerError::Storage(StorageError::Transient(format!(
                "version snapshot scan task failed: {err}"
            )))
        })??;
        raw_matches.extend(side_snaps);
    }

    let ordered = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        check_no_active_lease_locked(&guard, &job.job_id)?;
        annotate_and_sort_snapshots(&guard, &job.job_id, raw_matches)?
    };

    let selected = select_snapshot_to_restore(ordered, &options)?;
    let target_side = selected.snapshot.side;
    let target_cfg = match target_side {
        Side::Left => &left_cfg,
        Side::Right => &right_cfg,
    };
    let target_local_root = target_cfg
        .local_path()
        .ok_or_else(|| {
            RunnerError::UnsupportedEndpoint(format!(
                "cannot restore to '{}' (version restore requires local endpoints)",
                target_cfg.display_uri()
            ))
        })?
        .to_path_buf();

    // Always instantiate restore endpoints with `SymlinkPolicy::Skip` (strict no-follow) regardless
    // of the job's sync symlink policy so restore can never dereference symlinks on source or dest.
    let endpoint_id = match target_side {
        Side::Left => "left",
        Side::Right => "right",
    };
    let endpoint = target_cfg.build_endpoint(endpoint_id, &job.job_id, SymlinkPolicy::Skip)?;

    let outcome = execute_atomic_restore(
        &store,
        &job,
        &version_folder,
        endpoint,
        Some(&target_local_root),
        selected,
        &options,
    )
    .await;

    drop(os_lock);
    outcome
}

/// Atomically restores a preserved version snapshot directly on arbitrary [`StorageEndpoint`]
/// instances (used by `MemoryEndpoint` chaos, case-aliasing, and `proptest` verification suites).
pub async fn restore_endpoint_version(
    store: Arc<Mutex<StateStore>>,
    job: &JobRecord,
    left: Option<Arc<dyn StorageEndpoint>>,
    right: Option<Arc<dyn StorageEndpoint>>,
    options: RestoreVersionOptions,
) -> Result<VersionRestoreOutcome, RunnerError> {
    options.validate()?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let version_folder = resolve_nfc_version_folder(&job.config.versioning)?;
    ensure_destination_not_reserved_basic(options.destination_path(), &version_folder)?;

    let os_lock = acquire_os_lock(&store, options.locks_dir_override.as_deref(), &job.job_id)?;

    verify_no_active_lease(&store, &job.job_id)?;

    let mut raw_matches = Vec::new();
    for side in sides_to_scan(options.side) {
        if options.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let ep_opt = match side {
            Side::Left => left.as_deref(),
            Side::Right => right.as_deref(),
        };
        if let Some(ep) = ep_opt {
            let side_snaps = scan_endpoint_version_root(
                ep,
                &version_folder,
                side,
                options.run_id.as_deref(),
                options.op_id.as_deref(),
                PathMatchMode::Exact(&options.rel_path),
                &options.cancel,
            )
            .await?;
            raw_matches.extend(side_snaps);
        }
    }

    let ordered = {
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        check_no_active_lease_locked(&guard, &job.job_id)?;
        annotate_and_sort_snapshots(&guard, &job.job_id, raw_matches)?
    };

    let selected = select_snapshot_to_restore(ordered, &options)?;
    let target_side = selected.snapshot.side;
    let target_ep = match target_side {
        Side::Left => left,
        Side::Right => right,
    }
    .ok_or_else(|| {
        RunnerError::InvalidFlags(format!(
            "target endpoint for {target_side:?} was not provided"
        ))
    })?;

    let outcome = execute_atomic_restore(
        &store,
        job,
        &version_folder,
        target_ep,
        None,
        selected,
        &options,
    )
    .await;

    drop(os_lock);
    outcome
}

#[allow(clippy::too_many_lines)]
async fn execute_atomic_restore(
    store: &Arc<Mutex<StateStore>>,
    job: &JobRecord,
    version_folder: &str,
    endpoint: Arc<dyn StorageEndpoint>,
    local_root: Option<&Path>,
    selected: OrderedSnapshot,
    options: &RestoreVersionOptions,
) -> Result<VersionRestoreOutcome, RunnerError> {
    let snapshot = selected.snapshot;
    let target_side = snapshot.side;
    let dest_path = options.destination_path().clone();

    if snapshot.kind != EntryKind::File {
        return Err(RunnerError::UnsupportedSnapshotKind {
            rel_path: snapshot.rel_path,
            kind: snapshot.kind,
        });
    }

    // Probe target root first to confirm root availability and refresh dynamic case sensitivity
    // capabilities (e.g. macOS APFS).
    let _ = endpoint.probe_root().await?;
    let caps = endpoint.capabilities();

    // Enforce reserved destination path check using endpoint's exact case folding mode.
    ensure_destination_not_reserved(&dest_path, version_folder, &caps)?;

    verify_no_active_lease(store, &job.job_id)?;
    if options.cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    // Pre-flight destination containment & case-aliasing checks BEFORE creating any parent
    // directories or moving any existing destination into a version slot.
    if let Some(root) = local_root {
        let root_owned = root.to_path_buf();
        let dest_owned = dest_path.clone();
        let caps_owned = caps.clone();
        tokio::task::spawn_blocking(move || {
            check_local_destination_containment(&root_owned, &dest_owned, &caps_owned)
        })
        .await
        .map_err(|err| {
            RunnerError::Storage(StorageError::Transient(format!(
                "destination containment check task failed: {err}"
            )))
        })??;
    } else {
        check_endpoint_destination_containment(
            endpoint.as_ref(),
            &dest_path,
            &caps,
            &options.cancel,
        )
        .await?;
    }

    let snapshot_storage_path = RelPath::from_segments([
        version_folder,
        selected.run_bucket.as_str(),
        snapshot.op_id.as_str(),
    ])?
    .join_path(&snapshot.rel_path);

    let Some(snap_entry) = endpoint.stat(&snapshot_storage_path).await? else {
        return Err(RunnerError::VersionNotFound {
            rel_path: snapshot.rel_path,
            side: Some(target_side),
            run_id: Some(snapshot.run_id),
            op_id: Some(snapshot.op_id),
        });
    };
    if snap_entry.kind != EntryKind::File {
        return Err(RunnerError::UnsupportedSnapshotKind {
            rel_path: snapshot.rel_path,
            kind: snap_entry.kind,
        });
    }

    // Inspect live destination (no-follow via `SymlinkPolicy::Skip`) and enforce no-clobber /
    // safe `--overwrite` preservation before execution begins.
    let existing_dest = endpoint.stat(&dest_path).await?;
    if let Some(ref existing) = existing_dest {
        if existing.kind == EntryKind::Symlink {
            return Err(RunnerError::Storage(StorageError::PermissionDenied(
                format!("refusing to restore onto symlink destination '{dest_path}'"),
            )));
        }
        if !options.overwrite {
            return Err(RunnerError::DestinationExists {
                path: dest_path,
                side: target_side,
            });
        }
        if existing.kind == EntryKind::Directory && !caps.supports_dir_move {
            return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                path: dest_path,
                reason:
                    "cannot overwrite existing directory on endpoint without directory move support"
                        .to_owned(),
            }));
        }
    }

    verify_no_active_lease(store, &job.job_id)?;

    // All upfront validation, lock acquisition, snapshot selection, containment, and no-clobber
    // checks have passed. Allocate `restore_id` and capture `started_at_ms` so every terminal
    // execution outcome (`completed`, `aborted`, `failed`) is recorded in `version_restores`
    // (unless a foreign SQLite lease or `LeaseLost` prevents mutating SQLite — Invariant I12).
    let restore_id = Uuid::new_v4().to_string();
    let started_at_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
    let make_history_record =
        |status: RestoreStatus,
         overwritten: bool,
         preserved_existing_path: Option<RelPath>,
         bytes_written: u64,
         verified_hash: Option<ContentHash>,
         journal_run_id: Option<String>,
         finished_at_ms: i64,
         error_summary: Option<String>| NewVersionRestore {
            restore_id: restore_id.clone(),
            job_id: job.job_id.clone(),
            side: target_side,
            version_folder: version_folder.to_owned(),
            source_run_id: snapshot.run_id.clone(),
            source_op_id: snapshot.op_id.clone(),
            source_timestamp_ms: snapshot.timestamp_ms,
            source_rel_path: snapshot.rel_path.clone(),
            dest_rel_path: dest_path.clone(),
            status,
            overwritten,
            preserved_existing_path,
            bytes_written,
            verified_hash,
            journal_run_id,
            started_at_ms,
            finished_at_ms,
            error_summary,
        };

    let mut preserved_victim: Option<(RelPath, String)> = None;
    let mut write_expected_target = ExpectedEntryState::absent();
    let mut in_place_overwrite = false;
    let mut restore_journal: Option<ActiveRestoreJournal> = None;
    let mut victim_moved = false;

    if let Some(existing) = existing_dest {
        if options.cancel.is_cancelled() {
            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            let rec = make_history_record(
                RestoreStatus::Aborted,
                false,
                None,
                0,
                None,
                None,
                finish_ms,
                Some(sanitize_restore_error_summary(&RunnerError::Cancelled)),
            );
            record_version_restore_best_effort(store, None, &rec);
            return Err(RunnerError::Cancelled);
        }

        let backup_ts_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
        let backup_run_id = format!("restore-{}", Uuid::new_v4());
        let backup_op_id = Uuid::new_v4().to_string();
        let backup_versioning =
            ActiveVersioning::for_restore_backup(version_folder, backup_ts_ms, &backup_run_id);
        let expected_victim = ExpectedEntryState::from_entry(&existing);

        if existing.kind == EntryKind::File && caps.supports_atomic_rename {
            // Atomic endpoint file overwrite (issue #131, I2/I3): copy the existing live file
            // into the collision-free backup slot and overwrite `dest_path` conditionally in
            // place — NEVER vacating `dest_path` so a hard crash mid-restore cannot trigger
            // deletion propagation on the next `sync`.
            let vpath = match copy_existing_to_version_folder(
                store,
                &job.job_id,
                endpoint.as_ref(),
                &caps,
                &backup_versioning,
                &backup_op_id,
                &dest_path,
                &existing,
                &options.cancel,
            )
            .await
            {
                Ok(vpath) => vpath,
                Err(err) => {
                    if !is_lease_or_lock_error(&err) {
                        let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                        let status = if is_abort_restore_error(&err, options.cancel.is_cancelled())
                        {
                            RestoreStatus::Aborted
                        } else {
                            RestoreStatus::Failed
                        };
                        let rec = make_history_record(
                            status,
                            false,
                            None,
                            0,
                            None,
                            None,
                            finish_ms,
                            Some(sanitize_restore_error_summary(&err)),
                        );
                        record_version_restore_best_effort(store, None, &rec);
                    }
                    return Err(err);
                }
            };
            preserved_victim = Some((vpath, backup_versioning.run_bucket));
            write_expected_target = expected_victim;
            in_place_overwrite = true;
        } else {
            // Vacating overwrite (Directory or `!supports_atomic_rename` endpoint — issue #143,
            // I2/I3): acquire a fenced SQLite lease and persist an `in_progress` journal record
            // (`run_id = "restore-<uuid>"`, `op_id = backup_op_id`) BEFORE moving `dest_path` into
            // the backup slot so a hard crash mid-restore is automatically reconciled (no-clobber
            // restore of the victim) on the next `sync`.
            let journal_action = if existing.kind == EntryKind::Directory {
                Action::ReplaceSubtree {
                    target_side,
                    path: dest_path.clone(),
                    descendants_deepest_first: Vec::new(),
                    replacement_kind: EntryKind::File,
                    action_group_id: format!("restore-{backup_op_id}"),
                }
            } else {
                Action::Delete {
                    side: target_side,
                    path: dest_path.clone(),
                    kind: existing.kind,
                    expected_target: expected_victim.clone(),
                    pre_replace: true,
                    action_group_id: None,
                }
            };
            let jr = start_restore_journal(
                store,
                &job.job_id,
                &backup_run_id,
                &backup_op_id,
                &dest_path,
                journal_action,
                &expected_victim,
                backup_ts_ms,
            )?;
            let lease_ref = jr.lease.clone();
            restore_journal = Some(jr);

            match move_to_version_folder(
                endpoint.as_ref(),
                &backup_versioning,
                &backup_op_id,
                &dest_path,
                &expected_victim,
                || verify_restore_lease(store, &job.job_id, Some(&lease_ref)),
            )
            .await
            {
                Ok(vpath) => {
                    victim_moved = true;
                    preserved_victim = Some((vpath, backup_versioning.run_bucket));
                }
                Err(err) => {
                    if let Some(jr) = restore_journal.take() {
                        if is_lease_or_lock_error(&err) {
                            // Never mutate SQLite after losing our fencing lease (Invariant I12).
                        } else {
                            // Mark `Aborted` ONLY on a definite pre-move refusal or when the live
                            // destination is confirmed still present; otherwise leave
                            // `ReconcileRequired` + `Failed` so Startup Reconciliation recovers
                            // any server-committed move on the next `sync` (issue #143, I2/I3).
                            let definite_pre_move_failure = matches!(
                                &err,
                                RunnerError::Storage(
                                    StorageError::PreconditionFailed { .. }
                                        | StorageError::PermissionDenied(_)
                                        | StorageError::Permanent(_)
                                ) | RunnerError::InvalidFlags(_)
                                    | RunnerError::Cancelled
                            );
                            let dest_still_present = if definite_pre_move_failure {
                                true
                            } else {
                                matches!(endpoint.stat(&dest_path).await, Ok(Some(_)))
                            };
                            let (j_status, r_status, msg) = if dest_still_present {
                                (
                                    JournalStatus::Aborted,
                                    RunStatus::Aborted,
                                    "vacating restore move failed before destination was moved",
                                )
                            } else {
                                (
                                    JournalStatus::ReconcileRequired,
                                    RunStatus::Failed,
                                    "vacating restore move failed with uncertain destination state; awaiting startup reconciliation",
                                )
                            };
                            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                            let restore_status = if dest_still_present
                                && is_abort_restore_error(&err, options.cancel.is_cancelled())
                            {
                                RestoreStatus::Aborted
                            } else {
                                RestoreStatus::Failed
                            };
                            let rec = make_history_record(
                                restore_status,
                                false,
                                None,
                                0,
                                None,
                                Some(jr.run_id.clone()),
                                finish_ms,
                                Some(sanitize_restore_error_summary(&err)),
                            );
                            finish_restore_journal(
                                store,
                                &jr,
                                j_status,
                                r_status,
                                Some(msg),
                                Some(&rec),
                                finish_ms,
                            );
                        }
                    }
                    return Err(err);
                }
            }
        }
    } else if let Some(parent) = dest_path.parent() {
        verify_no_active_lease(store, &job.job_id)?;
        if options.cancel.is_cancelled() {
            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            let rec = make_history_record(
                RestoreStatus::Aborted,
                false,
                None,
                0,
                None,
                None,
                finish_ms,
                Some(sanitize_restore_error_summary(&RunnerError::Cancelled)),
            );
            record_version_restore_best_effort(store, None, &rec);
            return Err(RunnerError::Cancelled);
        }
        if let Err(storage_err) = endpoint.create_dir_all(&parent).await {
            let err = RunnerError::Storage(storage_err);
            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            let status = if is_abort_restore_error(&err, options.cancel.is_cancelled()) {
                RestoreStatus::Aborted
            } else {
                RestoreStatus::Failed
            };
            let rec = make_history_record(
                status,
                false,
                None,
                0,
                None,
                None,
                finish_ms,
                Some(sanitize_restore_error_summary(&err)),
            );
            record_version_restore_best_effort(store, None, &rec);
            return Err(err);
        }
    }

    // Perform the atomic, read-back-verified streaming restore write.
    let active_lease = restore_journal.as_ref().map(|jr| jr.lease.clone());
    let restore_op_id = Uuid::new_v4().to_string();
    let hash_alg = caps.preferred_hash.unwrap_or(HashAlgorithm::Blake3);
    let stream_state = StreamHashState::new(Some(hash_alg));
    let lease_err_cell: Arc<Mutex<Option<StateError>>> = Arc::new(Mutex::new(None));
    let source_hash_cell: Arc<Mutex<Option<ContentHash>>> = Arc::new(Mutex::new(None));
    let mut write_stream_started = false;
    let mut write_committed = false;
    let mut in_place_backup_moved_back = false;
    let mut unverified_target_cleaned = false;

    let write_res: Result<(u64, Option<ContentHash>), RunnerError> = async {
        verify_restore_lease(store, &job.job_id, active_lease.as_ref())?;
        if options.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let raw_stream = endpoint.read_stream(&snapshot_storage_path, 0).await?;
        // Re-verify active SQLite lease and cancellation after opening source stream and strictly
        // BEFORE invoking `write_stream` so no temp file or non-atomic write occurs after lease
        // contention (Invariant I12).
        verify_restore_lease(store, &job.job_id, active_lease.as_ref())?;
        if options.cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }

        let wrapped_stream: BoxAsyncRead = Box::pin(HashingProgressStream::new(
            raw_stream,
            Arc::clone(&stream_state),
            restore_op_id.clone(),
            dest_path.clone(),
            snap_entry.size,
            EventEmitter::noop(),
            options.cancel.clone(),
        ));

        let before_commit = {
            let ep = Arc::clone(&endpoint);
            let src_path = snapshot_storage_path.clone();
            let src_pre = snap_entry.clone();
            let st = Arc::clone(&stream_state);
            let cancel_tok = options.cancel.clone();
            let store_c = Arc::clone(store);
            let job_id_c = job.job_id.clone();
            let active_lease_c = active_lease.clone();
            let lease_err_c = Arc::clone(&lease_err_cell);
            let hash_out = Arc::clone(&source_hash_cell);

            PreCommitHook::new(move || async move {
                if let Err(state_err) =
                    check_restore_lease_state(&store_c, &job_id_c, active_lease_c.as_ref())
                {
                    *lease_err_c.lock().unwrap_or_else(PoisonError::into_inner) = Some(state_err);
                    return Err(StorageError::Transient(
                        "SQLite job lease conflict detected before restore commit".to_owned(),
                    ));
                }
                if cancel_tok.is_cancelled() {
                    return Err(StorageError::Transient(
                        "restore cancelled before atomic commit".to_owned(),
                    ));
                }

                let read_bytes = st.bytes_read();
                if read_bytes != src_pre.size {
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: format!(
                            "version snapshot byte count changed mid-read (expected {}, read {})",
                            src_pre.size, read_bytes
                        ),
                    });
                }

                let post_stat = ep.stat(&src_path).await?;
                if let Err(state_err) =
                    check_restore_lease_state(&store_c, &job_id_c, active_lease_c.as_ref())
                {
                    *lease_err_c.lock().unwrap_or_else(PoisonError::into_inner) = Some(state_err);
                    return Err(StorageError::Transient(
                        "SQLite job lease conflict detected before restore commit".to_owned(),
                    ));
                }
                if cancel_tok.is_cancelled() {
                    return Err(StorageError::Transient(
                        "restore cancelled before atomic commit".to_owned(),
                    ));
                }

                let stable = post_stat
                    .as_ref()
                    .is_some_and(|post| source_stable_across_read(&src_pre, post));
                if !stable {
                    return Err(StorageError::PreconditionFailed {
                        path: src_path,
                        reason: "version snapshot was modified or removed mid-read".to_owned(),
                    });
                }

                let computed = st.finalize_hash();
                hash_out
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone_from(&computed);
                Ok(computed)
            })
        };

        write_stream_started = true;
        let receipt = endpoint
            .write_stream(
                &restore_op_id,
                &dest_path,
                snap_entry.size,
                snap_entry.mtime_ms,
                wrapped_stream,
                Some(&write_expected_target),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                before_commit,
            )
            .await?;
        write_committed = true;

        if receipt.bytes_written != snap_entry.size {
            if in_place_overwrite {
                if let Some((ref vpath, _)) = preserved_victim {
                    in_place_backup_moved_back = restore_in_place_from_backup(
                        store,
                        &job.job_id,
                        endpoint.as_ref(),
                        version_folder,
                        vpath,
                        &dest_path,
                        &receipt.entry,
                    )
                    .await;
                }
            } else {
                unverified_target_cleaned = cleanup_unverified_restored_target(
                    store,
                    &job.job_id,
                    active_lease.as_ref(),
                    endpoint.as_ref(),
                    &dest_path,
                    &receipt.entry,
                )
                .await;
            }
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: dest_path.clone(),
                expected: format!("{} bytes", snap_entry.size),
                actual: format!("{} bytes", receipt.bytes_written),
            }));
        }

        let source_hash = source_hash_cell
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(src_h) = source_hash else {
            if in_place_overwrite {
                if let Some((ref vpath, _)) = preserved_victim {
                    in_place_backup_moved_back = restore_in_place_from_backup(
                        store,
                        &job.job_id,
                        endpoint.as_ref(),
                        version_folder,
                        vpath,
                        &dest_path,
                        &receipt.entry,
                    )
                    .await;
                }
            } else {
                unverified_target_cleaned = cleanup_unverified_restored_target(
                    store,
                    &job.job_id,
                    active_lease.as_ref(),
                    endpoint.as_ref(),
                    &dest_path,
                    &receipt.entry,
                )
                .await;
            }
            return Err(RunnerError::Storage(StorageError::VerificationMismatch {
                path: dest_path.clone(),
                expected: "source pre-commit hash".to_owned(),
                actual: "missing (before_commit did not run)".to_owned(),
            }));
        };

        let mut target_verified_hash = receipt.verified_hash;
        let already_matched_alg = target_verified_hash
            .as_ref()
            .is_some_and(|tgt_h| tgt_h.alg == src_h.alg);
        if !already_matched_alg {
            let readback_res = if caps.supported_hashes.contains(&src_h.alg) {
                match endpoint.compute_hash(&dest_path, src_h.alg).await {
                    Ok(h) => Ok(h),
                    Err(StorageError::Unsupported { .. }) => {
                        read_back_hash(endpoint.as_ref(), &dest_path, src_h.alg, &options.cancel)
                            .await
                    }
                    Err(err) => Err(RunnerError::Storage(err)),
                }
            } else {
                read_back_hash(endpoint.as_ref(), &dest_path, src_h.alg, &options.cancel).await
            };
            match readback_res {
                Ok(h) => {
                    target_verified_hash = Some(h);
                }
                Err(err) => {
                    if in_place_overwrite {
                        if let Some((ref vpath, _)) = preserved_victim {
                            in_place_backup_moved_back = restore_in_place_from_backup(
                                store,
                                &job.job_id,
                                endpoint.as_ref(),
                                version_folder,
                                vpath,
                                &dest_path,
                                &receipt.entry,
                            )
                            .await;
                        }
                    } else {
                        unverified_target_cleaned = cleanup_unverified_restored_target(
                            store,
                            &job.job_id,
                            active_lease.as_ref(),
                            endpoint.as_ref(),
                            &dest_path,
                            &receipt.entry,
                        )
                        .await;
                    }
                    if options.cancel.is_cancelled() {
                        return Err(RunnerError::Cancelled);
                    }
                    return Err(err);
                }
            }
        }

        if target_verified_hash.as_ref() != Some(&src_h) {
            if in_place_overwrite {
                if let Some((ref vpath, _)) = preserved_victim {
                    in_place_backup_moved_back = restore_in_place_from_backup(
                        store,
                        &job.job_id,
                        endpoint.as_ref(),
                        version_folder,
                        vpath,
                        &dest_path,
                        &receipt.entry,
                    )
                    .await;
                }
            } else {
                unverified_target_cleaned = cleanup_unverified_restored_target(
                    store,
                    &job.job_id,
                    active_lease.as_ref(),
                    endpoint.as_ref(),
                    &dest_path,
                    &receipt.entry,
                )
                .await;
            }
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
                path: dest_path.clone(),
                expected: expected_desc,
                actual: actual_desc,
            }));
        }

        Ok((receipt.bytes_written, target_verified_hash))
    }
    .await;

    match write_res {
        Ok((bytes_written, verified_hash)) => {
            let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
            let (overwritten, preserved_existing_path) = match preserved_victim {
                Some((vpath, _)) => (true, Some(vpath)),
                None => (false, None),
            };
            let journal_run_id = restore_journal.as_ref().map(|jr| jr.run_id.clone());
            let history_rec = make_history_record(
                RestoreStatus::Completed,
                overwritten,
                preserved_existing_path.clone(),
                bytes_written,
                verified_hash.clone(),
                journal_run_id,
                finish_ms,
                None,
            );
            if let Some(jr) = restore_journal.take() {
                finish_restore_journal_completed(store, &jr, &history_rec, finish_ms)?;
            } else {
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                guard
                    .record_version_restore(None, &history_rec)
                    .map_err(RunnerError::from_state)?;
            }
            Ok(VersionRestoreOutcome {
                restore_id,
                job_id: job.job_id.clone(),
                job_name: job.name.clone(),
                version_folder: version_folder.to_owned(),
                side: target_side,
                snapshot,
                restored_to: dest_path,
                bytes_written,
                verified_hash,
                overwritten,
                preserved_existing_path,
                original_snapshot_intact: true,
            })
        }
        Err(err) => {
            let mut detected_lease_err = lease_err_cell
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let mut lease_conflict = detected_lease_err.is_some() || is_lease_or_lock_error(&err);
            // Re-verify the SQLite lease BEFORE running cleanup/rollback or recording history.
            // If a foreign lease or `LeaseLost` is detected here, record it in
            // `detected_lease_err` and set `lease_conflict = true` so neither endpoint mutations
            // nor SQLite `version_restores` writes happen, and the lease error is returned (I12).
            if !lease_conflict
                && let Err(state_err) =
                    check_restore_lease_state(store, &job.job_id, active_lease.as_ref())
            {
                detected_lease_err = Some(state_err);
                lease_conflict = true;
            }

            let committed_rollback_incomplete = write_committed
                && if in_place_overwrite {
                    !in_place_backup_moved_back
                } else {
                    !unverified_target_cleaned
                };
            let mut rollback_safe = !victim_moved && !committed_rollback_incomplete;
            let mut kept_preserved_path: Option<RelPath> = None;
            // Never mutate the endpoint (temp cleanup or victim rollback) when a foreign SQLite
            // job lease is held or our own restore lease was lost (Invariant I12).
            if !lease_conflict {
                if write_stream_started {
                    let _ = endpoint.cleanup_temp_file(&dest_path, &restore_op_id).await;
                }

                if let Some((vpath, _)) = preserved_victim {
                    if in_place_overwrite {
                        if in_place_backup_moved_back {
                            kept_preserved_path = None;
                        } else if !write_committed
                            && !is_uncertain_or_verification_restore_error(&err)
                            && !(write_stream_started
                                && (matches!(err, RunnerError::Cancelled)
                                    || options.cancel.is_cancelled()))
                        {
                            let removed = cleanup_unused_restore_backup_copy(
                                store,
                                &job.job_id,
                                endpoint.as_ref(),
                                version_folder,
                                &vpath,
                                &dest_path,
                                &write_expected_target,
                            )
                            .await;
                            if !removed {
                                kept_preserved_path = Some(vpath);
                            }
                        } else {
                            kept_preserved_path = Some(vpath);
                        }
                    } else {
                        let (safe, backup_kept) = rollback_preserved_victim(
                            store,
                            &job.job_id,
                            active_lease.as_ref(),
                            endpoint.as_ref(),
                            version_folder,
                            &vpath,
                            &dest_path,
                        )
                        .await;
                        rollback_safe = safe && !committed_rollback_incomplete;
                        if backup_kept {
                            kept_preserved_path = Some(vpath);
                        }
                    }
                }
            }

            let effective_err_for_history = if !lease_conflict && options.cancel.is_cancelled() {
                &RunnerError::Cancelled
            } else {
                &err
            };

            if !lease_conflict {
                let finish_ms = options.now_ms_override.unwrap_or_else(current_unix_ms);
                let restore_status = if !rollback_safe {
                    RestoreStatus::Failed
                } else if is_abort_restore_error(
                    effective_err_for_history,
                    options.cancel.is_cancelled(),
                ) {
                    RestoreStatus::Aborted
                } else {
                    RestoreStatus::Failed
                };
                let summary = sanitize_restore_error_summary(effective_err_for_history);
                let journal_run_id = restore_journal.as_ref().map(|jr| jr.run_id.clone());
                let history_rec = make_history_record(
                    restore_status,
                    false,
                    kept_preserved_path,
                    0,
                    None,
                    journal_run_id,
                    finish_ms,
                    Some(summary),
                );
                if let Some(jr) = restore_journal.take() {
                    let (j_status, r_status, msg) = if rollback_safe {
                        (
                            JournalStatus::Aborted,
                            RunStatus::Aborted,
                            "vacating restore aborted; destination restored or occupied safely",
                        )
                    } else {
                        (
                            JournalStatus::ReconcileRequired,
                            RunStatus::Failed,
                            "vacating restore rollback incomplete; awaiting startup reconciliation",
                        )
                    };
                    finish_restore_journal(
                        store,
                        &jr,
                        j_status,
                        r_status,
                        Some(msg),
                        Some(&history_rec),
                        finish_ms,
                    );
                } else {
                    record_version_restore_best_effort(store, None, &history_rec);
                }
            } else if let Some(jr) = restore_journal.take() {
                // Never mutate SQLite after losing our fencing lease (Invariant I12).
                // `release_lease` is a fenced no-op if superseded.
                let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = guard.release_lease(&jr.lease);
            }

            if let Some(state_err) = detected_lease_err {
                return Err(RunnerError::from_state(state_err));
            }
            if options.cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            Err(err)
        }
    }
}

/// Deletes an unverified committed restore target if it still matches `written_entry`.
/// Returns `true` iff the unverified target was confirmed deleted.
async fn cleanup_unverified_restored_target(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    active_lease: Option<&JobLease>,
    endpoint: &dyn StorageEndpoint,
    dest_path: &RelPath,
    written_entry: &FileEntry,
) -> bool {
    if verify_restore_lease(store, job_id, active_lease).is_err() {
        debug!(
            path = %dest_path,
            "skipping unverified restored target cleanup because SQLite lease check failed"
        );
        return false;
    }
    let expected_written = ExpectedEntryState::from_entry(written_entry);
    if let Err(err) = endpoint
        .delete_entry_if_unchanged(dest_path, &expected_written)
        .await
    {
        debug!(
            path = %dest_path,
            error = %err,
            "best-effort cleanup of unverified restored target skipped"
        );
        false
    } else {
        true
    }
}

/// Copies an existing live file at `dest_path` into a collision-free restore backup slot inside
/// the versions folder (no-clobber, read-back verified) without vacating `dest_path`
/// (`docs/specs/runner.md` §8.4, issue #131).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn copy_existing_to_version_folder(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    endpoint: &dyn StorageEndpoint,
    caps: &EndpointCapabilities,
    versioning: &ActiveVersioning,
    op_id: &str,
    dest_path: &RelPath,
    existing: &FileEntry,
    cancel: &CancellationToken,
) -> Result<RelPath, RunnerError> {
    let vpath = versioning.version_path_for(op_id, dest_path)?;
    if let Some(parent) = vpath.parent() {
        verify_no_active_lease(store, job_id)?;
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        endpoint.create_dir_all(&parent).await?;
    }

    verify_no_active_lease(store, job_id)?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let raw_stream = endpoint.read_stream(dest_path, 0).await?;
    verify_no_active_lease(store, job_id)?;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let hash_alg = caps.preferred_hash.unwrap_or(HashAlgorithm::Blake3);
    let stream_state = StreamHashState::new(Some(hash_alg));
    let wrapped_stream: BoxAsyncRead = Box::pin(HashingProgressStream::new(
        raw_stream,
        Arc::clone(&stream_state),
        op_id.to_owned(),
        vpath.clone(),
        existing.size,
        EventEmitter::noop(),
        cancel.clone(),
    ));

    let lease_err_cell: Arc<Mutex<Option<StateError>>> = Arc::new(Mutex::new(None));
    let source_hash_cell: Arc<Mutex<Option<ContentHash>>> = Arc::new(Mutex::new(None));

    // Reuse an owned clone of `endpoint` via `Arc`? We only have `&dyn StorageEndpoint`, so check
    // stability via the exact same `before_commit` contract using `stream_state`.
    let before_commit = {
        let src_path = dest_path.clone();
        let src_pre_size = existing.size;
        let st = Arc::clone(&stream_state);
        let cancel_tok = cancel.clone();
        let store_c = Arc::clone(store);
        let job_id_c = job_id.to_owned();
        let lease_err_c = Arc::clone(&lease_err_cell);
        let hash_out = Arc::clone(&source_hash_cell);

        PreCommitHook::new(move || async move {
            if let Err(state_err) = check_no_active_lease_state(&store_c, &job_id_c) {
                *lease_err_c.lock().unwrap_or_else(PoisonError::into_inner) = Some(state_err);
                return Err(StorageError::Transient(
                    "active SQLite job lease detected before restore backup commit".to_owned(),
                ));
            }
            if cancel_tok.is_cancelled() {
                return Err(StorageError::Transient(
                    "restore backup cancelled before commit".to_owned(),
                ));
            }
            let read_bytes = st.bytes_read();
            if read_bytes != src_pre_size {
                return Err(StorageError::PreconditionFailed {
                    path: src_path,
                    reason: format!(
                        "existing destination byte count changed mid-backup (expected {src_pre_size}, read {read_bytes})"
                    ),
                });
            }
            let computed = st.finalize_hash();
            hash_out
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone_from(&computed);
            Ok(computed)
        })
    };

    let write_res = endpoint
        .write_stream(
            op_id,
            &vpath,
            existing.size,
            existing.mtime_ms,
            wrapped_stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            before_commit,
        )
        .await;

    let receipt = match write_res {
        Ok(r) => r,
        Err(err) => {
            if let Some(state_err) = lease_err_cell
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return Err(RunnerError::from_state(state_err));
            }
            if verify_no_active_lease(store, job_id).is_ok() {
                let _ = endpoint.cleanup_temp_file(&vpath, op_id).await;
                cleanup_empty_restore_parents(
                    store,
                    job_id,
                    None,
                    endpoint,
                    &versioning.folder_name,
                    &vpath,
                )
                .await;
            }
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            return Err(RunnerError::Storage(err));
        }
    };

    if receipt.bytes_written != existing.size {
        cleanup_unverified_restored_target(store, job_id, None, endpoint, &vpath, &receipt.entry)
            .await;
        cleanup_empty_restore_parents(
            store,
            job_id,
            None,
            endpoint,
            &versioning.folder_name,
            &vpath,
        )
        .await;
        return Err(RunnerError::Storage(StorageError::VerificationMismatch {
            path: vpath,
            expected: format!("{} bytes", existing.size),
            actual: format!("{} bytes", receipt.bytes_written),
        }));
    }

    // Re-stat `dest_path` after backup copy to verify the live destination remained stable while
    // copying into `.sumsync-versions`.
    let post_stat = endpoint.stat(dest_path).await?;
    let stable = post_stat
        .as_ref()
        .is_some_and(|post| source_stable_across_read(existing, post));
    if !stable {
        cleanup_unverified_restored_target(store, job_id, None, endpoint, &vpath, &receipt.entry)
            .await;
        cleanup_empty_restore_parents(
            store,
            job_id,
            None,
            endpoint,
            &versioning.folder_name,
            &vpath,
        )
        .await;
        return Err(RunnerError::Storage(StorageError::PreconditionFailed {
            path: dest_path.clone(),
            reason: "existing destination changed during restore backup".to_owned(),
        }));
    }

    let source_hash = source_hash_cell
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(src_h) = source_hash else {
        cleanup_unverified_restored_target(store, job_id, None, endpoint, &vpath, &receipt.entry)
            .await;
        cleanup_empty_restore_parents(
            store,
            job_id,
            None,
            endpoint,
            &versioning.folder_name,
            &vpath,
        )
        .await;
        return Err(RunnerError::Storage(StorageError::VerificationMismatch {
            path: vpath,
            expected: "source pre-commit hash".to_owned(),
            actual: "missing (before_commit did not run)".to_owned(),
        }));
    };
    let mut target_hash = receipt.verified_hash;
    if !target_hash.as_ref().is_some_and(|h| h.alg == src_h.alg) {
        target_hash = Some(read_back_hash(endpoint, &vpath, src_h.alg, cancel).await?);
    }
    if target_hash.as_ref() != Some(&src_h) {
        cleanup_unverified_restored_target(store, job_id, None, endpoint, &vpath, &receipt.entry)
            .await;
        cleanup_empty_restore_parents(
            store,
            job_id,
            None,
            endpoint,
            &versioning.folder_name,
            &vpath,
        )
        .await;
        return Err(RunnerError::Storage(StorageError::VerificationMismatch {
            path: vpath,
            expected: src_h.value,
            actual: target_hash.map_or_else(|| "missing".to_owned(), |h| h.value),
        }));
    }

    Ok(vpath)
}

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
                "failed reading back restored target '{path}' for verification: {err}"
            )))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Returns `(rollback_safe, backup_still_kept)`:
/// - `rollback_safe` is `true` iff `dest_path` was restored or is confirmed occupied safely.
/// - `backup_still_kept` is `true` iff `vpath` remains preserved in `version_folder`.
async fn rollback_preserved_victim(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    active_lease: Option<&JobLease>,
    endpoint: &dyn StorageEndpoint,
    version_folder: &str,
    vpath: &RelPath,
    dest_path: &RelPath,
) -> (bool, bool) {
    if verify_restore_lease(store, job_id, active_lease).is_err() {
        debug!(
            from = %vpath,
            to = %dest_path,
            "skipping restore victim rollback because SQLite lease check failed"
        );
        return (false, true);
    }

    // Strict no-clobber rollback (`ExpectedEntryState::absent()`): never delete an occupied
    // `dest_path` so any concurrent user write (or partial non-atomic state) cannot be silently
    // overwritten; if `dest_path` is occupied, the preserved victim remains safely intact inside
    // `version_folder` (Invariants I2 & I4, `docs/specs/cli.md` §11.4).
    match endpoint.stat(vpath).await {
        Ok(Some(victim_entry)) => {
            if verify_restore_lease(store, job_id, active_lease).is_err() {
                debug!(
                    from = %vpath,
                    to = %dest_path,
                    "aborting restore victim rollback before move because SQLite lease check failed"
                );
                return (false, true);
            }
            let expected_src = ExpectedEntryState::from_entry(&victim_entry);
            match endpoint
                .move_entry_if_unchanged(
                    vpath,
                    dest_path,
                    &expected_src,
                    &ExpectedEntryState::absent(),
                )
                .await
            {
                Ok(_) => {
                    cleanup_empty_restore_parents(
                        store,
                        job_id,
                        active_lease,
                        endpoint,
                        version_folder,
                        vpath,
                    )
                    .await;
                    (true, false)
                }
                Err(err) => {
                    warn!(
                        from = %vpath,
                        to = %dest_path,
                        error = %err,
                        "rollback of overwritten destination skipped; prior destination remains preserved in version slot"
                    );
                    // Safe (no vacant-target window) iff `dest_path` is confirmed occupied.
                    (matches!(endpoint.stat(dest_path).await, Ok(Some(_))), true)
                }
            }
        }
        Ok(None) => {
            warn!(
                from = %vpath,
                to = %dest_path,
                "preserved destination missing during rollback"
            );
            (matches!(endpoint.stat(dest_path).await, Ok(Some(_))), false)
        }
        Err(err) => {
            warn!(
                from = %vpath,
                to = %dest_path,
                error = %err,
                "failed to stat preserved destination during rollback"
            );
            (false, true)
        }
    }
}

/// Atomically replaces an unverified committed in-place restore target with its preserved backup
/// copy `vpath` (never vacating `dest_path`) and removes empty backup parent directories.
/// Returns `true` if the backup was moved back to `dest_path` (no longer in `version_folder`).
async fn restore_in_place_from_backup(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    endpoint: &dyn StorageEndpoint,
    version_folder: &str,
    vpath: &RelPath,
    dest_path: &RelPath,
    unverified_entry: &FileEntry,
) -> bool {
    if verify_no_active_lease(store, job_id).is_err() {
        return false;
    }
    let Ok(Some(victim_entry)) = endpoint.stat(vpath).await else {
        return false;
    };
    if verify_no_active_lease(store, job_id).is_err() {
        return false;
    }
    let expected_src = ExpectedEntryState::from_entry(&victim_entry);
    let expected_tgt = ExpectedEntryState::from_entry(unverified_entry);
    if endpoint
        .move_entry_if_unchanged(vpath, dest_path, &expected_src, &expected_tgt)
        .await
        .is_ok()
    {
        cleanup_empty_restore_parents(store, job_id, None, endpoint, version_folder, vpath).await;
        true
    } else {
        false
    }
}

fn is_uncertain_or_verification_restore_error(err: &RunnerError) -> bool {
    matches!(
        err,
        RunnerError::Storage(
            StorageError::Transient(_)
                | StorageError::Throttled { .. }
                | StorageError::VerificationMismatch { .. }
        ) | RunnerError::Io { .. }
    )
}

/// Removes an unused restore backup copy created for an atomic in-place overwrite when the
/// overwrite aborted before committing and `dest_path` is confirmed unchanged.
/// Returns `true` if the unused backup copy was deleted.
async fn cleanup_unused_restore_backup_copy(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    endpoint: &dyn StorageEndpoint,
    version_folder: &str,
    vpath: &RelPath,
    dest_path: &RelPath,
    expected_original: &ExpectedEntryState,
) -> bool {
    if verify_no_active_lease(store, job_id).is_err() {
        return false;
    }
    let Ok(Some(live)) = endpoint.stat(dest_path).await else {
        return false;
    };
    // Only discard the backup copy when the live destination still matches EVERY recorded
    // field of the original state (including `mtime_ms` and `ctag`, protecting SFTP/SMB/FAT32
    // endpoints that lack `etag`/`file_id` — Invariant I2).
    if expected_original.size.is_some_and(|s| s != live.size)
        || expected_original.kind.is_some_and(|k| k != live.kind)
        || expected_original
            .mtime_ms
            .is_some_and(|m| m != live.mtime_ms)
        || (expected_original.etag.is_some()
            && !crate::executor::etag_matches_or_graduated(
                expected_original.etag.as_deref(),
                live.etag.as_deref(),
            ))
        || (expected_original.ctag.is_some() && expected_original.ctag != live.ctag)
        || (expected_original.file_id.is_some() && expected_original.file_id != live.file_id)
    {
        return false;
    }
    let Ok(Some(backup_entry)) = endpoint.stat(vpath).await else {
        return false;
    };
    if verify_no_active_lease(store, job_id).is_err() {
        return false;
    }
    let expected_backup = ExpectedEntryState::from_entry(&backup_entry);
    if endpoint
        .delete_entry_if_unchanged(vpath, &expected_backup)
        .await
        .is_ok()
    {
        cleanup_empty_restore_parents(store, job_id, None, endpoint, version_folder, vpath).await;
        true
    } else {
        false
    }
}

/// Removes empty rollback backup parent directories deepest-first, stopping strictly inside
/// `version_folder` (never removing `version_folder` itself).
async fn cleanup_empty_restore_parents(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    active_lease: Option<&JobLease>,
    endpoint: &dyn StorageEndpoint,
    version_folder: &str,
    vpath: &RelPath,
) {
    let version_root_rel = RelPath::from_segments([version_folder]).ok();
    let mut cur = vpath.parent();
    while let Some(dir) = cur {
        if version_root_rel.as_ref() == Some(&dir) {
            break;
        }
        let Ok(Some(dir_entry)) = endpoint.stat(&dir).await else {
            break;
        };
        if dir_entry.kind != EntryKind::Directory {
            break;
        }
        if verify_restore_lease(store, job_id, active_lease).is_err() {
            break;
        }
        let expected_dir = ExpectedEntryState::from_entry(&dir_entry);
        if endpoint
            .delete_entry_if_unchanged(&dir, &expected_dir)
            .await
            .is_err()
        {
            break;
        }
        cur = dir.parent();
    }
}

fn select_snapshot_to_restore(
    mut ordered: Vec<OrderedSnapshot>,
    options: &RestoreVersionOptions,
) -> Result<OrderedSnapshot, RunnerError> {
    if ordered.is_empty() {
        return Err(RunnerError::VersionNotFound {
            rel_path: options.rel_path.clone(),
            side: options.side,
            run_id: options.run_id.clone(),
            op_id: options.op_id.clone(),
        });
    }

    if options.side.is_none() {
        let left_count = ordered
            .iter()
            .filter(|s| s.snapshot.side == Side::Left)
            .count();
        let right_count = ordered.len().saturating_sub(left_count);
        if left_count > 0 && right_count > 0 {
            return Err(RunnerError::AmbiguousVersionSide {
                rel_path: options.rel_path.clone(),
                left_count,
                right_count,
            });
        }
    }

    if ordered.len() == 1 {
        return Ok(ordered.remove(0));
    }

    let side = ordered[0].snapshot.side;
    let total_matches = ordered.len();

    match (options.run_id.is_some(), options.op_id.is_some()) {
        (true, false) => Err(RunnerError::AmbiguousVersionSelection {
            rel_path: options.rel_path.clone(),
            side,
            matches: total_matches,
            hint:
                "multiple operations matched within --run-id; specify --op-id <op-id> to select one"
                    .to_owned(),
        }),
        (false, true) => Err(RunnerError::AmbiguousVersionSelection {
            rel_path: options.rel_path.clone(),
            side,
            matches: total_matches,
            hint: "multiple runs matched --op-id; specify --run-id <run-id> to select one"
                .to_owned(),
        }),
        (true, true) => Err(RunnerError::AmbiguousVersionSelection {
            rel_path: options.rel_path.clone(),
            side,
            matches: total_matches,
            hint: "multiple timestamp buckets matched the same --run-id and --op-id".to_owned(),
        }),
        (false, false) => {
            let top_ts = ordered[0].snapshot.timestamp_ms;
            if top_ts > ordered[1].snapshot.timestamp_ms {
                return Ok(ordered.remove(0));
            }

            // Multiple candidates share the exact newest timestamp second (`top_ts`).
            // Only auto-select when EVERY candidate in `top_ts` has authoritative SQLite run/op
            // ordering and `ordered[0]` strictly outranks `ordered[1]`.
            let tied_in_top_sec: Vec<&OrderedSnapshot> = ordered
                .iter()
                .take_while(|s| s.snapshot.timestamp_ms == top_ts)
                .collect();
            let all_tracked_runs = tied_in_top_sec
                .iter()
                .all(|s| s.run_fencing_token.is_some());
            let top = tied_in_top_sec[0];
            let second = tied_in_top_sec[1];

            let top_run_candidates: Vec<&&OrderedSnapshot> = tied_in_top_sec
                .iter()
                .filter(|s| s.snapshot.run_id == top.snapshot.run_id)
                .collect();
            let same_run_missing_op_order = top_run_candidates.len() > 1
                && top_run_candidates
                    .iter()
                    .any(|s| s.journal_op_index.is_none());

            let strictly_newer = all_tracked_runs
                && !same_run_missing_op_order
                && (
                    top.clamped_started_at_ms,
                    top.run_fencing_token,
                    top.journal_op_index,
                ) > (
                    second.clamped_started_at_ms,
                    second.run_fencing_token,
                    second.journal_op_index,
                );

            if strictly_newer {
                Ok(ordered.remove(0))
            } else {
                Err(RunnerError::AmbiguousVersionSelection {
                    rel_path: options.rel_path.clone(),
                    side,
                    matches: tied_in_top_sec.len(),
                    hint: "multiple snapshots share the newest timestamp second without authoritative run/op ordering; specify --run-id (and --op-id if needed)".to_owned(),
                })
            }
        }
    }
}

fn annotate_and_sort_snapshots(
    store: &StateStore,
    job_id: &str,
    raw_snapshots: Vec<(VersionSnapshot, String)>,
) -> Result<Vec<OrderedSnapshot>, RunnerError> {
    if raw_snapshots.is_empty() {
        return Ok(Vec::new());
    }

    let runs = store.list_sync_runs(job_id, None)?;
    let run_meta: HashMap<String, (i64, i64)> = runs
        .into_iter()
        .map(|run| (run.run_id, (run.started_at_ms, run.fencing_token)))
        .collect();

    let mut needed_runs: HashSet<&str> = HashSet::new();
    for (snap, _) in &raw_snapshots {
        if run_meta.contains_key(&snap.run_id) {
            needed_runs.insert(snap.run_id.as_str());
        }
    }

    let mut op_indices: HashMap<(String, String), u64> = HashMap::new();
    for run_id in needed_runs {
        let entries = store.list_journal_entries_for_run(run_id)?;
        for entry in entries {
            op_indices.insert((run_id.to_owned(), entry.op_id), entry.op_index);
        }
    }

    let mut ordered: Vec<OrderedSnapshot> = raw_snapshots
        .into_iter()
        .map(|(snapshot, run_bucket)| {
            let ts_ms = snapshot.timestamp_ms;
            let (clamped_started_at_ms, run_fencing_token, journal_op_index) = match run_meta
                .get(&snapshot.run_id)
            {
                Some(&(started_at_ms, fencing_token))
                    if started_at_ms >= ts_ms && started_at_ms < ts_ms.saturating_add(1_000) =>
                {
                    let op_idx = op_indices
                        .get(&(snapshot.run_id.clone(), snapshot.op_id.clone()))
                        .copied();
                    (started_at_ms, Some(fencing_token), op_idx)
                }
                _ => (ts_ms, None, None),
            };
            OrderedSnapshot {
                snapshot,
                run_bucket,
                clamped_started_at_ms,
                run_fencing_token,
                journal_op_index,
            }
        })
        .collect();

    ordered.sort_by(|a, b| {
        b.snapshot
            .timestamp_ms
            .cmp(&a.snapshot.timestamp_ms)
            .then_with(|| b.clamped_started_at_ms.cmp(&a.clamped_started_at_ms))
            .then_with(|| b.run_fencing_token.cmp(&a.run_fencing_token))
            .then_with(|| b.journal_op_index.cmp(&a.journal_op_index))
            .then_with(|| b.snapshot.run_id.cmp(&a.snapshot.run_id))
            .then_with(|| b.snapshot.op_id.cmp(&a.snapshot.op_id))
            .then_with(|| side_rank(a.snapshot.side).cmp(&side_rank(b.snapshot.side)))
            .then_with(|| a.snapshot.rel_path.cmp(&b.snapshot.rel_path))
    });

    Ok(ordered)
}

const fn side_rank(side: Side) -> u8 {
    match side {
        Side::Left => 0,
        Side::Right => 1,
    }
}

/// Lowercase CLI flag form of a side (matches `--side <left|right>`).
const fn side_flag(side: Side) -> &'static str {
    match side {
        Side::Left => "left",
        Side::Right => "right",
    }
}

/// Fail-closed message for `versions list`/`restore` when the scanned endpoint side is not a
/// local endpoint (`docs/specs/cli.md` §11.4 "Mixed local/remote endpoint jobs"). Suggests
/// `--side <left|right>` when the opposite side is local so users can restrict the operation to
/// the local side; never silently skips the remote side (which could mislead users into thinking
/// remote-side snapshots do not exist).
fn mixed_endpoint_unsupported_message(
    operation: &str,
    side: Side,
    offending_uri: &str,
    left_cfg: &EndpointConfig,
    right_cfg: &EndpointConfig,
) -> String {
    let other_is_local = match side {
        Side::Left => right_cfg.local_path().is_some(),
        Side::Right => left_cfg.local_path().is_some(),
    };
    if other_is_local {
        format!(
            "version {operation} requires local endpoints (side '{}' is '{offending_uri}', which is remote); rerun with --side {} to restrict {operation} to the local side",
            side_flag(side),
            side_flag(side.other())
        )
    } else {
        format!(
            "version {operation} requires local endpoints (side '{}' is '{offending_uri}', which is remote, and the opposite side is remote too)",
            side_flag(side),
        )
    }
}

fn sides_to_scan(filter: Option<Side>) -> Vec<Side> {
    match filter {
        Some(side) => vec![side],
        None => vec![Side::Left, Side::Right],
    }
}

#[allow(clippy::too_many_lines)]
fn scan_local_version_root(
    local_root: &Path,
    version_folder: &str,
    side: Side,
    run_id_filter: Option<&str>,
    op_id_filter: Option<&str>,
    path_mode: PathMatchMode<'_>,
) -> Result<Vec<(VersionSnapshot, String)>, RunnerError> {
    let canonical_root = match fs::canonicalize(local_root) {
        Ok(p) => p,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Err(RunnerError::Storage(StorageError::RootUnavailable(
                format!(
                    "endpoint root '{}' is missing or unmounted: {err}",
                    local_root.display()
                ),
            )));
        }
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };

    // Locate `version_folder` (already canonical NFC) inside `canonical_root` with NFC
    // normalization matching and fail-closed NFC collision detection.
    let root_entries = fs::read_dir(&canonical_root).map_err(|source| RunnerError::Io {
        path: canonical_root.clone(),
        source,
    })?;
    let mut matched_version_roots: Vec<PathBuf> = Vec::new();
    for item in root_entries {
        let entry = item.map_err(|source| RunnerError::Io {
            path: canonical_root.clone(),
            source,
        })?;
        let raw_name = entry.file_name();
        let Some(name_str) = raw_name.to_str() else {
            continue;
        };
        let Ok(seg_rel) = RelPath::from_segments([name_str]) else {
            continue;
        };
        if seg_rel.as_str() == version_folder {
            matched_version_roots.push(entry.path());
        }
    }
    if matched_version_roots.len() > 1 {
        return Err(RunnerError::Storage(StorageError::Permanent(format!(
            "NFC normalization collision for version root '{version_folder}' inside '{}'",
            canonical_root.display()
        ))));
    }
    let Some(version_root) = matched_version_roots.into_iter().next() else {
        return Ok(Vec::new());
    };
    let root_meta = match fs::symlink_metadata(&version_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(RunnerError::Io {
                path: version_root,
                source,
            });
        }
    };

    if is_symlink_or_reparse(&root_meta) {
        return Err(RunnerError::Storage(StorageError::PermissionDenied(
            format!(
                "refusing to traverse symlink/reparse-point version root '{}'",
                version_root.display()
            ),
        )));
    }
    if !root_meta.is_dir() {
        return Ok(Vec::new());
    }

    let canonical_version_root =
        fs::canonicalize(&version_root).map_err(|source| RunnerError::Io {
            path: version_root.clone(),
            source,
        })?;
    if canonical_version_root.parent() != Some(canonical_root.as_path()) {
        return Err(RunnerError::Storage(StorageError::PermissionDenied(
            format!(
                "version root '{}' resolved outside canonical endpoint root '{}'",
                version_root.display(),
                canonical_root.display()
            ),
        )));
    }

    let nfc_run_id_filter = normalize_optional_segment_nfc(run_id_filter)?;
    let nfc_op_id_filter = normalize_optional_segment_nfc(op_id_filter)?;

    let mut out = Vec::new();
    let bucket_entries =
        fs::read_dir(&canonical_version_root).map_err(|source| RunnerError::Io {
            path: canonical_version_root.clone(),
            source,
        })?;

    // Collect and NFC-normalize all sibling bucket names upfront so duplicate NFC siblings fail
    // closed deterministically regardless of `read_dir` order or filters.
    let mut seen_bucket_nfc: HashSet<String> = HashSet::new();
    let mut candidate_buckets: Vec<(PathBuf, String)> = Vec::new();
    for bucket_item in bucket_entries {
        let bucket_entry = bucket_item.map_err(|source| RunnerError::Io {
            path: canonical_version_root.clone(),
            source,
        })?;
        let bucket_name_os = bucket_entry.file_name();
        let Some(raw_bucket_name) = bucket_name_os.to_str() else {
            continue;
        };
        let Ok(bucket_seg) = RelPath::from_segments([raw_bucket_name]) else {
            continue;
        };
        let nfc_bucket = bucket_seg.as_str().to_owned();
        if !seen_bucket_nfc.insert(nfc_bucket.clone()) {
            return Err(RunnerError::Storage(StorageError::Permanent(format!(
                "NFC normalization collision inside version root '{}'",
                canonical_version_root.display()
            ))));
        }
        candidate_buckets.push((bucket_entry.path(), nfc_bucket));
    }

    for (bucket_path, nfc_bucket) in candidate_buckets {
        let Some((ts_str, ts_ms, run_id)) = parse_run_bucket(&nfc_bucket) else {
            continue;
        };
        if nfc_run_id_filter
            .as_deref()
            .is_some_and(|want| want != run_id)
        {
            continue;
        }

        let bucket_meta = match fs::symlink_metadata(&bucket_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(RunnerError::Io {
                    path: bucket_path,
                    source,
                });
            }
        };
        if is_symlink_or_reparse(&bucket_meta) || !bucket_meta.is_dir() {
            continue;
        }

        let Ok(canonical_bucket) = fs::canonicalize(&bucket_path) else {
            continue;
        };
        if !canonical_bucket.starts_with(&canonical_version_root) {
            continue;
        }

        let op_entries = match fs::read_dir(&canonical_bucket) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(RunnerError::Io {
                    path: canonical_bucket,
                    source,
                });
            }
        };

        let mut seen_op_nfc: HashSet<String> = HashSet::new();
        let mut candidate_ops: Vec<(PathBuf, String)> = Vec::new();
        for op_item in op_entries {
            let op_entry = op_item.map_err(|source| RunnerError::Io {
                path: canonical_bucket.clone(),
                source,
            })?;
            let op_name_os = op_entry.file_name();
            let Some(raw_op_id) = op_name_os.to_str() else {
                continue;
            };
            let Ok(op_seg) = RelPath::from_segments([raw_op_id]) else {
                continue;
            };
            let nfc_op_id = op_seg.as_str().to_owned();
            if !seen_op_nfc.insert(nfc_op_id.clone()) {
                return Err(RunnerError::Storage(StorageError::Permanent(format!(
                    "NFC normalization collision inside version run bucket '{}'",
                    canonical_bucket.display()
                ))));
            }
            candidate_ops.push((op_entry.path(), nfc_op_id));
        }

        for (op_path, nfc_op_id) in candidate_ops {
            if nfc_op_id_filter
                .as_deref()
                .is_some_and(|want| want != nfc_op_id)
            {
                continue;
            }

            let op_meta = match fs::symlink_metadata(&op_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(RunnerError::Io {
                        path: op_path,
                        source,
                    });
                }
            };
            if is_symlink_or_reparse(&op_meta) || !op_meta.is_dir() {
                continue;
            }

            let Ok(canonical_op) = fs::canonicalize(&op_path) else {
                continue;
            };
            if !canonical_op.starts_with(&canonical_bucket) {
                continue;
            }

            let ctx = WalkContext {
                canonical_op_root: &canonical_op,
                run_bucket: &nfc_bucket,
                timestamp: ts_str,
                timestamp_ms: ts_ms,
                run_id,
                op_id: &nfc_op_id,
                side,
                path_mode,
            };
            let _ = walk_local_op_dir(&ctx, &canonical_op, None, &mut out)?;
        }
    }

    Ok(out)
}

struct WalkContext<'a> {
    canonical_op_root: &'a Path,
    run_bucket: &'a str,
    timestamp: &'a str,
    timestamp_ms: i64,
    run_id: &'a str,
    op_id: &'a str,
    side: Side,
    path_mode: PathMatchMode<'a>,
}

#[allow(clippy::too_many_lines)]
fn walk_local_op_dir(
    ctx: &WalkContext<'_>,
    dir_path: &Path,
    parent_rel: Option<&RelPath>,
    out: &mut Vec<(VersionSnapshot, String)>,
) -> Result<usize, RunnerError> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(source) => {
            return Err(RunnerError::Io {
                path: dir_path.to_path_buf(),
                source,
            });
        }
    };

    let mut seen_nfc_names: HashSet<String> = HashSet::new();
    let mut child_count = 0usize;

    for item in entries {
        let entry = item.map_err(|source| RunnerError::Io {
            path: dir_path.to_path_buf(),
            source,
        })?;
        let raw_name = entry.file_name();
        child_count += 1;

        let Some(name_str) = raw_name.to_str() else {
            continue;
        };
        let Ok(seg_rel) = RelPath::from_segments([name_str]) else {
            continue;
        };
        let nfc_name = seg_rel.as_str().to_owned();
        if !seen_nfc_names.insert(nfc_name) {
            return Err(RunnerError::Storage(StorageError::Permanent(format!(
                "NFC normalization collision inside version snapshot directory '{}'",
                dir_path.display()
            ))));
        }

        let child_rel = match parent_rel {
            Some(parent) => parent.join_path(&seg_rel),
            None => seg_rel,
        };

        let child_path = entry.path();
        let meta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(RunnerError::Io {
                    path: child_path,
                    source,
                });
            }
        };

        if is_symlink_or_reparse(&meta) {
            // NEVER follow or descend into symlinks or Windows reparse points inside version slots.
            if ctx.path_mode.matches(&child_rel) {
                out.push((
                    VersionSnapshot {
                        timestamp: ctx.timestamp.to_owned(),
                        timestamp_ms: ctx.timestamp_ms,
                        run_id: ctx.run_id.to_owned(),
                        op_id: ctx.op_id.to_owned(),
                        side: ctx.side,
                        rel_path: child_rel,
                        kind: EntryKind::Symlink,
                        size: 0,
                        mtime_ms: metadata_mtime_ms(&meta),
                    },
                    ctx.run_bucket.to_owned(),
                ));
            }
        } else if meta.is_dir() {
            let Ok(canonical_child) = fs::canonicalize(&child_path) else {
                continue;
            };
            if !canonical_child.starts_with(ctx.canonical_op_root) {
                continue;
            }
            let nested_children = walk_local_op_dir(ctx, &canonical_child, Some(&child_rel), out)?;
            if nested_children == 0 && ctx.path_mode.matches(&child_rel) {
                out.push((
                    VersionSnapshot {
                        timestamp: ctx.timestamp.to_owned(),
                        timestamp_ms: ctx.timestamp_ms,
                        run_id: ctx.run_id.to_owned(),
                        op_id: ctx.op_id.to_owned(),
                        side: ctx.side,
                        rel_path: child_rel,
                        kind: EntryKind::Directory,
                        size: 0,
                        mtime_ms: metadata_mtime_ms(&meta),
                    },
                    ctx.run_bucket.to_owned(),
                ));
            }
        } else if meta.is_file() && ctx.path_mode.matches(&child_rel) {
            out.push((
                VersionSnapshot {
                    timestamp: ctx.timestamp.to_owned(),
                    timestamp_ms: ctx.timestamp_ms,
                    run_id: ctx.run_id.to_owned(),
                    op_id: ctx.op_id.to_owned(),
                    side: ctx.side,
                    rel_path: child_rel,
                    kind: EntryKind::File,
                    size: meta.len(),
                    mtime_ms: metadata_mtime_ms(&meta),
                },
                ctx.run_bucket.to_owned(),
            ));
        }
    }

    Ok(child_count)
}

async fn await_cancellable<T>(
    cancel: &CancellationToken,
    fut: impl std::future::Future<Output = Result<T, StorageError>>,
) -> Result<T, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(RunnerError::Cancelled),
        res = fut => res.map_err(RunnerError::Storage),
    }
}

fn ensure_unique_nfc_children(
    parent_label: &str,
    entries: &[FileEntry],
) -> Result<(), RunnerError> {
    let mut seen: HashSet<&RelPath> = HashSet::with_capacity(entries.len());
    for entry in entries {
        if !seen.insert(&entry.path) {
            return Err(RunnerError::Storage(StorageError::Permanent(format!(
                "NFC normalization collision at '{}' inside '{parent_label}'",
                entry.path
            ))));
        }
    }
    Ok(())
}

/// Walks **only** `<version_folder>` (`<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>`) via
/// [`StorageEndpoint::stat`] and [`StorageEndpoint::list_dir`], without ever calling full-root
/// `endpoint.scan(None)` (`docs/specs/runner.md` §8.4).
#[allow(clippy::too_many_lines)]
async fn scan_endpoint_version_root(
    endpoint: &dyn StorageEndpoint,
    version_folder: &str,
    side: Side,
    run_id_filter: Option<&str>,
    op_id_filter: Option<&str>,
    path_mode: PathMatchMode<'_>,
    cancel: &CancellationToken,
) -> Result<Vec<(VersionSnapshot, String)>, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let version_prefix = RelPath::from_segments([version_folder])?;

    let Some(root_entry) = await_cancellable(cancel, endpoint.stat(&version_prefix)).await? else {
        // Verify read-only root availability when `<version_folder>` is absent so missing,
        // deleted, or unmounted remote/cloud roots fail closed with `StorageError::RootUnavailable`
        // instead of silently reporting 0 snapshots (Invariant I8).
        let _ = await_cancellable(cancel, endpoint.list_root_dir()).await?;
        return Ok(Vec::new());
    };
    if root_entry.kind == EntryKind::Symlink {
        return Err(RunnerError::Storage(StorageError::PermissionDenied(
            format!("refusing to traverse symlink version root '{version_prefix}'"),
        )));
    }
    if root_entry.kind != EntryKind::Directory {
        return Ok(Vec::new());
    }

    let Some(bucket_entries) =
        await_cancellable(cancel, endpoint.list_dir(&version_prefix)).await?
    else {
        return Ok(Vec::new());
    };
    ensure_unique_nfc_children(version_prefix.as_str(), &bucket_entries)?;

    let nfc_run_id_filter = normalize_optional_segment_nfc(run_id_filter)?;
    let nfc_op_id_filter = normalize_optional_segment_nfc(op_id_filter)?;

    let mut out = Vec::new();
    for bucket_entry in bucket_entries {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        // Never follow or descend into symlink or non-directory bucket entries.
        if bucket_entry.kind != EntryKind::Directory {
            continue;
        }
        let run_bucket = bucket_entry.path.file_name();
        let Some((ts_str, ts_ms, run_id)) = parse_run_bucket(run_bucket) else {
            continue;
        };
        if nfc_run_id_filter
            .as_deref()
            .is_some_and(|want| want != run_id)
        {
            continue;
        }

        let Some(op_entries) =
            await_cancellable(cancel, endpoint.list_dir(&bucket_entry.path)).await?
        else {
            continue;
        };
        ensure_unique_nfc_children(bucket_entry.path.as_str(), &op_entries)?;

        for op_entry in op_entries {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled);
            }
            // Never follow or descend into symlink or non-directory `<op_id>` entries.
            if op_entry.kind != EntryKind::Directory {
                continue;
            }
            let op_id = op_entry.path.file_name();
            if nfc_op_id_filter
                .as_deref()
                .is_some_and(|want| want != op_id)
            {
                continue;
            }

            // Iterative depth-first traversal inside `<version_folder>/<run_bucket>/<op_id>/`.
            let mut stack: Vec<(RelPath, Option<RelPath>, i64)> =
                vec![(op_entry.path.clone(), None, op_entry.mtime_ms)];

            while let Some((dir_storage_path, dir_rel_opt, dir_mtime_ms)) = stack.pop() {
                if cancel.is_cancelled() {
                    return Err(RunnerError::Cancelled);
                }
                let Some(children) =
                    await_cancellable(cancel, endpoint.list_dir(&dir_storage_path)).await?
                else {
                    continue;
                };
                ensure_unique_nfc_children(dir_storage_path.as_str(), &children)?;

                if children.is_empty() {
                    if let Some(dir_rel) = dir_rel_opt
                        && path_mode.matches(&dir_rel)
                    {
                        out.push((
                            VersionSnapshot {
                                timestamp: ts_str.to_owned(),
                                timestamp_ms: ts_ms,
                                run_id: run_id.to_owned(),
                                op_id: op_id.to_owned(),
                                side,
                                rel_path: dir_rel,
                                kind: EntryKind::Directory,
                                size: 0,
                                mtime_ms: dir_mtime_ms,
                            },
                            run_bucket.to_owned(),
                        ));
                    }
                    continue;
                }

                for child in children {
                    let Ok(seg_rel) = RelPath::from_segments([child.path.file_name()]) else {
                        continue;
                    };
                    let child_rel = match &dir_rel_opt {
                        Some(parent) => parent.join_path(&seg_rel),
                        None => seg_rel,
                    };
                    match child.kind {
                        EntryKind::Symlink => {
                            // Never follow or descend into symlinks inside version slots.
                            if path_mode.matches(&child_rel) {
                                out.push((
                                    VersionSnapshot {
                                        timestamp: ts_str.to_owned(),
                                        timestamp_ms: ts_ms,
                                        run_id: run_id.to_owned(),
                                        op_id: op_id.to_owned(),
                                        side,
                                        rel_path: child_rel,
                                        kind: EntryKind::Symlink,
                                        size: 0,
                                        mtime_ms: child.mtime_ms,
                                    },
                                    run_bucket.to_owned(),
                                ));
                            }
                        }
                        EntryKind::File => {
                            if path_mode.matches(&child_rel) {
                                out.push((
                                    VersionSnapshot {
                                        timestamp: ts_str.to_owned(),
                                        timestamp_ms: ts_ms,
                                        run_id: run_id.to_owned(),
                                        op_id: op_id.to_owned(),
                                        side,
                                        rel_path: child_rel,
                                        kind: EntryKind::File,
                                        size: child.size,
                                        mtime_ms: child.mtime_ms,
                                    },
                                    run_bucket.to_owned(),
                                ));
                            }
                        }
                        EntryKind::Directory => {
                            if path_mode.should_descend(&child_rel) {
                                stack.push((child.path, Some(child_rel), child.mtime_ms));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn check_local_destination_containment(
    local_root: &Path,
    dest_path: &RelPath,
    caps: &EndpointCapabilities,
) -> Result<(), RunnerError> {
    let canonical_root = match fs::canonicalize(local_root) {
        Ok(p) => p,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Err(RunnerError::Storage(StorageError::RootUnavailable(
                format!(
                    "endpoint root '{}' is missing or unmounted: {err}",
                    local_root.display()
                ),
            )));
        }
        Err(source) => {
            return Err(RunnerError::Io {
                path: local_root.to_path_buf(),
                source,
            });
        }
    };

    let segments: Vec<&str> = dest_path.segments().collect();
    let mut cur = canonical_root.clone();
    let mut prefix: Option<RelPath> = None;

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let seg_rel = RelPath::from_segments([*seg])?;
        let step_rel = match prefix {
            Some(ref p) => p.join_path(&seg_rel),
            None => seg_rel.clone(),
        };

        let entries = fs::read_dir(&cur).map_err(|source| RunnerError::Io {
            path: cur.clone(),
            source,
        })?;

        let target_fold = (!caps.is_case_sensitive()).then(|| caps.case_fold(&seg_rel));
        let mut exact_matches: Vec<PathBuf> = Vec::new();

        for item in entries {
            let entry = item.map_err(|source| RunnerError::Io {
                path: cur.clone(),
                source,
            })?;
            let raw_name = entry.file_name();
            let Some(name_str) = raw_name.to_str() else {
                continue;
            };
            let Ok(entry_seg_rel) = RelPath::from_segments([name_str]) else {
                continue;
            };
            let nfc_name = entry_seg_rel.as_str();
            if nfc_name == *seg {
                exact_matches.push(entry.path());
            } else if let Some(ref want_fold) = target_fold
                && caps.case_fold(&entry_seg_rel) == *want_fold
            {
                return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                    path: step_rel,
                    reason: format!(
                        "case-aliasing collision on case-insensitive endpoint with existing entry '{name_str}'"
                    ),
                }));
            }
        }

        if exact_matches.len() > 1 {
            return Err(RunnerError::Storage(StorageError::Permanent(format!(
                "NFC normalization collision at '{step_rel}'"
            ))));
        }

        let Some(matched_path) = exact_matches.into_iter().next() else {
            // Segment does not exist yet on disk (and no case-aliasing sibling exists), so no
            // deeper ancestors can exist either.
            break;
        };

        let meta = match fs::symlink_metadata(&matched_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(source) => {
                return Err(RunnerError::Io {
                    path: matched_path,
                    source,
                });
            }
        };

        if is_symlink_or_reparse(&meta) {
            return Err(RunnerError::Storage(StorageError::PermissionDenied(
                if is_last {
                    format!(
                        "refusing to restore onto symlink/reparse-point destination '{dest_path}'"
                    )
                } else {
                    format!(
                        "refusing to traverse symlink/reparse-point ancestor '{step_rel}' for destination '{dest_path}'"
                    )
                },
            )));
        }

        if !is_last {
            if !meta.is_dir() {
                return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                    path: step_rel,
                    reason: format!("destination ancestor for '{dest_path}' is not a directory"),
                }));
            }
            let canonical_step =
                fs::canonicalize(&matched_path).map_err(|source| RunnerError::Io {
                    path: matched_path,
                    source,
                })?;
            if !canonical_step.starts_with(&canonical_root) {
                return Err(RunnerError::Storage(StorageError::PermissionDenied(
                    format!(
                        "destination ancestor '{step_rel}' resolved outside canonical endpoint root"
                    ),
                )));
            }
            cur = canonical_step;
        }

        prefix = Some(step_rel);
    }

    Ok(())
}

/// Verifies destination ancestor containment and (on case-insensitive endpoints) checks for
/// case-aliasing collisions by listing **only** the relevant ancestor/target parent directories
/// via [`StorageEndpoint::list_root_dir`] and [`StorageEndpoint::list_dir`] — zero full-root
/// `scan(None)` calls (`docs/specs/runner.md` §8.4, Invariant I6).
#[allow(clippy::too_many_lines)]
async fn check_endpoint_destination_containment(
    endpoint: &dyn StorageEndpoint,
    dest_path: &RelPath,
    caps: &EndpointCapabilities,
    cancel: &CancellationToken,
) -> Result<(), RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled);
    }

    let segments: Vec<&str> = dest_path.segments().collect();
    let mut parent_rel: Option<RelPath> = None;

    for (idx, seg) in segments.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled);
        }
        let is_last = idx + 1 == segments.len();
        let seg_rel = RelPath::from_segments([*seg])?;
        let step_rel = match &parent_rel {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel.clone(),
        };

        if !caps.is_case_sensitive() {
            let siblings = match &parent_rel {
                None => await_cancellable(cancel, endpoint.list_root_dir()).await?,
                Some(parent) => {
                    let Some(entries) =
                        await_cancellable(cancel, endpoint.list_dir(parent)).await?
                    else {
                        break;
                    };
                    entries
                }
            };
            let parent_label = parent_rel.as_ref().map_or("<root>", RelPath::as_str);
            ensure_unique_nfc_children(parent_label, &siblings)?;

            let want_fold = caps.case_fold(&step_rel);
            let mut exact_match: Option<FileEntry> = None;
            for sibling in siblings {
                if sibling.path == step_rel {
                    exact_match = Some(sibling);
                } else if caps.case_fold(&sibling.path) == want_fold {
                    return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                        path: step_rel,
                        reason: format!(
                            "case-aliasing collision on case-insensitive endpoint with existing entry '{}'",
                            sibling.path
                        ),
                    }));
                }
            }

            let Some(entry) = exact_match else {
                // Segment does not exist yet (and no case-aliasing sibling exists), so no deeper
                // ancestors can exist either.
                break;
            };

            if entry.kind == EntryKind::Symlink {
                return Err(RunnerError::Storage(StorageError::PermissionDenied(
                    if is_last {
                        format!("refusing to restore onto symlink destination '{dest_path}'")
                    } else {
                        format!(
                            "refusing to traverse symlink ancestor '{step_rel}' for destination '{dest_path}'"
                        )
                    },
                )));
            }
            if !is_last && entry.kind != EntryKind::Directory {
                return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                    path: step_rel,
                    reason: format!("destination ancestor for '{dest_path}' is not a directory"),
                }));
            }
        } else if !is_last {
            let Some(entry) = await_cancellable(cancel, endpoint.stat(&step_rel)).await? else {
                break;
            };
            if entry.kind == EntryKind::Symlink {
                return Err(RunnerError::Storage(StorageError::PermissionDenied(
                    format!(
                        "refusing to traverse symlink ancestor '{step_rel}' for destination '{dest_path}'"
                    ),
                )));
            }
            if entry.kind != EntryKind::Directory {
                return Err(RunnerError::Storage(StorageError::PreconditionFailed {
                    path: step_rel,
                    reason: format!("destination ancestor for '{dest_path}' is not a directory"),
                }));
            }
        }

        parent_rel = Some(step_rel);
    }

    Ok(())
}

fn normalize_optional_segment_nfc(raw: Option<&str>) -> Result<Option<String>, RunnerError> {
    raw.map(|value| Ok(RelPath::from_segments([value])?.as_str().to_owned()))
        .transpose()
}

fn resolve_nfc_version_folder(policy: &VersioningPolicy) -> Result<String, RunnerError> {
    let raw = resolve_version_folder_name(policy);
    validate_single_segment("version_folder", raw)?;
    Ok(RelPath::from_segments([raw])?.as_str().to_owned())
}

fn validate_single_segment(label: &str, value: &str) -> Result<(), RunnerError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains(['/', '\\', '\0'])
        || RelPath::from_segments([value]).is_err()
    {
        return Err(RunnerError::InvalidFlags(format!(
            "invalid {label} '{value}': must be a non-empty single path segment without '/', '\\\\', NUL, '.', or '..'"
        )));
    }
    Ok(())
}

fn ensure_destination_not_reserved_basic(
    dest: &RelPath,
    version_folder: &str,
) -> Result<(), RunnerError> {
    for seg in dest.segments() {
        if seg == version_folder
            || seg == DEFAULT_VERSIONS_FOLDER
            || SYSTEM_TEMP_PREFIXES
                .iter()
                .any(|prefix| seg.starts_with(prefix))
        {
            return Err(RunnerError::InvalidFlags(format!(
                "refusing to restore into reserved SumSync path '{dest}'"
            )));
        }
    }
    Ok(())
}

fn ensure_destination_not_reserved(
    dest: &RelPath,
    version_folder: &str,
    caps: &EndpointCapabilities,
) -> Result<(), RunnerError> {
    ensure_destination_not_reserved_basic(dest, version_folder)?;
    if !caps.is_case_sensitive() {
        let vf_rel = RelPath::from_segments([version_folder])?;
        let default_vf_rel = RelPath::from_segments([DEFAULT_VERSIONS_FOLDER])?;
        let vf_fold = caps.case_fold(&vf_rel);
        let default_vf_fold = caps.case_fold(&default_vf_rel);
        for seg in dest.segments() {
            let seg_rel = RelPath::from_segments([seg])?;
            let seg_fold = caps.case_fold(&seg_rel);
            if seg_fold == vf_fold
                || seg_fold == default_vf_fold
                || SYSTEM_TEMP_PREFIXES
                    .iter()
                    .any(|prefix| seg_fold.starts_with(prefix))
            {
                return Err(RunnerError::InvalidFlags(format!(
                    "refusing to restore into case-folded reserved SumSync path '{dest}'"
                )));
            }
        }
    }
    Ok(())
}

fn acquire_os_lock(
    store: &Arc<Mutex<StateStore>>,
    locks_dir_override: Option<&Path>,
    job_id: &str,
) -> Result<Option<OsJobLock>, RunnerError> {
    if let Some(dir) = locks_dir_override {
        return OsJobLock::acquire(dir, job_id).map(Some);
    }
    let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    OsJobLock::acquire_for_store(&guard, job_id)
}

fn check_no_active_lease_locked(store: &StateStore, job_id: &str) -> Result<(), StateError> {
    if let Some(owner_id) = store
        .get_job_lock(job_id)?
        .and_then(|record| record.owner_id)
    {
        return Err(StateError::JobLocked {
            job_id: job_id.to_owned(),
            owner_id,
        });
    }
    Ok(())
}

struct ActiveRestoreJournal {
    lease: JobLease,
    run_id: String,
    op_id: String,
}

#[allow(clippy::too_many_arguments)]
fn start_restore_journal(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    run_id: &str,
    op_id: &str,
    dest_path: &RelPath,
    action: Action,
    expected_victim: &ExpectedEntryState,
    now_ms: i64,
) -> Result<ActiveRestoreJournal, RunnerError> {
    let owner_id = format!("restore:{}:{}", std::process::id(), Uuid::new_v4());
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    // Reject any active SQLite lease atomically under the same store lock before acquiring our
    // own restore lease so a vacating restore can never steal a live job lease (Invariant I12).
    check_no_active_lease_locked(&guard, job_id).map_err(RunnerError::from_state)?;
    let lease = guard
        .acquire_lease(job_id, &owner_id, DEFAULT_LEASE_TTL_MS, now_ms)
        .map_err(RunnerError::from_state)?;
    let setup_res: Result<(), StateError> = (|| {
        guard.start_sync_run(&lease, run_id, RunStatus::Running, now_ms)?;
        let entry = NewJournalEntry {
            run_id: run_id.to_owned(),
            op_index: 0,
            op_id: op_id.to_owned(),
            action_group_id: action.action_group_id().map(str::to_owned),
            resumed_from_op_id: None,
            rel_path: dest_path.clone(),
            action,
            status: JournalStatus::Pending,
            source_pre_state: None,
            target_pre_state: Some(expected_victim.clone()),
            expected_size: expected_victim.size,
            expected_hash: None,
            upload_session_url_enc: None,
            session_expires_ms: None,
            bytes_transferred: 0,
            total_bytes: expected_victim.size.unwrap_or(0),
            last_error: None,
            updated_at_ms: now_ms,
        };
        guard.insert_journal_entries(&lease, &[entry])?;
        guard.transition_journal_status(&lease, op_id, JournalStatus::InProgress, None, now_ms)?;
        Ok(())
    })();
    if let Err(err) = setup_res {
        let _ = guard.release_lease(&lease);
        return Err(RunnerError::from_state(err));
    }
    Ok(ActiveRestoreJournal {
        lease,
        run_id: run_id.to_owned(),
        op_id: op_id.to_owned(),
    })
}

fn finish_restore_journal_completed(
    store: &Arc<Mutex<StateStore>>,
    jr: &ActiveRestoreJournal,
    history_rec: &NewVersionRestore,
    now_ms: i64,
) -> Result<(), RunnerError> {
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    let res: Result<(), StateError> = (|| {
        guard.transition_journal_status(&jr.lease, &jr.op_id, JournalStatus::Done, None, now_ms)?;
        guard.update_sync_run(
            &jr.lease,
            &jr.run_id,
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(now_ms),
            None,
        )?;
        guard.record_version_restore(Some(&jr.lease), history_rec)?;
        Ok(())
    })();
    if !matches!(res, Err(StateError::LeaseLost { .. })) {
        let _ = guard.release_lease(&jr.lease);
    }
    res.map_err(RunnerError::from_state)
}

fn finish_restore_journal(
    store: &Arc<Mutex<StateStore>>,
    jr: &ActiveRestoreJournal,
    journal_status: JournalStatus,
    run_status: RunStatus,
    error_summary: Option<&str>,
    history_rec: Option<&NewVersionRestore>,
    now_ms: i64,
) {
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    let j_res = guard.transition_journal_status(
        &jr.lease,
        &jr.op_id,
        journal_status,
        error_summary,
        now_ms,
    );
    if matches!(j_res, Err(StateError::LeaseLost { .. })) {
        return;
    }
    let r_res = guard.update_sync_run(
        &jr.lease,
        &jr.run_id,
        run_status,
        SyncRunCounters::default(),
        Some(now_ms),
        error_summary,
    );
    if matches!(r_res, Err(StateError::LeaseLost { .. })) {
        return;
    }
    if let Some(rec) = history_rec
        && let Err(err) = guard.record_version_restore(Some(&jr.lease), rec)
    {
        if matches!(err, StateError::LeaseLost { .. }) {
            return;
        }
        warn!(
            restore_id = %rec.restore_id,
            error = %err,
            "failed to record terminal version restore history"
        );
    }
    let _ = guard.release_lease(&jr.lease);
}

fn record_version_restore_best_effort(
    store: &Arc<Mutex<StateStore>>,
    lease: Option<&JobLease>,
    record: &NewVersionRestore,
) {
    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    if let Err(err) = guard.record_version_restore(lease, record)
        && !matches!(
            err,
            StateError::LeaseLost { .. } | StateError::JobLocked { .. }
        )
    {
        warn!(
            restore_id = %record.restore_id,
            error = %err,
            "failed to record terminal version restore history"
        );
    }
}

fn is_lease_or_lock_error(err: &RunnerError) -> bool {
    matches!(
        err,
        RunnerError::LeaseLost { .. }
            | RunnerError::JobAlreadyRunning { .. }
            | RunnerError::State(StateError::LeaseLost { .. } | StateError::JobLocked { .. })
    )
}

fn is_abort_restore_error(err: &RunnerError, cancelled: bool) -> bool {
    cancelled
        || matches!(
            err,
            RunnerError::Cancelled | RunnerError::Storage(StorageError::PreconditionFailed { .. })
        )
}

const MAX_RESTORE_ERROR_SUMMARY_CHARS: usize = 512;

/// Produces a sanitized, secret-free single-line summary of a restore failure for persistence
/// in `version_restores.error_summary`.
fn sanitize_restore_error_summary(err: &RunnerError) -> String {
    match err {
        RunnerError::Cancelled => "restore cancelled".to_owned(),
        RunnerError::Crypto(_) => "upload session crypto error (details redacted)".to_owned(),
        RunnerError::Vault(_) => "secret vault error (details redacted)".to_owned(),
        other => sanitize_secret_free_text(&other.to_string()),
    }
}

const SENSITIVE_KV_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "api_key",
    "apikey",
    "sig",
    "signature",
    "authorization",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "tempauth",
    "upload_url",
    "uploadurl",
];

fn is_sensitive_kv_key(raw: &str) -> bool {
    let normalized = raw
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    SENSITIVE_KV_KEYS.iter().any(|k| *k == normalized)
}

/// Redacts URL credentials/query tokens (bare, prefixed, angle-bracketed, or JSON-embedded),
/// `Bearer`/`Basic`/`Authorization` tokens, and inline/whitespace-separated/JSON/`&`-delimited
/// key-value secrets, normalizes control whitespace, and bounds length.
fn sanitize_secret_free_text(raw: &str) -> String {
    // 1. Replace control characters/newlines with spaces.
    let collapsed: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    // 2. Redact every `scheme://...` URL anywhere in the text (even after `url=`, `<`, `"`, `{`).
    let urls_redacted = redact_all_urls_in_text(&collapsed);

    // 3. Redact `Bearer`/`Basic`, `Authorization:`, whitespace-separated KV pairs, JSON KV pairs,
    //    and `&`/`,`/`;`-delimited query/form KV segments.
    let tokens: Vec<&str> = urls_redacted.split_whitespace().collect();
    let mut out_tokens: Vec<String> = Vec::with_capacity(tokens.len());
    let mut redact_next = false;
    let mut expect_sep_then_redact = false;

    for tok in tokens {
        let bare_lower = tok
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .to_ascii_lowercase();
        if bare_lower == "bearer" || bare_lower == "basic" {
            out_tokens.push(tok.to_owned());
            redact_next = true;
            expect_sep_then_redact = false;
            continue;
        }
        if expect_sep_then_redact {
            expect_sep_then_redact = false;
            if tok == "=" || tok == ":" {
                out_tokens.push(tok.to_owned());
                redact_next = true;
                continue;
            }
        }
        if redact_next {
            out_tokens.push("[redacted]".to_owned());
            redact_next = false;
            continue;
        }
        if !tok.contains(['=', ':']) && is_sensitive_kv_key(tok) {
            out_tokens.push(tok.to_owned());
            expect_sep_then_redact = true;
            continue;
        }

        let (sanitized, next_is_secret) = redact_kv_segments_in_token(tok);
        out_tokens.push(sanitized);
        redact_next = next_is_secret;
    }

    let joined = out_tokens.join(" ");
    if joined.chars().count() > MAX_RESTORE_ERROR_SUMMARY_CHARS {
        let mut truncated: String = joined
            .chars()
            .take(MAX_RESTORE_ERROR_SUMMARY_CHARS.saturating_sub(3))
            .collect();
        truncated.push_str("...");
        truncated
    } else {
        joined
    }
}

/// Scans `text` for every `scheme://...` URL substring and redacts embedded userinfo and
/// query/fragment components in place, even when preceded by prefixes (`url=`, `<`, `"`, `{`).
fn redact_all_urls_in_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while let Some(rel_sep) = text[cursor..].find("://") {
        let sep_idx = cursor + rel_sep;

        // Walk backward over RFC 3986 scheme bytes (`[A-Za-z0-9+.-]`).
        let mut scheme_start = sep_idx;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let valid_scheme = scheme_start < sep_idx && bytes[scheme_start].is_ascii_alphabetic();
        if !valid_scheme {
            out.push_str(&text[cursor..sep_idx + 3]);
            cursor = sep_idx + 3;
            continue;
        }

        // Walk forward until whitespace or URL delimiter (`"`, `'`, `>`, `)`, `]`, `}`, `,`, `;`).
        let after_sep = sep_idx + 3;
        let mut url_end = after_sep;
        while url_end < bytes.len() {
            let b = bytes[url_end];
            if b.is_ascii_whitespace()
                || matches!(b, b'"' | b'\'' | b'>' | b')' | b']' | b'}' | b',' | b';')
            {
                break;
            }
            url_end += 1;
        }
        // Keep trailing sentence period outside the URL.
        while url_end > after_sep && bytes[url_end - 1] == b'.' {
            url_end -= 1;
        }

        out.push_str(&text[cursor..scheme_start]);
        let scheme = &text[scheme_start..sep_idx];
        let body = &text[after_sep..url_end];
        let (without_qf, had_qf) = match body.find(['?', '#']) {
            Some(idx) => (&body[..idx], true),
            None => (body, false),
        };
        let (authority, path) = match without_qf.find('/') {
            Some(idx) => (&without_qf[..idx], &without_qf[idx..]),
            None => (without_qf, ""),
        };
        let clean_authority = match authority.rfind('@') {
            Some(at_idx) => format!("[credentials-redacted]@{}", &authority[at_idx + 1..]),
            None => authority.to_owned(),
        };
        out.push_str(scheme);
        out.push_str("://");
        out.push_str(&clean_authority);
        out.push_str(path);
        if had_qf {
            out.push_str("?[redacted]");
        }
        cursor = url_end;
    }

    out.push_str(&text[cursor..]);
    out
}

/// Redacts sensitive key-value segments inside a single whitespace-delimited token, handling
/// `&`/`,`/`;`-delimited query/form/JSON lists and returning `true` when the trailing sensitive
/// key had no inline value (or ended in `Bearer`/`Basic`) so the next whitespace token is redacted.
fn redact_kv_segments_in_token(tok: &str) -> (String, bool) {
    let mut out = String::with_capacity(tok.len());
    let mut next_is_secret = false;
    let mut seg_start = 0usize;

    let bytes = tok.as_bytes();
    let mut idx = 0usize;
    while idx <= bytes.len() {
        let is_delim = idx == bytes.len() || matches!(bytes[idx], b'&' | b',' | b';');
        if is_delim {
            let seg = &tok[seg_start..idx];
            let (redacted_seg, seg_needs_next) = redact_single_kv_segment(seg);
            out.push_str(&redacted_seg);
            if idx < bytes.len() {
                out.push(bytes[idx] as char);
            }
            // Only a trailing empty/bearer value at the end of the token carries over to the
            // next whitespace token.
            next_is_secret = idx == bytes.len() && seg_needs_next;
            seg_start = idx + 1;
        }
        idx += 1;
    }

    (out, next_is_secret)
}

fn redact_single_kv_segment(seg: &str) -> (String, bool) {
    let Some(sep_idx) = seg.find(['=', ':']) else {
        return (seg.to_owned(), false);
    };
    let sep = seg.as_bytes()[sep_idx] as char;
    let raw_key = &seg[..sep_idx];
    if !is_sensitive_kv_key(raw_key) {
        return (seg.to_owned(), false);
    }

    let raw_val = &seg[sep_idx + 1..];
    let val_core = raw_val.trim_matches(|c: char| matches!(c, '"' | '\'' | '}' | ']' | ')'));
    if val_core.is_empty() {
        // Key ends with `:` or `=` and value is in the next whitespace token (e.g.
        // `"access_token": "ya29..."` or `password: secret`).
        return (format!("{raw_key}{sep}"), true);
    }

    let trailing_closers: String = raw_val
        .chars()
        .rev()
        .take_while(|c| matches!(c, '}' | ']' | ')'))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let bearer_prefix =
        val_core.eq_ignore_ascii_case("bearer") || val_core.eq_ignore_ascii_case("basic");
    (
        format!("{raw_key}{sep}[redacted]{trailing_closers}"),
        bearer_prefix,
    )
}

fn check_restore_lease_state(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    active_lease: Option<&JobLease>,
) -> Result<(), StateError> {
    let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(lease) = active_lease {
        guard.verify_lease(lease)
    } else {
        check_no_active_lease_locked(&guard, job_id)
    }
}

fn verify_restore_lease(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    active_lease: Option<&JobLease>,
) -> Result<(), RunnerError> {
    check_restore_lease_state(store, job_id, active_lease).map_err(RunnerError::from_state)
}

fn check_no_active_lease_state(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
) -> Result<(), StateError> {
    let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
    check_no_active_lease_locked(&guard, job_id)
}

fn verify_no_active_lease(store: &Arc<Mutex<StateStore>>, job_id: &str) -> Result<(), RunnerError> {
    check_no_active_lease_state(store, job_id).map_err(RunnerError::from_state)
}

fn source_stable_across_read(before: &FileEntry, after: &FileEntry) -> bool {
    before.kind == after.kind
        && before.size == after.size
        && before.mtime_ms == after.mtime_ms
        && before.file_id == after.file_id
        && crate::executor::etag_matches_or_graduated(before.etag.as_deref(), after.etag.as_deref())
        && before.ctag == after.ctag
}

fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified().map_or(0, system_time_to_mtime_ms)
}

fn system_time_to_mtime_ms(st: SystemTime) -> i64 {
    match st.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(err) => {
            let dur = err.duration();
            let whole_ms = dur.as_millis();
            let extra = u128::from(dur.subsec_nanos() % 1_000_000 != 0);
            let mag = whole_ms.saturating_add(extra);
            i64::try_from(mag).map_or(i64::MIN, i64::saturating_neg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_flag_matches_cli_flag_form() {
        assert_eq!(side_flag(Side::Left), "left");
        assert_eq!(side_flag(Side::Right), "right");
    }

    #[test]
    fn mixed_endpoint_message_suggests_local_side_when_opposite_is_local() {
        let left = EndpointConfig::local("/srv/data");
        let right = EndpointConfig::onedrive("home", None);

        let listing_msg = mixed_endpoint_unsupported_message(
            "listing",
            Side::Right,
            &right.display_uri(),
            &left,
            &right,
        );
        assert!(listing_msg.contains("version listing requires local endpoints"));
        assert!(listing_msg.contains("side 'right' is 'onedrive://home', which is remote"));
        assert!(listing_msg.contains("rerun with --side left"));
        assert!(listing_msg.contains("restrict listing to the local side"));
    }

    #[test]
    fn mixed_endpoint_message_omits_hint_when_both_sides_remote() {
        let left = EndpointConfig::onedrive("acct-a", None);
        let right = EndpointConfig::onedrive("acct-b", Some(RelPath::new("Docs").unwrap()));

        let msg = mixed_endpoint_unsupported_message(
            "restore",
            Side::Left,
            &left.display_uri(),
            &left,
            &right,
        );
        assert!(msg.contains("version restore requires local endpoints"));
        assert!(msg.contains("side 'left' is 'onedrive://acct-a', which is remote"));
        assert!(msg.contains("the opposite side is remote too"));
        assert!(!msg.contains("--side"));
    }

    #[test]
    fn sanitize_restore_error_summary_redacts_secrets_and_urls() {
        let leaked = RunnerError::Storage(StorageError::Transient(
            "upload failed at https://alice:super-secret@dav.example.com/files/a.txt?sig=tok123&access_token=abc Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 password=hunter2\nnext-line"
                .to_owned(),
        ));
        let summary = sanitize_restore_error_summary(&leaked);
        assert!(
            !summary.contains("super-secret"),
            "summary leaked userinfo: {summary}"
        );
        assert!(
            !summary.contains("tok123"),
            "summary leaked query sig: {summary}"
        );
        assert!(
            !summary.contains("eyJhbGciOiJIUzI1NiJ9"),
            "summary leaked bearer: {summary}"
        );
        assert!(
            !summary.contains("hunter2"),
            "summary leaked password: {summary}"
        );
        assert!(
            !summary.contains('\n'),
            "summary must be single-line: {summary}"
        );
        assert!(
            summary
                .contains("https://[credentials-redacted]@dav.example.com/files/a.txt?[redacted]")
        );

        let perm_err = RunnerError::Storage(StorageError::PermissionDenied(
            "Bearer raw-oauth-token".to_owned(),
        ));
        let perm_summary = sanitize_restore_error_summary(&perm_err);
        assert!(!perm_summary.contains("raw-oauth-token"));
        assert!(perm_summary.contains("[redacted]"));

        // JSON / whitespace-separated key-value pairs, prefixed & angle-bracketed URLs, and `&` query segments.
        let structured = sanitize_secret_free_text(
            r#"{"access_token": "ya29.secret-json-tok", "refresh_token":"1//inline-refresh"} password: space-password token = spaced-eq-tok url=https://bob:url-pass@nas.local/dav/f.txt?sig=url-sig <https://carol:angle-pass@cloud.example/up?tempauth=angletok> foo=1&access_token=qtok&sig=qsig {"Authorization":"Bearer json-bearer-tok"}"#,
        );
        for leaked in [
            "ya29.secret-json-tok",
            "1//inline-refresh",
            "space-password",
            "spaced-eq-tok",
            "url-pass",
            "url-sig",
            "angle-pass",
            "angletok",
            "qtok",
            "qsig",
            "json-bearer-tok",
        ] {
            assert!(
                !structured.contains(leaked),
                "sanitizer leaked `{leaked}` in: {structured}"
            );
        }
        assert!(
            structured
                .contains("url=https://[credentials-redacted]@nas.local/dav/f.txt?[redacted]")
        );
        assert!(
            structured.contains("<https://[credentials-redacted]@cloud.example/up?[redacted]>")
        );
        assert!(structured.contains("foo=1&access_token=[redacted]&sig=[redacted]"));
    }
}
