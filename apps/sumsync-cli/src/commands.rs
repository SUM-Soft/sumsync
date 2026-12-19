//! Command handlers for `sumsync-cli`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sumsync_engine::PlanOptions;
use sumsync_model::{
    EntryKind, FilterRules, JobConfig, JournalStatus, RelPath, SafetyPolicy, SyncMode,
    VersioningPolicy,
};
use sumsync_onedrive::{
    GraphClientConfig, OAuthClient, OAuthConfig, OAuthTokenProvider, OneDriveAuthError,
    OneDriveEndpoint, OneDriveEndpointConfig, SCOPE_OFFLINE_ACCESS, is_headless_environment,
    refresh_token_secret_key, validate_account_name, validate_onedrive_path,
};
use sumsync_runner::{
    ConflictSelection, EndpointConfig, EventEmitter, ListVersionsOptions, OsJobLock,
    ResolveConflictsOptions, RestoreVersionOptions, RunnerError, SyncOptions, UploadSessionCipher,
    UploadSessionProtector, VaultError, list_job_conflicts, list_job_versions,
    plan_job_with_endpoints, resolve_job, resolve_job_conflicts_with_endpoints,
    restore_job_version, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateError, StateStore};
use sumsync_storage::{StorageEndpoint, StorageError};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::auth_store::{
    AuthAccountMetadata, PROVIDER_ONEDRIVE, load_accounts, remove_account, resolve_secret_store,
    try_open_browser, upsert_account,
};
use crate::cli::{
    AuditArgs, AuthCommand, AuthLoginOnedriveArgs, AuthLoginProvider, AuthLogoutOnedriveArgs,
    AuthLogoutProvider, AuthStatusArgs, Command, ConflictsCommand, ConflictsListArgs,
    ConflictsResolveArgs, JobCommand, JobCreateArgs, JobDeleteArgs, JobListArgs, JobShowArgs,
    JobUpdateArgs, PlanArgs, SyncArgs, VersionsCommand, VersionsListArgs, VersionsRestoreArgs,
    parse_versioning_spec,
};
use crate::format::{
    AuditJournalRow, AuditReport, AuthAccountStatus, AuthLoginReport, AuthLogoutReport,
    AuthStatusReport, JobDeleteReport, JobShowReport, PlanReport, PlanScanReport, SyncReport,
    endpoint_uri_display, format_audit_report, format_auth_login, format_auth_logout,
    format_auth_status, format_conflict_list, format_conflict_resolve, format_execution_event,
    format_job_delete, format_job_list, format_job_show, format_plan_report, format_sync_outcome,
    format_version_list, format_version_restore, summarize_plan,
};
use crate::timing::RunTimingObserver;

/// Typed errors surfaced by CLI command handlers.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error("mirror confirmation required: {0}")]
    MirrorConfirmationRequired(String),

    #[error("job deletion confirmation required: {0}")]
    DeleteConfirmationRequired(String),

    #[error("refusing to delete job with unfinished recovery state: {0}")]
    RecoveryStatePresent(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("run not found: {0}")]
    RunNotFound(String),

    #[error("sync run finished with status '{status}': {reason}")]
    RunUnsuccessful { status: String, reason: String },

    #[error(transparent)]
    Runner(#[from] RunnerError),

    #[error(transparent)]
    State(#[from] StateError),

    #[error(transparent)]
    Auth(#[from] OneDriveAuthError),

    #[error(transparent)]
    Storage(#[from] StorageError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("JSON formatting error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Executes a parsed [`Command`] against `state_db_path`, returning stdout text on success.
pub async fn dispatch(
    state_db_path: &Path,
    command: Command,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    match command {
        Command::Job { action } => match action {
            JobCommand::Create(args) => cmd_job_create(state_db_path, args),
            JobCommand::List(args) => cmd_job_list(state_db_path, &args),
            JobCommand::Show(args) => cmd_job_show(state_db_path, &args),
            JobCommand::Update(args) => cmd_job_update(state_db_path, args, &cancel).await,
            JobCommand::Delete(args) => cmd_job_delete(state_db_path, &args, &cancel).await,
        },
        Command::Plan(args) => cmd_plan(state_db_path, args, cancel).await,
        Command::Sync(args) => cmd_sync(state_db_path, args, cancel).await,
        Command::Audit(args) => cmd_audit(state_db_path, args),
        Command::Conflicts { action } => match action {
            ConflictsCommand::List(args) => cmd_conflicts_list(state_db_path, &args),
            ConflictsCommand::Resolve(args) => {
                cmd_conflicts_resolve(state_db_path, args, cancel).await
            }
        },
        Command::Versions { action } => match action {
            VersionsCommand::List(args) => cmd_versions_list(state_db_path, &args),
            VersionsCommand::Restore(args) => {
                cmd_versions_restore(state_db_path, args, cancel).await
            }
        },
        Command::Auth { action } => match action {
            AuthCommand::Login { provider } => match provider {
                AuthLoginProvider::Onedrive(args) => {
                    cmd_auth_login_onedrive(state_db_path, args, cancel).await
                }
            },
            AuthCommand::Logout { provider } => match provider {
                AuthLogoutProvider::Onedrive(args) => {
                    cmd_auth_logout_onedrive(state_db_path, &args).await
                }
            },
            AuthCommand::Status(args) => cmd_auth_status(state_db_path, &args).await,
        },
    }
}

fn cmd_job_create(state_db_path: &Path, args: JobCreateArgs) -> Result<String, CliError> {
    let mode: SyncMode = args.mode.into();

    let left_cfg = EndpointConfig::parse_uri(&args.left)?;
    let right_cfg = EndpointConfig::parse_uri(&args.right)?;
    validate_endpoint_config_for_job(&left_cfg)?;
    validate_endpoint_config_for_job(&right_cfg)?;

    let versioning = parse_versioning_spec(&args.versioning).map_err(CliError::Usage)?;

    let mut safety = SafetyPolicy::default();
    if args.no_delete_limits {
        safety.max_delete_count = None;
        safety.max_delete_percent = None;
    } else {
        if let Some(cnt) = args.max_delete_count {
            safety.max_delete_count = Some(cnt);
        }
        if let Some(pct) = args.max_delete_percent {
            safety.max_delete_percent = Some(pct);
        }
    }
    safety.allow_unattended_deletes = args.allow_unattended_deletes;
    safety.allow_non_atomic_overwrite = args.allow_non_atomic_overwrite;

    let filters = FilterRules {
        include_globs: args.includes,
        exclude_globs: args.excludes,
        min_size: args.min_size,
        max_size: args.max_size,
    };

    let config = JobConfig {
        mode,
        compare_method: args.compare.into(),
        conflict_policy: args.conflict.into(),
        symlink_policy: args.symlink.into(),
        verify_policy: args.verify.into(),
        versioning,
        safety,
        filters,
    };
    // Validate policy configuration before prompting interactively.
    let _ = config.validate().map_err(RunnerError::from)?;

    if mode == SyncMode::Mirror && !args.confirm_mirror_destructive {
        confirm_mirror_interactively(args.non_interactive)?;
    }

    let job_id = Uuid::new_v4().to_string();
    let new_job = NewJob {
        job_id,
        name: args.name,
        config,
        left_endpoint_json: left_cfg.to_json()?,
        right_endpoint_json: right_cfg.to_json()?,
        now_ms: current_unix_ms(),
    };

    let mut store = StateStore::open(state_db_path)?;
    let created = store.create_job(&new_job)?;

    let report = JobShowReport {
        left_uri: endpoint_uri_display(&created.left_endpoint_json),
        right_uri: endpoint_uri_display(&created.right_endpoint_json),
        baseline_entries: 0,
        latest_run: None,
        job: created,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format!(
            "Created sync job '{}' (id={}).\n{}",
            report.job.name,
            report.job.job_id,
            format_job_show(&report)
        ))
    }
}

fn confirm_mirror_interactively(non_interactive: bool) -> Result<(), CliError> {
    if non_interactive || !io::stdin().is_terminal() {
        return Err(CliError::MirrorConfirmationRequired(
            "Mirror mode deletes extraneous files on the Right endpoint that do not exist on Left. Pass --confirm-mirror-destructive to confirm in non-interactive or scripted usage."
                .to_owned(),
        ));
    }

    let mut stderr = io::stderr().lock();
    writeln!(
        stderr,
        "WARNING: Mirror mode is destructive and will DELETE extraneous files on the Right endpoint that do not exist on Left."
    )?;
    write!(stderr, "Type 'yes' to confirm creating this Mirror job: ")?;
    stderr.flush()?;
    drop(stderr);

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(CliError::MirrorConfirmationRequired(
            "Mirror job creation cancelled by user.".to_owned(),
        ))
    }
}

fn cmd_job_list(state_db_path: &Path, args: &JobListArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let jobs = store.list_jobs()?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&jobs)?))
    } else {
        Ok(format_job_list(&jobs))
    }
}

fn cmd_job_show(state_db_path: &Path, args: &JobShowArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;
    let baseline_entries = store.count_baseline_entries(&job.job_id)?;
    let latest_run = store
        .list_sync_runs(&job.job_id, Some(1))?
        .into_iter()
        .next();

    let report = JobShowReport {
        left_uri: endpoint_uri_display(&job.left_endpoint_json),
        right_uri: endpoint_uri_display(&job.right_endpoint_json),
        baseline_entries,
        latest_run,
        job,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_job_show(&report))
    }
}

fn apply_job_update_patch(
    current: &JobConfig,
    args: &JobUpdateArgs,
    parsed_versioning: Option<VersioningPolicy>,
) -> JobConfig {
    let mut config = current.clone();

    if let Some(mode) = args.mode {
        config.mode = mode.into();
    }
    if let Some(compare) = args.compare {
        config.compare_method = compare.into();
    }
    if let Some(conflict) = args.conflict {
        config.conflict_policy = conflict.into();
    }
    if let Some(symlink) = args.symlink {
        config.symlink_policy = symlink.into();
    }
    if let Some(verify) = args.verify {
        config.verify_policy = verify.into();
    }
    if let Some(versioning) = parsed_versioning {
        config.versioning = versioning;
    }

    if args.no_delete_limits {
        config.safety.max_delete_count = None;
        config.safety.max_delete_percent = None;
    } else {
        if let Some(cnt) = args.max_delete_count {
            config.safety.max_delete_count = Some(cnt);
        }
        if let Some(pct) = args.max_delete_percent {
            config.safety.max_delete_percent = Some(pct);
        }
    }
    if args.allow_unattended_deletes {
        config.safety.allow_unattended_deletes = true;
    } else if args.no_allow_unattended_deletes {
        config.safety.allow_unattended_deletes = false;
    }
    if args.allow_non_atomic_overwrite {
        config.safety.allow_non_atomic_overwrite = true;
    } else if args.no_allow_non_atomic_overwrite {
        config.safety.allow_non_atomic_overwrite = false;
    }

    if args.clear_includes {
        config.filters.include_globs.clear();
    } else if let Some(ref includes) = args.includes {
        config.filters.include_globs.clone_from(includes);
    }
    if args.clear_excludes {
        config.filters.exclude_globs.clear();
    } else if let Some(ref excludes) = args.excludes {
        config.filters.exclude_globs.clone_from(excludes);
    }
    if args.clear_min_size {
        config.filters.min_size = None;
    } else if let Some(min) = args.min_size {
        config.filters.min_size = Some(min);
    }
    if args.clear_max_size {
        config.filters.max_size = None;
    } else if let Some(max) = args.max_size {
        config.filters.max_size = Some(max);
    }

    config
}

fn non_tty_mirror_update_confirmation_error() -> CliError {
    CliError::MirrorConfirmationRequired(
        "Mirror mode deletes extraneous files on the Right endpoint that do not exist on Left. Pass --confirm-mirror-destructive to confirm in non-interactive or scripted usage."
            .to_owned(),
    )
}

fn write_mirror_update_prompt(writer: &mut impl Write, job_name: &str) -> io::Result<()> {
    writeln!(
        writer,
        "WARNING: Switching job '{job_name}' to Mirror mode is destructive and will DELETE extraneous files on the Right endpoint that do not exist on Left."
    )?;
    write!(
        writer,
        "Type 'yes' to confirm switching job '{job_name}' to Mirror mode: "
    )?;
    writer.flush()
}

fn evaluate_mirror_update_confirmation_line(line: &str) -> Result<(), CliError> {
    if line.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(CliError::MirrorConfirmationRequired(
            "Mirror mode switch cancelled by user.".to_owned(),
        ))
    }
}

async fn confirm_mirror_update_interactively(
    job_name: &str,
    non_interactive: bool,
    cancel: &CancellationToken,
) -> Result<(), CliError> {
    if non_interactive || !io::stdin().is_terminal() {
        return Err(non_tty_mirror_update_confirmation_error());
    }
    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }

    {
        let mut stderr = io::stderr().lock();
        write_mirror_update_prompt(&mut stderr, job_name)?;
    }

    // Use a detached OS thread rather than `tokio::task::spawn_blocking` so runtime shutdown on
    // Ctrl-C / SIGTERM does not hang waiting for a blocked stdin read while holding `OsJobLock`.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = io::stdin().lock().read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });

    let line = wait_for_confirmation_line(rx, cancel, || {
        CliError::MirrorConfirmationRequired("Mirror mode switch cancelled by user.".to_owned())
    })
    .await?;
    evaluate_mirror_update_confirmation_line(&line)
}

async fn cmd_job_update(
    state_db_path: &Path,
    args: JobUpdateArgs,
    cancel: &CancellationToken,
) -> Result<String, CliError> {
    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }
    if !args.has_updates() {
        return Err(CliError::Usage(
            "no update flags provided; specify at least one mutable field to update (run `sumsync job update --help` for options)"
                .to_owned(),
        ));
    }

    if let Some(ref new_name) = args.name {
        if new_name.trim().is_empty() {
            return Err(CliError::Usage("job name must not be empty".to_owned()));
        }
    }

    let parsed_versioning = args
        .versioning
        .as_deref()
        .map(|spec| parse_versioning_spec(spec).map_err(CliError::Usage))
        .transpose()?;

    let mut store = StateStore::open(state_db_path)?;
    let resolved = resolve_job(&store, &args.job)?;

    // Layer 1: acquire the job's OS exclusive lock BEFORE checking leases, prompting, or writing.
    let os_lock = OsJobLock::acquire_for_store(&store, &resolved.job_id)?;

    // Re-read the job under the OS lock in case a concurrent delete or update just finished.
    let Some(job) = store.get_job(&resolved.job_id)? else {
        if let Some(lock) = os_lock {
            let _ = lock.unlock_and_remove();
        }
        return Err(RunnerError::JobNotFound(args.job).into());
    };

    // Layer 2: reject immediately if an active SQLite lease is held.
    if let Some(owner_id) = store
        .get_job_lock(&job.job_id)?
        .and_then(|record| record.owner_id)
    {
        return Err(StateError::JobLocked {
            job_id: job.job_id,
            owner_id,
        }
        .into());
    }

    let new_name = args.name.clone().unwrap_or_else(|| job.name.clone());
    let updated_config = apply_job_update_patch(&job.config, &args, parsed_versioning);

    // Validate updated policies and unique job name BEFORE prompting interactively.
    let _ = updated_config.validate().map_err(RunnerError::from)?;
    if new_name != job.name && store.get_job_by_name(&new_name)?.is_some() {
        return Err(StateError::JobAlreadyExists(new_name).into());
    }

    let switching_to_mirror =
        job.config.mode != SyncMode::Mirror && updated_config.mode == SyncMode::Mirror;
    if switching_to_mirror && !args.confirm_mirror_destructive {
        confirm_mirror_update_interactively(&job.name, args.non_interactive, cancel).await?;
    }

    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }

    // Endpoints remain strictly immutable; pass persisted endpoint JSON verbatim.
    let updated = store.update_job(
        &job.job_id,
        &new_name,
        &updated_config,
        &job.left_endpoint_json,
        &job.right_endpoint_json,
        current_unix_ms(),
    )?;

    let baseline_entries = store.count_baseline_entries(&updated.job_id)?;
    let latest_run = store
        .list_sync_runs(&updated.job_id, Some(1))?
        .into_iter()
        .next();

    // Release OS lock handle without unlinking the lock file.
    drop(os_lock);

    let report = JobShowReport {
        left_uri: endpoint_uri_display(&updated.left_endpoint_json),
        right_uri: endpoint_uri_display(&updated.right_endpoint_json),
        baseline_entries,
        latest_run,
        job: updated,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format!(
            "Updated sync job '{}' (id={}).\n{}",
            report.job.name,
            report.job.job_id,
            format_job_show(&report)
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RecoveryJournalSummary {
    in_progress: usize,
    reconcile_required: usize,
    resumable: usize,
}

impl RecoveryJournalSummary {
    const fn total(self) -> usize {
        self.in_progress + self.reconcile_required + self.resumable
    }

    const fn is_empty(self) -> bool {
        self.total() == 0
    }
}

fn inspect_recovery_journal(
    store: &StateStore,
    job_id: &str,
) -> Result<RecoveryJournalSummary, StateError> {
    Ok(RecoveryJournalSummary {
        in_progress: store.count_journal_entries_by_status(job_id, JournalStatus::InProgress)?,
        reconcile_required: store
            .count_journal_entries_by_status(job_id, JournalStatus::ReconcileRequired)?,
        resumable: store.count_journal_entries_by_status(job_id, JournalStatus::Resumable)?,
    })
}

fn format_recovery_guard_error(
    job_name: &str,
    job_id: &str,
    recovery: RecoveryJournalSummary,
) -> String {
    format!(
        "job '{job_name}' (id={job_id}) has {} unfinished transfer journal recovery row(s) \
         (in_progress={}, reconcile_required={}, resumable={}). \
         Deleting this job discards recovery state for potentially stranded \
         '.sumsync.swap.*' / '.sumsync.case.*' files or resumable upload sessions. \
         Run `sumsync sync \"{job_name}\"` first to reconcile/recover, or re-run with `--force` to discard recovery state and delete anyway.",
        recovery.total(),
        recovery.in_progress,
        recovery.reconcile_required,
        recovery.resumable,
    )
}

struct DeletePromptContext<'a> {
    job_name: &'a str,
    job_id: &'a str,
    baseline_entries: usize,
    sync_runs: usize,
    recovery: RecoveryJournalSummary,
}

fn non_tty_delete_confirmation_error(ctx: &DeletePromptContext<'_>) -> CliError {
    let recovery_note = if ctx.recovery.is_empty() {
        String::new()
    } else {
        format!(
            " With `--force`, {} unfinished recovery journal row(s) (in_progress={}, reconcile_required={}, resumable={}) will also be discarded.",
            ctx.recovery.total(),
            ctx.recovery.in_progress,
            ctx.recovery.reconcile_required,
            ctx.recovery.resumable,
        )
    };
    CliError::DeleteConfirmationRequired(format!(
        "deleting job '{}' (id={}) permanently wipes its 3-way baseline ({} entries) and audit history ({} runs) while leaving endpoint files and '.sumsync-versions' snapshots untouched.{recovery_note} Pass `--yes` to confirm in non-interactive or scripted usage.",
        ctx.job_name, ctx.job_id, ctx.baseline_entries, ctx.sync_runs,
    ))
}

fn write_delete_prompt(writer: &mut impl Write, ctx: &DeletePromptContext<'_>) -> io::Result<()> {
    writeln!(
        writer,
        "WARNING: Deleting job '{}' (id={}) permanently wipes its 3-way baseline ({} entries), sync runs ({}), transfer journal, and audit history from SQLite.",
        ctx.job_name, ctx.job_id, ctx.baseline_entries, ctx.sync_runs,
    )?;
    writeln!(
        writer,
        "Endpoint files on Left/Right and '.sumsync-versions' snapshots will NOT be modified or deleted."
    )?;
    if !ctx.recovery.is_empty() {
        writeln!(
            writer,
            "WARNING (--force): {} unfinished recovery journal row(s) (in_progress={}, reconcile_required={}, resumable={}) will be discarded, potentially leaving stranded '.sumsync.swap.*' / '.sumsync.case.*' files or resumable upload sessions.",
            ctx.recovery.total(),
            ctx.recovery.in_progress,
            ctx.recovery.reconcile_required,
            ctx.recovery.resumable,
        )?;
    }
    write!(
        writer,
        "Type 'yes' to confirm deleting job '{}': ",
        ctx.job_name
    )?;
    writer.flush()
}

fn evaluate_delete_confirmation_line(line: &str) -> Result<(), CliError> {
    if line.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(CliError::DeleteConfirmationRequired(
            "Job deletion cancelled by user.".to_owned(),
        ))
    }
}

async fn wait_for_confirmation_line(
    rx: tokio::sync::oneshot::Receiver<io::Result<String>>,
    cancel: &CancellationToken,
    on_closed: impl FnOnce() -> CliError,
) -> Result<String, CliError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(CliError::Cancelled),
        res = rx => match res {
            Ok(Ok(line)) => Ok(line),
            Ok(Err(err)) => Err(CliError::Io(err)),
            Err(_) => Err(on_closed()),
        },
    }
}

async fn confirm_job_delete_interactively(
    ctx: &DeletePromptContext<'_>,
    cancel: &CancellationToken,
) -> Result<(), CliError> {
    if !io::stdin().is_terminal() {
        return Err(non_tty_delete_confirmation_error(ctx));
    }
    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }

    {
        let mut stderr = io::stderr().lock();
        write_delete_prompt(&mut stderr, ctx)?;
    }

    // Use a detached OS thread rather than `tokio::task::spawn_blocking` so runtime shutdown on
    // Ctrl-C / SIGTERM does not hang waiting for a blocked stdin read while holding `OsJobLock`.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = io::stdin().lock().read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });

    let line = wait_for_confirmation_line(rx, cancel, || {
        CliError::DeleteConfirmationRequired("Job deletion cancelled by user.".to_owned())
    })
    .await?;
    evaluate_delete_confirmation_line(&line)
}

fn ensure_no_blocking_recovery(
    job_name: &str,
    job_id: &str,
    recovery: RecoveryJournalSummary,
    force: bool,
) -> Result<(), CliError> {
    if !recovery.is_empty() && !force {
        return Err(CliError::RecoveryStatePresent(format_recovery_guard_error(
            job_name, job_id, recovery,
        )));
    }
    Ok(())
}

async fn cmd_job_delete(
    state_db_path: &Path,
    args: &JobDeleteArgs,
    cancel: &CancellationToken,
) -> Result<String, CliError> {
    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }

    let mut store = StateStore::open(state_db_path)?;
    let resolved = resolve_job(&store, &args.job)?;

    // Layer 1: acquire the job's OS exclusive lock BEFORE inspecting recovery state,
    // prompting, or deleting.
    let os_lock = OsJobLock::acquire_for_store(&store, &resolved.job_id)?;

    // Re-verify job existence under the OS lock in case a concurrent delete just finished.
    let Some(job) = store.get_job(&resolved.job_id)? else {
        if let Some(lock) = os_lock {
            let _ = lock.unlock_and_remove();
        }
        return Err(RunnerError::JobNotFound(args.job.clone()).into());
    };

    // Layer 2: reject immediately if an active SQLite lease is held (never bypassed by `--force`).
    if let Some(owner_id) = store
        .get_job_lock(&job.job_id)?
        .and_then(|record| record.owner_id)
    {
        return Err(StateError::JobLocked {
            job_id: job.job_id,
            owner_id,
        }
        .into());
    }

    // Crash-recovery guard: refuse deletion when unfinished journal recovery rows exist
    // unless `--force` is explicitly provided.
    let recovery = inspect_recovery_journal(&store, &job.job_id)?;
    ensure_no_blocking_recovery(&job.name, &job.job_id, recovery, args.force)?;

    let baseline_entries = store.count_baseline_entries(&job.job_id)?;
    let sync_runs = store.count_sync_runs(&job.job_id)?;

    // Confirmation guard: require interactive TTY confirmation unless `--yes` is passed.
    if !args.yes {
        let prompt_ctx = DeletePromptContext {
            job_name: &job.name,
            job_id: &job.job_id,
            baseline_entries,
            sync_runs,
            recovery,
        };
        confirm_job_delete_interactively(&prompt_ctx, cancel).await?;
    }

    if cancel.is_cancelled() {
        return Err(CliError::Cancelled);
    }

    // Re-check recovery rows & metadata counts if we paused for interactive confirmation.
    let (final_recovery, final_baseline_entries, final_sync_runs) = if args.yes {
        (recovery, baseline_entries, sync_runs)
    } else {
        let current_recovery = inspect_recovery_journal(&store, &job.job_id)?;
        ensure_no_blocking_recovery(&job.name, &job.job_id, current_recovery, args.force)?;
        (
            current_recovery,
            store.count_baseline_entries(&job.job_id)?,
            store.count_sync_runs(&job.job_id)?,
        )
    };

    // Perform metadata-only SQLite cascading delete (atomically re-verifies no active SQLite lease).
    let deleted = store.delete_job(&job.job_id)?;
    if !deleted {
        if let Some(lock) = os_lock {
            let _ = lock.unlock_and_remove();
        }
        return Err(RunnerError::JobNotFound(args.job.clone()).into());
    }

    // Release OS lock handle and clean up `<canonical_db_dir>/locks/<job_id>.lock`.
    let lock_file_removed = if let Some(lock) = os_lock {
        match lock.unlock_and_remove() {
            Ok(()) => true,
            Err(err) => {
                eprintln!(
                    "warning: job '{}' deleted from state database, but failed to remove lock file: {err}",
                    job.name
                );
                false
            }
        }
    } else {
        false
    };

    let report = JobDeleteReport {
        job_id: job.job_id,
        job_name: job.name,
        deleted: true,
        endpoint_files_touched: false,
        baseline_entries_removed: final_baseline_entries,
        sync_runs_removed: final_sync_runs,
        discarded_recovery_entries: final_recovery.total(),
        forced: args.force,
        lock_file_removed,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_job_delete(&report))
    }
}

async fn cmd_plan(
    state_db_path: &Path,
    args: PlanArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;

    // Start the monotonic phase tracker right after argument validation and job resolution,
    // so usage/not-found errors never emit spurious timing lines. Timing collection is active
    // for `--json` runs too, but progress lines print to stderr only when `!args.json`.
    let observer = RunTimingObserver::new(Instant::now(), !args.json);

    let built = build_job_endpoints(
        state_db_path,
        &job,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
        false,
        None,
    )
    .await?;
    let plan_options = PlanOptions {
        unattended: args.non_interactive,
        verbose_decisions: args.verbose,
    };
    let outcome = match plan_job_with_endpoints(
        &store,
        &job,
        built.left.as_ref(),
        built.right.as_ref(),
        plan_options,
        &cancel,
        &observer.emitter(),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            if !args.json {
                eprintln!("{}", observer.aborted_footer());
            }
            return Err(CliError::Runner(err));
        }
    };
    let timings = observer.finish();

    let summary = summarize_plan(&outcome.diff_plan);
    let report = PlanReport {
        job_id: job.job_id,
        job_name: job.name,
        mode: job.config.mode,
        dry_run: true,
        summary,
        plan: outcome.diff_plan,
        scan: PlanScanReport {
            left: outcome.left_scan_counts,
            right: outcome.right_scan_counts,
        },
        duration_ms: timings.duration_ms,
        timings: timings.timings,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_plan_report(&report))
    }
}

async fn cmd_sync(
    state_db_path: &Path,
    args: SyncArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    // Reject forbidden flag combinations upfront, even in `--dry-run`.
    if args.non_interactive && args.force_delete_override {
        return Err(CliError::Usage(
            "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
                .to_owned(),
        ));
    }
    if args.non_interactive && args.confirm_empty_root {
        return Err(CliError::Usage(
            "--confirm-empty-root is interactive-only and cannot be combined with --non-interactive"
                .to_owned(),
        ));
    }
    if args.concurrency == 0 {
        return Err(CliError::Usage("--concurrency must be >= 1".to_owned()));
    }

    if args.dry_run {
        return cmd_plan(
            state_db_path,
            PlanArgs {
                job: args.job,
                non_interactive: args.non_interactive,
                verbose: args.verbose,
                vault: args.vault,
                keyfile: args.keyfile,
                json: args.json,
            },
            cancel,
        )
        .await;
    }

    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;

    // Start the monotonic phase tracker right after argument validation and job resolution,
    // so usage/not-found errors never emit spurious timing lines. Timing collection is active
    // for `--json` runs too, but progress lines print to stderr only when `!args.json`.
    let observer = RunTimingObserver::new(Instant::now(), !args.json);

    let built = build_job_endpoints(
        state_db_path,
        &job,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
        true,
        Some(args.concurrency),
    )
    .await?;
    let shared_store = Arc::new(Mutex::new(store));

    let options = SyncOptions {
        non_interactive: args.non_interactive,
        force_delete_override: args.force_delete_override,
        confirm_empty_root: args.confirm_empty_root,
        verbose_decisions: args.verbose,
        cancel,
        emitter: observer.emitter(),
        session_protector: built.session_protector,
        max_concurrency: args.concurrency,
        ..SyncOptions::default()
    };

    let outcome =
        match sync_job_with_endpoints(shared_store, &job, built.left, built.right, options).await {
            Ok(outcome) => outcome,
            Err(err) => {
                if !args.json {
                    eprintln!("{}", observer.aborted_footer());
                }
                return Err(CliError::Runner(err));
            }
        };
    let timings = observer.finish();
    let run_status = outcome.run.status;
    let run_error_summary = outcome.run.error_summary.clone();
    let rendered = if args.json {
        let report = SyncReport {
            outcome,
            duration_ms: timings.duration_ms,
            timings: timings.timings,
        };
        format!("{}\n", serde_json::to_string_pretty(&report)?)
    } else {
        format_sync_outcome(&job.name, &outcome, &timings)
    };

    if run_status != RunStatus::Completed {
        print!("{rendered}");
        return Err(CliError::RunUnsuccessful {
            status: run_status.as_str().to_owned(),
            reason: run_error_summary.unwrap_or_else(|| "one or more operations failed".to_owned()),
        });
    }

    Ok(rendered)
}

fn cmd_audit(state_db_path: &Path, args: AuditArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let Some(run) = store.get_sync_run(&args.run_id)? else {
        return Err(CliError::RunNotFound(args.run_id));
    };

    let outcome_filter = args.outcome.map(Into::into);
    let events = store.list_audit_events(&args.run_id, outcome_filter)?;
    let journal: Vec<AuditJournalRow> = store
        .list_journal_entries_for_run(&args.run_id)?
        .into_iter()
        .map(AuditJournalRow::from)
        .collect();

    let report = AuditReport {
        run,
        events,
        journal,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_audit_report(&report))
    }
}

fn cmd_conflicts_list(state_db_path: &Path, args: &ConflictsListArgs) -> Result<String, CliError> {
    let store = StateStore::open(state_db_path)?;
    let outcome = list_job_conflicts(&store, &args.job, args.run_id.as_deref())?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&outcome)?))
    } else {
        Ok(format_conflict_list(&outcome))
    }
}

async fn cmd_conflicts_resolve(
    state_db_path: &Path,
    args: ConflictsResolveArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    if args.non_interactive && args.force_delete_override {
        return Err(CliError::Usage(
            "--force-delete-override is interactive-only and cannot be combined with --non-interactive"
                .to_owned(),
        ));
    }
    if args.concurrency == 0 {
        return Err(CliError::Usage("--concurrency must be >= 1".to_owned()));
    }

    let selection = match (args.all, args.path) {
        (true, None) => ConflictSelection::All,
        (false, Some(raw_path)) => {
            let rel_path = RelPath::new(&raw_path).map_err(RunnerError::from)?;
            ConflictSelection::Path(rel_path)
        }
        (true, Some(_)) => {
            return Err(CliError::Usage(
                "cannot specify both <path> and --all for `sumsync conflicts resolve`".to_owned(),
            ));
        }
        (false, None) => {
            return Err(CliError::Usage(
                "specify either <path> or --all for `sumsync conflicts resolve`".to_owned(),
            ));
        }
    };

    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;
    let built = build_job_endpoints(
        state_db_path,
        &job,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
        true,
        Some(args.concurrency),
    )
    .await?;
    let shared_store = Arc::new(Mutex::new(store));

    let emitter = if args.json {
        EventEmitter::noop()
    } else {
        EventEmitter::from_callback(|event| {
            if let Some(line) = format_execution_event(&event) {
                eprintln!("{line}");
            }
        })
    };

    let mut options = ResolveConflictsOptions::new(selection, args.choose.into());
    options.non_interactive = args.non_interactive;
    options.force_delete_override = args.force_delete_override;
    options.cancel = cancel;
    options.emitter = emitter;
    options.session_protector = built.session_protector;
    options.max_concurrency = args.concurrency;

    let outcome =
        resolve_job_conflicts_with_endpoints(shared_store, &job, built.left, built.right, options)
            .await?;
    let rendered = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&outcome)?)
    } else {
        format_conflict_resolve(&outcome)
    };

    if outcome.run.status != RunStatus::Completed {
        print!("{rendered}");
        return Err(CliError::RunUnsuccessful {
            status: outcome.run.status.as_str().to_owned(),
            reason: outcome
                .run
                .error_summary
                .unwrap_or_else(|| "one or more conflict resolution operations failed".to_owned()),
        });
    }

    Ok(rendered)
}

fn cmd_versions_list(state_db_path: &Path, args: &VersionsListArgs) -> Result<String, CliError> {
    let path = args
        .path
        .as_deref()
        .map(|raw| RelPath::new(raw).map_err(RunnerError::from))
        .transpose()?;
    let options = ListVersionsOptions {
        side: args.side.map(Into::into),
        path,
    };

    let store = StateStore::open(state_db_path)?;
    let outcome = list_job_versions(&store, &args.job, &options)?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&outcome)?))
    } else {
        Ok(format_version_list(&outcome))
    }
}

async fn cmd_versions_restore(
    state_db_path: &Path,
    args: VersionsRestoreArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    let rel_path = RelPath::new(&args.rel_path).map_err(RunnerError::from)?;
    let to = args
        .to
        .as_deref()
        .map(|raw| RelPath::new(raw).map_err(RunnerError::from))
        .transpose()?;

    let mut options = RestoreVersionOptions::new(rel_path);
    options.side = args.side.map(Into::into);
    options.run_id = args.run_id;
    options.op_id = args.op_id;
    options.to = to;
    options.overwrite = args.overwrite;
    options.cancel = cancel;
    options.validate()?;

    let store = StateStore::open(state_db_path)?;
    let shared_store = Arc::new(Mutex::new(store));
    let outcome = restore_job_version(shared_store, &args.job, options).await?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&outcome)?))
    } else {
        Ok(format_version_restore(&outcome))
    }
}

async fn cmd_auth_login_onedrive(
    state_db_path: &Path,
    args: AuthLoginOnedriveArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    validate_account_name(&args.name)?;
    if args.timeout_secs == 0 {
        return Err(CliError::Usage(
            "--timeout-secs must be at least 1 second".to_owned(),
        ));
    }

    let mut config = OAuthConfig::personal()
        .with_tenant(&args.tenant)
        .with_callback_timeout(Duration::from_secs(args.timeout_secs));
    if let Some(client_id) = &args.client_id {
        config = config.with_client_id(client_id);
    }
    if let Some(authority_url) = &args.authority_url {
        config = config.with_authority_base_url(authority_url);
    }
    config.validate()?;

    // Open and validate the target SecretStore BEFORE starting interactive sign-in.
    let resolved_store = resolve_secret_store(
        state_db_path,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
    )?;

    let oauth = OAuthClient::new(config.clone())?;
    let (flow_name, tokens) =
        run_onedrive_oauth_flow(&oauth, args.device_code, args.no_browser, cancel).await?;

    let access_token_expires_at_ms = tokens.expires_at_ms;
    let granted_scopes = tokens
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || config.scopes.clone(),
            |raw| raw.split_whitespace().map(str::to_owned).collect(),
        );

    let provider = OAuthTokenProvider::new(&args.name, oauth, Arc::clone(&resolved_store.store))?;
    provider.store_initial_tokens(tokens).await?;

    let metadata = AuthAccountMetadata {
        name: args.name.clone(),
        provider: PROVIDER_ONEDRIVE.to_owned(),
        tenant: config.tenant.clone(),
        client_id: config.client_id.clone(),
        authority_url: config.normalized_authority_base().to_owned(),
        scopes: granted_scopes.clone(),
        secret_backend: resolved_store.backend_name.to_owned(),
        last_authenticated_at_ms: current_unix_ms(),
        access_token_expires_at_ms,
    };
    upsert_account(state_db_path, metadata)?;

    let report = AuthLoginReport {
        provider: PROVIDER_ONEDRIVE.to_owned(),
        account_name: args.name,
        flow: flow_name.to_owned(),
        tenant: config.tenant,
        client_id: config.client_id,
        scopes: granted_scopes,
        secret_backend: resolved_store.backend_name.to_owned(),
        authenticated: true,
        access_token_expires_at_ms,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_auth_login(&report))
    }
}

async fn run_onedrive_oauth_flow(
    oauth: &OAuthClient,
    force_device_code: bool,
    no_browser: bool,
    cancel: CancellationToken,
) -> Result<(&'static str, sumsync_onedrive::OAuthTokenSet), CliError> {
    let headless = is_headless_environment();
    if force_device_code || headless {
        if !force_device_code && headless {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(
                stderr,
                "Headless environment detected; selecting OAuth 2.0 Device Code Flow."
            );
            let _ = stderr.flush();
        }
        let tokens = oauth
            .login_device_code(cancel, |challenge| {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{}", challenge.display_instructions());
                let _ = writeln!(stderr, "  Verification URL: {}", challenge.verification_uri);
                let _ = writeln!(stderr, "  User code:        {}", challenge.user_code);
                let _ = writeln!(stderr, "Waiting for authorization...");
                let _ = stderr.flush();
            })
            .await
            .map_err(map_auth_cancel)?;
        Ok(("device_code", tokens))
    } else {
        let tokens = oauth
            .login_pkce(cancel, |authorize_url| {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(
                    stderr,
                    "Open the following URL in your browser to sign in to OneDrive:"
                );
                let _ = writeln!(stderr, "  {authorize_url}");
                if !no_browser && !try_open_browser(authorize_url) {
                    let _ = writeln!(
                        stderr,
                        "Could not open browser automatically; please open the URL above manually."
                    );
                }
                let _ = writeln!(stderr, "Waiting for loopback OAuth callback...");
                let _ = stderr.flush();
            })
            .await
            .map_err(map_auth_cancel)?;
        Ok(("pkce", tokens))
    }
}

async fn cmd_auth_logout_onedrive(
    state_db_path: &Path,
    args: &AuthLogoutOnedriveArgs,
) -> Result<String, CliError> {
    let secret_key = refresh_token_secret_key(&args.name)?;
    let resolved_store = resolve_secret_store(
        state_db_path,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
    )?;

    let token_removed = resolved_store
        .store
        .get_secret(&secret_key)
        .await?
        .is_some();
    resolved_store.store.delete_secret(&secret_key).await?;
    let metadata_removed = remove_account(state_db_path, PROVIDER_ONEDRIVE, &args.name)?;

    let report = AuthLogoutReport {
        provider: PROVIDER_ONEDRIVE.to_owned(),
        account_name: args.name.clone(),
        secret_backend: resolved_store.backend_name.to_owned(),
        token_removed,
        metadata_removed,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_auth_logout(&report))
    }
}

async fn cmd_auth_status(state_db_path: &Path, args: &AuthStatusArgs) -> Result<String, CliError> {
    if let Some(name) = &args.name {
        validate_account_name(name)?;
    }

    let mut accounts = load_accounts(state_db_path)?;
    if let Some(provider_filter) = &args.provider {
        accounts.retain(|a| a.provider.eq_ignore_ascii_case(provider_filter));
    }
    if let Some(name_filter) = &args.name {
        accounts.retain(|a| a.name == *name_filter);
    }

    let (secret_backend, store_opt, mut store_error) = match resolve_secret_store(
        state_db_path,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
    ) {
        Ok(resolved) => (resolved.backend_name.to_owned(), Some(resolved.store), None),
        Err(err) => ("unavailable".to_owned(), None, Some(err.to_string())),
    };

    let mut statuses = Vec::with_capacity(accounts.len());
    for acc in accounts {
        let (authenticated, token_status) = if let Some(store) = &store_opt {
            match refresh_token_secret_key(&acc.name) {
                Ok(key) => match store.get_secret(&key).await {
                    Ok(Some(_)) => (true, "authenticated".to_owned()),
                    Ok(None) => (false, "missing_token".to_owned()),
                    Err(err) => {
                        if store_error.is_none() {
                            store_error = Some(err.to_string());
                        }
                        (false, "store_unavailable".to_owned())
                    }
                },
                Err(_) => (false, "invalid_account".to_owned()),
            }
        } else {
            (false, "store_unavailable".to_owned())
        };

        statuses.push(AuthAccountStatus {
            provider: acc.provider,
            name: acc.name,
            tenant: acc.tenant,
            client_id: acc.client_id,
            scopes: acc.scopes,
            secret_backend: acc.secret_backend,
            token_status,
            authenticated,
            last_authenticated_at_ms: acc.last_authenticated_at_ms,
            access_token_expires_at_ms: acc.access_token_expires_at_ms,
        });
    }

    let report = AuthStatusReport {
        secret_backend,
        secret_store_error: store_error,
        accounts: statuses,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_auth_status(&report))
    }
}

fn validate_endpoint_config_for_job(cfg: &EndpointConfig) -> Result<(), CliError> {
    if let EndpointConfig::OneDrive {
        account,
        root_path: Some(root_path),
        ..
    } = cfg
    {
        validate_account_name(account)?;
        validate_onedrive_path(root_path, EntryKind::Directory, 0)
            .map_err(|err| CliError::Usage(err.to_string()))?;
    } else if let EndpointConfig::OneDrive { account, .. } = cfg {
        validate_account_name(account)?;
    }
    Ok(())
}

struct BuiltJobEndpoints {
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    session_protector: Option<Arc<dyn UploadSessionProtector>>,
}

async fn build_job_endpoints(
    state_db_path: &Path,
    job: &JobRecord,
    vault_override: Option<&Path>,
    keyfile_override: Option<&Path>,
    need_session_protector: bool,
    max_concurrency: Option<usize>,
) -> Result<BuiltJobEndpoints, CliError> {
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    if !left_cfg.is_onedrive() && !right_cfg.is_onedrive() {
        let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
        let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;
        return Ok(BuiltJobEndpoints {
            left,
            right,
            session_protector: None,
        });
    }

    let resolved_store = resolve_secret_store(state_db_path, vault_override, keyfile_override)?;
    let accounts = load_accounts(state_db_path)?;

    let left = build_single_endpoint(
        "left",
        &left_cfg,
        job,
        &accounts,
        &resolved_store.store,
        max_concurrency,
    )?;
    let right = build_single_endpoint(
        "right",
        &right_cfg,
        job,
        &accounts,
        &resolved_store.store,
        max_concurrency,
    )?;

    let session_protector = if need_session_protector {
        let cipher = if let Some(existing) =
            UploadSessionCipher::load_from_store(resolved_store.store.as_ref()).await?
        {
            existing
        } else {
            let fresh = UploadSessionCipher::generate().map_err(RunnerError::from)?;
            fresh.save_to_store(resolved_store.store.as_ref()).await?;
            fresh
        };
        Some(Arc::new(cipher) as Arc<dyn UploadSessionProtector>)
    } else {
        None
    };

    Ok(BuiltJobEndpoints {
        left,
        right,
        session_protector,
    })
}

fn build_single_endpoint(
    endpoint_id: &str,
    cfg: &EndpointConfig,
    job: &JobRecord,
    accounts: &[AuthAccountMetadata],
    secret_store: &Arc<dyn sumsync_storage::SecretStore>,
    max_concurrency: Option<usize>,
) -> Result<Arc<dyn StorageEndpoint>, CliError> {
    match cfg {
        EndpointConfig::Local { .. } => {
            Ok(cfg.build_endpoint(endpoint_id, &job.job_id, job.config.symlink_policy)?)
        }
        EndpointConfig::OneDrive {
            account,
            root_path,
            drive_id,
        } => {
            validate_account_name(account)?;
            let meta = accounts
                .iter()
                .find(|a| a.provider == PROVIDER_ONEDRIVE && a.name == *account)
                .ok_or_else(|| {
                    CliError::Usage(format!(
                        "OneDrive account '{account}' is not configured. Run `sumsync auth login onedrive --name {account}` first."
                    ))
                })?;

            let mut oauth_cfg = OAuthConfig::personal()
                .with_tenant(&meta.tenant)
                .with_client_id(&meta.client_id)
                .with_authority_base_url(&meta.authority_url);
            if !meta.scopes.is_empty() {
                oauth_cfg.scopes.clone_from(&meta.scopes);
            }
            // Microsoft Entra ID v2.0 omits `offline_access` from token response `scope` claims
            // persisted in `accounts.json`; always retain `offline_access` on refresh requests so
            // refresh-token rotation works on real Personal OneDrive accounts.
            if !oauth_cfg
                .scopes
                .iter()
                .any(|s| s.eq_ignore_ascii_case(SCOPE_OFFLINE_ACCESS))
            {
                oauth_cfg.scopes.insert(0, SCOPE_OFFLINE_ACCESS.to_owned());
            }
            oauth_cfg.validate()?;

            let oauth = OAuthClient::new(oauth_cfg)?;
            let token_provider = OAuthTokenProvider::new(account, oauth, Arc::clone(secret_store))?;

            let mut graph_cfg = match std::env::var("SUMSYNC_ONEDRIVE_GRAPH_URL") {
                Ok(url) if !url.trim().is_empty() => GraphClientConfig::with_base_url(url.trim()),
                _ => GraphClientConfig::default(),
            };
            if let Some(limit) = max_concurrency {
                graph_cfg.max_concurrent_requests = limit;
            }

            let mut od_cfg =
                OneDriveEndpointConfig::personal_root(endpoint_id).with_graph_config(graph_cfg);
            if let Some(root) = root_path {
                od_cfg = od_cfg.with_root_path(root.clone());
            }
            if let Some(drv) = drive_id {
                od_cfg = od_cfg.with_drive_id(drv.clone());
            }

            let endpoint = OneDriveEndpoint::new(od_cfg, Arc::new(token_provider))?;
            Ok(Arc::new(endpoint))
        }
    }
}

fn map_auth_cancel(err: OneDriveAuthError) -> CliError {
    match err {
        OneDriveAuthError::Cancelled => CliError::Cancelled,
        other => CliError::Auth(other),
    }
}

fn current_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use tokio_util::sync::CancellationToken;

    use super::{
        CliError, DeletePromptContext, RecoveryJournalSummary, evaluate_delete_confirmation_line,
        evaluate_mirror_update_confirmation_line, format_recovery_guard_error,
        non_tty_delete_confirmation_error, non_tty_mirror_update_confirmation_error,
        wait_for_confirmation_line, write_delete_prompt, write_mirror_update_prompt,
    };

    #[test]
    fn delete_confirmation_fails_closed_when_not_tty() {
        let ctx = DeletePromptContext {
            job_name: "Home-Backup",
            job_id: "job-123",
            baseline_entries: 42,
            sync_runs: 3,
            recovery: RecoveryJournalSummary {
                in_progress: 1,
                reconcile_required: 0,
                resumable: 2,
            },
        };

        let err = non_tty_delete_confirmation_error(&ctx);
        assert!(matches!(err, CliError::DeleteConfirmationRequired(_)));
        let msg = err.to_string();
        assert!(msg.contains("3-way baseline"));
        assert!(msg.contains("audit history"));
        assert!(msg.contains("untouched"));
        assert!(msg.contains("--yes"));
        assert!(msg.contains("3 unfinished recovery journal row(s)"));
    }

    #[test]
    fn delete_confirmation_accepts_yes_and_prints_metadata_and_force_warnings() {
        let mut output = Vec::new();
        let ctx = DeletePromptContext {
            job_name: "Home-Backup",
            job_id: "job-123",
            baseline_entries: 10,
            sync_runs: 2,
            recovery: RecoveryJournalSummary {
                in_progress: 1,
                reconcile_required: 2,
                resumable: 1,
            },
        };

        write_delete_prompt(&mut output, &ctx).unwrap();
        evaluate_delete_confirmation_line("YES\n").unwrap();
        let prompt = String::from_utf8(output).unwrap();
        assert!(prompt.contains("3-way baseline"));
        assert!(prompt.contains("audit history"));
        assert!(prompt.contains("will NOT be modified or deleted"));
        assert!(prompt.contains(".sumsync.swap.*"));
        assert!(prompt.contains(".sumsync.case.*"));
        assert!(prompt.contains("resumable upload sessions"));
    }

    #[test]
    fn delete_confirmation_rejects_non_yes_or_eof() {
        let err1 = evaluate_delete_confirmation_line("no\n").unwrap_err();
        assert!(matches!(err1, CliError::DeleteConfirmationRequired(_)));

        let err2 = evaluate_delete_confirmation_line("").unwrap_err();
        assert!(matches!(err2, CliError::DeleteConfirmationRequired(_)));
    }

    #[tokio::test]
    async fn delete_confirmation_wait_aborts_cleanly_on_cancellation() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            trigger.cancel();
        });

        let err = wait_for_confirmation_line(rx, &cancel, || {
            CliError::DeleteConfirmationRequired("Job deletion cancelled by user.".to_owned())
        })
        .await
        .unwrap_err();
        assert!(matches!(err, CliError::Cancelled));
    }

    #[test]
    fn mirror_update_confirmation_prompt_and_validation() {
        let err = non_tty_mirror_update_confirmation_error();
        assert!(matches!(err, CliError::MirrorConfirmationRequired(_)));
        assert!(err.to_string().contains("--confirm-mirror-destructive"));

        let mut output = Vec::new();
        write_mirror_update_prompt(&mut output, "Home-Backup").unwrap();
        let prompt = String::from_utf8(output).unwrap();
        assert!(prompt.contains("Home-Backup"));
        assert!(prompt.contains("Mirror mode"));
        assert!(prompt.contains("DELETE"));

        evaluate_mirror_update_confirmation_line("yes\n").unwrap();
        evaluate_mirror_update_confirmation_line("YES\r\n").unwrap();
        assert!(matches!(
            evaluate_mirror_update_confirmation_line("no\n"),
            Err(CliError::MirrorConfirmationRequired(_))
        ));
        assert!(matches!(
            evaluate_mirror_update_confirmation_line(""),
            Err(CliError::MirrorConfirmationRequired(_))
        ));
    }

    #[test]
    fn recovery_guard_error_lists_all_recovery_counts_and_guidance() {
        let msg = format_recovery_guard_error(
            "Home-Backup",
            "job-123",
            RecoveryJournalSummary {
                in_progress: 1,
                reconcile_required: 2,
                resumable: 3,
            },
        );
        assert!(msg.contains("in_progress=1"));
        assert!(msg.contains("reconcile_required=2"));
        assert!(msg.contains("resumable=3"));
        assert!(msg.contains(".sumsync.swap.*"));
        assert!(msg.contains(".sumsync.case.*"));
        assert!(msg.contains("resumable upload sessions"));
        assert!(msg.contains("--force"));
    }
}
