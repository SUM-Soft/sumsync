//! Command handlers for `sumsync-cli`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CaseFoldingMode, EntryKind, FilterRules, JobConfig, JournalStatus, RelPath, SafetyPolicy,
    SymlinkPolicy, SyncMode, VersioningPolicy,
};
use sumsync_onedrive::{
    GraphClientConfig, OAuthClient, OAuthConfig, OAuthTokenProvider, OneDriveAuthError,
    OneDriveEndpoint, OneDriveEndpointConfig, SCOPE_OFFLINE_ACCESS, is_headless_environment,
    refresh_token_secret_key, validate_account_name, validate_onedrive_path,
};
use sumsync_remote::RemoteProtocol;
use sumsync_remote::common::{
    RemoteConfigError, RemoteSecretField, remote_secret_key, validate_connect_timeout_secs,
    validate_max_retries, validate_profile_name, validate_remote_base_path,
    validate_remote_endpoint_url, validate_request_timeout_secs,
};
use sumsync_remote::s3::{S3Endpoint, S3EndpointConfig};
use sumsync_remote::sftp::{
    KnownHostsPolicy as RemoteKnownHostsPolicy, SftpAuthMethod as RemoteSftpAuthMethod,
    SftpEndpoint, SftpEndpointConfig, private_key_is_encrypted,
};
use sumsync_remote::smb::{SmbEndpoint, SmbEndpointConfig};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_runner::{
    ConflictSelection, EndpointConfig, EventEmitter, ListVersionRestoreHistoryOptions,
    ListVersionsOptions, OsJobLock, ResolveConflictsOptions, RestoreVersionOptions, RunnerError,
    SyncOptions, UploadSessionCipher, UploadSessionProtector, VaultError, list_endpoint_versions,
    list_job_conflicts, list_job_versions, list_version_restore_history, plan_job_with_endpoints,
    resolve_job, resolve_job_conflicts_with_endpoints, restore_endpoint_version,
    restore_job_version, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateError, StateStore, is_lease_expired};
use sumsync_storage::{SecretStore, StorageEndpoint, StorageError};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth_store::{
    AuthAccountMetadata, PROVIDER_ONEDRIVE, ResolvedSecretStore, load_accounts, remove_account,
    resolve_secret_store, state_dir_for_db, try_open_browser, upsert_account,
};
use crate::cli::{
    AuditArgs, AuthCommand, AuthLoginOnedriveArgs, AuthLoginProvider, AuthLogoutOnedriveArgs,
    AuthLogoutProvider, AuthStatusArgs, Command, ConflictsCommand, ConflictsListArgs,
    ConflictsResolveArgs, JobCommand, JobCreateArgs, JobDeleteArgs, JobListArgs, JobShowArgs,
    JobUpdateArgs, PlanArgs, RemoteAddCommonArgs, RemoteAddProtocol, RemoteAddS3Args,
    RemoteAddSftpArgs, RemoteAddSmbArgs, RemoteAddWebDavArgs, RemoteCommand, RemoteListArgs,
    RemoteRemoveArgs, RemoteShowArgs, RemoteTestArgs, SyncArgs, VersionsCommand,
    VersionsHistoryArgs, VersionsListArgs, VersionsRestoreArgs, parse_versioning_spec,
};
use crate::format::{
    AuditJournalRow, AuditReport, AuthAccountStatus, AuthLoginReport, AuthLogoutReport,
    AuthStatusReport, JobDeleteReport, JobShowReport, PlanReport, PlanScanReport, RemoteAddReport,
    RemoteProbeReport, RemoteRemoveReport, RemoteShowReport, RemoteTestReport, SyncReport,
    endpoint_uri_display, format_audit_report, format_auth_login, format_auth_logout,
    format_auth_status, format_conflict_list, format_conflict_resolve, format_execution_event,
    format_job_delete, format_job_list, format_job_show, format_plan_report, format_remote_add,
    format_remote_list, format_remote_remove, format_remote_show, format_remote_test,
    format_sync_outcome, format_version_list, format_version_restore,
    format_version_restore_history, remote_config_summary, summarize_plan,
};
use crate::progress;
use crate::remote_store::{
    KnownHostsPolicy, RemoteConfig, RemoteProfileRecord, S3RemoteConfig, SftpAuthMethod,
    SftpRemoteConfig, SmbRemoteConfig, WebDavRemoteConfig, acquire_remotes_lock, find_remote,
    insert_remote_locked, load_remotes, remove_remote,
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

    #[error(transparent)]
    RemoteConfig(#[from] RemoteConfigError),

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
            VersionsCommand::List(args) => cmd_versions_list(state_db_path, &args, cancel).await,
            VersionsCommand::Restore(args) => {
                cmd_versions_restore(state_db_path, args, cancel).await
            }
            VersionsCommand::History(args) => cmd_versions_history(state_db_path, &args),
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
        Command::Remote { action } => match action {
            RemoteCommand::Add { protocol } => match protocol {
                RemoteAddProtocol::Sftp(args) => cmd_remote_add_sftp(state_db_path, args).await,
                RemoteAddProtocol::WebDav(args) => cmd_remote_add_webdav(state_db_path, args).await,
                RemoteAddProtocol::S3(args) => cmd_remote_add_s3(state_db_path, args).await,
                RemoteAddProtocol::Smb(args) => cmd_remote_add_smb(state_db_path, args).await,
            },
            RemoteCommand::List(args) => cmd_remote_list(state_db_path, &args),
            RemoteCommand::Show(args) => cmd_remote_show(state_db_path, &args),
            RemoteCommand::Test(args) => cmd_remote_test(state_db_path, &args).await,
            RemoteCommand::Remove(args) => cmd_remote_remove(state_db_path, &args).await,
        },
    }
}

fn cmd_job_create(state_db_path: &Path, args: JobCreateArgs) -> Result<String, CliError> {
    let mode: SyncMode = args.mode.into();

    let left_cfg = EndpointConfig::parse_uri(&args.left)?;
    let right_cfg = EndpointConfig::parse_uri(&args.right)?;
    validate_endpoint_config_for_job(state_db_path, &left_cfg)?;
    validate_endpoint_config_for_job(state_db_path, &right_cfg)?;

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
        .list_sync_runs(&job.job_id, None)?
        .into_iter()
        .find(|r| !r.run_id.starts_with("restore-"));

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

    if let Some(ref new_name) = args.name
        && new_name.trim().is_empty()
    {
        return Err(CliError::Usage("job name must not be empty".to_owned()));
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

    // Layer 2: reject immediately if an unexpired SQLite lease is held.
    // While holding `OsJobLock` (proving no local sync process is alive), an expired stale lease
    // left behind by a crash may be cleared safely once validation and confirmation succeed.
    let mut clear_expired_lease = false;
    if let Some(lock_record) = store.get_job_lock(&job.job_id)?
        && let Some(owner_id) = lock_record.owner_id.clone()
    {
        if os_lock.is_some() && is_lease_expired(&lock_record, current_unix_ms()) {
            clear_expired_lease = true;
        } else {
            return Err(StateError::JobLocked {
                job_id: job.job_id,
                owner_id,
            }
            .into());
        }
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

    if clear_expired_lease {
        let _ = store.clear_stale_lease(&job.job_id, current_unix_ms(), false)?;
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
        .list_sync_runs(&updated.job_id, None)?
        .into_iter()
        .find(|r| !r.run_id.starts_with("restore-"));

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

#[allow(clippy::too_many_lines)]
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

    // Layer 2: reject immediately if an active, unexpired SQLite lease is held (unless `--force`
    // is passed while holding `OsJobLock`). An expired stale lease left behind after a crash
    // (e.g., when a local root disappeared before `sync` could reconcile) may be cleared safely
    // under `OsJobLock` (which proves no local sync process is alive).
    let mut clear_stale_lease = false;
    if let Some(lock_record) = store.get_job_lock(&job.job_id)?
        && let Some(owner_id) = lock_record.owner_id.clone()
    {
        let expired = is_lease_expired(&lock_record, current_unix_ms());
        if os_lock.is_some() && (args.force || expired) {
            clear_stale_lease = true;
        } else {
            return Err(StateError::JobLocked {
                job_id: job.job_id,
                owner_id,
            }
            .into());
        }
    }

    // Crash-recovery guard: refuse deletion when unfinished journal recovery rows exist
    // unless `--force` is explicitly provided.
    let recovery = inspect_recovery_journal(&store, &job.job_id)?;
    ensure_no_blocking_recovery(&job.name, &job.job_id, recovery, args.force)?;

    let baseline_entries = store.count_baseline_entries(&job.job_id)?;
    let sync_runs = store.count_sync_runs(&job.job_id)?;
    let version_restores = store.count_version_restores(&job.job_id)?;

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
    let (final_recovery, final_baseline_entries, final_sync_runs, final_version_restores) =
        if args.yes {
            (recovery, baseline_entries, sync_runs, version_restores)
        } else {
            let current_recovery = inspect_recovery_journal(&store, &job.job_id)?;
            ensure_no_blocking_recovery(&job.name, &job.job_id, current_recovery, args.force)?;
            (
                current_recovery,
                store.count_baseline_entries(&job.job_id)?,
                store.count_sync_runs(&job.job_id)?,
                store.count_version_restores(&job.job_id)?,
            )
        };

    if clear_stale_lease {
        let _ = store.clear_stale_lease(&job.job_id, current_unix_ms(), args.force)?;
    }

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
        version_restores_removed: final_version_restores,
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
    if args.concurrency == 0 {
        return Err(CliError::Usage("--concurrency must be >= 1".to_owned()));
    }
    if let Some(secs) = args.connect_timeout {
        validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(secs) = args.request_timeout {
        validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(count) = args.max_retries {
        validate_max_retries(count).map_err(CliError::RemoteConfig)?;
    }
    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;

    // Start the monotonic phase tracker right after argument validation and job resolution,
    // so usage/not-found errors never emit spurious timing lines. Timing collection is active
    // for `--json` runs too; `mode` decides what reaches stderr (nothing with `--json`).
    let mode = progress::mode_from_env(args.progress, args.json, args.non_interactive);
    let observer = RunTimingObserver::new(Instant::now(), mode, false);

    let built = build_job_endpoints(
        state_db_path,
        &job,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
        false,
        RemoteBuildOptions {
            max_concurrency: Some(args.concurrency),
            connect_timeout_override: args.connect_timeout,
            request_timeout_override: args.request_timeout,
            max_retries_override: args.max_retries,
            ..RemoteBuildOptions::default()
        },
        &cancel,
    )
    .await?;
    let effective_non_interactive = args.non_interactive || !io::stdin().is_terminal();
    let plan_options = PlanOptions {
        unattended: effective_non_interactive,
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

#[allow(clippy::too_many_lines)]
async fn cmd_sync(
    state_db_path: &Path,
    args: SyncArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    let effective_non_interactive = args.non_interactive || !io::stdin().is_terminal();

    // Reject forbidden flag combinations upfront, even in `--dry-run`.
    if effective_non_interactive && args.force_delete_override {
        return Err(CliError::Usage(
            "--force-delete-override is interactive-only and cannot be used with --non-interactive or non-TTY stdin"
                .to_owned(),
        ));
    }
    if effective_non_interactive && args.confirm_empty_root {
        return Err(CliError::Usage(
            "--confirm-empty-root is interactive-only and cannot be used with --non-interactive or non-TTY stdin"
                .to_owned(),
        ));
    }
    if args.concurrency == 0 {
        return Err(CliError::Usage("--concurrency must be >= 1".to_owned()));
    }
    if let Some(secs) = args.connect_timeout {
        validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(secs) = args.request_timeout {
        validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(count) = args.max_retries {
        validate_max_retries(count).map_err(CliError::RemoteConfig)?;
    }

    if args.dry_run {
        return cmd_plan(
            state_db_path,
            PlanArgs {
                job: args.job,
                // `cmd_plan` re-derives non-TTY stdin; the flag alone drives rendering.
                non_interactive: args.non_interactive,
                progress: args.progress,
                concurrency: args.concurrency,
                verbose: args.verbose,
                connect_timeout: args.connect_timeout,
                request_timeout: args.request_timeout,
                max_retries: args.max_retries,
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
    // for `--json` runs too; `mode` decides what reaches stderr (nothing with `--json`).
    let mode = progress::mode_from_env(args.progress, args.json, args.non_interactive);
    let observer = RunTimingObserver::new(Instant::now(), mode, true);

    let built = build_job_endpoints(
        state_db_path,
        &job,
        args.vault.as_deref(),
        args.keyfile.as_deref(),
        true,
        RemoteBuildOptions {
            max_concurrency: Some(args.concurrency),
            connect_timeout_override: args.connect_timeout,
            request_timeout_override: args.request_timeout,
            max_retries_override: args.max_retries,
            ..RemoteBuildOptions::default()
        },
        &cancel,
    )
    .await?;
    let shared_store = Arc::new(Mutex::new(store));

    let options = SyncOptions {
        non_interactive: effective_non_interactive,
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
    let effective_non_interactive = args.non_interactive || !io::stdin().is_terminal();
    if effective_non_interactive && args.force_delete_override {
        return Err(CliError::Usage(
            "--force-delete-override is interactive-only and cannot be used with --non-interactive or non-TTY stdin"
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
        RemoteBuildOptions {
            max_concurrency: Some(args.concurrency),
            connect_timeout_override: None,
            request_timeout_override: None,
            max_retries_override: None,
            ..RemoteBuildOptions::default()
        },
        &cancel,
    )
    .await?;
    let shared_store = Arc::new(Mutex::new(store));

    let emitter = if args.json {
        EventEmitter::noop()
    } else {
        EventEmitter::from_callback(|event| {
            if let Some(line) = format_execution_event(&event) {
                progress::eprint_line(&line);
            }
        })
    };

    let mut options = ResolveConflictsOptions::new(selection, args.choose.into());
    options.non_interactive = effective_non_interactive;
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

async fn cmd_versions_list(
    state_db_path: &Path,
    args: &VersionsListArgs,
    cancel: CancellationToken,
) -> Result<String, CliError> {
    let path = args
        .path
        .as_deref()
        .map(|raw| RelPath::new(raw).map_err(RunnerError::from))
        .transpose()?;
    let side_filter: Option<sumsync_model::Side> = args.side.map(Into::into);
    let options = ListVersionsOptions {
        side: side_filter,
        path,
        cancel: cancel.clone(),
    };

    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    let outcome = if any_selected_side_is_remote(&left_cfg, &right_cfg, side_filter) {
        let build_opts = RemoteBuildOptions {
            connect_timeout_override: args.connect_timeout,
            request_timeout_override: args.request_timeout,
            max_retries_override: args.max_retries,
            symlink_policy_override: Some(SymlinkPolicy::Skip),
            ..RemoteBuildOptions::default()
        };
        let (left, right) = build_version_endpoints(
            state_db_path,
            &job,
            &left_cfg,
            &right_cfg,
            side_filter,
            args.vault.as_deref(),
            args.keyfile.as_deref(),
            build_opts,
            &cancel,
        )?;
        let shared_store = Mutex::new(store);
        list_endpoint_versions(
            &shared_store,
            &job,
            left.as_deref(),
            right.as_deref(),
            &options,
        )
        .await?
    } else {
        // Pure local (or `--side <local>`): fast path with zero keyring/vault access.
        list_job_versions(&store, &args.job, &options)?
    };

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
    let side_filter: Option<sumsync_model::Side> = args.side.map(Into::into);

    let mut options = RestoreVersionOptions::new(rel_path);
    options.side = side_filter;
    options.run_id = args.run_id;
    options.op_id = args.op_id;
    options.to = to;
    options.overwrite = args.overwrite;
    options.cancel = cancel.clone();
    options.validate()?;

    let store = StateStore::open(state_db_path)?;
    let job = resolve_job(&store, &args.job)?;
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;
    let shared_store = Arc::new(Mutex::new(store));

    let outcome = if any_selected_side_is_remote(&left_cfg, &right_cfg, side_filter) {
        let build_opts = RemoteBuildOptions {
            connect_timeout_override: args.connect_timeout,
            request_timeout_override: args.request_timeout,
            max_retries_override: args.max_retries,
            symlink_policy_override: Some(SymlinkPolicy::Skip),
            ..RemoteBuildOptions::default()
        };
        let (left, right) = build_version_endpoints(
            state_db_path,
            &job,
            &left_cfg,
            &right_cfg,
            side_filter,
            args.vault.as_deref(),
            args.keyfile.as_deref(),
            build_opts,
            &cancel,
        )?;
        restore_endpoint_version(shared_store, &job, left, right, options).await?
    } else {
        // Pure local (or `--side <local>`): fast path with zero keyring/vault access.
        restore_job_version(shared_store, &args.job, options).await?
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&outcome)?))
    } else {
        Ok(format_version_restore(&outcome))
    }
}

fn cmd_versions_history(
    state_db_path: &Path,
    args: &VersionsHistoryArgs,
) -> Result<String, CliError> {
    let path = args
        .path
        .as_deref()
        .map(|raw| RelPath::new(raw).map_err(RunnerError::from))
        .transpose()?;
    let options = ListVersionRestoreHistoryOptions {
        side: args.side.map(Into::into),
        path,
        status: args.status.map(Into::into),
        limit: args.limit,
        restore_id: args.restore_id.clone(),
    };
    options.validate()?;

    // Strictly offline & read-only against SQLite: never acquires locks, opens endpoints,
    // or touches OS keyrings / secret vaults.
    let store = StateStore::open(state_db_path)?;
    let outcome = list_version_restore_history(&store, &args.job, &options)?;

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&outcome)?))
    } else {
        Ok(format_version_restore_history(&outcome))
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

// ============================================================================
// `sumsync remote` commands (ZERO secrets in stdout/stderr/logs)
// ============================================================================

const REMOTE_REQUIRED_PASSWORD: &[RemoteSecretField] = &[RemoteSecretField::Password];
const REMOTE_REQUIRED_KEY_PASSPHRASE: &[RemoteSecretField] = &[RemoteSecretField::KeyPassphrase];
const REMOTE_REQUIRED_SECRET_ACCESS_KEY: &[RemoteSecretField] =
    &[RemoteSecretField::SecretAccessKey];
const REMOTE_REQUIRED_NONE: &[RemoteSecretField] = &[];

/// Builds the fail-closed "profile not found" error for `remote show/test/remove`.
fn remote_not_found_error(name: &str) -> CliError {
    CliError::Usage(format!(
        "remote profile '{name}' not found; configure it with `sumsync remote add <sftp|webdav|s3|smb> --name {name}` or list profiles with `sumsync remote list`"
    ))
}

/// Validates a non-empty plain-text field (host, share, user, key path) without echoing
/// secret material.
fn validate_plain_field(label: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(CliError::Usage(format!("{label} must not be empty")));
    }
    if value.chars().any(char::is_control) {
        return Err(CliError::Usage(format!(
            "{label} must not contain control characters"
        )));
    }
    Ok(())
}

/// Fails closed when a profile with the same name already exists (profile names are unique
/// across protocols so `remote show/remove/test <name>` stays unambiguous).
fn ensure_profile_name_available(state_db_path: &Path, name: &str) -> Result<(), CliError> {
    validate_profile_name(name).map_err(CliError::RemoteConfig)?;
    if find_remote(state_db_path, name)?.is_some() {
        return Err(CliError::Usage(format!(
            "remote profile '{name}' already exists; remove it first with `sumsync remote remove {name}` or choose a different --name"
        )));
    }
    Ok(())
}

/// Reads one remote secret from an interactive hidden TTY prompt or piped stdin
/// (`docs/specs/remote.md` §8.2.3: plain `--password <value>` CLI arguments are forbidden).
///
/// The hidden prompt is written to `stderr` (never `stdout`, which must stay strictly JSON
/// in `--json` mode) and read without echo via `rpassword::read_password`. Piped input is
/// read into a `zeroize::Zeroizing<String>` buffer with exactly one trailing newline (LF or
/// CRLF) stripped IN PLACE, so no unzeroized plaintext secret survives on the heap
/// (`docs/specs/security.md` §9.5). Empty secrets fail closed.
fn read_remote_secret(prompt: &str) -> Result<SecretString, CliError> {
    if io::stdin().is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let secret = rpassword::read_password().map_err(CliError::Io)?;
        if secret.is_empty() {
            return Err(CliError::Usage(
                "secret must not be empty; re-run and enter a non-empty value".to_owned(),
            ));
        }
        Ok(SecretString::from(secret))
    } else {
        let mut buffer = Zeroizing::new(String::new());
        io::stdin().lock().read_line(&mut buffer)?;
        // Strip exactly one trailing newline (LF or CRLF) in place — no unzeroized copy.
        if buffer.ends_with('\n') {
            let mut end = buffer.len() - 1;
            if end >= 1 && buffer.as_bytes()[end - 1] == b'\r' {
                end -= 1;
            }
            buffer.truncate(end);
        }
        if buffer.is_empty() {
            return Err(CliError::Usage(
                "secret must not be empty on stdin; pipe a non-empty value or run interactively for the hidden prompt".to_owned(),
            ));
        }
        // Move the buffer's contents into `SecretString` (`SecretString::from(String)`
        // takes ownership of the heap allocation and zeroizes it on drop); the intermediate
        // `Zeroizing` buffer is zeroized on drop, so no unzeroized plaintext remains.
        Ok(SecretString::from(String::from(buffer.as_str())))
    }
}

/// Resolves a REQUIRED remote secret (`docs/specs/remote.md` §8.2.3): `--password-stdin` /
/// `--secret-stdin` reads from an interactive hidden prompt (TTY) or piped stdin; without
/// the flag, an interactive TTY still prompts hidden, while non-interactive runs fail closed
/// with an actionable usage hint (never silently creating a secretless profile).
fn read_required_remote_secret(
    flag_given: bool,
    flag_name: &str,
    secret_label: &str,
    prompt: &str,
) -> Result<SecretString, CliError> {
    if flag_given || io::stdin().is_terminal() {
        read_remote_secret(prompt)
    } else {
        Err(CliError::Usage(format!(
            "{secret_label} is required for this profile; pass {flag_name} with piped stdin or run interactively for the hidden prompt"
        )))
    }
}

/// Returns `true` when the profile's auth configuration can store secrets in the
/// `SecretStore` (password auth, S3 secret access key, or WebDAV basic auth). Profiles using
/// agent auth / key files / anonymous access never store secrets, so `remote test` and
/// `remote remove` skip `SecretStore` access entirely for them (headless-safe: no keyring
/// `NoStorageAccess` failures for secretless profiles).
fn profile_stores_secrets(record: &RemoteProfileRecord) -> bool {
    match &record.config {
        RemoteConfig::Sftp(config) => match config.auth_method {
            SftpAuthMethod::Password => true,
            SftpAuthMethod::SshAgent => false,
            SftpAuthMethod::KeyFile => match config.private_key_path.as_deref() {
                Some(key_path) => private_key_is_encrypted(Path::new(key_path)).unwrap_or(true),
                None => true,
            },
        },
        RemoteConfig::WebDav(config) => config.username.is_some(),
        RemoteConfig::S3(_) | RemoteConfig::Smb(_) => true,
    }
}

/// Fails closed when the resolved [`SecretStore`] backend does not match the backend recorded
/// for the profile at add time (e.g. removing/verifying an `encrypted-vault` profile without
/// `--keyfile` would silently query — and orphan secrets in — the OS keyring).
fn ensure_secret_backend_matches(
    record: &RemoteProfileRecord,
    resolved_backend: &str,
) -> Result<(), CliError> {
    if record.secret_backend != resolved_backend {
        return Err(CliError::Usage(format!(
            "remote profile '{}' stores its secrets in '{}' but the resolved secret store is '{}'; pass --keyfile <PATH> / --vault <PATH> (or set $SUMSYNC_KEYFILE / systemd LoadCredential=sumsync-vault-key) to unlock the matching backend",
            record.name, record.secret_backend, resolved_backend
        )));
    }
    Ok(())
}

/// Shared finalization for every `sumsync remote add <protocol>` invocation: resolves the
/// active [`SecretStore`], stores the secret (if any) FIRST (fail-closed: the registry is
/// only written after the secret persists), then atomically inserts the non-secret
/// `remotes.json` record.
async fn finalize_remote_add(
    state_db_path: &Path,
    common: &RemoteAddCommonArgs,
    protocol: RemoteProtocol,
    config: RemoteConfig,
    secret: Option<(RemoteSecretField, SecretString)>,
) -> Result<String, CliError> {
    let resolved = resolve_secret_store(
        state_db_path,
        common.vault.as_deref(),
        common.keyfile.as_deref(),
    )?;
    finalize_remote_add_with_inserter(
        state_db_path,
        common,
        protocol,
        config,
        secret,
        &resolved,
        insert_remote_locked,
    )
    .await
}

async fn finalize_remote_add_with_inserter<F>(
    state_db_path: &Path,
    common: &RemoteAddCommonArgs,
    protocol: RemoteProtocol,
    config: RemoteConfig,
    secret: Option<(RemoteSecretField, SecretString)>,
    resolved: &ResolvedSecretStore,
    insert_fn: F,
) -> Result<String, CliError>
where
    F: FnOnce(&Path, RemoteProfileRecord) -> Result<(), CliError>,
{
    // Callers pair each protocol enum with its matching config variant; catch mismatches in
    // debug builds so the persisted record and secret keys can never diverge.
    debug_assert_eq!(config.protocol_id(), protocol.as_str());

    if let Some(secs) = common.connect_timeout {
        validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(secs) = common.request_timeout {
        validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(count) = common.max_retries {
        validate_max_retries(count).map_err(CliError::RemoteConfig)?;
    }

    // Hold `<state_dir>/remotes.lock` across the duplicate-name check, secret write, and atomic
    // `remotes.json` insert so concurrent `remote add` calls with the same `--name` can never
    // clobber each other's secret, and concurrent calls with distinct names never lose updates.
    let _remotes_lock = acquire_remotes_lock(state_db_path)?;
    if load_remotes(state_db_path)?
        .iter()
        .any(|r| r.name == common.name)
    {
        return Err(CliError::Usage(format!(
            "remote profile '{}' already exists; remove it first with `sumsync remote remove {}` or choose a different --name",
            common.name, common.name
        )));
    }

    let secret_stored = secret.is_some();
    let stored_secret_key = if let Some((field, secret)) = secret {
        let key =
            remote_secret_key(protocol, field, &common.name).map_err(CliError::RemoteConfig)?;
        resolved.store.set_secret(&key, secret).await?;
        Some(key)
    } else {
        None
    };

    let record = RemoteProfileRecord {
        name: common.name.clone(),
        // Derive the persisted protocol identifier from the config itself so the record is
        // always self-consistent with its `config` payload.
        protocol: config.protocol_id().to_owned(),
        secret_backend: resolved.backend_name.to_owned(),
        created_at_ms: current_unix_ms(),
        connect_timeout_secs: common.connect_timeout,
        request_timeout_secs: common.request_timeout,
        max_retries: common.max_retries,
        config,
    };
    if let Err(err) = insert_fn(state_db_path, record.clone()) {
        // Compensating rollback: never leave an orphaned secret behind if persisting
        // `remotes.json` fails.
        if let Some(key) = stored_secret_key
            && let Err(rollback_err) = resolved.store.delete_secret(&key).await
        {
            eprintln!(
                "warning: failed to roll back secret after remotes.json write failure for profile '{}': {rollback_err}",
                common.name
            );
        }
        return Err(err);
    }

    let report = RemoteAddReport {
        name: record.name.clone(),
        protocol: record.protocol.clone(),
        secret_backend: record.secret_backend.clone(),
        secret_stored,
        connect_timeout_secs: record.connect_timeout_secs,
        request_timeout_secs: record.request_timeout_secs,
        max_retries: record.max_retries,
        summary: remote_config_summary(&record.config),
    };

    if common.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_remote_add(&report))
    }
}

/// `sumsync remote add sftp` (`docs/specs/remote.md` §8.2.3, §8.4.1 profile metadata).
async fn cmd_remote_add_sftp(
    state_db_path: &Path,
    args: RemoteAddSftpArgs,
) -> Result<String, CliError> {
    ensure_profile_name_available(state_db_path, &args.common.name)?;
    validate_plain_field("--host", &args.host)?;
    validate_plain_field("--user", &args.user)?;
    if args.port == 0 {
        return Err(CliError::Usage(
            "--port must be between 1 and 65535".to_owned(),
        ));
    }
    if let Some(base_path) = &args.base_path {
        validate_remote_base_path(base_path).map_err(CliError::RemoteConfig)?;
    }

    // Exactly one auth method (enforced by clap): --key, --agent, or --password-stdin.
    let (auth_method, private_key_path, secret) = if let Some(key_path) = &args.key {
        let key_str = key_path.to_string_lossy().into_owned();
        validate_plain_field("--key", &key_str)?;
        if !key_path.exists() {
            return Err(CliError::Usage(format!(
                "SFTP private key '{}' does not exist; pass an existing OpenSSH/PEM private key path",
                key_path.display()
            )));
        }
        let is_encrypted =
            private_key_is_encrypted(key_path).map_err(|err| CliError::Usage(err.to_string()))?;
        if is_encrypted {
            let prompt = format!(
                "Enter passphrase for encrypted SFTP private key '{}': ",
                args.common.name
            );
            let passphrase = read_required_remote_secret(
                args.passphrase_stdin,
                "--passphrase-stdin",
                "SFTP private key passphrase",
                &prompt,
            )?;
            sumsync_remote::sftp::validate_private_key_passphrase(key_path, &passphrase)
                .map_err(|err| CliError::Usage(err.to_string()))?;
            (
                SftpAuthMethod::KeyFile,
                Some(key_str),
                Some((RemoteSecretField::KeyPassphrase, passphrase)),
            )
        } else if args.passphrase_stdin {
            return Err(CliError::Usage(format!(
                "--passphrase-stdin was passed, but SFTP private key '{}' is not encrypted; omit --passphrase-stdin for unencrypted keys",
                key_path.display()
            )));
        } else {
            (SftpAuthMethod::KeyFile, Some(key_str), None)
        }
    } else if args.agent {
        (SftpAuthMethod::SshAgent, None, None)
    } else {
        let prompt = format!("Enter SFTP password for '{}': ", args.common.name);
        let secret = read_remote_secret(&prompt)?;
        (
            SftpAuthMethod::Password,
            None,
            Some((RemoteSecretField::Password, secret)),
        )
    };

    let config = SftpRemoteConfig {
        host: args.host.clone(),
        port: args.port,
        username: args.user.clone(),
        base_path: args.base_path.clone(),
        auth_method,
        private_key_path,
        known_hosts_policy: if args.accept_new_host_key {
            KnownHostsPolicy::AcceptNew
        } else {
            KnownHostsPolicy::Strict
        },
        known_hosts_path: None,
    };

    finalize_remote_add(
        state_db_path,
        &args.common,
        RemoteProtocol::Sftp,
        RemoteConfig::Sftp(config),
        secret,
    )
    .await
}

/// `sumsync remote add webdav` (`docs/specs/remote.md` §8.2.3, §8.4.2 profile metadata).
async fn cmd_remote_add_webdav(
    state_db_path: &Path,
    args: RemoteAddWebDavArgs,
) -> Result<String, CliError> {
    ensure_profile_name_available(state_db_path, &args.common.name)?;
    validate_remote_endpoint_url(&args.url, args.allow_insecure_http)
        .map_err(CliError::RemoteConfig)?;
    if let Some(user) = &args.user {
        validate_plain_field("--user", user)?;
    }
    if let Some(base_path) = &args.base_path {
        validate_remote_base_path(base_path).map_err(CliError::RemoteConfig)?;
    }

    // WebDAV password: `--password-stdin` REQUIRES `--user` (clap-enforced), so a stored
    // password always implies basic auth — keeping `profile_stores_secrets`
    // (`config.username.is_some()`) exactly in sync with what `remote test` / `remote
    // remove` delete from the `SecretStore` (no orphaned password possible). Basic auth
    // requires a password: hidden TTY prompt when interactive, fail closed otherwise.
    // Anonymous/tokenless endpoints (no `--user`, no flag) store no secret.
    let secret = if args.password_stdin || args.user.is_some() {
        let prompt = format!("Enter WebDAV password for '{}': ", args.common.name);
        Some((
            RemoteSecretField::Password,
            read_required_remote_secret(
                args.password_stdin,
                "--password-stdin",
                "WebDAV password",
                &prompt,
            )?,
        ))
    } else {
        None
    };

    let config = WebDavRemoteConfig {
        endpoint_url: args.url.clone(),
        username: args.user.clone(),
        base_path: args.base_path.clone(),
        allow_insecure_http: args.allow_insecure_http,
    };

    finalize_remote_add(
        state_db_path,
        &args.common,
        RemoteProtocol::WebDav,
        RemoteConfig::WebDav(config),
        secret,
    )
    .await
}

/// `sumsync remote add s3` (`docs/specs/remote.md` §8.2.3, §8.4.3 profile metadata).
async fn cmd_remote_add_s3(
    state_db_path: &Path,
    args: RemoteAddS3Args,
) -> Result<String, CliError> {
    ensure_profile_name_available(state_db_path, &args.common.name)?;
    validate_plain_field("--bucket", &args.bucket)?;
    validate_plain_field("--region", &args.region)?;
    validate_plain_field("--access-key-id", &args.access_key_id)?;
    if let Some(endpoint) = &args.endpoint {
        validate_remote_endpoint_url(endpoint, args.allow_insecure_http)
            .map_err(CliError::RemoteConfig)?;
    }
    if let Some(prefix) = &args.base_prefix {
        validate_remote_base_path(prefix).map_err(CliError::RemoteConfig)?;
    }

    // The S3 secret access key is ALWAYS required (§8.2.2): hidden TTY prompt when
    // interactive, `--secret-stdin` piped input for automation, fail closed otherwise.
    let s3_prompt = format!("Enter S3 secret access key for '{}': ", args.common.name);
    let secret = Some((
        RemoteSecretField::SecretAccessKey,
        read_required_remote_secret(
            args.secret_stdin,
            "--secret-stdin",
            "S3 secret access key",
            &s3_prompt,
        )?,
    ));

    let config = S3RemoteConfig {
        endpoint_url: args.endpoint.clone(),
        region: args.region.clone(),
        bucket: args.bucket.clone(),
        base_prefix: args.base_prefix.clone(),
        access_key_id: args.access_key_id.clone(),
        path_style: args.path_style,
        allow_insecure_http: args.allow_insecure_http,
    };

    finalize_remote_add(
        state_db_path,
        &args.common,
        RemoteProtocol::S3,
        RemoteConfig::S3(config),
        secret,
    )
    .await
}

/// `sumsync remote add smb` (`docs/specs/remote.md` §8.2.3, §8.4.4 profile metadata).
async fn cmd_remote_add_smb(
    state_db_path: &Path,
    args: RemoteAddSmbArgs,
) -> Result<String, CliError> {
    ensure_profile_name_available(state_db_path, &args.common.name)?;
    validate_plain_field("--host", &args.host)?;
    validate_plain_field("--share", &args.share)?;
    validate_plain_field("--user", &args.user)?;
    if args.port == 0 {
        return Err(CliError::Usage(
            "--port must be between 1 and 65535".to_owned(),
        ));
    }
    if let Some(domain) = &args.domain {
        validate_plain_field("--domain", domain)?;
    }
    if let Some(base_path) = &args.base_path {
        validate_remote_base_path(base_path).map_err(CliError::RemoteConfig)?;
    }

    // The SMB password is ALWAYS required (§8.2.2): hidden TTY prompt when interactive,
    // `--password-stdin` piped input for automation, fail closed otherwise.
    let smb_prompt = format!("Enter SMB password for '{}': ", args.common.name);
    let secret = Some((
        RemoteSecretField::Password,
        read_required_remote_secret(
            args.password_stdin,
            "--password-stdin",
            "SMB password",
            &smb_prompt,
        )?,
    ));

    let config = SmbRemoteConfig {
        host: args.host.clone(),
        port: args.port,
        share: args.share.clone(),
        domain: args.domain.clone(),
        username: args.user.clone(),
        base_path: args.base_path.clone(),
        require_encryption: args.require_encryption,
        require_signing: !args.no_require_signing,
    };

    finalize_remote_add(
        state_db_path,
        &args.common,
        RemoteProtocol::Smb,
        RemoteConfig::Smb(config),
        secret,
    )
    .await
}

/// `sumsync remote list` — never displays secrets.
fn cmd_remote_list(state_db_path: &Path, args: &RemoteListArgs) -> Result<String, CliError> {
    let mut remotes = load_remotes(state_db_path)?;
    if let Some(protocol) = args.protocol {
        let protocol_id = RemoteProtocol::from(protocol).as_str();
        remotes.retain(|record| record.protocol == protocol_id);
    }

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&remotes)?))
    } else {
        Ok(format_remote_list(&remotes))
    }
}

/// `sumsync remote show` — never displays secrets.
fn cmd_remote_show(state_db_path: &Path, args: &RemoteShowArgs) -> Result<String, CliError> {
    let record = find_remote(state_db_path, &args.name)?
        .ok_or_else(|| remote_not_found_error(&args.name))?;

    if args.json {
        let report = RemoteShowReport {
            effective_connect_timeout_secs: record.effective_connect_timeout_secs(),
            effective_request_timeout_secs: record.effective_request_timeout_secs(),
            effective_max_retries: record.effective_max_retries(),
            record,
        };
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_remote_show(&record))
    }
}

/// `sumsync remote test <name>` (`docs/specs/remote.md` §8.2.3):
/// verifies profile existence, opens the active `SecretStore` (skipped entirely for
/// secretless profiles like `sftp --agent` / anonymous WebDAV, which never store secrets),
/// confirms the resolved backend matches the recorded one, confirms every required secret for
/// the profile is present (never echoing secret values), and runs `probe_root()` across all
/// four remote backends (SFTP, WebDAV, S3, SMB2/3), reporting `backend_implemented: true` and
/// probed capabilities.
#[allow(clippy::too_many_lines)]
async fn cmd_remote_test(state_db_path: &Path, args: &RemoteTestArgs) -> Result<String, CliError> {
    if let Some(secs) = args.connect_timeout {
        validate_connect_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(secs) = args.request_timeout {
        validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig)?;
    }
    if let Some(count) = args.max_retries {
        validate_max_retries(count).map_err(CliError::RemoteConfig)?;
    }
    let record = find_remote(state_db_path, &args.name)?
        .ok_or_else(|| remote_not_found_error(&args.name))?;
    let protocol = record.protocol_kind()?;
    let build_opts = RemoteBuildOptions {
        max_concurrency: None,
        connect_timeout_override: args.connect_timeout,
        request_timeout_override: args.request_timeout,
        max_retries_override: args.max_retries,
        ..RemoteBuildOptions::default()
    };

    // Secretless profiles (agent auth / key files / anonymous access) never touch the
    // `SecretStore`; verifying them headless-safe requires no keyring access.
    let missing = if profile_stores_secrets(&record) {
        let resolved = resolve_secret_store(
            state_db_path,
            args.vault.as_deref(),
            args.keyfile.as_deref(),
        )?;
        ensure_secret_backend_matches(&record, resolved.backend_name)?;
        missing_required_secret_fields(&record, resolved.store.as_ref()).await?
    } else {
        Vec::new()
    };

    if !missing.is_empty() {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is missing required secret(s) in secret_backend '{}': {} — re-add the profile with `sumsync remote add {} --name {}` (secrets are accepted ONLY via hidden prompt or --password-stdin / --secret-stdin, never plain CLI arguments)",
            record.name,
            record.secret_backend,
            missing.join(", "),
            protocol.as_str(),
            record.name
        )));
    }

    let (backend_implemented, probe, message) = match protocol {
        RemoteProtocol::Sftp => {
            // Open the SFTP endpoint, run `probe_root()`, and report live connectivity +
            // probed capabilities. ZERO secrets appear in the report (host keys are public; the
            // probe payload carries only capability booleans). Secretless profiles (ssh-agent,
            // unencrypted key files) skip `SecretStore` access completely (headless-safe).
            let resolved = if profile_stores_secrets(&record) {
                let r = resolve_secret_store(
                    state_db_path,
                    args.vault.as_deref(),
                    args.keyfile.as_deref(),
                )?;
                ensure_secret_backend_matches(&record, r.backend_name)?;
                r
            } else {
                ResolvedSecretStore {
                    backend_name: "none",
                    store: Arc::new(sumsync_storage::MemorySecretStore::new()),
                }
            };
            let endpoint = build_sftp_endpoint(
                state_db_path,
                &record.name,
                &record,
                None,
                None,
                &resolved,
                build_opts,
            )?;
            // Fails closed (non-zero exit) with the canonical storage error when the root is
            // unreachable, host-key verification fails, or the root is missing.
            endpoint.probe_root().await?;
            let caps = endpoint.capabilities();
            let probe = RemoteProbeReport {
                reachable: true,
                case_folding: case_folding_label(caps.case_folding).to_owned(),
                supports_atomic_rename: caps.supports_atomic_rename,
                preserves_mtime: caps.preserves_mtime,
                supports_server_side_move: caps.supports_server_side_move,
                supports_dir_move: caps.supports_dir_move,
                supports_symlinks: caps.supports_symlinks,
            };
            (
                true,
                Some(probe),
                "SFTP backend probed successfully — strict known_hosts verified and capabilities \
                 probed (see the probe payload for case folding, atomic rename, mtime, move, and \
                 symlink support)"
                    .to_owned(),
            )
        }
        RemoteProtocol::WebDav => {
            // Open the WebDAV endpoint, run `probe_root()`, and report live connectivity
            // + probed capabilities (case folding + atomic `MOVE Overwrite: T`). Anonymous
            // profiles (`username == None`) skip `SecretStore` completely (headless-safe).
            let store_arc: Arc<dyn SecretStore> = if profile_stores_secrets(&record) {
                let resolved = resolve_secret_store(
                    state_db_path,
                    args.vault.as_deref(),
                    args.keyfile.as_deref(),
                )?;
                ensure_secret_backend_matches(&record, resolved.backend_name)?;
                resolved.store
            } else {
                Arc::new(sumsync_storage::MemorySecretStore::new())
            };
            let endpoint =
                build_webdav_endpoint(&record.name, &record, None, None, store_arc, build_opts)?;
            endpoint.probe_root().await?;
            let caps = endpoint.capabilities();
            let probe = RemoteProbeReport {
                reachable: true,
                case_folding: case_folding_label(caps.case_folding).to_owned(),
                supports_atomic_rename: caps.supports_atomic_rename,
                preserves_mtime: caps.preserves_mtime,
                supports_server_side_move: caps.supports_server_side_move,
                supports_dir_move: caps.supports_dir_move,
                supports_symlinks: caps.supports_symlinks,
            };
            (
                true,
                Some(probe),
                "WebDAV backend probed successfully — root reachable and dynamic case/atomicity \
                 capabilities probed (see the probe payload for details)"
                    .to_owned(),
            )
        }
        RemoteProtocol::S3 => {
            let resolved = resolve_secret_store(
                state_db_path,
                args.vault.as_deref(),
                args.keyfile.as_deref(),
            )?;
            ensure_secret_backend_matches(&record, resolved.backend_name)?;
            let endpoint = build_s3_endpoint(
                &record.name,
                &record,
                None,
                None,
                resolved.store,
                build_opts,
            )?;
            endpoint.probe_root().await?;
            let caps = endpoint.capabilities();
            let probe = RemoteProbeReport {
                reachable: true,
                case_folding: case_folding_label(caps.case_folding).to_owned(),
                supports_atomic_rename: caps.supports_atomic_rename,
                preserves_mtime: caps.preserves_mtime,
                supports_server_side_move: caps.supports_server_side_move,
                supports_dir_move: caps.supports_dir_move,
                supports_symlinks: caps.supports_symlinks,
            };
            (
                true,
                Some(probe),
                "S3 backend probed successfully — bucket reachable and object-store capabilities \
                 verified (see the probe payload for details)"
                    .to_owned(),
            )
        }
        RemoteProtocol::Smb => {
            let resolved = resolve_secret_store(
                state_db_path,
                args.vault.as_deref(),
                args.keyfile.as_deref(),
            )?;
            ensure_secret_backend_matches(&record, resolved.backend_name)?;
            let endpoint = build_smb_endpoint(
                &record.name,
                &record,
                None,
                None,
                resolved.store,
                build_opts,
            )?;
            endpoint.probe_root().await?;
            let caps = endpoint.capabilities();
            let probe = RemoteProbeReport {
                reachable: true,
                case_folding: case_folding_label(caps.case_folding).to_owned(),
                supports_atomic_rename: caps.supports_atomic_rename,
                preserves_mtime: caps.preserves_mtime,
                supports_server_side_move: caps.supports_server_side_move,
                supports_dir_move: caps.supports_dir_move,
                supports_symlinks: caps.supports_symlinks,
            };
            (
                true,
                Some(probe),
                "SMB2/3 backend probed successfully — share reachable and dynamic \
                 case/atomicity capabilities probed (see the probe payload for details)"
                    .to_owned(),
            )
        }
    };
    let report = RemoteTestReport {
        name: record.name.clone(),
        protocol: record.protocol.clone(),
        secret_backend: record.secret_backend.clone(),
        secret_status: "present".to_owned(),
        missing_secret_fields: Vec::new(),
        backend_implemented,
        probe,
        message,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_remote_test(&report))
    }
}

/// Returns the secret fields REQUIRED for `record` to be usable (presence-checked by
/// `sumsync remote test`; optional secrets like the SFTP key passphrase are never required).
fn required_secret_fields(record: &RemoteProfileRecord) -> &'static [RemoteSecretField] {
    match &record.config {
        RemoteConfig::Sftp(config) => match config.auth_method {
            SftpAuthMethod::Password => REMOTE_REQUIRED_PASSWORD,
            SftpAuthMethod::SshAgent => REMOTE_REQUIRED_NONE,
            SftpAuthMethod::KeyFile => match config.private_key_path.as_deref() {
                Some(key_path)
                    if private_key_is_encrypted(Path::new(key_path)).unwrap_or(false) =>
                {
                    REMOTE_REQUIRED_KEY_PASSPHRASE
                }
                _ => REMOTE_REQUIRED_NONE,
            },
        },
        RemoteConfig::WebDav(config) => {
            if config.username.is_some() {
                REMOTE_REQUIRED_PASSWORD
            } else {
                REMOTE_REQUIRED_NONE
            }
        }
        RemoteConfig::S3(_) => REMOTE_REQUIRED_SECRET_ACCESS_KEY,
        RemoteConfig::Smb(_) => REMOTE_REQUIRED_PASSWORD,
    }
}

/// Checks presence (never reads out or echoes values) of every required secret for `record`.
async fn missing_required_secret_fields(
    record: &RemoteProfileRecord,
    store: &dyn SecretStore,
) -> Result<Vec<String>, CliError> {
    let protocol = record.protocol_kind()?;
    let mut missing = Vec::new();
    for field in required_secret_fields(record) {
        let key =
            remote_secret_key(protocol, *field, &record.name).map_err(CliError::RemoteConfig)?;
        if store.get_secret(&key).await?.is_none() {
            missing.push((*field).as_str().to_owned());
        }
    }
    Ok(missing)
}

/// `sumsync remote remove <name>` — deletes secrets from the active `SecretStore` FIRST
/// (fail-closed: the registry is only touched after every secret is deleted), then atomically
/// removes the profile from `remotes.json`. Fails closed when referenced by an existing job
/// unless `--force` is passed (`docs/specs/remote.md` §8.2.3).
async fn cmd_remote_remove(
    state_db_path: &Path,
    args: &RemoteRemoveArgs,
) -> Result<String, CliError> {
    let record = find_remote(state_db_path, &args.name)?
        .ok_or_else(|| remote_not_found_error(&args.name))?;
    let protocol = record.protocol_kind()?;

    // Job-reference guard: fail closed while any job still references this profile.
    let store = StateStore::open(state_db_path)?;
    let referencing_jobs: Vec<String> = store
        .list_jobs()?
        .into_iter()
        .filter(|job| {
            job_references_remote(&job.left_endpoint_json, &args.name)
                || job_references_remote(&job.right_endpoint_json, &args.name)
        })
        .map(|job| job.name)
        .collect();
    if !referencing_jobs.is_empty() && !args.force {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is still referenced by job(s): {} — delete or reconfigure those jobs first, or re-run with --force to delete the profile anyway",
            args.name,
            referencing_jobs.join(", ")
        )));
    }

    // Delete secrets FIRST (fail-closed: the registry is only touched after every secret is
    // deleted). Secretless profiles (agent auth / key files / anonymous access) never store
    // secrets, so the `SecretStore` is skipped entirely — headless-safe (no keyring
    // `NoStorageAccess` failure). Profiles that DO store secrets fail closed when the
    // resolved backend does not match the recorded one (otherwise deleting
    // `remotes.json` would orphan the secret in the wrong backend).
    let secrets_removed = if profile_stores_secrets(&record) {
        let resolved = resolve_secret_store(
            state_db_path,
            args.vault.as_deref(),
            args.keyfile.as_deref(),
        )?;
        ensure_secret_backend_matches(&record, resolved.backend_name)?;
        let mut removed = 0usize;
        for field in protocol.secret_fields() {
            let key =
                remote_secret_key(protocol, *field, &args.name).map_err(CliError::RemoteConfig)?;
            let present = resolved.store.get_secret(&key).await?.is_some();
            resolved.store.delete_secret(&key).await?;
            if present {
                removed += 1;
            }
        }
        removed
    } else {
        0
    };

    let metadata_removed = remove_remote(state_db_path, &args.name)?;

    let report = RemoteRemoveReport {
        name: args.name.clone(),
        protocol: protocol.as_str().to_owned(),
        secret_backend: record.secret_backend.clone(),
        secrets_removed,
        metadata_removed,
        forced: args.force,
        referencing_jobs,
    };

    if args.json {
        Ok(format!("{}\n", serde_json::to_string_pretty(&report)?))
    } else {
        Ok(format_remote_remove(&report))
    }
}

/// Returns `true` when a persisted job endpoint JSON references remote profile `profile`
/// (any remote scheme: `sftp://`, `webdav://`, `s3://`, `smb://`).
fn job_references_remote(endpoint_json: &str, profile: &str) -> bool {
    EndpointConfig::from_json(endpoint_json)
        .is_ok_and(|cfg| cfg.is_remote() && cfg.remote_profile() == Some(profile))
}

fn validate_endpoint_config_for_job(
    state_db_path: &Path,
    cfg: &EndpointConfig,
) -> Result<(), CliError> {
    match cfg {
        EndpointConfig::OneDrive {
            account,
            root_path: Some(root_path),
            ..
        } => {
            validate_account_name(account)?;
            validate_onedrive_path(root_path, EntryKind::Directory, 0)
                .map_err(|err| CliError::Usage(err.to_string()))?;
        }
        EndpointConfig::OneDrive { account, .. } => {
            validate_account_name(account)?;
        }
        EndpointConfig::Sftp { profile, .. } => {
            validate_remote_profile_for_job(state_db_path, profile, RemoteProtocol::Sftp)?;
        }
        EndpointConfig::WebDav { profile, .. } => {
            validate_remote_profile_for_job(state_db_path, profile, RemoteProtocol::WebDav)?;
        }
        EndpointConfig::S3 { profile, .. } => {
            validate_remote_profile_for_job(state_db_path, profile, RemoteProtocol::S3)?;
        }
        EndpointConfig::Smb { profile, .. } => {
            validate_remote_profile_for_job(state_db_path, profile, RemoteProtocol::Smb)?;
        }
        EndpointConfig::Local { .. } => {}
    }
    Ok(())
}

/// Validates a remote job endpoint against `<state_dir>/remotes.json` BEFORE the job row is
/// persisted (`docs/specs/remote.md` §8.2.1): the profile name must satisfy the strict grammar,
/// the profile must exist, and its registered protocol must match the job URI scheme. Fails
/// closed with an actionable `sumsync remote add` hint otherwise.
fn validate_remote_profile_for_job(
    state_db_path: &Path,
    profile: &str,
    protocol: RemoteProtocol,
) -> Result<(), CliError> {
    validate_profile_name(profile).map_err(CliError::RemoteConfig)?;

    let remotes = load_remotes(state_db_path)?;
    let record = remotes
        .iter()
        .find(|record| record.name == profile)
        .ok_or_else(|| {
            CliError::Usage(format!(
                "remote profile '{profile}' not found; configure it first with `sumsync remote add {} --name {profile}`",
                protocol.as_str()
            ))
        })?;

    if record.protocol != protocol.as_str() {
        return Err(CliError::Usage(format!(
            "remote profile '{profile}' uses protocol '{}' but the job URI requires '{}' ('{}'); create the profile with the matching protocol or fix the endpoint URI",
            record.protocol,
            protocol.as_str(),
            profile
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct RemoteBuildOptions {
    max_concurrency: Option<usize>,
    connect_timeout_override: Option<u64>,
    request_timeout_override: Option<u64>,
    max_retries_override: Option<u32>,
    symlink_policy_override: Option<SymlinkPolicy>,
}

fn any_selected_side_is_remote(
    left_cfg: &EndpointConfig,
    right_cfg: &EndpointConfig,
    side_filter: Option<sumsync_model::Side>,
) -> bool {
    let need_left = matches!(side_filter, None | Some(sumsync_model::Side::Left));
    let need_right = matches!(side_filter, None | Some(sumsync_model::Side::Right));
    (need_left && left_cfg.local_path().is_none())
        || (need_right && right_cfg.local_path().is_none())
}

type OptionalVersionEndpoints = (
    Option<Arc<dyn StorageEndpoint>>,
    Option<Arc<dyn StorageEndpoint>>,
);

#[allow(clippy::too_many_arguments)]
fn build_version_endpoints(
    state_db_path: &Path,
    job: &JobRecord,
    left_cfg: &EndpointConfig,
    right_cfg: &EndpointConfig,
    side_filter: Option<sumsync_model::Side>,
    vault_override: Option<&Path>,
    keyfile_override: Option<&Path>,
    build_opts: RemoteBuildOptions,
    cancel: &CancellationToken,
) -> Result<OptionalVersionEndpoints, CliError> {
    let resolved_store = resolve_secret_store(state_db_path, vault_override, keyfile_override)?;
    let accounts = load_accounts(state_db_path)?;
    let need_left = matches!(side_filter, None | Some(sumsync_model::Side::Left));
    let need_right = matches!(side_filter, None | Some(sumsync_model::Side::Right));

    let left = if need_left {
        Some(build_single_endpoint(
            state_db_path,
            "left",
            left_cfg,
            job,
            &accounts,
            &resolved_store,
            build_opts,
            cancel,
        )?)
    } else {
        None
    };
    let right = if need_right {
        Some(build_single_endpoint(
            state_db_path,
            "right",
            right_cfg,
            job,
            &accounts,
            &resolved_store,
            build_opts,
            cancel,
        )?)
    } else {
        None
    };

    Ok((left, right))
}

struct BuiltJobEndpoints {
    left: Arc<dyn StorageEndpoint>,
    right: Arc<dyn StorageEndpoint>,
    session_protector: Option<Arc<dyn UploadSessionProtector>>,
}

fn spawn_cancel_watch(cancel: &CancellationToken) -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = tokio::sync::watch::channel(cancel.is_cancelled());
    if !cancel.is_cancelled() {
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = cancel_clone.cancelled() => {
                    let _ = tx.send(true);
                }
                () = tx.closed() => {}
            }
        });
    }
    rx
}

async fn build_job_endpoints(
    state_db_path: &Path,
    job: &JobRecord,
    vault_override: Option<&Path>,
    keyfile_override: Option<&Path>,
    need_session_protector: bool,
    build_opts: RemoteBuildOptions,
    cancel: &CancellationToken,
) -> Result<BuiltJobEndpoints, CliError> {
    let left_cfg = EndpointConfig::from_json(&job.left_endpoint_json)?;
    let right_cfg = EndpointConfig::from_json(&job.right_endpoint_json)?;

    // Pure Local <-> Local jobs need no secret store or account/remote registries.
    if !left_cfg.is_onedrive()
        && !right_cfg.is_onedrive()
        && !left_cfg.is_remote()
        && !right_cfg.is_remote()
    {
        let left = left_cfg.build_endpoint("left", &job.job_id, job.config.symlink_policy)?;
        let right = right_cfg.build_endpoint("right", &job.job_id, job.config.symlink_policy)?;
        return Ok(BuiltJobEndpoints {
            left,
            right,
            session_protector: None,
        });
    }

    // OneDrive (account + Graph OAuth) or SFTP (remote profile) side(s): resolve the shared
    // secret store once and build each endpoint.
    let resolved_store = resolve_secret_store(state_db_path, vault_override, keyfile_override)?;
    let accounts = load_accounts(state_db_path)?;

    let left = build_single_endpoint(
        state_db_path,
        "left",
        &left_cfg,
        job,
        &accounts,
        &resolved_store,
        build_opts,
        cancel,
    )?;
    let right = build_single_endpoint(
        state_db_path,
        "right",
        &right_cfg,
        job,
        &accounts,
        &resolved_store,
        build_opts,
        cancel,
    )?;

    // The upload-session cipher protects OneDrive Graph upload sessions ONLY: Local <-> SFTP
    // jobs must NEVER touch the `SecretStore` for it (headless Linux without a D-Bus keyring
    // would fail closed on cipher load/save, issue #108). Gate on a OneDrive side being present.
    let session_protector =
        if need_session_protector && (left_cfg.is_onedrive() || right_cfg.is_onedrive()) {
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

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn build_single_endpoint(
    state_db_path: &Path,
    endpoint_id: &str,
    cfg: &EndpointConfig,
    job: &JobRecord,
    accounts: &[AuthAccountMetadata],
    resolved_store: &ResolvedSecretStore,
    build_opts: RemoteBuildOptions,
    cancel: &CancellationToken,
) -> Result<Arc<dyn StorageEndpoint>, CliError> {
    match cfg {
        EndpointConfig::Local { .. } => {
            let symlink_policy = build_opts
                .symlink_policy_override
                .unwrap_or(job.config.symlink_policy);
            Ok(cfg.build_endpoint(endpoint_id, &job.job_id, symlink_policy)?)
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
            let request_timeout_override = build_opts
                .request_timeout_override
                .map(|secs| validate_request_timeout_secs(secs).map_err(CliError::RemoteConfig))
                .transpose()?;
            if let Some(timeout) = request_timeout_override {
                oauth_cfg.request_timeout = timeout;
            }
            oauth_cfg.validate()?;

            let oauth = OAuthClient::new(oauth_cfg)?;
            let token_provider =
                OAuthTokenProvider::new(account, oauth, resolved_store.store.clone())?;

            let mut graph_cfg = match std::env::var("SUMSYNC_ONEDRIVE_GRAPH_URL") {
                Ok(url) if !url.trim().is_empty() => GraphClientConfig::with_base_url(url.trim()),
                _ => GraphClientConfig::default(),
            };
            if let Some(limit) = build_opts.max_concurrency {
                graph_cfg.max_concurrent_requests = limit;
            }
            if let Some(timeout) = request_timeout_override {
                graph_cfg.request_timeout = timeout;
            }
            if let Some(count) = build_opts.max_retries_override {
                graph_cfg.max_retries =
                    validate_max_retries(count).map_err(CliError::RemoteConfig)?;
            }

            let mut od_cfg =
                OneDriveEndpointConfig::personal_root(endpoint_id).with_graph_config(graph_cfg);
            if let Some(root) = root_path {
                od_cfg = od_cfg.with_root_path(root.clone());
            }
            if let Some(drv) = drive_id {
                od_cfg = od_cfg.with_drive_id(drv.clone());
            }

            let endpoint = OneDriveEndpoint::new(od_cfg, Arc::new(token_provider))?
                .with_cancel_token(cancel.clone());
            Ok(Arc::new(endpoint))
        }
        EndpointConfig::Sftp { profile, root_path } => {
            let record = find_remote(state_db_path, profile)?
                .ok_or_else(|| remote_not_found_error(profile))?;
            let endpoint = build_sftp_endpoint(
                state_db_path,
                endpoint_id,
                &record,
                root_path.clone(),
                Some(job),
                resolved_store,
                build_opts,
            )?
            .with_cancel_signal(spawn_cancel_watch(cancel));
            Ok(Arc::new(endpoint))
        }
        EndpointConfig::WebDav { profile, root_path } => {
            let record = find_remote(state_db_path, profile)?
                .ok_or_else(|| remote_not_found_error(profile))?;
            if profile_stores_secrets(&record) {
                ensure_secret_backend_matches(&record, resolved_store.backend_name)?;
            }
            let endpoint = build_webdav_endpoint(
                endpoint_id,
                &record,
                root_path.clone(),
                Some(job),
                resolved_store.store.clone(),
                build_opts,
            )?
            .with_cancel_signal(spawn_cancel_watch(cancel));
            Ok(Arc::new(endpoint))
        }
        EndpointConfig::S3 { profile, root_path } => {
            let record = find_remote(state_db_path, profile)?
                .ok_or_else(|| remote_not_found_error(profile))?;
            ensure_secret_backend_matches(&record, resolved_store.backend_name)?;
            let endpoint = build_s3_endpoint(
                endpoint_id,
                &record,
                root_path.clone(),
                Some(job),
                resolved_store.store.clone(),
                build_opts,
            )?
            .with_cancel_signal(spawn_cancel_watch(cancel));
            Ok(Arc::new(endpoint))
        }
        EndpointConfig::Smb { profile, root_path } => {
            let record = find_remote(state_db_path, profile)?
                .ok_or_else(|| remote_not_found_error(profile))?;
            ensure_secret_backend_matches(&record, resolved_store.backend_name)?;
            let endpoint = build_smb_endpoint(
                endpoint_id,
                &record,
                root_path.clone(),
                Some(job),
                resolved_store.store.clone(),
                build_opts,
            )?
            .with_cancel_signal(spawn_cancel_watch(cancel));
            Ok(Arc::new(endpoint))
        }
    }
}

/// Builds a live [`SftpEndpoint`] for a persisted `sftp` remote profile record, mapping the
/// non-secret `remotes.json` wire metadata onto the library configuration and resolving the
/// profile's secrets through the active `SecretStore` (`docs/specs/remote.md` §8.2.2, §8.4.1).
///
/// `job == None` is used by `remote test` (no job id / symlink policy); `job == Some(_)` wires the
/// job id + symlink policy for `plan` / `sync` / `conflicts resolve` / `versions`.
fn build_sftp_endpoint(
    state_db_path: &Path,
    endpoint_id: &str,
    record: &RemoteProfileRecord,
    root_path: Option<RelPath>,
    job: Option<&JobRecord>,
    resolved_store: &ResolvedSecretStore,
    build_opts: RemoteBuildOptions,
) -> Result<SftpEndpoint, CliError> {
    let RemoteConfig::Sftp(sftp_cfg) = &record.config else {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is not an sftp profile",
            record.name
        )));
    };
    let auth_method = match sftp_cfg.auth_method {
        SftpAuthMethod::KeyFile => RemoteSftpAuthMethod::KeyFile,
        SftpAuthMethod::SshAgent => RemoteSftpAuthMethod::SshAgent,
        SftpAuthMethod::Password => RemoteSftpAuthMethod::Password,
    };
    // Fail closed when the resolved backend differs from the one recorded at add time (e.g. an
    // `encrypted-vault` profile unlocked without its keyfile would silently query the keyring).
    // SECRETLESS auth NEVER touches the `SecretStore`, so a backend mismatch is irrelevant and
    // must not break headless secretless usage (issue #108): SSH-agent auth and UNENCRYPTED key
    // files store no secrets. Only password auth and encrypted key files (whose passphrase is
    // fetched from the store at connect time) require the resolved backend to match the recorded
    // one. An unreadable/unparseable key fails closed INTO the backend check (the connect-time
    // key error still surfaces with full context afterwards).
    let needs_secret_store = match sftp_cfg.auth_method {
        SftpAuthMethod::Password => true,
        SftpAuthMethod::SshAgent => false,
        SftpAuthMethod::KeyFile => match sftp_cfg.private_key_path.as_deref() {
            Some(key_path) => private_key_is_encrypted(Path::new(key_path)).unwrap_or(true),
            None => true,
        },
    };
    if needs_secret_store {
        ensure_secret_backend_matches(record, resolved_store.backend_name)?;
    }
    let known_hosts_policy = match sftp_cfg.known_hosts_policy {
        KnownHostsPolicy::Strict => RemoteKnownHostsPolicy::Strict,
        KnownHostsPolicy::AcceptNew => RemoteKnownHostsPolicy::AcceptNew,
    };
    let known_hosts_path = sftp_cfg.known_hosts_path.as_deref().map_or_else(
        || state_dir_for_db(state_db_path).join("known_hosts"),
        PathBuf::from,
    );

    let config = SftpEndpointConfig {
        profile_name: record.name.clone(),
        host: sftp_cfg.host.clone(),
        port: sftp_cfg.port,
        username: sftp_cfg.username.clone(),
        base_path: sftp_cfg.base_path.clone(),
        root_path,
        auth_method,
        private_key_path: sftp_cfg.private_key_path.as_deref().map(PathBuf::from),
        known_hosts_policy,
        known_hosts_path,
        secret_store: resolved_store.store.clone(),
    };

    let connect_timeout = record.effective_connect_timeout(build_opts.connect_timeout_override)?;
    let request_timeout = record.effective_request_timeout(build_opts.request_timeout_override)?;
    let max_retries = record.resolve_max_retries(build_opts.max_retries_override)?;
    let mut endpoint = SftpEndpoint::new(endpoint_id, config)?
        .with_connect_timeout(connect_timeout)
        .with_request_timeout(request_timeout)
        .with_max_retries(max_retries);
    if let Some(max_concurrency) = build_opts.max_concurrency {
        endpoint = endpoint.with_max_concurrency(max_concurrency);
    }
    let (job_id, symlink_policy) = match job {
        Some(job) => (
            job.job_id.as_str(),
            build_opts
                .symlink_policy_override
                .unwrap_or(job.config.symlink_policy),
        ),
        None => ("remote-test", SymlinkPolicy::Skip),
    };
    endpoint = endpoint
        .with_job_id(job_id)
        .with_symlink_policy(symlink_policy);
    if let Some(job) = job
        && let Some(folder) = job.config.versioning.trash_folder_name()
    {
        endpoint = endpoint.with_version_folder(folder);
    }
    Ok(endpoint)
}

/// Builds a live [`WebDavEndpoint`] for a persisted `webdav` remote profile record
/// (`docs/specs/remote.md` §8.2.2, §8.4.2).
fn build_webdav_endpoint(
    endpoint_id: &str,
    record: &RemoteProfileRecord,
    root_path: Option<RelPath>,
    job: Option<&JobRecord>,
    secret_store: Arc<dyn SecretStore>,
    build_opts: RemoteBuildOptions,
) -> Result<WebDavEndpoint, CliError> {
    let RemoteConfig::WebDav(dav_cfg) = &record.config else {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is not a webdav profile",
            record.name
        )));
    };
    let config = WebDavEndpointConfig {
        profile_name: record.name.clone(),
        endpoint_url: dav_cfg.endpoint_url.clone(),
        username: dav_cfg.username.clone(),
        base_path: dav_cfg.base_path.clone(),
        root_path,
        allow_insecure_http: dav_cfg.allow_insecure_http,
        secret_store,
    };
    let connect_timeout = record.effective_connect_timeout(build_opts.connect_timeout_override)?;
    let request_timeout = record.effective_request_timeout(build_opts.request_timeout_override)?;
    let max_retries = record.resolve_max_retries(build_opts.max_retries_override)?;
    let mut endpoint = WebDavEndpoint::new(endpoint_id, config)?
        .with_connect_timeout(connect_timeout)
        .with_read_timeout(request_timeout)
        .with_max_retries(max_retries);
    if let Some(max_concurrency) = build_opts.max_concurrency {
        endpoint = endpoint.with_max_concurrency(max_concurrency);
    }
    let job_id = job.map_or("remote-test", |j| j.job_id.as_str());
    endpoint = endpoint.with_job_id(job_id);
    if let Some(job) = job
        && let Some(folder) = job.config.versioning.trash_folder_name()
    {
        endpoint = endpoint.with_version_folder(folder);
    }
    Ok(endpoint)
}

/// Builds a live [`S3Endpoint`] for a persisted `s3` remote profile record
/// (`docs/specs/remote.md` §8.2.2, §8.4.3).
fn build_s3_endpoint(
    endpoint_id: &str,
    record: &RemoteProfileRecord,
    root_path: Option<RelPath>,
    job: Option<&JobRecord>,
    secret_store: Arc<dyn SecretStore>,
    build_opts: RemoteBuildOptions,
) -> Result<S3Endpoint, CliError> {
    let RemoteConfig::S3(s3_cfg) = &record.config else {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is not an s3 profile",
            record.name
        )));
    };
    let config = S3EndpointConfig {
        profile_name: record.name.clone(),
        endpoint_url: s3_cfg.endpoint_url.clone(),
        region: s3_cfg.region.clone(),
        bucket: s3_cfg.bucket.clone(),
        base_prefix: s3_cfg.base_prefix.clone(),
        root_path,
        access_key_id: s3_cfg.access_key_id.clone(),
        path_style: s3_cfg.path_style,
        allow_insecure_http: s3_cfg.allow_insecure_http,
        secret_store,
    };
    let connect_timeout = record.effective_connect_timeout(build_opts.connect_timeout_override)?;
    let request_timeout = record.effective_request_timeout(build_opts.request_timeout_override)?;
    let max_retries = record.resolve_max_retries(build_opts.max_retries_override)?;
    let mut endpoint = S3Endpoint::new(endpoint_id, config)?
        .with_connect_timeout(connect_timeout)
        .with_read_timeout(request_timeout)
        .with_max_retries(max_retries);
    if let Some(max_concurrency) = build_opts.max_concurrency {
        endpoint = endpoint.with_max_concurrency(max_concurrency);
    }
    let job_id = job.map_or("remote-test", |j| j.job_id.as_str());
    endpoint = endpoint.with_job_id(job_id);
    if let Some(job) = job
        && let Some(folder) = job.config.versioning.trash_folder_name()
    {
        endpoint = endpoint.with_version_folder(folder);
    }
    Ok(endpoint)
}

/// Builds a live [`SmbEndpoint`] for a persisted `smb` remote profile record
/// (`docs/specs/remote.md` §8.2.2, §8.4.4).
fn build_smb_endpoint(
    endpoint_id: &str,
    record: &RemoteProfileRecord,
    root_path: Option<RelPath>,
    job: Option<&JobRecord>,
    secret_store: Arc<dyn SecretStore>,
    build_opts: RemoteBuildOptions,
) -> Result<SmbEndpoint, CliError> {
    let RemoteConfig::Smb(smb_cfg) = &record.config else {
        return Err(CliError::Usage(format!(
            "remote profile '{}' is not an smb profile",
            record.name
        )));
    };
    let config = SmbEndpointConfig {
        profile_name: record.name.clone(),
        host: smb_cfg.host.clone(),
        port: smb_cfg.port,
        share: smb_cfg.share.clone(),
        domain: smb_cfg.domain.clone(),
        username: smb_cfg.username.clone(),
        base_path: smb_cfg.base_path.clone(),
        root_path,
        require_encryption: smb_cfg.require_encryption,
        require_signing: smb_cfg.require_signing,
        secret_store,
    };
    let connect_timeout = record.effective_connect_timeout(build_opts.connect_timeout_override)?;
    let request_timeout = record.effective_request_timeout(build_opts.request_timeout_override)?;
    let max_retries = record.resolve_max_retries(build_opts.max_retries_override)?;
    let mut endpoint = SmbEndpoint::new(endpoint_id, config)?
        .with_connect_timeout(connect_timeout)
        .with_request_timeout(request_timeout)
        .with_max_retries(max_retries);
    if let Some(max_concurrency) = build_opts.max_concurrency {
        endpoint = endpoint.with_max_concurrency(max_concurrency);
    }
    let job_id = job.map_or("remote-test", |j| j.job_id.as_str());
    endpoint = endpoint.with_job_id(job_id);
    if let Some(job) = job
        && let Some(folder) = job.config.versioning.trash_folder_name()
    {
        endpoint = endpoint.with_version_folder(folder);
    }
    Ok(endpoint)
}

/// Renders a [`CaseFoldingMode`] as the stable `snake_case` label used in `remote test --json`
/// probe payloads.
fn case_folding_label(mode: CaseFoldingMode) -> &'static str {
    match mode {
        CaseFoldingMode::None => "none",
        CaseFoldingMode::UnicodeSimple => "unicode_simple",
        CaseFoldingMode::UnicodeFull => "unicode_full",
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

    #[tokio::test]
    async fn finalize_remote_add_rolls_back_secret_on_insert_failure() {
        use std::sync::Arc;

        use secrecy::SecretString;
        use sumsync_remote::RemoteProtocol;
        use sumsync_remote::common::{RemoteSecretField, remote_secret_key};
        use sumsync_storage::{MemorySecretStore, SecretStore};

        let root = std::env::temp_dir().join(format!("sumsync-rollback-{}", uuid::Uuid::new_v4()));
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let db_path = state_dir.join("state.db");

        let mem_store = Arc::new(MemorySecretStore::new());
        let resolved = crate::auth_store::ResolvedSecretStore {
            store: Arc::clone(&mem_store) as Arc<dyn SecretStore>,
            backend_name: "memory-test",
        };
        let common = crate::cli::RemoteAddCommonArgs {
            name: "rollback-s3".to_owned(),
            connect_timeout: None,
            request_timeout: None,
            max_retries: None,
            vault: None,
            keyfile: None,
            json: false,
        };
        let config = crate::remote_store::RemoteConfig::S3(crate::remote_store::S3RemoteConfig {
            endpoint_url: None,
            region: "us-east-1".to_owned(),
            bucket: "my-bucket".to_owned(),
            base_prefix: None,
            access_key_id: "AKIAEXAMPLE".to_owned(),
            path_style: false,
            allow_insecure_http: false,
        });
        let err = super::finalize_remote_add_with_inserter(
            &db_path,
            &common,
            RemoteProtocol::S3,
            config,
            Some((
                RemoteSecretField::SecretAccessKey,
                SecretString::new("super-secret-value".into()),
            )),
            &resolved,
            |_, _| {
                Err(CliError::Io(std::io::Error::other(
                    "simulated remotes.json write failure",
                )))
            },
        )
        .await
        .expect_err("failed insert must propagate original error");

        assert!(
            err.to_string()
                .contains("simulated remotes.json write failure"),
            "original error must not be masked by rollback: {err}"
        );
        let key = remote_secret_key(
            RemoteProtocol::S3,
            RemoteSecretField::SecretAccessKey,
            "rollback-s3",
        )
        .unwrap();
        assert!(
            mem_store.get_secret(&key).await.unwrap().is_none(),
            "secret MUST be rolled back when insert_remote fails"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn remote_endpoint_builders_assign_side_endpoint_id_and_sftp_version_folder() {
        use std::sync::Arc;

        use sumsync_model::{JobConfig, VersioningPolicy};
        use sumsync_storage::{MemorySecretStore, SecretStore, StorageEndpoint};

        let root = std::env::temp_dir().join(format!("sumsync-ep-ids-{}", uuid::Uuid::new_v4()));
        let db_path = root.join("state.db");
        let secret_store: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let resolved = crate::auth_store::ResolvedSecretStore {
            store: Arc::clone(&secret_store),
            backend_name: "os-keyring",
        };
        let cfg = JobConfig {
            versioning: VersioningPolicy::MoveToTrashFolder {
                folder_name: ".my-trash".to_owned(),
                retention_days: 7,
            },
            ..JobConfig::default()
        };
        let job = sumsync_state::JobRecord {
            job_id: "job-123".to_owned(),
            name: "TwoSubpaths".to_owned(),
            config: cfg,
            left_endpoint_json: String::new(),
            right_endpoint_json: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        };

        let mut sftp_rec = crate::remote_store::RemoteProfileRecord {
            name: "shared-nas".to_owned(),
            protocol: "sftp".to_owned(),
            secret_backend: "os-keyring".to_owned(),
            created_at_ms: 0,
            connect_timeout_secs: None,
            request_timeout_secs: None,
            max_retries: None,
            config: crate::remote_store::RemoteConfig::Sftp(
                crate::remote_store::SftpRemoteConfig {
                    host: "nas.local".to_owned(),
                    port: 22,
                    username: "u".to_owned(),
                    base_path: None,
                    auth_method: crate::remote_store::SftpAuthMethod::SshAgent,
                    private_key_path: None,
                    known_hosts_policy: crate::remote_store::KnownHostsPolicy::Strict,
                    known_hosts_path: None,
                },
            ),
        };
        let default_opts = super::RemoteBuildOptions::default();
        let override_opts = super::RemoteBuildOptions {
            max_concurrency: None,
            connect_timeout_override: Some(12),
            request_timeout_override: Some(25),
            max_retries_override: Some(0),
            ..super::RemoteBuildOptions::default()
        };

        let left_sftp = super::build_sftp_endpoint(
            &db_path,
            "left",
            &sftp_rec,
            None,
            Some(&job),
            &resolved,
            default_opts,
        )
        .unwrap();
        let right_sftp = super::build_sftp_endpoint(
            &db_path,
            "right",
            &sftp_rec,
            None,
            Some(&job),
            &resolved,
            default_opts,
        )
        .unwrap();
        assert_eq!(left_sftp.id(), "left");
        assert_eq!(right_sftp.id(), "right");
        assert_eq!(
            left_sftp.connect_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            left_sftp.request_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(left_sftp.max_retries(), 3);
        assert!(
            format!("{left_sftp:?}").contains(".my-trash"),
            "build_sftp_endpoint must wire .with_version_folder: {left_sftp:?}"
        );
        sftp_rec.connect_timeout_secs = Some(75);
        sftp_rec.request_timeout_secs = Some(140);
        sftp_rec.max_retries = Some(8);
        let built_sftp = super::build_sftp_endpoint(
            &db_path,
            "left",
            &sftp_rec,
            None,
            Some(&job),
            &resolved,
            default_opts,
        )
        .unwrap();
        assert_eq!(
            built_sftp.connect_timeout(),
            std::time::Duration::from_secs(75)
        );
        assert_eq!(
            built_sftp.request_timeout(),
            std::time::Duration::from_secs(140)
        );
        assert_eq!(built_sftp.max_retries(), 8);
        let overridden_sftp = super::build_sftp_endpoint(
            &db_path,
            "left",
            &sftp_rec,
            None,
            Some(&job),
            &resolved,
            override_opts,
        )
        .unwrap();
        assert_eq!(
            overridden_sftp.connect_timeout(),
            std::time::Duration::from_secs(12)
        );
        assert_eq!(
            overridden_sftp.request_timeout(),
            std::time::Duration::from_secs(25)
        );
        assert_eq!(overridden_sftp.max_retries(), 0);

        let mut dav_rec = crate::remote_store::RemoteProfileRecord {
            name: "shared-dav".to_owned(),
            protocol: "webdav".to_owned(),
            secret_backend: "os-keyring".to_owned(),
            created_at_ms: 0,
            connect_timeout_secs: None,
            request_timeout_secs: None,
            max_retries: None,
            config: crate::remote_store::RemoteConfig::WebDav(
                crate::remote_store::WebDavRemoteConfig {
                    endpoint_url: "https://dav.example.com".to_owned(),
                    username: None,
                    base_path: None,
                    allow_insecure_http: false,
                },
            ),
        };
        let left_dav = super::build_webdav_endpoint(
            "left",
            &dav_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(left_dav.id(), "left");
        assert_eq!(
            left_dav.connect_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(left_dav.read_timeout(), std::time::Duration::from_secs(60));
        assert_eq!(left_dav.max_retries(), 3);
        dav_rec.connect_timeout_secs = Some(55);
        dav_rec.request_timeout_secs = Some(150);
        dav_rec.max_retries = Some(9);
        let built_dav = super::build_webdav_endpoint(
            "right",
            &dav_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(
            built_dav.connect_timeout(),
            std::time::Duration::from_secs(55)
        );
        assert_eq!(
            built_dav.read_timeout(),
            std::time::Duration::from_secs(150)
        );
        assert_eq!(built_dav.max_retries(), 9);
        let overridden_dav = super::build_webdav_endpoint(
            "right",
            &dav_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            override_opts,
        )
        .unwrap();
        assert_eq!(
            overridden_dav.connect_timeout(),
            std::time::Duration::from_secs(12)
        );
        assert_eq!(
            overridden_dav.read_timeout(),
            std::time::Duration::from_secs(25)
        );
        assert_eq!(overridden_dav.max_retries(), 0);

        let mut s3_rec = crate::remote_store::RemoteProfileRecord {
            name: "shared-s3".to_owned(),
            protocol: "s3".to_owned(),
            secret_backend: "os-keyring".to_owned(),
            created_at_ms: 0,
            connect_timeout_secs: None,
            request_timeout_secs: None,
            max_retries: None,
            config: crate::remote_store::RemoteConfig::S3(crate::remote_store::S3RemoteConfig {
                endpoint_url: None,
                region: "us-east-1".to_owned(),
                bucket: "b".to_owned(),
                base_prefix: None,
                access_key_id: "AKIA".to_owned(),
                path_style: false,
                allow_insecure_http: false,
            }),
        };
        let left_s3 = super::build_s3_endpoint(
            "left",
            &s3_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(left_s3.id(), "left");
        assert_eq!(
            left_s3.connect_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(left_s3.read_timeout(), std::time::Duration::from_secs(60));
        assert_eq!(left_s3.max_retries(), 3);
        s3_rec.connect_timeout_secs = Some(65);
        s3_rec.request_timeout_secs = Some(210);
        s3_rec.max_retries = Some(11);
        let built_s3 = super::build_s3_endpoint(
            "left",
            &s3_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(
            built_s3.connect_timeout(),
            std::time::Duration::from_secs(65)
        );
        assert_eq!(built_s3.read_timeout(), std::time::Duration::from_secs(210));
        assert_eq!(built_s3.max_retries(), 11);
        let overridden_s3 = super::build_s3_endpoint(
            "left",
            &s3_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            override_opts,
        )
        .unwrap();
        assert_eq!(
            overridden_s3.connect_timeout(),
            std::time::Duration::from_secs(12)
        );
        assert_eq!(
            overridden_s3.read_timeout(),
            std::time::Duration::from_secs(25)
        );
        assert_eq!(overridden_s3.max_retries(), 0);

        let mut smb_rec = crate::remote_store::RemoteProfileRecord {
            name: "shared-smb".to_owned(),
            protocol: "smb".to_owned(),
            secret_backend: "os-keyring".to_owned(),
            created_at_ms: 0,
            connect_timeout_secs: None,
            request_timeout_secs: None,
            max_retries: None,
            config: crate::remote_store::RemoteConfig::Smb(crate::remote_store::SmbRemoteConfig {
                host: "nas.local".to_owned(),
                port: 445,
                share: "data".to_owned(),
                domain: None,
                username: "u".to_owned(),
                base_path: None,
                require_encryption: false,
                require_signing: true,
            }),
        };
        let right_smb = super::build_smb_endpoint(
            "right",
            &smb_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(right_smb.id(), "right");
        assert_eq!(
            right_smb.connect_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(
            right_smb.request_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert_eq!(right_smb.max_retries(), 3);
        smb_rec.connect_timeout_secs = Some(85);
        smb_rec.request_timeout_secs = Some(190);
        smb_rec.max_retries = Some(6);
        let built_smb = super::build_smb_endpoint(
            "right",
            &smb_rec,
            None,
            Some(&job),
            Arc::clone(&secret_store),
            default_opts,
        )
        .unwrap();
        assert_eq!(
            built_smb.connect_timeout(),
            std::time::Duration::from_secs(85)
        );
        assert_eq!(
            built_smb.request_timeout(),
            std::time::Duration::from_secs(190)
        );
        assert_eq!(built_smb.max_retries(), 6);
        let overridden_smb = super::build_smb_endpoint(
            "right",
            &smb_rec,
            None,
            Some(&job),
            secret_store,
            override_opts,
        )
        .unwrap();
        assert_eq!(
            overridden_smb.connect_timeout(),
            std::time::Duration::from_secs(12)
        );
        assert_eq!(
            overridden_smb.request_timeout(),
            std::time::Duration::from_secs(25)
        );
        assert_eq!(overridden_smb.max_retries(), 0);
    }
}
