//! Command-line argument definitions (`clap`) and configuration parsers for `sumsync`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sumsync_model::policy::DEFAULT_VERSIONS_FOLDER;
use sumsync_model::{
    AuditOutcome, CompareMethod, ConflictPolicy, Side, SymlinkPolicy, SyncMode, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_remote::{
    RemoteProtocol, validate_connect_timeout_secs, validate_max_retries,
    validate_request_timeout_secs,
};
use sumsync_runner::{ConflictChoice, DEFAULT_MAX_CONCURRENCY, RestoreStatus};

use crate::remote_store::{DEFAULT_SFTP_PORT, DEFAULT_SMB_PORT};

/// SumSync — deterministic, zero-silent-data-loss file synchronization CLI.
#[derive(Debug, Parser)]
#[command(name = "sumsync", version, about)]
pub struct Cli {
    /// Path to the SumSync SQLite state database (defaults to OS user data directory).
    #[arg(long, global = true, env = "SUMSYNC_STATE_DB", value_name = "PATH")]
    pub state_db: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Top-level CLI subcommands for local, NAS, and cloud synchronization.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage persisted sync job definitions.
    Job {
        #[command(subcommand)]
        action: JobCommand,
    },
    /// Preview planned sync actions without modifying endpoints or baseline (dry-run).
    Plan(PlanArgs),
    /// Execute a sync job under OS + SQLite fencing locks.
    Sync(SyncArgs),
    /// Inspect persisted run summary, audit trail, and transfer journal for a run ID.
    Audit(AuditArgs),
    /// Inspect and resolve unresolved sync conflicts.
    Conflicts {
        #[command(subcommand)]
        action: ConflictsCommand,
    },
    /// Inspect and atomically restore preserved version snapshots.
    Versions {
        #[command(subcommand)]
        action: VersionsCommand,
    },
    /// Authenticate, inspect, and sign out of OAuth cloud storage accounts (e.g., OneDrive).
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Manage NAS/cloud remote profiles (SFTP, WebDAV, S3, SMB2/3) and stored credentials.
    Remote {
        #[command(subcommand)]
        action: RemoteCommand,
    },
}

/// `sumsync auth <subcommand>` actions.
#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate a cloud storage provider account and persist its refresh token securely.
    Login {
        #[command(subcommand)]
        provider: AuthLoginProvider,
    },
    /// Remove persisted credentials and local metadata for a cloud storage account.
    Logout {
        #[command(subcommand)]
        provider: AuthLogoutProvider,
    },
    /// Show configured cloud storage accounts and credential status (never displays tokens).
    Status(AuthStatusArgs),
}

/// Providers supported by `sumsync auth login <provider>`.
#[derive(Debug, Subcommand)]
pub enum AuthLoginProvider {
    /// Authenticate a Microsoft OneDrive account via OAuth 2.0 PKCE or Device Code Flow.
    Onedrive(AuthLoginOnedriveArgs),
}

/// Providers supported by `sumsync auth logout <provider>`.
#[derive(Debug, Subcommand)]
pub enum AuthLogoutProvider {
    /// Sign out of a Microsoft OneDrive account and delete its stored refresh token.
    Onedrive(AuthLogoutOnedriveArgs),
}

/// Arguments for `sumsync auth login onedrive`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct AuthLoginOnedriveArgs {
    /// Logical SumSync account name (e.g. `home`, `work`; default: `default`).
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub name: String,

    /// Microsoft identity tenant (`consumers`, `common`, `organizations`, or Entra tenant ID).
    #[arg(
        long,
        default_value = "consumers",
        env = "SUMSYNC_ONEDRIVE_TENANT",
        value_name = "TENANT"
    )]
    pub tenant: String,

    /// Optional bring-your-own Microsoft Entra ID Application (client) ID.
    #[arg(long, env = "SUMSYNC_ONEDRIVE_CLIENT_ID", value_name = "CLIENT_ID")]
    pub client_id: Option<String>,

    /// Force OAuth 2.0 Device Code Flow (auto-selected automatically on headless Linux / SSH).
    #[arg(long)]
    pub device_code: bool,

    /// Do not attempt to launch the system browser during PKCE login; print the URL only.
    #[arg(long, env = "SUMSYNC_AUTH_NO_BROWSER")]
    pub no_browser: bool,

    /// Maximum seconds to wait for the single-shot PKCE loopback callback (default: 300).
    #[arg(long, default_value_t = 300, value_name = "SECONDS")]
    pub timeout_secs: u64,

    /// Override Microsoft identity authority base URL (defaults to `https://login.microsoftonline.com`).
    #[arg(long, env = "SUMSYNC_ONEDRIVE_AUTHORITY_URL", value_name = "URL")]
    pub authority_url: Option<String>,

    /// Path to an encrypted local secret vault file (used with `--keyfile`, `$SUMSYNC_KEYFILE`, or systemd `LoadCredential=`).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output (never contains tokens).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync auth logout onedrive`.
#[derive(Debug, Args)]
pub struct AuthLogoutOnedriveArgs {
    /// Logical SumSync account name to sign out (default: `default`).
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub name: String,

    /// Path to an encrypted local secret vault file.
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync auth status`.
#[derive(Debug, Args)]
pub struct AuthStatusArgs {
    /// Optional logical account name filter.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Optional provider filter (e.g. `onedrive`).
    #[arg(long, value_name = "PROVIDER")]
    pub provider: Option<String>,

    /// Path to an encrypted local secret vault file.
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output (never contains tokens).
    #[arg(long)]
    pub json: bool,
}

/// `sumsync versions <subcommand>` actions.
#[derive(Debug, Subcommand)]
pub enum VersionsCommand {
    /// List preserved version snapshots ordered newest-first.
    List(VersionsListArgs),
    /// Atomically restore a preserved file snapshot with read-back verification.
    Restore(VersionsRestoreArgs),
    /// Inspect persisted snapshot restore history from SQLite (offline, read-only).
    History(VersionsHistoryArgs),
}

/// `sumsync remote <subcommand>` actions (`docs/specs/remote.md` §8.2.3).
///
/// Secrets are NEVER accepted as plain CLI value arguments (`--password <value>` leaks via
/// `ps` / shell history): they are read ONLY from an interactive hidden TTY prompt or
/// `--password-stdin` / `--secret-stdin` piped stdin, and stored exclusively in the active
/// `SecretStore` under versioned keys.
#[derive(Debug, Subcommand)]
pub enum RemoteCommand {
    /// Configure a non-secret remote profile and store its secret securely.
    Add {
        #[command(subcommand)]
        protocol: RemoteAddProtocol,
    },
    /// List configured remote profiles (never displays secrets).
    List(RemoteListArgs),
    /// Show full non-secret metadata for one remote profile.
    Show(RemoteShowArgs),
    /// Verify remote profile metadata and secret availability, and probe live connectivity
    /// and capabilities where the protocol backend is available.
    Test(RemoteTestArgs),
    /// Delete a remote profile's secrets and non-secret metadata (fails closed when
    /// referenced by an existing job unless `--force`).
    Remove(RemoteRemoveArgs),
}

/// Protocols supported by `sumsync remote add <protocol>`.
#[derive(Debug, Subcommand)]
pub enum RemoteAddProtocol {
    /// Configure an SFTP profile.
    Sftp(RemoteAddSftpArgs),
    /// Configure a WebDAV profile.
    #[command(name = "webdav")]
    WebDav(RemoteAddWebDavArgs),
    /// Configure an S3-compatible profile.
    S3(RemoteAddS3Args),
    /// Configure an SMB2/3 profile.
    Smb(RemoteAddSmbArgs),
}

/// Arguments shared by every `sumsync remote add <protocol>` invocation.
#[derive(Debug, Args)]
pub struct RemoteAddCommonArgs {
    /// Logical remote profile name (`[A-Za-z0-9._-]{1,64}`, unique across protocols).
    #[arg(long, value_name = "NAME")]
    pub name: String,

    /// Connect/session-establishment timeout in seconds (`1..=600`; default: 30).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Per-request / idle-read timeout in seconds (`1..=3600`; defaults: 30s SFTP/SMB, 60s WebDAV/S3).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Maximum retry attempts after an initial retryable failure (`0..=20`; `0` disables retries; default: 3).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file (used with `--keyfile`, `$SUMSYNC_KEYFILE`, or systemd `LoadCredential=`).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output (never contains secrets).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync remote add sftp`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct RemoteAddSftpArgs {
    /// Shared `remote add` arguments (`--name`, `--vault`, `--keyfile`, `--json`).
    #[command(flatten)]
    pub common: RemoteAddCommonArgs,

    /// Remote host name or address.
    #[arg(long, value_name = "HOST")]
    pub host: String,

    /// SSH port (default: 22).
    #[arg(long, default_value_t = DEFAULT_SFTP_PORT, value_name = "PORT")]
    pub port: u16,

    /// SSH username.
    #[arg(long, value_name = "USER")]
    pub user: String,

    /// Base path on the remote host (POSIX path; no `..` traversal segments).
    #[arg(long, value_name = "PATH")]
    pub base_path: Option<String>,

    /// Authenticate with an OpenSSH/PEM private key file (path only; never key material).
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present_any = ["agent", "password_stdin"],
        conflicts_with_all = ["agent", "password_stdin"]
    )]
    pub key: Option<PathBuf>,

    /// Read the passphrase for an encrypted `--key` private key from an interactive hidden prompt or piped stdin.
    #[arg(
        long = "passphrase-stdin",
        requires = "key",
        conflicts_with_all = ["agent", "password_stdin"]
    )]
    pub passphrase_stdin: bool,

    /// Authenticate via the local OpenSSH agent (`SSH_AUTH_SOCK`, named pipe, or Pageant).
    #[arg(
        long,
        required_unless_present_any = ["key", "password_stdin"],
        conflicts_with_all = ["key", "password_stdin"]
    )]
    pub agent: bool,

    /// Authenticate with a password read from an interactive hidden prompt or piped stdin.
    #[arg(
        long = "password-stdin",
        required_unless_present_any = ["key", "agent"],
        conflicts_with_all = ["key", "agent"]
    )]
    pub password_stdin: bool,

    /// Accept and pin previously unseen SSH host keys (TOFU) instead of strict `known_hosts` verification.
    #[arg(long)]
    pub accept_new_host_key: bool,
}

/// Arguments for `sumsync remote add webdav`.
#[derive(Debug, Args)]
pub struct RemoteAddWebDavArgs {
    /// Shared `remote add` arguments (`--name`, `--vault`, `--keyfile`, `--json`).
    #[command(flatten)]
    pub common: RemoteAddCommonArgs,

    /// WebDAV endpoint URL (`https://` required; loopback `http://` or explicit `--allow-insecure-http` for LAN/CI).
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Optional username for basic auth (omit for anonymous/tokenless endpoints).
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,

    /// Base path inside the WebDAV endpoint (no `..` traversal segments).
    #[arg(long, value_name = "PATH")]
    pub base_path: Option<String>,

    /// Allow plain `http://` for loopback/LAN test endpoints (otherwise `https://` is required).
    #[arg(long)]
    pub allow_insecure_http: bool,

    /// Read the password from an interactive hidden prompt or piped stdin. Requires
    /// `--user` (a password without a username would orphan the secret — `remote
    /// test/remove` classify secretless WebDAV profiles by the absence of `--user`);
    /// omit both for anonymous/tokenless endpoints.
    #[arg(long = "password-stdin", requires = "user")]
    pub password_stdin: bool,
}

/// Arguments for `sumsync remote add s3`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct RemoteAddS3Args {
    /// Shared `remote add` arguments (`--name`, `--vault`, `--keyfile`, `--json`).
    #[command(flatten)]
    pub common: RemoteAddCommonArgs,

    /// Bucket name.
    #[arg(long, value_name = "BUCKET")]
    pub bucket: String,

    /// AWS region (or S3-compatible region label).
    #[arg(long, value_name = "REGION")]
    pub region: String,

    /// S3-compatible endpoint URL (required for MinIO/R2/B2/Garage/Hetzner; omit for AWS).
    #[arg(long, value_name = "URL")]
    pub endpoint: Option<String>,

    /// Key prefix inside the bucket (no `..` traversal segments).
    #[arg(long, value_name = "PREFIX")]
    pub base_prefix: Option<String>,

    /// S3 access key ID (non-secret identifier).
    #[arg(long, value_name = "ID")]
    pub access_key_id: String,

    /// Use path-style addressing (`https://host/bucket/key`) instead of virtual-host style.
    #[arg(long)]
    pub path_style: bool,

    /// Allow plain `http://` for loopback/LAN test endpoints (otherwise `https://` is required).
    #[arg(long)]
    pub allow_insecure_http: bool,

    /// Read the secret access key from an interactive hidden prompt or piped stdin.
    #[arg(long = "secret-stdin")]
    pub secret_stdin: bool,
}

/// Arguments for `sumsync remote add smb`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct RemoteAddSmbArgs {
    /// Shared `remote add` arguments (`--name`, `--vault`, `--keyfile`, `--json`).
    #[command(flatten)]
    pub common: RemoteAddCommonArgs,

    /// SMB host name or address.
    #[arg(long, value_name = "HOST")]
    pub host: String,

    /// SMB port (default: 445).
    #[arg(long, default_value_t = DEFAULT_SMB_PORT, value_name = "PORT")]
    pub port: u16,

    /// Share name.
    #[arg(long, value_name = "SHARE")]
    pub share: String,

    /// SMB username.
    #[arg(long, value_name = "USER")]
    pub user: String,

    /// Optional domain (NT domain or workgroup).
    #[arg(long, value_name = "DOMAIN")]
    pub domain: Option<String>,

    /// Base path inside the share (no `..` traversal segments).
    #[arg(long, value_name = "PATH")]
    pub base_path: Option<String>,

    /// Require SMB3 transport encryption (for untrusted networks).
    #[arg(long)]
    pub require_encryption: bool,

    /// Disable SMB3 message signing (not recommended; signing is required by default).
    #[arg(long)]
    pub no_require_signing: bool,

    /// Read the password from an interactive hidden prompt or piped stdin.
    #[arg(long = "password-stdin")]
    pub password_stdin: bool,
}

/// Arguments for `sumsync remote list`.
#[derive(Debug, Args)]
pub struct RemoteListArgs {
    /// Restrict the listing to one protocol.
    #[arg(long, value_enum)]
    pub protocol: Option<RemoteProtocolArg>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync remote show`.
#[derive(Debug, Args)]
pub struct RemoteShowArgs {
    /// Remote profile name.
    pub name: String,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync remote test`.
#[derive(Debug, Args)]
pub struct RemoteTestArgs {
    /// Remote profile name.
    pub name: String,

    /// Override the profile connect timeout in seconds (`1..=600`; overrides profile setting and 30s default).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Override the profile per-request / idle-read timeout in seconds (`1..=3600`; overrides profile setting and backend default).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Override the profile maximum retry attempts (`0..=20`; `0` disables retries; overrides profile setting and default).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file.
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output (never contains secrets).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync remote remove`.
#[derive(Debug, Args)]
pub struct RemoteRemoveArgs {
    /// Remote profile name.
    pub name: String,

    /// Delete the profile even when existing jobs reference it (secrets are deleted first).
    #[arg(long)]
    pub force: bool,

    /// Path to an encrypted local secret vault file.
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Protocol filter values for `sumsync remote list --protocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RemoteProtocolArg {
    /// SFTP.
    #[value(name = "sftp")]
    Sftp,
    /// WebDAV.
    #[value(name = "webdav")]
    WebDav,
    /// S3-compatible object storage.
    #[value(name = "s3")]
    S3,
    /// SMB2/3.
    #[value(name = "smb")]
    Smb,
}

impl From<RemoteProtocolArg> for RemoteProtocol {
    fn from(value: RemoteProtocolArg) -> Self {
        match value {
            RemoteProtocolArg::Sftp => Self::Sftp,
            RemoteProtocolArg::WebDav => Self::WebDav,
            RemoteProtocolArg::S3 => Self::S3,
            RemoteProtocolArg::Smb => Self::Smb,
        }
    }
}

/// `sumsync conflicts <subcommand>` actions.
#[derive(Debug, Subcommand)]
pub enum ConflictsCommand {
    /// List unresolved conflicts from the latest sync run (or a specific `--run-id`).
    List(ConflictsListArgs),
    /// Resolve a specific conflict path or all unresolved conflicts under lock.
    Resolve(ConflictsResolveArgs),
}

/// `sumsync job <subcommand>` actions.
#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// Create a new sync job definition.
    Create(JobCreateArgs),
    /// List all configured sync jobs.
    List(JobListArgs),
    /// Show detailed configuration and status for a single job.
    Show(JobShowArgs),
    /// Update a configured sync job's name, filters, or policies (endpoints remain immutable).
    Update(JobUpdateArgs),
    /// Delete a configured sync job and its SQLite metadata without touching endpoint files.
    Delete(JobDeleteArgs),
}

/// Arguments for `sumsync job create`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobCreateArgs {
    /// Unique human-readable job name (e.g. "Home-Backup").
    pub name: String,

    /// Synchronization mode (`two-way`, `mirror`, `update`).
    #[arg(long, value_enum, default_value_t = ModeArg::TwoWay)]
    pub mode: ModeArg,

    /// Left endpoint URI (`local://`, `sftp://`, `webdav://`, `s3://`, `smb://`, `onedrive://`; e.g. `local:///path/to/left`).
    #[arg(long, value_name = "URI")]
    pub left: String,

    /// Right endpoint URI (`local://`, `sftp://`, `webdav://`, `s3://`, `smb://`, `onedrive://`; e.g. `local:///path/to/right` or `sftp://home-nas/Docs`).
    #[arg(long, value_name = "URI")]
    pub right: String,

    /// File comparison strategy (default: `hash-if-available`).
    #[arg(long, value_enum, default_value_t = CompareArg::HashIfAvailable)]
    pub compare: CompareArg,

    /// Conflict resolution strategy (default: `mark-for-review`).
    #[arg(long, value_enum, default_value_t = ConflictArg::MarkForReview)]
    pub conflict: ConflictArg,

    /// Symbolic link handling strategy (default: `skip`).
    #[arg(long, value_enum, default_value_t = SymlinkArg::Skip)]
    pub symlink: SymlinkArg,

    /// Post-copy content verification strategy (default: `stream-hash`).
    #[arg(long, value_enum, default_value_t = VerifyArg::StreamHash)]
    pub verify: VerifyArg,

    /// Include glob pattern (repeatable).
    #[arg(long = "include", value_name = "GLOB")]
    pub includes: Vec<String>,

    /// Exclude glob pattern (repeatable).
    #[arg(long = "exclude", value_name = "GLOB")]
    pub excludes: Vec<String>,

    /// Minimum file size in bytes.
    #[arg(long, value_name = "BYTES")]
    pub min_size: Option<u64>,

    /// Maximum file size in bytes.
    #[arg(long, value_name = "BYTES")]
    pub max_size: Option<u64>,

    /// Backup versioning policy (`trash:<N>d`, `trash:<folder>:<N>d`, `permanent`, `recycle-bin`).
    #[arg(long, default_value = "trash:30d", value_name = "SPEC")]
    pub versioning: String,

    /// Maximum delete count allowed per run without override (default: 500).
    #[arg(long, value_name = "COUNT")]
    pub max_delete_count: Option<usize>,

    /// Maximum percentage of baseline deleted per run without override (default: 25.0; enforced only when the baseline has >= 20 entries).
    #[arg(long, value_name = "PERCENT")]
    pub max_delete_percent: Option<f32>,

    /// Disable count and percentage delete circuit breakers for this job.
    #[arg(long, conflicts_with_all = ["max_delete_count", "max_delete_percent"])]
    pub no_delete_limits: bool,

    /// Allow deletions during `--non-interactive` / unattended runs.
    #[arg(long)]
    pub allow_unattended_deletes: bool,

    /// Allow overwriting existing files on non-atomic endpoints without versioning.
    #[arg(long)]
    pub allow_non_atomic_overwrite: bool,

    /// Explicitly confirm creating a destructive `Mirror` job (required in scripts/non-interactive mode).
    #[arg(long)]
    pub confirm_mirror_destructive: bool,

    /// Never prompt for interactive confirmation (fails closed when confirmation is required).
    #[arg(long)]
    pub non_interactive: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync job list`.
#[derive(Debug, Args)]
pub struct JobListArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync job show`.
#[derive(Debug, Args)]
pub struct JobShowArgs {
    /// Job name or job ID.
    pub job: String,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync job update`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobUpdateArgs {
    /// Job name or job ID.
    pub job: String,

    /// Rename the job to a new unique human-readable name.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Synchronization mode (`two-way`, `mirror`, `update`).
    #[arg(long, value_enum)]
    pub mode: Option<ModeArg>,

    /// File comparison strategy.
    #[arg(long, value_enum)]
    pub compare: Option<CompareArg>,

    /// Conflict resolution strategy.
    #[arg(long, value_enum)]
    pub conflict: Option<ConflictArg>,

    /// Symbolic link handling strategy.
    #[arg(long, value_enum)]
    pub symlink: Option<SymlinkArg>,

    /// Post-copy content verification strategy.
    #[arg(long, value_enum)]
    pub verify: Option<VerifyArg>,

    /// Replace include glob patterns (repeatable). Conflicts with `--clear-includes`.
    #[arg(
        long = "include",
        value_name = "GLOB",
        action = clap::ArgAction::Append,
        conflicts_with = "clear_includes"
    )]
    pub includes: Option<Vec<String>>,

    /// Clear all include glob patterns.
    #[arg(long, conflicts_with = "includes")]
    pub clear_includes: bool,

    /// Replace exclude glob patterns (repeatable). Conflicts with `--clear-excludes`.
    #[arg(
        long = "exclude",
        value_name = "GLOB",
        action = clap::ArgAction::Append,
        conflicts_with = "clear_excludes"
    )]
    pub excludes: Option<Vec<String>>,

    /// Clear all exclude glob patterns.
    #[arg(long, conflicts_with = "excludes")]
    pub clear_excludes: bool,

    /// Minimum file size in bytes. Conflicts with `--clear-min-size`.
    #[arg(long, value_name = "BYTES", conflicts_with = "clear_min_size")]
    pub min_size: Option<u64>,

    /// Clear the minimum file size filter.
    #[arg(long, conflicts_with = "min_size")]
    pub clear_min_size: bool,

    /// Maximum file size in bytes. Conflicts with `--clear-max-size`.
    #[arg(long, value_name = "BYTES", conflicts_with = "clear_max_size")]
    pub max_size: Option<u64>,

    /// Clear the maximum file size filter.
    #[arg(long, conflicts_with = "max_size")]
    pub clear_max_size: bool,

    /// Backup versioning policy (`trash:<N>d`, `trash:<folder>:<N>d`, `permanent`, `recycle-bin`).
    #[arg(long, value_name = "SPEC")]
    pub versioning: Option<String>,

    /// Maximum delete count allowed per run without override.
    #[arg(long, value_name = "COUNT")]
    pub max_delete_count: Option<usize>,

    /// Maximum percentage of baseline deleted per run without override (enforced only when the baseline has >= 20 entries).
    #[arg(long, value_name = "PERCENT")]
    pub max_delete_percent: Option<f32>,

    /// Disable count and percentage delete circuit breakers for this job.
    #[arg(long, conflicts_with_all = ["max_delete_count", "max_delete_percent"])]
    pub no_delete_limits: bool,

    /// Allow deletions during `--non-interactive` / unattended runs.
    #[arg(long, conflicts_with = "no_allow_unattended_deletes")]
    pub allow_unattended_deletes: bool,

    /// Disallow deletions during `--non-interactive` / unattended runs.
    #[arg(long, conflicts_with = "allow_unattended_deletes")]
    pub no_allow_unattended_deletes: bool,

    /// Allow overwriting existing files on non-atomic endpoints without versioning.
    #[arg(long, conflicts_with = "no_allow_non_atomic_overwrite")]
    pub allow_non_atomic_overwrite: bool,

    /// Disallow overwriting existing files on non-atomic endpoints without versioning.
    #[arg(long, conflicts_with = "allow_non_atomic_overwrite")]
    pub no_allow_non_atomic_overwrite: bool,

    /// Explicitly confirm switching to destructive `Mirror` mode (required in scripts/non-interactive mode).
    #[arg(long)]
    pub confirm_mirror_destructive: bool,

    /// Never prompt for interactive confirmation (fails closed when confirmation is required).
    #[arg(long)]
    pub non_interactive: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

impl JobUpdateArgs {
    /// Returns `true` if at least one mutable field update flag was explicitly supplied.
    pub const fn has_updates(&self) -> bool {
        self.name.is_some()
            || self.mode.is_some()
            || self.compare.is_some()
            || self.conflict.is_some()
            || self.symlink.is_some()
            || self.verify.is_some()
            || self.includes.is_some()
            || self.clear_includes
            || self.excludes.is_some()
            || self.clear_excludes
            || self.min_size.is_some()
            || self.clear_min_size
            || self.max_size.is_some()
            || self.clear_max_size
            || self.versioning.is_some()
            || self.max_delete_count.is_some()
            || self.max_delete_percent.is_some()
            || self.no_delete_limits
            || self.allow_unattended_deletes
            || self.no_allow_unattended_deletes
            || self.allow_non_atomic_overwrite
            || self.no_allow_non_atomic_overwrite
    }
}

/// Arguments for `sumsync job delete`.
#[derive(Debug, Args)]
pub struct JobDeleteArgs {
    /// Job name or job ID.
    pub job: String,

    /// Skip interactive confirmation prompt (required in non-interactive or scripted runs).
    #[arg(long)]
    pub yes: bool,

    /// Discard unfinished transfer journal recovery rows (`in_progress`, `reconcile_required`,
    /// or `resumable`) and proceed with deletion.
    #[arg(long)]
    pub force: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `--progress` display styles for `plan` / `sync`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ProgressArg {
    /// In-place status line on an interactive stderr, periodic lines otherwise.
    #[default]
    Auto,
    /// In-place status line (periodic lines when stderr is not interactive).
    Bar,
    /// Periodic line-based updates.
    Plain,
    /// No progress; only warnings, errors, and cancellation messages.
    Never,
}

/// Arguments for `sumsync plan`.
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Job name or job ID.
    pub job: String,

    /// Evaluate safety rules as an unattended/non-interactive run.
    #[arg(long)]
    pub non_interactive: bool,

    /// How progress is shown on stderr (ignored with `--json`).
    #[arg(long, value_enum, default_value_t, value_name = "MODE")]
    pub progress: ProgressArg,

    /// Maximum number of concurrent endpoint operations (e.g. parallel remote directory scanning; default: 4).
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONCURRENCY,
        env = "SUMSYNC_CONCURRENCY",
        value_name = "N"
    )]
    pub concurrency: usize,

    /// Include `UnchangedBothSides` entries in detailed decision output.
    #[arg(long)]
    pub verbose: bool,

    /// Override remote endpoint connect timeout in seconds (`1..=600`; overrides profile setting and 30s default).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Override remote/OneDrive per-request / idle-read timeout in seconds (`1..=3600`; overrides profile setting and backend default).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Override remote/OneDrive maximum retry attempts (`0..=20`; `0` disables retries; overrides profile setting and backend default).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file (for remote and cloud jobs).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync sync`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct SyncArgs {
    /// Job name or job ID.
    pub job: String,

    /// Preview planned actions without modifying endpoints or baseline.
    #[arg(long)]
    pub dry_run: bool,

    /// Run in unattended/non-interactive mode (forbidden with `--force-delete-override`).
    #[arg(long)]
    pub non_interactive: bool,

    /// Interactive-only single-run override for `DeleteThresholdExceeded` (forbidden with `--non-interactive`).
    #[arg(long)]
    pub force_delete_override: bool,

    /// Interactive-only single-run confirmation for `PossibleUnmountedRoot` (forbidden with `--non-interactive`).
    #[arg(long)]
    pub confirm_empty_root: bool,

    /// Include `UnchangedBothSides` entries in persisted audit events.
    #[arg(long)]
    pub verbose: bool,

    /// How progress is shown on stderr (ignored with `--json`).
    #[arg(long, value_enum, default_value_t, value_name = "MODE")]
    pub progress: ProgressArg,

    /// Maximum number of independent sync operations executed concurrently (default: 4).
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONCURRENCY,
        env = "SUMSYNC_CONCURRENCY",
        value_name = "N"
    )]
    pub concurrency: usize,

    /// Override remote endpoint connect timeout in seconds (`1..=600`; overrides profile setting and 30s default).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Override remote/OneDrive per-request / idle-read timeout in seconds (`1..=3600`; overrides profile setting and backend default).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Override remote/OneDrive maximum retry attempts (`0..=20`; `0` disables retries; overrides profile setting and backend default).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file (for remote and cloud jobs).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Sync run UUID to inspect.
    pub run_id: String,

    /// Filter audit events by outcome.
    #[arg(long, value_enum)]
    pub outcome: Option<OutcomeArg>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync conflicts list`.
#[derive(Debug, Args)]
pub struct ConflictsListArgs {
    /// Job name or job ID.
    pub job: String,

    /// Inspect conflicts from a specific sync run UUID instead of the latest run.
    #[arg(long, value_name = "RUN_ID")]
    pub run_id: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync conflicts resolve`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ConflictsResolveArgs {
    /// Job name or job ID.
    pub job: String,

    /// Relative path of the single conflicted entry to resolve (conflicts with `--all`).
    #[arg(
        value_name = "PATH",
        conflicts_with = "all",
        required_unless_present = "all"
    )]
    pub path: Option<String>,

    /// Resolve all currently unresolved conflicts for this job (conflicts with `<PATH>`).
    #[arg(long, conflicts_with = "path")]
    pub all: bool,

    /// Conflict resolution strategy (`left`, `right`, `keep-both`, `newer`).
    #[arg(long, value_enum)]
    pub choose: ConflictChoiceArg,

    /// Run in unattended/non-interactive mode (forbidden with `--force-delete-override`).
    #[arg(long)]
    pub non_interactive: bool,

    /// Interactive-only single-run override for `DeleteThresholdExceeded` (forbidden with `--non-interactive`).
    #[arg(long)]
    pub force_delete_override: bool,

    /// Maximum number of independent resolution operations executed concurrently (default: 4).
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONCURRENCY,
        env = "SUMSYNC_CONCURRENCY",
        value_name = "N"
    )]
    pub concurrency: usize,

    /// Path to an encrypted local secret vault file (for remote and cloud jobs).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictChoiceArg {
    Left,
    Right,
    KeepBoth,
    Newer,
}

impl From<ConflictChoiceArg> for ConflictChoice {
    fn from(value: ConflictChoiceArg) -> Self {
        match value {
            ConflictChoiceArg::Left => Self::Left,
            ConflictChoiceArg::Right => Self::Right,
            ConflictChoiceArg::KeepBoth => Self::KeepBoth,
            ConflictChoiceArg::Newer => Self::Newer,
        }
    }
}

/// Arguments for `sumsync versions list`.
#[derive(Debug, Args)]
pub struct VersionsListArgs {
    /// Job name or job ID.
    pub job: String,

    /// Restrict snapshot listing to a single endpoint side (`left` or `right`).
    #[arg(long, value_enum)]
    pub side: Option<SideArg>,

    /// Filter snapshots to an exact canonical relative path or subtree prefix.
    #[arg(long, value_name = "REL_PATH")]
    pub path: Option<String>,

    /// Override remote endpoint connect timeout in seconds (`1..=600`; overrides profile setting and 30s default).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Override remote/OneDrive per-request / idle-read timeout in seconds (`1..=3600`; overrides profile setting and backend default).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Override remote/OneDrive maximum retry attempts (`0..=20`; `0` disables retries; overrides profile setting and backend default).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file (for remote and cloud jobs).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync versions restore`.
#[derive(Debug, Args)]
pub struct VersionsRestoreArgs {
    /// Job name or job ID.
    pub job: String,

    /// Canonical relative path of the versioned file snapshot to restore.
    #[arg(value_name = "REL_PATH")]
    pub rel_path: String,

    /// Target endpoint side (`left` or `right`). Required when matches exist on both sides.
    #[arg(long, value_enum)]
    pub side: Option<SideArg>,

    /// Select a snapshot from a specific sync run ID.
    #[arg(long, value_name = "RUN_ID")]
    pub run_id: Option<String>,

    /// Select a snapshot from a specific operation ID.
    #[arg(long, value_name = "OP_ID")]
    pub op_id: Option<String>,

    /// Restore to an alternate canonical relative destination path instead of `<REL_PATH>`.
    #[arg(long, value_name = "DEST_REL_PATH")]
    pub to: Option<String>,

    /// Preserve any existing destination into a fresh collision-free version slot before overwriting.
    #[arg(long)]
    pub overwrite: bool,

    /// Override remote endpoint connect timeout in seconds (`1..=600`; overrides profile setting and 30s default).
    #[arg(long, value_name = "SECS", value_parser = parse_connect_timeout_secs)]
    pub connect_timeout: Option<u64>,

    /// Override remote/OneDrive per-request / idle-read timeout in seconds (`1..=3600`; overrides profile setting and backend default).
    #[arg(long, value_name = "SECS", value_parser = parse_request_timeout_secs)]
    pub request_timeout: Option<u64>,

    /// Override remote/OneDrive maximum retry attempts (`0..=20`; `0` disables retries; overrides profile setting and backend default).
    #[arg(long, value_name = "COUNT", value_parser = parse_max_retries)]
    pub max_retries: Option<u32>,

    /// Path to an encrypted local secret vault file (for remote and cloud jobs).
    #[arg(long, env = "SUMSYNC_VAULT_PATH", value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// Explicit `0600` keyfile to unlock the encrypted local secret vault instead of OS keyring.
    #[arg(long, value_name = "PATH")]
    pub keyfile: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `sumsync versions history`.
#[derive(Debug, Args)]
pub struct VersionsHistoryArgs {
    /// Job name or job ID.
    pub job: String,

    /// Restrict restore history to a single endpoint side (`left` or `right`).
    #[arg(long, value_enum, conflicts_with = "restore_id")]
    pub side: Option<SideArg>,

    /// Filter restore history to records whose source or destination path equals or descends from `<REL_PATH>`.
    #[arg(long, value_name = "REL_PATH", conflicts_with = "restore_id")]
    pub path: Option<String>,

    /// Restrict restore history to a single terminal status (`completed`, `aborted`, or `failed`).
    #[arg(long, value_enum, conflicts_with = "restore_id")]
    pub status: Option<RestoreStatusArg>,

    /// Cap the number of newest-first restore records returned (`>= 1`).
    #[arg(
        long,
        value_name = "N",
        value_parser = parse_positive_limit,
        conflicts_with = "restore_id"
    )]
    pub limit: Option<usize>,

    /// Inspect a single restore record by UUID in full detail (conflicts with `--side`, `--path`, `--status`, and `--limit`).
    #[arg(
        long,
        value_name = "RESTORE_ID",
        conflicts_with_all = ["side", "path", "status", "limit"]
    )]
    pub restore_id: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RestoreStatusArg {
    Completed,
    Aborted,
    Failed,
}

impl From<RestoreStatusArg> for RestoreStatus {
    fn from(value: RestoreStatusArg) -> Self {
        match value {
            RestoreStatusArg::Completed => Self::Completed,
            RestoreStatusArg::Aborted => Self::Aborted,
            RestoreStatusArg::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SideArg {
    Left,
    Right,
}

impl From<SideArg> for Side {
    fn from(value: SideArg) -> Self {
        match value {
            SideArg::Left => Self::Left,
            SideArg::Right => Self::Right,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ModeArg {
    TwoWay,
    Mirror,
    Update,
}

impl From<ModeArg> for SyncMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::TwoWay => Self::TwoWay,
            ModeArg::Mirror => Self::Mirror,
            ModeArg::Update => Self::Update,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompareArg {
    HashIfAvailable,
    TimeAndSize,
    ContentHashAlways,
}

impl From<CompareArg> for CompareMethod {
    fn from(value: CompareArg) -> Self {
        match value {
            CompareArg::HashIfAvailable => Self::HashIfAvailable,
            CompareArg::TimeAndSize => Self::TimeAndSize,
            CompareArg::ContentHashAlways => Self::ContentHashAlways,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ConflictArg {
    MarkForReview,
    KeepBothRename,
    PreferLeft,
    PreferRight,
    PreferNewerMtime,
}

impl From<ConflictArg> for ConflictPolicy {
    fn from(value: ConflictArg) -> Self {
        match value {
            ConflictArg::MarkForReview => Self::MarkForReview,
            ConflictArg::KeepBothRename => Self::KeepBothRename,
            ConflictArg::PreferLeft => Self::PreferLeft,
            ConflictArg::PreferRight => Self::PreferRight,
            ConflictArg::PreferNewerMtime => Self::PreferNewerMtime,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SymlinkArg {
    Skip,
    Follow,
    PreserveIfSupported,
}

impl From<SymlinkArg> for SymlinkPolicy {
    fn from(value: SymlinkArg) -> Self {
        match value {
            SymlinkArg::Skip => Self::Skip,
            SymlinkArg::Follow => Self::Follow,
            SymlinkArg::PreserveIfSupported => Self::PreserveIfSupported,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum VerifyArg {
    StreamHash,
    VerifyReadBack,
    SizeOnly,
}

impl From<VerifyArg> for VerifyPolicy {
    fn from(value: VerifyArg) -> Self {
        match value {
            VerifyArg::StreamHash => Self::StreamHash,
            VerifyArg::VerifyReadBack => Self::VerifyReadBack,
            VerifyArg::SizeOnly => Self::SizeOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutcomeArg {
    Planned,
    Executed,
    Skipped,
    Conflict,
    Blocked,
    Failed,
}

impl From<OutcomeArg> for AuditOutcome {
    fn from(value: OutcomeArg) -> Self {
        match value {
            OutcomeArg::Planned => Self::Planned,
            OutcomeArg::Executed => Self::Executed,
            OutcomeArg::Skipped => Self::Skipped,
            OutcomeArg::Conflict => Self::Conflict,
            OutcomeArg::Blocked => Self::Blocked,
            OutcomeArg::Failed => Self::Failed,
        }
    }
}

/// Parses and fail-closed validates `--connect-timeout <SECS>` (`1..=600` seconds).
pub fn parse_connect_timeout_secs(raw: &str) -> Result<u64, String> {
    let secs: u64 = raw.trim().parse().map_err(|_| {
        format!(
            "invalid --connect-timeout value '{raw}': expected an integer between 1 and 600 seconds"
        )
    })?;
    validate_connect_timeout_secs(secs).map_err(|err| err.to_string())?;
    Ok(secs)
}

/// Parses and fail-closed validates `--request-timeout <SECS>` (`1..=3600` seconds).
pub fn parse_request_timeout_secs(raw: &str) -> Result<u64, String> {
    let secs: u64 = raw.trim().parse().map_err(|_| {
        format!(
            "invalid --request-timeout value '{raw}': expected an integer between 1 and 3600 seconds"
        )
    })?;
    validate_request_timeout_secs(secs).map_err(|err| err.to_string())?;
    Ok(secs)
}

/// Parses and fail-closed validates `--max-retries <COUNT>` (`0..=20` attempts; `0` disables retries).
pub fn parse_max_retries(raw: &str) -> Result<u32, String> {
    let count: u32 = raw.trim().parse().map_err(|_| {
        format!("invalid --max-retries value '{raw}': expected an integer between 0 and 20")
    })?;
    validate_max_retries(count).map_err(|err| err.to_string())?;
    Ok(count)
}

pub fn parse_positive_limit(raw: &str) -> Result<usize, String> {
    let value: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid --limit value '{raw}': expected an integer >= 1"))?;
    if value == 0 {
        return Err("--limit must be >= 1".to_owned());
    }
    Ok(value)
}

/// Parses `--versioning` CLI specifications:
/// - `permanent` -> [`VersioningPolicy::PermanentDelete`]
/// - `recycle-bin` -> [`VersioningPolicy::OsRecycleBin`]
/// - `trash:<N>d` -> [`VersioningPolicy::MoveToTrashFolder`] with `.sumsync-versions` and `N` days
/// - `trash:<folder>:<N>d` -> [`VersioningPolicy::MoveToTrashFolder`] with custom `<folder>` and `N` days
pub fn parse_versioning_spec(spec: &str) -> Result<VersioningPolicy, String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("permanent") {
        return Ok(VersioningPolicy::PermanentDelete);
    }
    if trimmed.eq_ignore_ascii_case("recycle-bin") || trimmed.eq_ignore_ascii_case("recycle_bin") {
        return Ok(VersioningPolicy::OsRecycleBin);
    }
    if trimmed.len() >= 6 && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"trash:") {
        let rest = &trimmed[6..];
        let parts: Vec<&str> = rest.split(':').collect();
        let (folder_name, days_raw) = match parts.as_slice() {
            [days] => (DEFAULT_VERSIONS_FOLDER.to_owned(), *days),
            [folder, days] => ((*folder).to_owned(), *days),
            _ => {
                return Err(format!(
                    "invalid --versioning spec '{spec}': expected 'trash:<N>d', 'trash:<folder>:<N>d', 'permanent', or 'recycle-bin'"
                ));
            }
        };
        let days_str = days_raw.strip_suffix(['d', 'D']).unwrap_or(days_raw);
        let retention_days: u32 = days_str.parse().map_err(|_| {
            format!("invalid retention days '{days_raw}' in --versioning spec '{spec}'")
        })?;
        let policy = VersioningPolicy::MoveToTrashFolder {
            folder_name,
            retention_days,
        };
        policy.validate().map_err(|err| err.to_string())?;
        return Ok(policy);
    }

    Err(format!(
        "invalid --versioning spec '{spec}': expected 'trash:<N>d', 'trash:<folder>:<N>d', 'permanent', or 'recycle-bin'"
    ))
}

/// Resolves the state database path from `--state-db` / `SUMSYNC_STATE_DB` or OS default locations.
pub fn resolve_state_db_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data)
                .join("sumsync")
                .join("state.db");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("sumsync")
                .join("state.db");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("sumsync").join("state.db");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("sumsync")
                .join("state.db");
        }
    }

    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(".sumsync").join("state.db");
    }

    PathBuf::from(".sumsync").join("state.db")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the first internal roadmap reference (`Step <digit>` or `v0.<digit>`) found in
    /// `text`, if any.
    fn find_roadmap_reference(text: &str) -> Option<String> {
        ["Step ", "v0."].iter().find_map(|marker| {
            text.match_indices(marker).find_map(|(idx, _)| {
                let rest = &text[idx + marker.len()..];
                rest.starts_with(|c: char| c.is_ascii_digit()).then(|| {
                    let suffix: String = rest.chars().take(3).collect();
                    format!("{marker}{suffix}")
                })
            })
        })
    }

    /// User-facing `--help` text MUST NOT reference internal roadmap milestones (`Step 8d`,
    /// `v0.4`, ...): they are meaningless to end users and go stale as soon as the milestone
    /// ships. Describe current behavior instead.
    #[test]
    fn help_text_has_no_internal_roadmap_references() {
        fn walk(cmd: &mut clap::Command, path: &str, offenders: &mut Vec<String>) {
            let path = format!("{path} {}", cmd.get_name());
            let help = cmd.render_long_help().to_string();
            if let Some(found) = find_roadmap_reference(&help) {
                offenders.push(format!("`{}` help mentions `{found}`", path.trim()));
            }
            for sub in cmd.get_subcommands_mut() {
                walk(sub, &path, offenders);
            }
        }

        let mut cmd = <Cli as clap::CommandFactory>::command();
        cmd.build();
        let mut offenders = Vec::new();
        walk(&mut cmd, "", &mut offenders);
        assert!(offenders.is_empty(), "{}", offenders.join("\n"));
    }

    #[test]
    fn roadmap_reference_detection() {
        assert_eq!(
            find_roadmap_reference("lands in Step 8d."),
            Some("Step 8d.".to_owned())
        );
        assert_eq!(
            find_roadmap_reference("since v0.4"),
            Some("v0.4".to_owned())
        );
        assert_eq!(find_roadmap_reference("Step back; v0.x"), None);
    }

    /// Strips any trailing `#[cfg(test)] mod tests { ... }` section so source scans inspect
    /// only production CLI code (help text, error/status messages, and JSON `message` fields).
    fn strip_cfg_test_tail(source: &str) -> &str {
        source
            .find("#[cfg(test)]")
            .map_or(source, |idx| &source[..idx])
    }

    /// Ensures runtime CLI error/status/JSON messages in `apps/sumsync-cli/src/*.rs` never leak
    /// internal roadmap milestones (`Step 8x`, `v0.x`) or describe shipped backends as
    /// unavailable.
    #[test]
    fn runtime_messages_have_no_internal_roadmap_references() {
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let stale_phrases = ["not yet available", "not yet implemented", "currently s3"];
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(&src_dir).expect("read apps/sumsync-cli/src") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let content = std::fs::read_to_string(&path).expect("read source file");
            let prod = strip_cfg_test_tail(&content);
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("?");
            for (idx, line) in prod.lines().enumerate() {
                if let Some(found) = find_roadmap_reference(line) {
                    offenders.push(format!("{name}:{}: mentions `{found}`", idx + 1));
                }
                let lower = line.to_ascii_lowercase();
                for phrase in stale_phrases {
                    if lower.contains(phrase) {
                        offenders.push(format!("{name}:{}: mentions `{phrase}`", idx + 1));
                    }
                }
            }
        }
        assert!(offenders.is_empty(), "{}", offenders.join("\n"));
    }

    #[test]
    fn parses_versioning_specs() {
        assert_eq!(
            parse_versioning_spec("trash:30d").unwrap(),
            VersioningPolicy::MoveToTrashFolder {
                folder_name: DEFAULT_VERSIONS_FOLDER.to_owned(),
                retention_days: 30,
            }
        );
        assert_eq!(
            parse_versioning_spec("trash:.archive:7d").unwrap(),
            VersioningPolicy::MoveToTrashFolder {
                folder_name: ".archive".to_owned(),
                retention_days: 7,
            }
        );
        assert_eq!(
            parse_versioning_spec("permanent").unwrap(),
            VersioningPolicy::PermanentDelete
        );
        assert_eq!(
            parse_versioning_spec("recycle-bin").unwrap(),
            VersioningPolicy::OsRecycleBin
        );
        assert!(parse_versioning_spec("trash:0d").is_err());
        assert!(parse_versioning_spec("trash:../escape:10d").is_err());
        assert!(parse_versioning_spec("bogus").is_err());
        // Multi-byte UTF-8 input where byte index 6 splits a char must return Err, never panic.
        assert!(parse_versioning_spec("aééé").is_err());
        assert_eq!(
            parse_versioning_spec("TRASH:14D").unwrap(),
            VersioningPolicy::MoveToTrashFolder {
                folder_name: DEFAULT_VERSIONS_FOLDER.to_owned(),
                retention_days: 14,
            }
        );
    }

    #[test]
    fn parses_job_update_args_and_detects_noop() {
        let parsed = Cli::try_parse_from([
            "sumsync",
            "job",
            "update",
            "Home-Backup",
            "--include",
            "*.rs",
            "--include",
            "*.md",
            "--clear-excludes",
            "--min-size",
            "128",
            "--clear-max-size",
            "--allow-unattended-deletes",
            "--no-allow-non-atomic-overwrite",
        ])
        .unwrap();

        let Command::Job {
            action: JobCommand::Update(args),
        } = parsed.command
        else {
            panic!("expected job update command");
        };
        assert!(args.has_updates());
        assert_eq!(args.job, "Home-Backup");
        assert_eq!(
            args.includes,
            Some(vec!["*.rs".to_owned(), "*.md".to_owned()])
        );
        assert!(args.clear_excludes);
        assert_eq!(args.excludes, None);
        assert_eq!(args.min_size, Some(128));
        assert!(args.clear_max_size);
        assert!(args.allow_unattended_deletes);
        assert!(args.no_allow_non_atomic_overwrite);

        // No mutable flags -> `has_updates()` is false even with `--json` / `--confirm-mirror-destructive`.
        let noop = Cli::try_parse_from([
            "sumsync",
            "job",
            "update",
            "Home-Backup",
            "--json",
            "--non-interactive",
            "--confirm-mirror-destructive",
        ])
        .unwrap();
        let Command::Job {
            action: JobCommand::Update(noop_args),
        } = noop.command
        else {
            panic!("expected job update command");
        };
        assert!(!noop_args.has_updates());
        assert_eq!(noop_args.includes, None);
        assert_eq!(noop_args.excludes, None);
    }

    #[test]
    fn job_update_rejects_immutable_endpoints_and_conflicting_flags() {
        // Immutable endpoints (`--left` / `--right`) MUST be rejected by clap.
        assert!(
            Cli::try_parse_from(["sumsync", "job", "update", "Home", "--left", "local:///a"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["sumsync", "job", "update", "Home", "--right", "local:///b"])
                .is_err()
        );

        // Mutually exclusive flag pairs MUST be rejected by clap.
        let conflicting_cases: &[&[&str]] = &[
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--include",
                "*.rs",
                "--clear-includes",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--exclude",
                "*.tmp",
                "--clear-excludes",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--min-size",
                "10",
                "--clear-min-size",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--max-size",
                "10",
                "--clear-max-size",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--no-delete-limits",
                "--max-delete-count",
                "10",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--no-delete-limits",
                "--max-delete-percent",
                "25",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--allow-unattended-deletes",
                "--no-allow-unattended-deletes",
            ],
            &[
                "sumsync",
                "job",
                "update",
                "Home",
                "--allow-non-atomic-overwrite",
                "--no-allow-non-atomic-overwrite",
            ],
        ];
        for bad_args in conflicting_cases {
            assert!(
                Cli::try_parse_from(*bad_args).is_err(),
                "expected conflict error for {bad_args:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_conflicts_list_and_resolve_and_rejects_invalid_combinations() {
        let list_latest = Cli::try_parse_from(["sumsync", "conflicts", "list", "Home"]).unwrap();
        let Command::Conflicts {
            action: ConflictsCommand::List(list_args),
        } = list_latest.command
        else {
            panic!("expected conflicts list");
        };
        assert_eq!(list_args.job, "Home");
        assert_eq!(list_args.run_id, None);
        assert!(!list_args.json);

        let list_run = Cli::try_parse_from([
            "sumsync",
            "conflicts",
            "list",
            "Home",
            "--run-id",
            "run-123",
            "--json",
        ])
        .unwrap();
        let Command::Conflicts {
            action: ConflictsCommand::List(list_run_args),
        } = list_run.command
        else {
            panic!("expected conflicts list");
        };
        assert_eq!(list_run_args.run_id.as_deref(), Some("run-123"));
        assert!(list_run_args.json);

        let resolve_single = Cli::try_parse_from([
            "sumsync",
            "conflicts",
            "resolve",
            "Home",
            "docs/notes.txt",
            "--choose",
            "keep-both",
            "--json",
        ])
        .unwrap();
        let Command::Conflicts {
            action: ConflictsCommand::Resolve(single_args),
        } = resolve_single.command
        else {
            panic!("expected conflicts resolve");
        };
        assert_eq!(single_args.job, "Home");
        assert_eq!(single_args.path.as_deref(), Some("docs/notes.txt"));
        assert!(!single_args.all);
        assert_eq!(single_args.choose, ConflictChoiceArg::KeepBoth);
        assert!(single_args.json);

        let resolve_all = Cli::try_parse_from([
            "sumsync",
            "conflicts",
            "resolve",
            "Home",
            "--all",
            "--choose",
            "newer",
            "--non-interactive",
        ])
        .unwrap();
        let Command::Conflicts {
            action: ConflictsCommand::Resolve(all_args),
        } = resolve_all.command
        else {
            panic!("expected conflicts resolve");
        };
        assert!(all_args.all);
        assert_eq!(all_args.path, None);
        assert_eq!(all_args.choose, ConflictChoiceArg::Newer);
        assert!(all_args.non_interactive);

        // Invalid combinations rejected by clap:
        let bad_cases: &[&[&str]] = &[
            // Both `<path>` and `--all`
            &[
                "sumsync",
                "conflicts",
                "resolve",
                "Home",
                "a.txt",
                "--all",
                "--choose",
                "left",
            ],
            // Neither `<path>` nor `--all`
            &[
                "sumsync",
                "conflicts",
                "resolve",
                "Home",
                "--choose",
                "left",
            ],
            // Missing `--choose`
            &["sumsync", "conflicts", "resolve", "Home", "a.txt"],
            // Unsupported `--choose` value
            &[
                "sumsync",
                "conflicts",
                "resolve",
                "Home",
                "a.txt",
                "--choose",
                "mark-for-review",
            ],
        ];
        for bad in bad_cases {
            assert!(
                Cli::try_parse_from(*bad).is_err(),
                "expected parse error for {bad:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_remote_add_protocols_and_rejects_plain_secret_args() {
        // sftp: exactly one auth method; --key requires a path.
        let sftp_key = Cli::try_parse_from([
            "sumsync",
            "remote",
            "add",
            "sftp",
            "--name",
            "home-nas",
            "--host",
            "nas.local",
            "--user",
            "backup",
            "--key",
            "/home/user/.ssh/id_ed25519",
            "--base-path",
            "/volume1/sync",
            "--accept-new-host-key",
            "--json",
        ])
        .unwrap();
        let Command::Remote {
            action:
                RemoteCommand::Add {
                    protocol: RemoteAddProtocol::Sftp(args),
                },
        } = sftp_key.command
        else {
            panic!("expected remote add sftp");
        };
        assert_eq!(args.common.name, "home-nas");
        assert_eq!(args.host, "nas.local");
        assert_eq!(args.port, DEFAULT_SFTP_PORT);
        assert_eq!(args.user, "backup");
        assert!(args.key.is_some());
        assert!(!args.agent);
        assert!(!args.password_stdin);
        assert!(args.accept_new_host_key);
        assert!(args.common.json);

        // Default SMB port is 445.
        let smb = Cli::try_parse_from([
            "sumsync",
            "remote",
            "add",
            "smb",
            "--name",
            "nas",
            "--host",
            "nas.local",
            "--share",
            "data",
            "--user",
            "backup",
            "--password-stdin",
        ])
        .unwrap();
        let Command::Remote {
            action:
                RemoteCommand::Add {
                    protocol: RemoteAddProtocol::Smb(args),
                },
        } = smb.command
        else {
            panic!("expected remote add smb");
        };
        assert_eq!(args.port, DEFAULT_SMB_PORT);
        assert!(args.password_stdin);
        // SMB signing is required by default unless --no-require-signing is passed.
        assert!(!args.no_require_signing);
        assert!(!args.require_encryption);

        // s3 requires bucket/region/access-key-id and accepts --secret-stdin.
        let s3 = Cli::try_parse_from([
            "sumsync",
            "remote",
            "add",
            "s3",
            "--name",
            "minio",
            "--bucket",
            "backups",
            "--region",
            "us-east-1",
            "--endpoint",
            "http://127.0.0.1:9000",
            "--access-key-id",
            "minioadmin",
            "--path-style",
            "--allow-insecure-http",
            "--secret-stdin",
            "--json",
        ])
        .unwrap();
        let Command::Remote {
            action:
                RemoteCommand::Add {
                    protocol: RemoteAddProtocol::S3(args),
                },
        } = s3.command
        else {
            panic!("expected remote add s3");
        };
        assert_eq!(args.bucket, "backups");
        assert_eq!(args.region, "us-east-1");
        assert_eq!(args.endpoint.as_deref(), Some("http://127.0.0.1:9000"));
        assert_eq!(args.access_key_id, "minioadmin");
        assert!(args.path_style);
        assert!(args.allow_insecure_http);
        assert!(args.secret_stdin);

        // webdav requires --url.
        let webdav = Cli::try_parse_from([
            "sumsync",
            "remote",
            "add",
            "webdav",
            "--name",
            "cloud",
            "--url",
            "https://dav.example.com",
            "--user",
            "alice",
            "--password-stdin",
        ])
        .unwrap();
        let Command::Remote {
            action:
                RemoteCommand::Add {
                    protocol: RemoteAddProtocol::WebDav(args),
                },
        } = webdav.command
        else {
            panic!("expected remote add webdav");
        };
        assert_eq!(args.url, "https://dav.example.com");
        assert_eq!(args.user.as_deref(), Some("alice"));

        // Plain `--password <value>` CLI arguments MUST NOT exist (secret-argument ban).
        assert!(
            Cli::try_parse_from([
                "sumsync",
                "remote",
                "add",
                "smb",
                "--name",
                "nas",
                "--host",
                "h",
                "--share",
                "s",
                "--user",
                "u",
                "--password",
                "hunter2",
            ])
            .is_err()
        );

        // sftp requires exactly one auth method.
        assert!(
            Cli::try_parse_from([
                "sumsync", "remote", "add", "sftp", "--name", "nas", "--host", "h", "--user", "u",
            ])
            .is_err(),
            "sftp add without an auth method must fail"
        );
        assert!(
            Cli::try_parse_from([
                "sumsync", "remote", "add", "sftp", "--name", "nas", "--host", "h", "--user", "u",
                "--key", "/k", "--agent",
            ])
            .is_err(),
            "combining --key and --agent must fail"
        );
    }

    #[test]
    fn parses_remote_list_show_test_remove() {
        let list = Cli::try_parse_from([
            "sumsync",
            "remote",
            "list",
            "--protocol",
            "webdav",
            "--json",
        ])
        .unwrap();
        let Command::Remote {
            action: RemoteCommand::List(args),
        } = list.command
        else {
            panic!("expected remote list");
        };
        assert_eq!(args.protocol, Some(RemoteProtocolArg::WebDav));
        assert!(args.json);

        let show =
            Cli::try_parse_from(["sumsync", "remote", "show", "home-nas", "--json"]).unwrap();
        let Command::Remote {
            action: RemoteCommand::Show(args),
        } = show.command
        else {
            panic!("expected remote show");
        };
        assert_eq!(args.name, "home-nas");

        let test = Cli::try_parse_from([
            "sumsync",
            "remote",
            "test",
            "home-nas",
            "--keyfile",
            "vault.key",
            "--json",
        ])
        .unwrap();
        let Command::Remote {
            action: RemoteCommand::Test(args),
        } = test.command
        else {
            panic!("expected remote test");
        };
        assert_eq!(args.name, "home-nas");
        assert_eq!(
            args.keyfile.as_deref(),
            Some(std::path::Path::new("vault.key"))
        );

        let remove = Cli::try_parse_from([
            "sumsync", "remote", "remove", "home-nas", "--force", "--json",
        ])
        .unwrap();
        let Command::Remote {
            action: RemoteCommand::Remove(args),
        } = remove.command
        else {
            panic!("expected remote remove");
        };
        assert_eq!(args.name, "home-nas");
        assert!(args.force);

        // `remote list --protocol bogus` is rejected by clap.
        assert!(Cli::try_parse_from(["sumsync", "remote", "list", "--protocol", "ftp"]).is_err());
        // Protocol filter maps onto the shared crate enum.
        assert_eq!(
            RemoteProtocol::from(RemoteProtocolArg::S3),
            RemoteProtocol::S3
        );
    }

    #[test]
    fn parses_versions_list_and_restore_flags() {
        let list = Cli::try_parse_from([
            "sumsync",
            "versions",
            "list",
            "Home-Backup",
            "--side",
            "right",
            "--path",
            "docs/report.txt",
            "--connect-timeout",
            "15",
            "--request-timeout",
            "45",
            "--max-retries",
            "2",
            "--vault",
            "/tmp/vault.ssv",
            "--keyfile",
            "/tmp/vault.key",
            "--json",
        ])
        .unwrap();
        let Command::Versions {
            action: VersionsCommand::List(list_args),
        } = list.command
        else {
            panic!("expected versions list");
        };
        assert_eq!(list_args.job, "Home-Backup");
        assert_eq!(list_args.side, Some(SideArg::Right));
        assert_eq!(list_args.path.as_deref(), Some("docs/report.txt"));
        assert_eq!(list_args.connect_timeout, Some(15));
        assert_eq!(list_args.request_timeout, Some(45));
        assert_eq!(list_args.max_retries, Some(2));
        assert_eq!(
            list_args.vault.as_deref(),
            Some(std::path::Path::new("/tmp/vault.ssv"))
        );
        assert_eq!(
            list_args.keyfile.as_deref(),
            Some(std::path::Path::new("/tmp/vault.key"))
        );
        assert!(list_args.json);

        let restore = Cli::try_parse_from([
            "sumsync",
            "versions",
            "restore",
            "Home-Backup",
            "docs/report.txt",
            "--side",
            "left",
            "--run-id",
            "run-42",
            "--op-id",
            "op-7",
            "--to",
            "recovered/report.txt",
            "--overwrite",
            "--connect-timeout",
            "20",
            "--request-timeout",
            "90",
            "--max-retries",
            "0",
            "--vault",
            "/tmp/vault.ssv",
            "--keyfile",
            "/tmp/vault.key",
            "--json",
        ])
        .unwrap();
        let Command::Versions {
            action: VersionsCommand::Restore(restore_args),
        } = restore.command
        else {
            panic!("expected versions restore");
        };
        assert_eq!(restore_args.job, "Home-Backup");
        assert_eq!(restore_args.rel_path, "docs/report.txt");
        assert_eq!(restore_args.side, Some(SideArg::Left));
        assert_eq!(restore_args.run_id.as_deref(), Some("run-42"));
        assert_eq!(restore_args.op_id.as_deref(), Some("op-7"));
        assert_eq!(restore_args.to.as_deref(), Some("recovered/report.txt"));
        assert!(restore_args.overwrite);
        assert_eq!(restore_args.connect_timeout, Some(20));
        assert_eq!(restore_args.request_timeout, Some(90));
        assert_eq!(restore_args.max_retries, Some(0));
        assert_eq!(
            restore_args.vault.as_deref(),
            Some(std::path::Path::new("/tmp/vault.ssv"))
        );
        assert_eq!(
            restore_args.keyfile.as_deref(),
            Some(std::path::Path::new("/tmp/vault.key"))
        );
        assert!(restore_args.json);

        // Invalid `--side` and missing `<rel-path>` rejected by clap.
        assert!(
            Cli::try_parse_from(["sumsync", "versions", "list", "Home", "--side", "both"]).is_err()
        );
        assert!(Cli::try_parse_from(["sumsync", "versions", "restore", "Home"]).is_err());
    }

    #[test]
    fn parses_plan_concurrency_flag() {
        let default_plan = Cli::try_parse_from(["sumsync", "plan", "Home-Backup"]).unwrap();
        let Command::Plan(default_args) = default_plan.command else {
            panic!("expected plan command");
        };
        assert_eq!(default_args.concurrency, DEFAULT_MAX_CONCURRENCY);

        let custom_plan =
            Cli::try_parse_from(["sumsync", "plan", "Home-Backup", "--concurrency", "8"]).unwrap();
        let Command::Plan(custom_args) = custom_plan.command else {
            panic!("expected plan command");
        };
        assert_eq!(custom_args.concurrency, 8);

        assert!(
            Cli::try_parse_from(["sumsync", "plan", "Home-Backup", "--concurrency", "abc"])
                .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_connect_timeout_and_rejects_out_of_range_values() {
        // Accepted across all four `remote add` protocols.
        for (argv, expected) in [
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--connect-timeout",
                    "45",
                ],
                Some(45),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "webdav",
                    "--name",
                    "dav",
                    "--url",
                    "https://dav.example.com",
                    "--connect-timeout",
                    "1",
                ],
                Some(1),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "s3",
                    "--name",
                    "s3p",
                    "--bucket",
                    "b",
                    "--region",
                    "us-east-1",
                    "--access-key-id",
                    "AKIA",
                    "--secret-stdin",
                    "--connect-timeout",
                    "600",
                ],
                Some(600),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "smb",
                    "--name",
                    "smbp",
                    "--host",
                    "nas.local",
                    "--share",
                    "data",
                    "--user",
                    "u",
                    "--password-stdin",
                    "--connect-timeout",
                    "90",
                ],
                Some(90),
            ),
        ] {
            let parsed = Cli::try_parse_from(argv).expect("valid --connect-timeout must parse");
            let Command::Remote {
                action: RemoteCommand::Add { protocol },
            } = parsed.command
            else {
                panic!("expected remote add");
            };
            let actual = match protocol {
                RemoteAddProtocol::Sftp(a) => a.common.connect_timeout,
                RemoteAddProtocol::WebDav(a) => a.common.connect_timeout,
                RemoteAddProtocol::S3(a) => a.common.connect_timeout,
                RemoteAddProtocol::Smb(a) => a.common.connect_timeout,
            };
            assert_eq!(actual, expected);
        }

        // Accepted on `remote test`, `plan`, and `sync`.
        let Command::Remote {
            action: RemoteCommand::Test(test_args),
        } = Cli::try_parse_from([
            "sumsync",
            "remote",
            "test",
            "nas",
            "--connect-timeout",
            "60",
        ])
        .unwrap()
        .command
        else {
            panic!("expected remote test");
        };
        assert_eq!(test_args.connect_timeout, Some(60));

        let Command::Plan(plan_args) =
            Cli::try_parse_from(["sumsync", "plan", "Home-Backup", "--connect-timeout", "120"])
                .unwrap()
                .command
        else {
            panic!("expected plan");
        };
        assert_eq!(plan_args.connect_timeout, Some(120));

        let Command::Sync(sync_args) =
            Cli::try_parse_from(["sumsync", "sync", "Home-Backup", "--connect-timeout", "180"])
                .unwrap()
                .command
        else {
            panic!("expected sync");
        };
        assert_eq!(sync_args.connect_timeout, Some(180));

        // Fail-closed rejection of 0, >600, negative, and non-numeric values across commands.
        for bad in ["0", "601", "9999", "-5", "abc"] {
            assert!(
                Cli::try_parse_from([
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--connect-timeout",
                    bad,
                ])
                .is_err(),
                "remote add must reject --connect-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(
                    ["sumsync", "remote", "test", "nas", "--connect-timeout", bad,]
                )
                .is_err(),
                "remote test must reject --connect-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "plan", "Home", "--connect-timeout", bad]).is_err(),
                "plan must reject --connect-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "sync", "Home", "--connect-timeout", bad]).is_err(),
                "sync must reject --connect-timeout {bad}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_request_timeout_and_rejects_out_of_range_values() {
        // Accepted across all four `remote add` protocols.
        for (argv, expected) in [
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--request-timeout",
                    "120",
                ],
                Some(120),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "webdav",
                    "--name",
                    "dav",
                    "--url",
                    "https://dav.example.com",
                    "--request-timeout",
                    "1",
                ],
                Some(1),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "s3",
                    "--name",
                    "bucket",
                    "--bucket",
                    "b",
                    "--region",
                    "us-east-1",
                    "--access-key-id",
                    "AKIA",
                    "--request-timeout",
                    "3600",
                ],
                Some(3_600),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "smb",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--share",
                    "data",
                    "--user",
                    "u",
                    "--request-timeout",
                    "90",
                ],
                Some(90),
            ),
        ] {
            let cli = Cli::try_parse_from(argv).expect("valid --request-timeout");
            let Command::Remote {
                action: RemoteCommand::Add { protocol },
            } = cli.command
            else {
                panic!("expected remote add");
            };
            let actual = match protocol {
                RemoteAddProtocol::Sftp(a) => a.common.request_timeout,
                RemoteAddProtocol::WebDav(a) => a.common.request_timeout,
                RemoteAddProtocol::S3(a) => a.common.request_timeout,
                RemoteAddProtocol::Smb(a) => a.common.request_timeout,
            };
            assert_eq!(actual, expected);
        }

        // Accepted on `remote test`, `plan`, and `sync`.
        let Command::Remote {
            action: RemoteCommand::Test(test_args),
        } = Cli::try_parse_from([
            "sumsync",
            "remote",
            "test",
            "nas",
            "--request-timeout",
            "90",
        ])
        .unwrap()
        .command
        else {
            panic!("expected remote test");
        };
        assert_eq!(test_args.request_timeout, Some(90));

        let Command::Plan(plan_args) =
            Cli::try_parse_from(["sumsync", "plan", "Home-Backup", "--request-timeout", "240"])
                .unwrap()
                .command
        else {
            panic!("expected plan");
        };
        assert_eq!(plan_args.request_timeout, Some(240));

        let Command::Sync(sync_args) = Cli::try_parse_from([
            "sumsync",
            "sync",
            "Home-Backup",
            "--request-timeout",
            "3600",
        ])
        .unwrap()
        .command
        else {
            panic!("expected sync");
        };
        assert_eq!(sync_args.request_timeout, Some(3_600));

        // Fail-closed rejection of 0, >3600, negative, and non-numeric values across commands.
        for bad in ["0", "3601", "99999", "-5", "abc"] {
            assert!(
                Cli::try_parse_from([
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--request-timeout",
                    bad,
                ])
                .is_err(),
                "remote add must reject --request-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(
                    ["sumsync", "remote", "test", "nas", "--request-timeout", bad,]
                )
                .is_err(),
                "remote test must reject --request-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "plan", "Home", "--request-timeout", bad]).is_err(),
                "plan must reject --request-timeout {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "sync", "Home", "--request-timeout", bad]).is_err(),
                "sync must reject --request-timeout {bad}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_max_retries_and_rejects_out_of_range_values() {
        // Accepted across all four `remote add` protocols (including 0 fast-fail and upper bound 20).
        for (argv, expected) in [
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--max-retries",
                    "0",
                ],
                Some(0),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "webdav",
                    "--name",
                    "dav",
                    "--url",
                    "https://dav.example.com",
                    "--max-retries",
                    "8",
                ],
                Some(8),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "s3",
                    "--name",
                    "arc",
                    "--bucket",
                    "b",
                    "--region",
                    "us-east-1",
                    "--access-key-id",
                    "AKIA",
                    "--secret-stdin",
                    "--max-retries",
                    "20",
                ],
                Some(20),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "smb",
                    "--name",
                    "smb",
                    "--host",
                    "nas.local",
                    "--share",
                    "data",
                    "--user",
                    "u",
                    "--password-stdin",
                    "--max-retries",
                    "1",
                ],
                Some(1),
            ),
            (
                vec![
                    "sumsync",
                    "remote",
                    "add",
                    "webdav",
                    "--name",
                    "dav-default",
                    "--url",
                    "https://dav.example.com",
                ],
                None,
            ),
        ] {
            let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed {argv:?}: {e}"));
            let Command::Remote {
                action: RemoteCommand::Add { protocol },
            } = cli.command
            else {
                panic!("expected remote add");
            };
            let actual = match protocol {
                RemoteAddProtocol::Sftp(a) => a.common.max_retries,
                RemoteAddProtocol::WebDav(a) => a.common.max_retries,
                RemoteAddProtocol::S3(a) => a.common.max_retries,
                RemoteAddProtocol::Smb(a) => a.common.max_retries,
            };
            assert_eq!(actual, expected, "argv={argv:?}");
        }

        // Accepted on `remote test`, `plan`, and `sync` (including `0` and `20`).
        let Command::Remote {
            action: RemoteCommand::Test(test_args),
        } = Cli::try_parse_from(["sumsync", "remote", "test", "nas", "--max-retries", "0"])
            .unwrap()
            .command
        else {
            panic!("expected remote test");
        };
        assert_eq!(test_args.max_retries, Some(0));

        let Command::Plan(plan_args) =
            Cli::try_parse_from(["sumsync", "plan", "Home-Backup", "--max-retries", "10"])
                .unwrap()
                .command
        else {
            panic!("expected plan");
        };
        assert_eq!(plan_args.max_retries, Some(10));

        let Command::Sync(sync_args) =
            Cli::try_parse_from(["sumsync", "sync", "Home-Backup", "--max-retries", "20"])
                .unwrap()
                .command
        else {
            panic!("expected sync");
        };
        assert_eq!(sync_args.max_retries, Some(20));

        // Fail-closed rejection of >20, negative, empty, and non-numeric values across commands.
        for bad in ["21", "999", "-1", "abc", ""] {
            assert!(
                Cli::try_parse_from([
                    "sumsync",
                    "remote",
                    "add",
                    "sftp",
                    "--name",
                    "nas",
                    "--host",
                    "nas.local",
                    "--user",
                    "u",
                    "--agent",
                    "--max-retries",
                    bad,
                ])
                .is_err(),
                "remote add must reject --max-retries {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "remote", "test", "nas", "--max-retries", bad])
                    .is_err(),
                "remote test must reject --max-retries {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "plan", "Home", "--max-retries", bad]).is_err(),
                "plan must reject --max-retries {bad}"
            );
            assert!(
                Cli::try_parse_from(["sumsync", "sync", "Home", "--max-retries", bad]).is_err(),
                "sync must reject --max-retries {bad}"
            );
        }
    }

    #[test]
    fn parses_versions_history_flags_and_rejects_conflicts() {
        let Command::Versions {
            action: VersionsCommand::History(args),
        } = Cli::try_parse_from([
            "sumsync",
            "versions",
            "history",
            "Home-Backup",
            "--side",
            "right",
            "--path",
            "docs",
            "--status",
            "completed",
            "--limit",
            "25",
            "--json",
        ])
        .unwrap()
        .command
        else {
            panic!("expected versions history");
        };
        assert_eq!(args.job, "Home-Backup");
        assert_eq!(args.side, Some(SideArg::Right));
        assert_eq!(args.path.as_deref(), Some("docs"));
        assert_eq!(args.status, Some(RestoreStatusArg::Completed));
        assert_eq!(args.limit, Some(25));
        assert_eq!(args.restore_id, None);
        assert!(args.json);

        let Command::Versions {
            action: VersionsCommand::History(detail),
        } = Cli::try_parse_from([
            "sumsync",
            "versions",
            "history",
            "Home-Backup",
            "--restore-id",
            "11111111-2222-3333-4444-555555555555",
            "--json",
        ])
        .unwrap()
        .command
        else {
            panic!("expected versions history detail");
        };
        assert_eq!(
            detail.restore_id.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert!(detail.json);

        // Conflicting list filters with `--restore-id` and `--limit 0` must fail closed.
        for bad in [
            vec![
                "sumsync",
                "versions",
                "history",
                "Home",
                "--restore-id",
                "r1",
                "--side",
                "left",
            ],
            vec![
                "sumsync",
                "versions",
                "history",
                "Home",
                "--restore-id",
                "r1",
                "--path",
                "docs",
            ],
            vec![
                "sumsync",
                "versions",
                "history",
                "Home",
                "--restore-id",
                "r1",
                "--status",
                "aborted",
            ],
            vec![
                "sumsync",
                "versions",
                "history",
                "Home",
                "--restore-id",
                "r1",
                "--limit",
                "5",
            ],
            vec!["sumsync", "versions", "history", "Home", "--limit", "0"],
            vec!["sumsync", "versions", "history", "Home", "--limit", "-1"],
        ] {
            assert!(
                Cli::try_parse_from(bad.clone()).is_err(),
                "expected clap parse error for {bad:?}"
            );
        }
    }
}
