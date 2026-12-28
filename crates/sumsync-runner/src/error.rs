//! Typed errors returned by `sumsync-runner`.

use std::path::PathBuf;

use sumsync_model::{ConfigError, EntryKind, PathError, RelPath, SafetyViolation, Side};
use sumsync_state::StateError;
use sumsync_storage::StorageError;
use thiserror::Error;

use crate::crypto::CryptoError;
use crate::vault::VaultError;

/// Errors returned by [`crate`] planning, locking, and execution workflows.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Referenced sync job does not exist in the state database.
    #[error("job not found: {0}")]
    JobNotFound(String),

    /// Referenced sync run does not exist in the state database.
    #[error("sync run not found: {0}")]
    RunNotFound(String),

    /// Referenced sync run belongs to a different job than requested.
    #[error(
        "sync run '{run_id}' does not belong to job '{expected_job_id}' (belongs to '{actual_job_id}')"
    )]
    RunJobMismatch {
        run_id: String,
        expected_job_id: String,
        actual_job_id: String,
    },

    /// Referenced version restore record does not exist in the state database.
    #[error("version restore record not found: {0}")]
    RestoreNotFound(String),

    /// Referenced version restore record belongs to a different job than requested.
    #[error(
        "version restore '{restore_id}' does not belong to job '{expected_job_id}' (belongs to '{actual_job_id}')"
    )]
    RestoreJobMismatch {
        restore_id: String,
        expected_job_id: String,
        actual_job_id: String,
    },

    /// Requested path is not currently in conflict on live endpoints.
    #[error("conflict not found at path '{0}' (already resolved or absent)")]
    ConflictNotFound(RelPath),

    /// No version snapshot matched the requested path and filters.
    #[error(
        "version snapshot not found for path '{rel_path}'{}",
        format_version_filters(*side, run_id.as_deref(), op_id.as_deref())
    )]
    VersionNotFound {
        rel_path: RelPath,
        side: Option<Side>,
        run_id: Option<String>,
        op_id: Option<String>,
    },

    /// Matching version snapshots exist on both Left and Right and `--side` was omitted.
    #[error(
        "ambiguous version snapshot for '{rel_path}': found {left_count} match(es) on left and {right_count} match(es) on right; specify --side left or --side right"
    )]
    AmbiguousVersionSide {
        rel_path: RelPath,
        left_count: usize,
        right_count: usize,
    },

    /// Multiple matching version snapshots exist on the target side without deterministic disambiguation.
    #[error("ambiguous version snapshot for '{rel_path}' on {side:?} ({matches} matches): {hint}")]
    AmbiguousVersionSelection {
        rel_path: RelPath,
        side: Side,
        matches: usize,
        hint: String,
    },

    /// Restore destination already exists and `--overwrite` was not supplied.
    #[error(
        "destination '{path}' already exists on {side:?}; pass --overwrite to preserve the existing entry in a fresh version slot, or --to <dest-rel-path> to restore to another path"
    )]
    DestinationExists { path: RelPath, side: Side },

    /// Matched snapshot is not a regular file and cannot be restored via `write_stream`.
    #[error(
        "cannot restore version snapshot '{rel_path}' of kind {kind:?} (only regular file snapshots are restorable)"
    )]
    UnsupportedSnapshotKind { rel_path: RelPath, kind: EntryKind },

    /// Another process or active run currently holds the OS exclusive lock for this job.
    #[error("job '{job_id}' is already running (exclusive OS lock held)")]
    JobAlreadyRunning { job_id: String },

    /// SQLite fencing lease was lost or superseded during execution.
    #[error("fencing lease lost for job '{job_id}' (token {fencing_token})")]
    LeaseLost { job_id: String, fencing_token: i64 },

    /// Endpoint-baked job configuration changed before lock acquisition; retry with a fresh load.
    #[error(
        "job '{job_id}' configuration changed before lock acquisition ({fields}); retry to rebuild endpoints with updated settings"
    )]
    ConfigChanged { job_id: String, fields: String },

    /// Invalid or mutually exclusive execution flags were requested.
    #[error("invalid execution options: {0}")]
    InvalidFlags(String),

    /// Endpoint URI is malformed or empty.
    #[error("invalid endpoint URI '{uri}': {reason}")]
    InvalidEndpointUri { uri: String, reason: String },

    /// Endpoint scheme or kind is not supported in this build. The message carries the
    /// context-specific detail (offending scheme/URI, supported alternatives, or workaround
    /// hints); this variant adds no build-scoped claims of its own.
    #[error("unsupported endpoint: {0}")]
    UnsupportedEndpoint(String),

    /// Execution was blocked by one or more run-level safety violations or run-blocking issues.
    #[error("sync blocked by safety guardrails: {reason}")]
    SafetyBlocked {
        violations: Vec<SafetyViolation>,
        reason: String,
    },

    /// Required content hashes could not be resolved during the two-pass planning loop.
    #[error("failed to resolve required content hashes: {0}")]
    HashResolutionFailed(String),

    /// Execution was cooperatively cancelled via [`tokio_util::sync::CancellationToken`].
    #[error("sync cancelled")]
    Cancelled,

    /// AEAD upload-session envelope or keyring cryptographic error.
    #[error("upload session crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Headless unlock or encrypted local vault error.
    #[error("secret vault error: {0}")]
    Vault(#[from] VaultError),

    /// Underlying persistent state store error.
    #[error("state store error: {0}")]
    State(#[from] StateError),

    /// Underlying storage endpoint error.
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    /// Job policy validation error.
    #[error("invalid job configuration: {0}")]
    Config(#[from] ConfigError),

    /// Relative path validation error.
    #[error("invalid path: {0}")]
    Path(#[from] PathError),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Local filesystem I/O error (e.g., lock directory or version retention cleanup).
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl RunnerError {
    /// Maps a [`StateError`] into a [`RunnerError`], elevating [`StateError::LeaseLost`]
    /// directly to [`RunnerError::LeaseLost`].
    pub fn from_state(err: StateError) -> Self {
        match err {
            StateError::LeaseLost {
                job_id,
                fencing_token,
            } => Self::LeaseLost {
                job_id,
                fencing_token,
            },
            other => Self::State(other),
        }
    }
}

fn format_version_filters(side: Option<Side>, run_id: Option<&str>, op_id: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(side) = side {
        let label = match side {
            Side::Left => "left",
            Side::Right => "right",
        };
        parts.push(format!("side={label}"));
    }
    if let Some(run_id) = run_id {
        parts.push(format!("run_id={run_id}"));
    }
    if let Some(op_id) = op_id {
        parts.push(format!("op_id={op_id}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}
