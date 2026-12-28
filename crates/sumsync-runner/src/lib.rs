#![forbid(unsafe_code)]
//! Execution orchestrator for **SumSync** (`docs/specs/runner.md`, `docs/specs/state.md` §7.3,
//! `docs/specs/security.md` §9.2–§9.3).
//!
//! Coordinates:
//! - Two-layer single-host locking (`fs4` OS exclusive lock acquired before SQLite
//!   monotonic `fencing_token` lease + heartbeat)
//! - Header-authenticated AEAD `ChaCha20-Poly1305` upload-session envelopes (`crypto`)
//! - Headless `systemd` `LoadCredential=` / `0600` keyfile unlock and encrypted local
//!   `SecretStore` vault (`vault`)
//! - Fresh endpoint scan and bounded two-pass hash comparison loop (`HashIfAvailable` default)
//! - `TwoWay`, `Mirror`, and `Update` execution with safety gating
//! - Grouped `ReplaceSubtree + Copy` (`action_group_id`) atomic baseline commits
//! - `PreCommitHook` source stability guard and conditional target preconditions
//! - `StreamHash` / `VerifyReadBack` / `SizeOnly` post-copy verification
//! - Collision-free versioning before destructive operations and post-run retention cleanup
//! - Structured [`sumsync_model::ExecutionEvent`] stream

pub mod conflicts;
pub mod crypto;
pub mod delta;
pub mod endpoint_config;
pub mod error;
pub mod events;
pub mod executor;
pub mod lock;
pub mod planner;
pub mod reconcile;
pub mod vault;
pub mod versions;

mod stream;
mod versioning;

pub use conflicts::{
    ConflictChoice, ConflictListOutcome, ConflictResolveOutcome, ConflictSelection, ListedConflict,
    ResolveConflictsOptions, list_job_conflicts, resolve_endpoint_conflicts, resolve_job_conflicts,
    resolve_job_conflicts_with_endpoints,
};
pub use sumsync_state::{RestoreStatus, VersionRestoreRecord};
pub use versions::{
    ListVersionRestoreHistoryOptions, ListVersionsOptions, RestoreVersionOptions,
    VersionListOutcome, VersionRestoreHistoryOutcome, VersionRestoreOutcome, VersionSnapshot,
    list_endpoint_versions, list_job_versions, list_version_restore_history,
    restore_endpoint_version, restore_job_version,
};

pub use crypto::{
    AdoptedUploadSession, CryptoError, EnvelopeHeader, UPLOAD_SESSION_KEYRING_SECRET_KEY,
    UploadSessionCipher,
};
pub use delta::{DeltaMergeResult, IndexedRemoteItem, PreparedDeltaMerge, prepare_delta_merge};
pub use endpoint_config::EndpointConfig;
pub use error::RunnerError;
pub use events::{EventCallback, EventEmitter};
pub use executor::{
    DEFAULT_MAX_CONCURRENCY, SyncOptions, SyncOutcome, UploadSessionProtector, plan_job,
    plan_job_with_endpoints, resolve_job, sync_endpoints, sync_job, sync_job_with_endpoints,
};
pub use lock::OsJobLock;
pub use planner::{PlanOutcome, ScanCounts, plan_endpoints};
pub use reconcile::ReconciliationOutcome;
pub use sumsync_state::RetentionPolicy;
pub use vault::{
    DEFAULT_SYSTEMD_CREDENTIAL_NAME, DaemonUnlockSource, EncryptedFileSecretStore, KEYFILE_ENV,
    MAX_KEYFILE_BYTES, MAX_VAULT_FILE_BYTES, MIN_KEYFILE_BYTES, ResolvedUnlockKey,
    SYSTEMD_CREDENTIALS_DIR_ENV, UnlockSourceKind, VAULT_FORMAT_VERSION, VAULT_MAGIC, VaultError,
    VaultMasterKey,
};
