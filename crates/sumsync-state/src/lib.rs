#![deny(unsafe_code)]
//! Persistent SQLite WAL state store, forward-only schema migrations, monotonic fencing-token
//! leases, canonical 3-way baseline, remote delta index, and 9-state crash-recovery transfer
//! journal for **SumSync**.
//!
//! # Guarantees
//! - Every connection enforces `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`,
//!   `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000`.
//! - Forward-only migrations take a SQLite Online Backup (`state.db.bak.v<N>`) before upgrading
//!   an existing database and refuse to open databases newer than [`CURRENT_SCHEMA_VERSION`].
//! - State directories, `state.db`, WAL/SHM sidecars, and pre-migration backups are hardened
//!   owner-only (`0700`/`0600` on Unix; protected owner-only DACLs on Windows). All Win32 FFI
//!   is isolated inside the `#[cfg(windows)]` `win_dacl` submodule.
//! - All sync-time SQLite mutations execute inside `BEGIN IMMEDIATE` after verifying the caller's
//!   `(job_id, owner_id, fencing_token)` lease against `job_locks`.
//! - Unlocking retains the `job_locks` row (`owner_id = NULL`) so `fencing_token` never resets.
//! - Encrypted upload session URLs (`upload_session_url_enc`) are redacted from `Debug` output
//!   and guaranteed to be `NULL` on all terminal `transfer_journal` statuses.

pub mod error;
pub mod permissions;
pub mod schema;
pub mod store;
pub mod types;

#[cfg(windows)]
mod win_dacl;

#[cfg(test)]
mod tests;

pub use error::StateError;
pub use schema::{BUSY_TIMEOUT_MS, CURRENT_SCHEMA_VERSION};
pub use store::{StateStore, is_lease_expired};
pub use types::{
    AuditInsertStats, BaselineMutation, DEFAULT_LEASE_TTL_MS, EndpointCursor,
    IncompleteGroupJournalTransition, JobLease, JobLockRecord, JobRecord, NewAuditEvent, NewJob,
    NewJournalEntry, NewVersionRestore, PruneStats, RemoteItemRecord, RestoreStatus,
    RetentionPolicy, RunAuditEvent, RunStatus, SchemaMigrationRecord, SyncRun, SyncRunCounters,
    TransferJournalEntry, UpsertRemoteItem, VersionRestoreFilter, VersionRestoreRecord,
    is_terminal_journal_status, is_valid_journal_transition,
};
