//! Typed state records, lifecycle helpers, and policy structs persisted in `sumsync-state`.

use std::fmt;

use serde::{Deserialize, Serialize};
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CompareMethod, ConflictPolicy, ContentHash,
    DecisionReason, EntryKind, ExpectedEntryState, HashAlgorithm, JobConfig, JournalStatus,
    RelPath, RemoteItemMetadata, Side, SymlinkPolicy, SyncMode, VerifyPolicy,
};

use crate::error::StateError;

/// Default lease TTL in milliseconds (`30s` per `docs/specs/state.md` §7.2).
pub const DEFAULT_LEASE_TTL_MS: i64 = 30_000;

/// Applied schema migration row from `schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub version: u32,
    pub app_version: String,
    pub applied_at_ms: i64,
}

/// Lifecycle status of a `sync_runs` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Planned,
    Reconciling,
    Running,
    Completed,
    Aborted,
    Failed,
}

impl RunStatus {
    /// Returns the canonical `snake_case` SQL string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Reconciling => "reconciling",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }

    /// Parses the canonical `snake_case` SQL string representation.
    pub fn from_db_str(value: &str) -> Result<Self, StateError> {
        match value {
            "planned" => Ok(Self::Planned),
            "reconciling" => Ok(Self::Reconciling),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "aborted" => Ok(Self::Aborted),
            "failed" => Ok(Self::Failed),
            other => Err(StateError::CorruptData(format!(
                "unknown sync_runs.status value: `{other}`"
            ))),
        }
    }

    /// Returns `true` for terminal run statuses (`Completed`, `Aborted`, `Failed`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Aborted | Self::Failed)
    }
}

/// Returns `true` if `status` is a terminal `transfer_journal` status whose encrypted upload
/// session URL MUST always be cleared (`NULL`).
pub const fn is_terminal_journal_status(status: JournalStatus) -> bool {
    matches!(
        status,
        JournalStatus::Superseded
            | JournalStatus::Reconciled
            | JournalStatus::Done
            | JournalStatus::Failed
            | JournalStatus::Aborted
    )
}

/// Returns `true` if transitioning a `transfer_journal` row from `from` to `to` is valid
/// under the 9-state crash-recovery lifecycle (`docs/specs/state.md` §7.4).
pub const fn is_valid_journal_transition(from: JournalStatus, to: JournalStatus) -> bool {
    matches!(
        (from, to),
        (
            JournalStatus::Pending,
            JournalStatus::InProgress | JournalStatus::Aborted | JournalStatus::Failed
        ) | (
            JournalStatus::InProgress,
            JournalStatus::Done
                | JournalStatus::Failed
                | JournalStatus::Aborted
                | JournalStatus::Resumable
                | JournalStatus::ReconcileRequired
        ) | (
            JournalStatus::ReconcileRequired,
            JournalStatus::Reconciled
                | JournalStatus::Resumable
                | JournalStatus::Aborted
                | JournalStatus::Failed
        ) | (
            JournalStatus::Resumable,
            JournalStatus::Superseded | JournalStatus::Aborted | JournalStatus::Failed
        )
    )
}

/// Persisted job configuration row from `jobs`.
///
/// Endpoint configs (`left_endpoint_json`, `right_endpoint_json`) MUST contain only non-secret
/// metadata (referencing keyring/vault `account_id`s rather than raw credentials).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub name: String,
    pub config: JobConfig,
    pub left_endpoint_json: String,
    pub right_endpoint_json: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Input payload for creating a new job row in `jobs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewJob {
    pub job_id: String,
    pub name: String,
    pub config: JobConfig,
    pub left_endpoint_json: String,
    pub right_endpoint_json: String,
    pub now_ms: i64,
}

/// Snapshot of a `job_locks` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobLockRecord {
    pub job_id: String,
    pub fencing_token: i64,
    pub owner_id: Option<String>,
    pub acquired_at_ms: Option<i64>,
    pub heartbeat_at_ms: Option<i64>,
    pub lease_ttl_ms: i64,
}

/// Active monotonic fencing lease required to authorize all fenced SQLite state mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobLease {
    pub job_id: String,
    pub owner_id: String,
    pub fencing_token: i64,
    pub acquired_at_ms: i64,
    pub lease_ttl_ms: i64,
}

/// Persisted delta/scan cursor and root identity for one side of a job (`endpoint_cursors`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointCursor {
    pub job_id: String,
    pub side: Side,
    pub delta_cursor: Option<String>,
    pub root_item_id: Option<String>,
    pub root_fingerprint: Option<String>,
    pub last_full_scan_ms: Option<i64>,
}

/// Persisted remote item row from `remote_item_index`.
///
/// `rel_path` is `None` for out-of-scope ancestor chains tracked above `root_item_id` so folder
/// moves into or out of a subfolder sync root can be reconstructed accurately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteItemRecord {
    pub job_id: String,
    pub side: Side,
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub rel_path: Option<RelPath>,
    pub metadata: RemoteItemMetadata,
}

/// Input payload for upserting a `remote_item_index` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRemoteItem {
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub rel_path: Option<RelPath>,
    pub metadata: RemoteItemMetadata,
}

/// Summary counters recorded on a `sync_runs` row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRunCounters {
    pub unchanged_count: u64,
    pub files_copied: u64,
    pub files_moved: u64,
    pub files_deleted: u64,
    pub conflicts_count: u64,
    pub bytes_transferred: u64,
}

/// Persisted execution run record from `sync_runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRun {
    pub run_id: String,
    pub job_id: String,
    pub fencing_token: i64,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub status: RunStatus,
    pub counters: SyncRunCounters,
    pub error_summary: Option<String>,
}

/// Persisted two-phase intent record from `transfer_journal`.
///
/// Custom `Debug` implementation redacts `upload_session_url_enc` to uphold secret hygiene.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferJournalEntry {
    pub run_id: String,
    pub job_id: String,
    pub op_index: u64,
    pub op_id: String,
    pub action_group_id: Option<String>,
    pub resumed_from_op_id: Option<String>,
    pub fencing_token: i64,
    pub rel_path: RelPath,
    pub action: Action,
    pub status: JournalStatus,
    pub source_pre_state: Option<ExpectedEntryState>,
    pub target_pre_state: Option<ExpectedEntryState>,
    pub expected_size: Option<u64>,
    pub expected_hash: Option<ContentHash>,
    pub upload_session_url_enc: Option<Vec<u8>>,
    pub session_expires_ms: Option<i64>,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

impl fmt::Debug for TransferJournalEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let enc_display = self
            .upload_session_url_enc
            .as_ref()
            .map(|bytes| format!("<redacted {} bytes>", bytes.len()));
        f.debug_struct("TransferJournalEntry")
            .field("run_id", &self.run_id)
            .field("job_id", &self.job_id)
            .field("op_index", &self.op_index)
            .field("op_id", &self.op_id)
            .field("action_group_id", &self.action_group_id)
            .field("resumed_from_op_id", &self.resumed_from_op_id)
            .field("fencing_token", &self.fencing_token)
            .field("rel_path", &self.rel_path)
            .field("action", &self.action)
            .field("status", &self.status)
            .field("source_pre_state", &self.source_pre_state)
            .field("target_pre_state", &self.target_pre_state)
            .field("expected_size", &self.expected_size)
            .field("expected_hash", &self.expected_hash)
            .field("upload_session_url_enc", &enc_display)
            .field("session_expires_ms", &self.session_expires_ms)
            .field("bytes_transferred", &self.bytes_transferred)
            .field("total_bytes", &self.total_bytes)
            .field("last_error", &self.last_error)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Input payload for inserting a new `transfer_journal` row under an active [`JobLease`].
///
/// `job_id` and `fencing_token` are automatically populated from the active [`JobLease`].
/// Custom `Debug` implementation redacts `upload_session_url_enc`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewJournalEntry {
    pub run_id: String,
    pub op_index: u64,
    pub op_id: String,
    pub action_group_id: Option<String>,
    pub resumed_from_op_id: Option<String>,
    pub rel_path: RelPath,
    pub action: Action,
    pub status: JournalStatus,
    pub source_pre_state: Option<ExpectedEntryState>,
    pub target_pre_state: Option<ExpectedEntryState>,
    pub expected_size: Option<u64>,
    pub expected_hash: Option<ContentHash>,
    pub upload_session_url_enc: Option<Vec<u8>>,
    pub session_expires_ms: Option<i64>,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

impl fmt::Debug for NewJournalEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let enc_display = self
            .upload_session_url_enc
            .as_ref()
            .map(|bytes| format!("<redacted {} bytes>", bytes.len()));
        f.debug_struct("NewJournalEntry")
            .field("run_id", &self.run_id)
            .field("op_index", &self.op_index)
            .field("op_id", &self.op_id)
            .field("action_group_id", &self.action_group_id)
            .field("resumed_from_op_id", &self.resumed_from_op_id)
            .field("rel_path", &self.rel_path)
            .field("action", &self.action)
            .field("status", &self.status)
            .field("source_pre_state", &self.source_pre_state)
            .field("target_pre_state", &self.target_pre_state)
            .field("expected_size", &self.expected_size)
            .field("expected_hash", &self.expected_hash)
            .field("upload_session_url_enc", &enc_display)
            .field("session_expires_ms", &self.session_expires_ms)
            .field("bytes_transferred", &self.bytes_transferred)
            .field("total_bytes", &self.total_bytes)
            .field("last_error", &self.last_error)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Atomic baseline change applied alongside a completed or reconciled journal operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineMutation {
    /// Insert or replace a verified `baseline_entries` row.
    Upsert(BaselineEntry),
    /// Remove a deleted or forgotten `baseline_entries` row.
    Delete(RelPath),
    /// Refresh only `left_file_id` / `right_file_id` and `synced_at_ms` (`RefreshFileIdOnly`).
    RefreshFileIds {
        path: RelPath,
        left_file_id: Option<String>,
        right_file_id: Option<String>,
        synced_at_ms: i64,
    },
}

/// Journal row transition applied atomically when finalizing an incomplete compound
/// `action_group_id` during Startup Reconciliation (`docs/specs/state.md` §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncompleteGroupJournalTransition<'a> {
    /// Transition the row to terminal `Aborted` or `Failed` (clearing upload session URL/expiry).
    Terminal {
        op_id: &'a str,
        status: JournalStatus,
        last_error: Option<&'a str>,
    },
    /// Preserve an existing valid unexpired upload session (`status = 'resumable'`).
    Resumable {
        op_id: &'a str,
        session_expires_ms: i64,
        bytes_transferred: u64,
        last_error: Option<&'a str>,
    },
}

/// Persisted per-path audit event row from `run_audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAuditEvent {
    pub run_id: String,
    pub seq: u64,
    pub rel_path: RelPath,
    pub decision_reason: DecisionReason,
    pub action_summary: Option<String>,
    pub outcome: AuditOutcome,
    pub detail_json: Option<String>,
    pub timestamp_ms: i64,
}

/// Input payload for recording a per-path audit event in `run_audit_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub seq: u64,
    pub rel_path: RelPath,
    pub decision_reason: DecisionReason,
    pub action_summary: Option<String>,
    pub outcome: AuditOutcome,
    pub detail_json: Option<String>,
    pub timestamp_ms: i64,
}

/// Counts returned by [`crate::StateStore::record_audit_events`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditInsertStats {
    /// Number of audit rows written to `run_audit_events`.
    pub inserted: usize,
    /// Number of `UnchangedBothSides` events omitted because verbose diagnostics were disabled.
    pub omitted_unchanged: usize,
}

/// Retention policy governing maintenance pruning of historical `sync_runs`, `transfer_journal`,
/// `run_audit_events`, and `version_restores` (`docs/SPEC.md` §13: default 90 days / 200 records).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Maximum age in days for terminal runs and restore history rows before becoming eligible for pruning.
    pub retention_days: u32,
    /// Maximum number of recent terminal runs (and recent restore history rows) retained per job.
    pub max_runs: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_days: 90,
            max_runs: 200,
        }
    }
}

/// Summary returned by [`crate::StateStore::prune_history`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    /// Number of eligible terminal `sync_runs` pruned (cascading their journal and audit rows).
    pub runs_deleted: usize,
    /// Number of eligible `version_restores` rows pruned.
    pub restores_deleted: usize,
}

/// Terminal outcome of a persisted version snapshot restore (`version_restores`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreStatus {
    Completed,
    Aborted,
    Failed,
}

impl RestoreStatus {
    /// Returns the canonical `snake_case` SQL string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }

    /// Parses the canonical `snake_case` SQL string representation.
    pub fn from_db_str(value: &str) -> Result<Self, StateError> {
        match value {
            "completed" => Ok(Self::Completed),
            "aborted" => Ok(Self::Aborted),
            "failed" => Ok(Self::Failed),
            other => Err(StateError::CorruptData(format!(
                "unknown version_restores.status value: `{other}`"
            ))),
        }
    }
}

/// Persisted audit record of a version snapshot restore (`version_restores`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRestoreRecord {
    pub restore_id: String,
    pub job_id: String,
    pub side: Side,
    pub version_folder: String,
    pub source_run_id: String,
    pub source_op_id: String,
    pub source_timestamp_ms: i64,
    pub source_rel_path: RelPath,
    pub dest_rel_path: RelPath,
    pub status: RestoreStatus,
    pub overwritten: bool,
    pub preserved_existing_path: Option<RelPath>,
    pub bytes_written: u64,
    pub verified_hash: Option<ContentHash>,
    pub journal_run_id: Option<String>,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub error_summary: Option<String>,
}

/// Input payload for inserting a new `version_restores` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewVersionRestore {
    pub restore_id: String,
    pub job_id: String,
    pub side: Side,
    pub version_folder: String,
    pub source_run_id: String,
    pub source_op_id: String,
    pub source_timestamp_ms: i64,
    pub source_rel_path: RelPath,
    pub dest_rel_path: RelPath,
    pub status: RestoreStatus,
    pub overwritten: bool,
    pub preserved_existing_path: Option<RelPath>,
    pub bytes_written: u64,
    pub verified_hash: Option<ContentHash>,
    pub journal_run_id: Option<String>,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub error_summary: Option<String>,
}

/// Query filter for [`crate::StateStore::list_version_restores`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionRestoreFilter {
    /// Restrict results to a single endpoint side (`left` or `right`).
    pub side: Option<Side>,
    /// Match records where either `source_rel_path` or `dest_rel_path` equals this path or is a
    /// strict segment-boundary descendant of it.
    pub path: Option<RelPath>,
    /// Restrict results to a single terminal [`RestoreStatus`].
    pub status: Option<RestoreStatus>,
    /// Optional cap on the number of newest-first records returned (must be `>= 1` when `Some`).
    pub limit: Option<usize>,
}

// --- Canonical snake_case SQL conversion helpers for `sumsync-model` enums ---

pub(crate) const fn sync_mode_to_str(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::TwoWay => "two_way",
        SyncMode::Mirror => "mirror",
        SyncMode::Update => "update",
    }
}

pub(crate) fn sync_mode_from_str(value: &str) -> Result<SyncMode, StateError> {
    match value {
        "two_way" => Ok(SyncMode::TwoWay),
        "mirror" => Ok(SyncMode::Mirror),
        "update" => Ok(SyncMode::Update),
        other => Err(StateError::CorruptData(format!(
            "unknown jobs.mode value: `{other}`"
        ))),
    }
}

pub(crate) const fn compare_method_to_str(method: CompareMethod) -> &'static str {
    match method {
        CompareMethod::TimeAndSize => "time_and_size",
        CompareMethod::HashIfAvailable => "hash_if_available",
        CompareMethod::ContentHashAlways => "content_hash_always",
    }
}

pub(crate) fn compare_method_from_str(value: &str) -> Result<CompareMethod, StateError> {
    match value {
        "time_and_size" => Ok(CompareMethod::TimeAndSize),
        "hash_if_available" => Ok(CompareMethod::HashIfAvailable),
        "content_hash_always" => Ok(CompareMethod::ContentHashAlways),
        other => Err(StateError::CorruptData(format!(
            "unknown jobs.compare_method value: `{other}`"
        ))),
    }
}

pub(crate) const fn conflict_policy_to_str(policy: ConflictPolicy) -> &'static str {
    match policy {
        ConflictPolicy::MarkForReview => "mark_for_review",
        ConflictPolicy::KeepBothRename => "keep_both_rename",
        ConflictPolicy::PreferLeft => "prefer_left",
        ConflictPolicy::PreferRight => "prefer_right",
        ConflictPolicy::PreferNewerMtime => "prefer_newer_mtime",
    }
}

pub(crate) fn conflict_policy_from_str(value: &str) -> Result<ConflictPolicy, StateError> {
    match value {
        "mark_for_review" => Ok(ConflictPolicy::MarkForReview),
        "keep_both_rename" => Ok(ConflictPolicy::KeepBothRename),
        "prefer_left" => Ok(ConflictPolicy::PreferLeft),
        "prefer_right" => Ok(ConflictPolicy::PreferRight),
        "prefer_newer_mtime" => Ok(ConflictPolicy::PreferNewerMtime),
        other => Err(StateError::CorruptData(format!(
            "unknown jobs.conflict_policy value: `{other}`"
        ))),
    }
}

pub(crate) const fn symlink_policy_to_str(policy: SymlinkPolicy) -> &'static str {
    match policy {
        SymlinkPolicy::Skip => "skip",
        SymlinkPolicy::Follow => "follow",
        SymlinkPolicy::PreserveIfSupported => "preserve_if_supported",
    }
}

pub(crate) fn symlink_policy_from_str(value: &str) -> Result<SymlinkPolicy, StateError> {
    match value {
        "skip" => Ok(SymlinkPolicy::Skip),
        "follow" => Ok(SymlinkPolicy::Follow),
        "preserve_if_supported" => Ok(SymlinkPolicy::PreserveIfSupported),
        other => Err(StateError::CorruptData(format!(
            "unknown jobs.symlink_policy value: `{other}`"
        ))),
    }
}

pub(crate) const fn verify_policy_to_str(policy: VerifyPolicy) -> &'static str {
    match policy {
        VerifyPolicy::StreamHash => "stream_hash",
        VerifyPolicy::VerifyReadBack => "verify_read_back",
        VerifyPolicy::SizeOnly => "size_only",
    }
}

pub(crate) fn verify_policy_from_str(value: &str) -> Result<VerifyPolicy, StateError> {
    match value {
        "stream_hash" => Ok(VerifyPolicy::StreamHash),
        "verify_read_back" => Ok(VerifyPolicy::VerifyReadBack),
        "size_only" => Ok(VerifyPolicy::SizeOnly),
        other => Err(StateError::CorruptData(format!(
            "unknown jobs.verify_policy value: `{other}`"
        ))),
    }
}

pub(crate) const fn side_to_str(side: Side) -> &'static str {
    match side {
        Side::Left => "left",
        Side::Right => "right",
    }
}

pub(crate) fn side_from_str(value: &str) -> Result<Side, StateError> {
    match value {
        "left" => Ok(Side::Left),
        "right" => Ok(Side::Right),
        other => Err(StateError::CorruptData(format!(
            "unknown side value: `{other}`"
        ))),
    }
}

pub(crate) const fn entry_kind_to_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink => "symlink",
    }
}

pub(crate) fn entry_kind_from_str(value: &str) -> Result<EntryKind, StateError> {
    match value {
        "file" => Ok(EntryKind::File),
        "directory" => Ok(EntryKind::Directory),
        "symlink" => Ok(EntryKind::Symlink),
        other => Err(StateError::CorruptData(format!(
            "unknown entry kind value: `{other}`"
        ))),
    }
}

pub(crate) const fn hash_alg_to_str(alg: HashAlgorithm) -> &'static str {
    match alg {
        HashAlgorithm::Blake3 => "blake3",
        HashAlgorithm::QuickXor => "quick_xor",
        HashAlgorithm::Sha256 => "sha256",
    }
}

pub(crate) fn hash_alg_from_str(value: &str) -> Result<HashAlgorithm, StateError> {
    match value {
        "blake3" => Ok(HashAlgorithm::Blake3),
        "quick_xor" => Ok(HashAlgorithm::QuickXor),
        "sha256" => Ok(HashAlgorithm::Sha256),
        other => Err(StateError::CorruptData(format!(
            "unknown hash algorithm value: `{other}`"
        ))),
    }
}

pub(crate) const fn journal_status_to_str(status: JournalStatus) -> &'static str {
    match status {
        JournalStatus::Pending => "pending",
        JournalStatus::InProgress => "in_progress",
        JournalStatus::ReconcileRequired => "reconcile_required",
        JournalStatus::Resumable => "resumable",
        JournalStatus::Superseded => "superseded",
        JournalStatus::Reconciled => "reconciled",
        JournalStatus::Done => "done",
        JournalStatus::Failed => "failed",
        JournalStatus::Aborted => "aborted",
    }
}

pub(crate) fn journal_status_from_str(value: &str) -> Result<JournalStatus, StateError> {
    match value {
        "pending" => Ok(JournalStatus::Pending),
        "in_progress" => Ok(JournalStatus::InProgress),
        "reconcile_required" => Ok(JournalStatus::ReconcileRequired),
        "resumable" => Ok(JournalStatus::Resumable),
        "superseded" => Ok(JournalStatus::Superseded),
        "reconciled" => Ok(JournalStatus::Reconciled),
        "done" => Ok(JournalStatus::Done),
        "failed" => Ok(JournalStatus::Failed),
        "aborted" => Ok(JournalStatus::Aborted),
        other => Err(StateError::CorruptData(format!(
            "unknown transfer_journal.status value: `{other}`"
        ))),
    }
}

pub(crate) const fn audit_outcome_to_str(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Planned => "planned",
        AuditOutcome::Executed => "executed",
        AuditOutcome::Skipped => "skipped",
        AuditOutcome::Conflict => "conflict",
        AuditOutcome::Blocked => "blocked",
        AuditOutcome::Failed => "failed",
    }
}

pub(crate) fn audit_outcome_from_str(value: &str) -> Result<AuditOutcome, StateError> {
    match value {
        "planned" => Ok(AuditOutcome::Planned),
        "executed" => Ok(AuditOutcome::Executed),
        "skipped" => Ok(AuditOutcome::Skipped),
        "conflict" => Ok(AuditOutcome::Conflict),
        "blocked" => Ok(AuditOutcome::Blocked),
        "failed" => Ok(AuditOutcome::Failed),
        other => Err(StateError::CorruptData(format!(
            "unknown run_audit_events.outcome value: `{other}`"
        ))),
    }
}
