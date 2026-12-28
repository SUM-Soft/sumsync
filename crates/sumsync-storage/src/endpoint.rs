//! Conditional storage endpoint trait (`StorageEndpoint`).

use async_trait::async_trait;
use sumsync_model::{
    ContentHash, DeltaItem, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry,
    HashAlgorithm, RelPath, RootInfo, VerifyPolicy,
};

use crate::error::StorageError;
use crate::types::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions, ScanResult,
    WriteReceipt,
};

/// Unified async conditional storage abstraction implemented by `MemoryEndpoint`,
/// `LocalEndpoint`, `sumsync-onedrive`, and `sumsync-remote`.
///
/// # DAG Contract
/// Implementations MUST NOT depend on `sumsync-state`. Delta-capable endpoints return
/// pathless [`DeltaItem`] feeds via [`ScanResult::Delta`] and let `sumsync-runner`
/// persist and reconstruct `RelPath` from `remote_item_index`.
#[async_trait]
pub trait StorageEndpoint: Send + Sync {
    /// Stable human-readable identifier for this endpoint instance.
    fn id(&self) -> &str;

    /// Declarative capability profile governing case folding, move/symlink support,
    /// timestamp granularity, hashing, and filename/path restrictions.
    fn capabilities(&self) -> EndpointCapabilities;

    /// Probes root availability, computes root fingerprint, and (for remote/APFS endpoints
    /// with server- or volume-dependent case rules) dynamically probes case sensitivity when
    /// writable using two temporary case-differing probe names — falling back conservatively
    /// to `CaseFoldingMode::UnicodeFull` whenever probing is unavailable or read-only.
    async fn probe_root(&self) -> Result<RootInfo, StorageError>;

    /// Performs a full scan or incremental [`sumsync_model::DeltaBatch`] scan when `cursor`
    /// is provided and supported.
    ///
    /// Delta-capable endpoints MUST return [`StorageError::CursorExpired`] on `HTTP 410` so
    /// the runner clears its cursor and retries with `cursor = None`.
    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError>;

    /// Like [`Self::scan`], additionally honoring [`ScanOptions`].
    ///
    /// With `options.prune_rules` set, a full scan MUST NOT descend into a directory
    /// classified as pruned by `CompiledFilterRules::classify_directory_prune`: it emits
    /// the bare directory entry and, for `PruneUserExcluded`, records the path in
    /// `EndpointSnapshot::pruned_excluded_dirs` (`docs/specs/storage.md` §4.3). Delta
    /// feeds are never pruned here; `sumsync-runner` prunes while reconstructing the
    /// snapshot so `remote_item_index` stays complete.
    ///
    /// The default implementation ignores the options and performs an unpruned scan, which
    /// is always safe.
    async fn scan_with_options(
        &self,
        cursor: Option<&str>,
        _options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        self.scan(cursor).await
    }

    /// Recursively enumerates a remote subtree by backend `item_id` (used by `sumsync-runner`
    /// when a folder moves into the sync root during `/delta` without listing its children).
    async fn enumerate_subtree_by_id(
        &self,
        _item_id: &str,
    ) -> Result<Vec<DeltaItem>, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id().to_owned(),
            op: "enumerate_subtree_by_id".to_owned(),
        })
    }

    /// Fetches current metadata for a single normalized [`RelPath`], or `Ok(None)` if absent.
    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError>;

    /// Lists immediate children of the directory at `path` (non-recursive, without following
    /// symlinks).
    ///
    /// - Returns `Ok(None)` if `path` does not exist or is not a directory (including when `path`
    ///   is a symbolic link or reparse point).
    /// - Returns canonical NFC-normalized child [`RelPath`]s and fails closed with
    ///   [`StorageError::Permanent`] on NFC normalization collisions between sibling entries.
    /// - Fails closed with [`StorageError::PermissionDenied`] on unreadable directories or
    ///   symlink-escaping ancestors.
    ///
    /// Used by `sumsync-runner` for whole-directory `ReplaceSubtree` descendant validation,
    /// scoped `<version_folder>` traversal, and case-aliasing destination containment checks
    /// without full-root `scan(None)` calls.
    ///
    /// Endpoints that do not override this method return [`StorageError::Unsupported`].
    async fn list_dir(&self, _path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id().to_owned(),
            op: "list_dir".to_owned(),
        })
    }

    /// Lists immediate children of the endpoint root directory (non-recursive, without following
    /// symlinks).
    ///
    /// Enforces the same contract as [`Self::list_dir`] (NFC normalization, fail-closed on NFC
    /// normalization collisions with [`StorageError::Permanent`] and permission errors with
    /// [`StorageError::PermissionDenied`], no symlink traversal). Returns
    /// [`StorageError::RootUnavailable`] when the endpoint root itself is missing or unmounted.
    ///
    /// Endpoints that do not override this method return [`StorageError::Unsupported`].
    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id().to_owned(),
            op: "list_root_dir".to_owned(),
        })
    }

    /// Opens a streaming reader starting at byte `offset` for the regular file at `path`.
    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError>;

    /// Atomic/resumable conditional write.
    ///
    /// - Writes to job-scoped deterministic `.sumsync.tmp.<job8>.<op_id>` + atomic rename when supported.
    /// - Invokes `before_commit` after streaming source EOF and strictly BEFORE target atomic rename
    ///   (or transmitting a cloud upload's buffered final chunk). `before_commit` runs the
    ///   `source.stat()` stability guard and returns the computed source [`ContentHash`] so
    ///   `VerifyReadBack` can verify `.sumsync.tmp.<job8>.<op_id>` against the exact source hash
    ///   before committing.
    /// - Enforces `expected_target` when provided (server `If-Match` where documented, or pre-check on local FS).
    /// - For `EntryKind::Directory` preconditions (`ExpectedEntryState`), `size` and `mtime_ms` MUST NOT
    ///   be compared because creating/deleting children mutates parent directory `mtime_ms`.
    #[allow(clippy::too_many_arguments)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError>;

    /// Recursively creates the directory at `path` and any missing ancestor directories.
    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError>;

    /// Recursively creates the directory at `path` and any missing ancestor directories,
    /// returning the fresh [`FileEntry`] for `path`.
    ///
    /// Endpoints whose creation API already returns the created directory's full metadata
    /// (such as `OneDriveEndpoint`) can override this method to avoid a redundant post-creation
    /// [`Self::stat`] roundtrip.
    async fn create_dir_all_with_entry(&self, path: &RelPath) -> Result<FileEntry, StorageError> {
        self.create_dir_all(path).await?;
        let entry = self.stat(path).await?.ok_or_else(|| {
            StorageError::Transient(format!(
                "created directory '{path}' vanished immediately after create_dir_all"
            ))
        })?;
        if entry.kind != EntryKind::Directory {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "created directory '{path}' was concurrently replaced by {:?}",
                    entry.kind
                ),
            });
        }
        Ok(entry)
    }

    /// Conditionally creates or replaces a symbolic link at `path` pointing to `target`.
    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    /// Moves or renames an entry conditionally.
    ///
    /// Enforces BOTH `expected_source` AND `expected_target` (no-clobber via
    /// `renameat2(RENAME_NOREPLACE)` on Linux / `MoveFileExW` without
    /// `MOVEFILE_REPLACE_EXISTING` on Windows when `expected_target.exists == false`).
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    /// Conditionally deletes the entry at `path` if it still matches `expected`.
    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError>;

    /// Deletes ONLY `.sumsync.tmp.<job8>.*` partial temp files (never `.sumsync.swap.*` or
    /// `.sumsync.case.*`, which are handled exclusively by Startup Reconciliation).
    ///
    /// This may walk the entire endpoint tree; reserve it for startup/post-reconcile sweeps of
    /// unknown stranded temps and use [`Self::cleanup_temp_file`] whenever `target_path` and
    /// `op_id` are known (e.g., per-op cancellation or targeted reconciliation).
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError>;

    /// Deletes the single job-scoped `.sumsync.tmp.<job8>.<op_id>` partial temp file associated
    /// with `target_path` and `op_id` in O(1) without walking the directory tree.
    ///
    /// Returns `Ok(true)` if the temp file existed and was deleted, or `Ok(false)` if it was
    /// absent (or if the backend never stages `.sumsync.tmp.*` data files for `Copy`). Never
    /// deletes `.sumsync.swap.*` or `.sumsync.case.*` entries, and enforces symlink/reparse-point
    /// no-follow and root containment checks before unlinking.
    ///
    /// The default implementation falls back to [`Self::cleanup_temp_files`] for simple test
    /// wrappers; all production endpoints override this method with a direct O(1) unlink or
    /// no-op.
    async fn cleanup_temp_file(
        &self,
        _target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        Ok(self.cleanup_temp_files(Some(op_id)).await? > 0)
    }

    /// Computes a content hash of the committed file at `path` using `alg`.
    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError>;

    /// Computes a content hash of an uncommitted `.sumsync.tmp.<job8>.<op_id>` temp file
    /// prior to atomic rename or during startup reconciliation/diagnostics.
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError>;
}
