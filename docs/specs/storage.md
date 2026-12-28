# SumSync Spec — Storage Abstraction (`sumsync-storage`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.4.0, §4)  
> **Scope & Context:** Depends on `sumsync-model` (never `sumsync-state`); see [`model.md`](model.md)

---

## 4. Storage Abstraction (`sumsync-storage`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseFoldingMode {
    None,          // Case-sensitive (ext4, case-sensitive APFS, or remote verified case-sensitive via probe_root)
    UnicodeSimple, // 1-to-1 C+S (known 1:1 endpoints: Windows NTFS $UpCase approximation, FAT32/exFAT, OneDrive/SharePoint; avoids false ß/ss collisions)
    UnicodeFull,   // Multi-char C+F (conservative safe default for macOS APFS and server-dependent remote endpoints: SMB NAS, SFTP, WebDAV)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointCapabilities {
    /// Single source of truth for case sensitivity (`is_case_sensitive()` == `matches!(case_folding, None)`).
    pub case_folding: CaseFoldingMode,
    pub supports_server_side_move: bool,
    pub supports_dir_move: bool,
    pub supports_case_only_rename: bool,
    pub supports_delta_scan: bool,
    pub preserves_mtime: bool,
    pub mtime_granularity_ms: u64,            // 2000 for FAT32/exFAT, 1000 for SFTP/OneDrive, 1 for ext4/NTFS
    pub supports_atomic_rename: bool,
    pub supports_symlinks: bool,
    pub preferred_hash: Option<HashAlgorithm>,
    pub supported_hashes: Vec<HashAlgorithm>,
    pub max_path_len: Option<usize>,          // Decoded drive-relative char limit (e.g. Some(400) for OneDrive)
    pub root_prefix_len: usize,               // Length of sync root prefix within remote drive (for accurate max_path_len checks)
    pub max_component_len: Option<usize>,     // e.g., Some(255)
    pub disallowed_chars: String,
    pub forbids_leading_space: bool,
    pub forbids_trailing_space_or_dot: bool,
    pub forbids_windows_reserved_names: bool,
    pub forbids_onedrive_reserved_names: bool, // Includes SharePoint root-level `forms` folder restriction
}

/// Pathless remote item metadata returned by delta-capable endpoints before `sumsync-runner`
/// reconstructs `RelPath` from `remote_item_index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteItemMetadata {
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ms: i64,
    pub file_id: Option<String>,
    pub etag: Option<String>,
    pub ctag: Option<String>,
    pub hash: Option<ContentHash>,
    pub symlink_target: Option<String>,
    pub unix_mode: Option<u32>,
}

/// Raw delta item returned by `sumsync-onedrive` without depending on `sumsync-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaItem {
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub deleted: bool,
    pub metadata: Option<RemoteItemMetadata>, // Present when !deleted; `RelPath` is reconstructed by runner from `remote_item_index`
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaBatch {
    /// Deduplicated per `item_id`, keeping the LAST state returned across all `@odata.nextLink` pages.
    pub items: Vec<DeltaItem>,
    pub issues: Vec<ScanIssue>,
    pub new_cursor: String,
    /// `true` when produced by an initial full scan (`cursor == None`) or `HTTP 410` reset,
    /// seeding `remote_item_index` through the same pipeline as incremental `/delta` scans.
    pub is_full_reset: bool,
}

#[derive(Debug, Clone)]
pub enum ScanResult {
    Full {
        snapshot: EndpointSnapshot,
        new_cursor: Option<String>,
    },
    Delta(DeltaBatch),
}

/// Options for `StorageEndpoint::scan_with_options` (issue #104, §4.3).
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// When set, full scans do not descend into directories these rules exclude wholesale.
    /// `None` (the default) scans every directory.
    pub prune_rules: Option<Arc<CompiledFilterRules>>,
    /// Live-progress counter of discovered entries (§4.3). Never affects the scan result.
    pub discovered: Option<Arc<AtomicUsize>>,
}

/// In-memory resumable upload context. Never derives `Serialize`/`Deserialize` or plain `Debug`.
pub struct ResumeContext {
    pub upload_session_url: secrecy::SecretString,
    pub bytes_transferred: u64,
    pub session_expires_ms: i64,
}

impl std::fmt::Debug for ResumeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumeContext")
            .field("upload_session_url", &"<redacted>")
            .field("bytes_transferred", &self.bytes_transferred)
            .field("session_expires_ms", &self.session_expires_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub entry: FileEntry,
    pub bytes_written: u64,
    pub verified_hash: Option<ContentHash>,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("root not found or unmounted: {0}")]
    RootUnavailable(String),
    #[error("delta cursor expired (HTTP 410); full rescan required")]
    CursorExpired,
    #[error("precondition failed / concurrent target modification on '{path}': {reason}")]
    PreconditionFailed { path: RelPath, reason: String },
    #[error("target file is locked by another process: {0}")]
    TargetLocked(RelPath),
    #[error("post-write verification mismatch on '{path}': expected {expected}, got {actual}")]
    VerificationMismatch { path: RelPath, expected: String, actual: String },
    #[error("unsupported operation on endpoint '{endpoint}': {op}")]
    Unsupported { endpoint: String, op: String },
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("throttled by remote server; retry after {retry_after_secs}s")]
    Throttled { retry_after_secs: u64 },
    #[error("transient network/IO error: {0}")]
    Transient(String),
    #[error("permanent storage error: {0}")]
    Permanent(String),
}

#[async_trait]
pub trait StorageEndpoint: Send + Sync {
    fn id(&self) -> &str;
    fn capabilities(&self) -> EndpointCapabilities;

    /// Probes root availability, computes root fingerprint, and (for remote endpoints and local
    /// mounts with server- or volume-dependent case rules — macOS APFS, non-native/unknown Linux
    /// mounts) dynamically probes case sensitivity when writable using two temporary
    /// case-differing probe names — falling back conservatively to `CaseFoldingMode::UnicodeFull`
    /// whenever probing is unavailable or read-only.
    async fn probe_root(&self) -> Result<RootInfo, StorageError>;

    /// Full scan or incremental `DeltaBatch` scan when `cursor` is provided and supported.
    /// Must return `StorageError::CursorExpired` on HTTP 410 so runner retries with `cursor = None`.
    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError>;

    /// Like `scan`, additionally honoring `ScanOptions` (scan pruning, §4.3). The default
    /// implementation ignores the options and performs an unpruned scan, which is always safe.
    async fn scan_with_options(
        &self,
        cursor: Option<&str>,
        _options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        self.scan(cursor).await
    }

    /// Recursively enumerates a remote subtree by backend `item_id` (used by `sumsync-runner`
    /// when a folder moves INTO the sync root during `/delta` without listing its children).
    async fn enumerate_subtree_by_id(&self, _item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id().to_owned(),
            op: "enumerate_subtree_by_id".to_owned(),
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError>;

    /// Lists immediate children of the directory at `path` (non-recursive, without following
    /// symlinks). Returns `Ok(None)` if `path` does not exist or is not a directory (including
    /// symlinks/reparse points). Enforces NFC normalization and fails closed with
    /// `StorageError::Permanent` on NFC normalization collisions and
    /// `StorageError::PermissionDenied` on permission errors or symlink-escaping ancestors.
    /// Implemented across `MemoryEndpoint`, `LocalEndpoint`, `OneDriveEndpoint`, `SftpEndpoint`,
    /// `SmbEndpoint`, `S3Endpoint`, and `WebDavEndpoint`.
    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError>;

    /// Lists immediate children of the endpoint root directory (non-recursive, without following
    /// symlinks), enforcing the same NFC normalization, collision fail-closed, and permission
    /// semantics as `list_dir`. Returns `StorageError::RootUnavailable` when the root itself is
    /// missing or unmounted. Implemented across all storage backends.
    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError>;

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError>;

    /// Atomic/resumable conditional write.
    /// - Writes to job-scoped deterministic `.sumsync.tmp.<job8>.<op_id>` + rename when supported.
    /// - Invokes `before_commit: PreCommitHook` after streaming source EOF and strictly BEFORE target
    ///   atomic rename (or sending OneDrive's buffered final chunk). `before_commit` runs the
    ///   `source.stat()` stability guard and returns the computed source `ContentHash` so
    ///   `VerifyReadBack` can verify `.sumsync.tmp.<job8>.<op_id>` against the exact source hash *before* renaming.
    /// - Checks `expected_target` (using server `If-Match` where documented, or pre-check on local FS).
    /// - For `EntryKind::Directory` preconditions (`ExpectedEntryState`), `size` and `mtime_ms` MUST NOT
    ///   be compared because creating/deleting children mutates parent directory `mtime_ms`.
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

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError>;

    /// Defaulted helper creating `path` (and missing ancestors) and returning its fresh `FileEntry`.
    /// Backends whose creation API already returns full metadata (e.g. OneDrive) override this
    /// to avoid a redundant post-creation `stat()` roundtrip.
    async fn create_dir_all_with_entry(&self, path: &RelPath) -> Result<FileEntry, StorageError> { ... }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    /// Moves/renames an entry conditionally.
    /// Enforces `expected_source` AND `expected_target` (no-clobber via `renameat2(RENAME_NOREPLACE)`
    /// on Linux / `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows when `expected_target.exists == false`).
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError>;

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError>;

    /// Deletes ONLY `.sumsync.tmp.<job8>.*` partial temp files (never `.sumsync.swap.*` or `.sumsync.case.*`,
    /// which are handled exclusively by Startup Reconciliation). May walk the entire root; reserve for
    /// startup/post-reconcile sweeps of unknown stranded temps.
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError>;

    /// Deletes the single `.sumsync.tmp.<job8>.<op_id>` partial temp file associated with `target_path`
    /// and `op_id` in O(1) without walking the directory tree. Returns `Ok(true)` if removed, `Ok(false)`
    /// if absent (or if the backend never stages `.sumsync.tmp.*` data files for `Copy`). Enforces
    /// symlink/reparse-point no-follow and root containment checks before unlinking and never touches
    /// `.sumsync.swap.*` or `.sumsync.case.*`.
    async fn cleanup_temp_file(&self, target_path: &RelPath, op_id: &str) -> Result<bool, StorageError>;

    async fn compute_hash(&self, path: &RelPath, alg: HashAlgorithm) -> Result<ContentHash, StorageError>;

    /// Computes hash of an uncommitted `.sumsync.tmp.<job8>.<op_id>` file prior to rename or during diagnostics.
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError>;
}

/// Shared credential store abstraction (implemented once in `sumsync-storage` for OS keyring
/// + headless Argon2id/keyfile vault) used by `sumsync-onedrive`, `sumsync-remote`, and `sumsync-runner`.
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn get_secret(&self, key: &str) -> Result<Option<secrecy::SecretString>, StorageError>;
    async fn set_secret(&self, key: &str, value: secrecy::SecretString) -> Result<(), StorageError>;
    async fn delete_secret(&self, key: &str) -> Result<(), StorageError>;
}
```

### 4.1 `LocalEndpoint` Platform Correctness Requirements
1. **Windows Long Paths:** Prefix absolute paths with `\\?\` (or `\\?\UNC\`) on Windows so paths > 260 characters never fail with `ERROR_PATH_NOT_FOUND`.
2. **NFC Collision Detection & Raw OS Path Resolution (POSIX, Windows & macOS, `v0.1` Gate):**
   - **Collision Detection:** Because neither POSIX `ext4` nor Windows `NTFS` NFC-normalizes filenames (e.g., NFC `Café.txt` vs NFD `Cafe\u{0301}.txt`, or Kelvin `K.txt` vs `K.txt`), track `RelPath` (NFC) alongside raw OS filenames during directory traversal on **all** local platforms. If two sibling entries normalize to the same `RelPath`, record `ScanIssue::NormalizationCollision` and omit BOTH colliding entries from `entries`.
   - **Reverse Resolution (`RelPath` NFC → Raw On-Disk `PathBuf`):** Because `RelPath` is always NFC while existing files and parent directories on `ext4`/`NTFS` may have non-NFC raw names (e.g., NFD names synced from macOS), opening by NFC string directly fails with `NotFound` or leaves duplicate NFC+NFD siblings on overwrite. `LocalEndpoint` MUST resolve `RelPath` to its real on-disk `PathBuf` via a sparse hybrid mechanism:
     1. **Sparse exception map (`RwLock<HashMap<RelPath, OsString>>` storing ONLY `raw != NFC` nodes):** Do NOT duplicate 500k NFC paths in memory. Store only nodes (files/dirs/symlinks) whose own raw on-disk basename differs from NFC; for all absent entries, the NFC segment *is* the raw name. Walking `RelPath` segments substitutes only mapped non-NFC prefixes/basenames, keeping memory and mutation invalidation near zero. Newly created entries use canonical NFC inside their parent's resolved raw directory path.
     2. **Case-insensitive FS exact-name verification (anti-aliasing guard):** On case-insensitive filesystems (`!capabilities.is_case_sensitive()`, e.g., Windows NTFS and default APFS), a direct `symlink_metadata("Café.txt")` fast-path can return metadata for a *different* `RelPath` such as `CAFÉ.txt`. Whenever `!capabilities.is_case_sensitive()`, NEVER trust a direct fast-path hit without verifying the exact on-disk basename (via `FindFirstFileW` / `GetFinalPathNameByHandleW` or parent `read_dir()` exact entry match against NFC case-sensitively) — a case-only alias is NOT a match for the requested `RelPath`.
     3. **Parent-directory NFC-equivalent fallback (cold/pre-scan & stale-cache recovery):** Required for Startup Reconciliation (which runs before `scan()`) and stale exception-map entries. Walks segments from root scanning parent `read_dir()` for entries whose NFC form equals the segment (case-sensitively): `0` matches -> `NotFound`, `1` match -> cache if `raw != NFC` & use raw `OsString`, `>1` matches -> fail closed with normalization-collision error (never guessing between colliding siblings).
     4. **Fail-closed on `expected_target.exists == false`:** If a mutation expects the target slot to be vacant (`expected_target.exists == false`) and the resolver finds an existing NFC-equivalent (e.g., NFD) or case-colliding sibling on disk, MUST fail closed with `StorageError::PreconditionFailed` rather than overwriting or creating a duplicate NFC+NFD sibling.
     5. **Post-resolve `file_id` verification against `ExpectedEntryState`:** After resolving the raw `PathBuf`, every conditional mutation (`write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, `create_symlink`) MUST re-verify `ExpectedEntryState` (including `file_id`, `kind`, and for files `size`/`mtime_ms`) against the resolved on-disk entry so a stale exception-map entry after an external rename returns `StorageError::PreconditionFailed` instead of mutating the wrong file.
     6. **No-duplicate-sibling overwrite:** On in-place overwriting `write_stream` (when target exists in NFD without prior versioning move), replace the resolved existing raw `PathBuf` atomically so an overwrite NEVER leaves an NFD original alongside a new NFC file.
   - **Mandatory `v0.1` Real-FS Tests (Linux `ext4`, Windows `NTFS`, and `macos-latest` APFS):**
     - `ScanIssue::NormalizationCollision` detection on both Linux `ext4` and Windows `NTFS`, PLUS **fail-closed operations (`>1` NFC-equivalent siblings)** confirming direct `stat`/`read_stream`/`write_stream`/`move_entry_if_unchanged`/`delete_entry_if_unchanged` refuse to guess when both NFC and NFD siblings exist.
     - Full NFD file + nested NFD directory lifecycle (`scan`, `stat`, `read_stream`, `compute_hash`, copy/overwrite without duplicate siblings, `move_entry_if_unchanged`, `delete_entry_if_unchanged`) both warm-cache and cold/pre-scan, plus `expected_target.exists == false` returning `PreconditionFailed` when an NFD sibling exists.
     - **Windows NTFS case-alias test:** `CAFÉ.txt` on disk must NOT satisfy `stat`/`read_stream`/`delete` for `Café.txt`.
     - **External rename race test:** external rename between `scan()` and operation fails cleanly with `StorageError::PreconditionFailed` via `file_id` check.
     - **`macos-latest` APFS test:** verify NFD/NFC preservation and resolution on real APFS (where NFC lookup succeeds while raw creation form is preserved on disk).
3. **Unreadable / Vanished Directory Barrier (I10):** If `read_dir` on a directory fails with `PermissionDenied`, emit `ScanIssue::PermissionDenied { path, is_directory: true, .. }` and continue scanning sibling subtrees. If a previously-observed subdirectory vanishes (`NotFound` / `ENOENT` / `ENOTDIR` / `ESTALE`) or is swapped for a symlink mid-scan before enumeration completes, `LocalEndpoint` fails closed by aborting the scan with `StorageError::Transient` (never emitting an empty directory that could trigger false deletions).
4. **Symlink Containment, Root/Dirfd Anchoring, `O_NOFOLLOW` & `Follow` Semantics:** Canonicalize sync root once on open and verify root availability on every operation via `symlink_metadata` (never `metadata`), rejecting symlinks/junctions and checking root identity `(dev, ino)` / `(vol, fid)`.
   - On Unix, `LocalEndpoint` anchors the root with an `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` `OwnedFd` and performs ancestor traversal and mutations via `*at` syscalls (`openat(O_DIRECTORY | O_NOFOLLOW)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, `unlinkat`, `mkdirat`, `symlinkat`, `readlinkat`, `renameat` / `SYS_renameat2` / `renameatx_np`, `fsync(dirfd)`), keeping open descriptor depth bounded on deep trees. `LocalEndpoint::remove_dir_tree_nofollow` enforces the same iterative `dirfd` / non-reparse discipline for retention pruning (`prune_local_version_root`).
   - On Windows, `is_symlink_or_junction` fails closed (`true`) whenever `FILE_ATTRIBUTE_REPARSE_POINT != 0` and `query_reparse_tag` fails; `open_regular_file_nofollow`, `open_regular_file_follow`, and `open_temp_file_exclusive_contained` verify handle containment via `GetFinalPathNameByHandleW`. *Residual Win32 race window:* path-based Win32 mutation APIs (`MoveFileExW`, `DeleteFileW`, `RemoveDirectoryW`) do not accept an NT `RootDirectory` handle directly without invoking `NtSetInformationFile` / `FileRenameInformationEx`, so a theoretical microsecond path-swap race between verification and mutation remains bounded by versioning-before-destructive-ops and root/ancestor checks.
   - `SymlinkPolicy::Skip`: omit symlink from `entries` (or emit `EntryKind::Symlink` for planner audit skip); open files with `O_NOFOLLOW` on POSIX to defeat post-scan symlink swaps.
   - `SymlinkPolicy::Follow`: dereference symlink during scan, verify resolved target stays strictly inside canonical root (re-verifying containment on open), track visited `(dev, ino)` to guard cycles, and emit the resolved `EntryKind::File` or `Directory` inside `EndpointSnapshot`.
   - `SymlinkPolicy::PreserveIfSupported`: emit `EntryKind::Symlink` with `symlink_target` populated; create via `create_symlink`; open non-symlink regular files with `O_NOFOLLOW` on POSIX.
5. **Filesystem-Specific `file_id` & High-Precision Local Revision Tags:**
   - On Windows `FAT32`/`exFAT` volumes (where Windows synthesizes volatile file IDs), emit `file_id: None`.
   - On POSIX, emit `ino` scoped to the sync root mount (verifying `st_dev == root_dev`) rather than raw `dev:ino` so USB/FUSE `st_dev` renumbering across reboots does not trigger false `file_id` churn.
   - For regular files (`EntryKind::File`), `LocalEndpoint` populates `etag` with full-precision change/modification stamps (`mtime_sec:mtime_nsec:ctime_sec:ctime_nsec` on Unix; `FILE_BASIC_INFO` `LastWriteTime:ChangeTime` on Windows) so same-size/same-millisecond in-place edits are detected by `entry_matches_snapshot`, `source_stable_across_read`, and `verify_expected_state`. Both `LocalEndpoint` and `MemoryEndpoint` additionally verify optional `ExpectedEntryState::expected_hash` when set (used for volatile-`file_id` and `ContentHashAlways` endpoints).
6. **Atomic Local Writes, Lock-Retry Re-Verification, Safe Temp Cleanup & Scale Bounds:**
   - Use job-scoped temp names (8-char `job_id` prefix): `.sumsync.tmp.<job8>.<op_id>`, `.sumsync.swap.<job8>.<op_id>`, `.sumsync.case.<job8>.<op_id>` so overlapping job roots never delete or collide with each other's in-flight temp files. `cleanup_temp_files` removes ONLY `.sumsync.tmp.*` and NEVER `.sumsync.swap.*` or `.sumsync.case.*`.
   - Write to `<parent>/.sumsync.tmp.<job8>.<op_id>` (opened on POSIX with `O_CREAT | O_EXCL | O_NOFOLLOW` via `openat`; on Windows with `create_new(true) | FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` containment check) -> `flush()` + `sync_all()` -> `set_mtime()` -> **`sync_all()` again** (persisting metadata) -> run `before_commit` source stability & hash hook -> if `VerifyReadBack`, re-read and hash temp file against expected source hash -> atomically replace target (`renameat` on POSIX; `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows, noting `ReplaceFileW` fails when destination does not yet exist).
   - **Windows Lock Retry Safety (I2/I12):** `retry_windows_lock` (used by `atomic_rename_replace`, `rename_noreplace`, `remove_entry_non_dir`, and `remove_empty_dir`) includes the `FILE_ATTRIBUTE_READONLY` fast-exit on `ERROR_ACCESS_DENIED` and MUST re-verify `ExpectedEntryState` (and resolved target path) immediately before every retry attempt (`attempt > 0`). Read-only source opens (`open_regular_file_readonly`) retry boundedly on `ERROR_SHARING_VIOLATION` (32) / `ERROR_LOCK_VIOLATION` (33), returning `StorageError::TargetLocked` on exhaustion; `map_io_error` maps those raw Windows errors to `StorageError::Transient` (never `Permanent`).
   - **Safe Error-Path Temp Cleanup (I12):** Error cleanup in `write_stream` re-verifies root availability, non-symlink ancestors, and regular-file metadata (using `unlinkat` on the verified parent `dirfd` on Unix and handle-bound `GetFinalPathNameByHandleW` + `FileDispositionInfoEx`/`FileDispositionInfo` deletion on Windows) before unlinking `.sumsync.tmp.*`.
   - **Iterative Traversal & Flat-Directory Probe Scaling:** `scan_dir_iterative` and `cleanup_temps_iterative` use explicit heap-allocated stacks instead of Rust call-stack recursion. On warm-scanned directories whose high-precision `DirStamp` matches (when `emit_file_ids` is true), `LocalEndpoint` maintains a per-directory `DirCaseSummary` (with `has_non_ascii`, folded-name counts, and macOS `fcntl(F_GETPATH)` / Linux raw-name set) so flat case-insensitive directories stay `O(1)` per probe without weakening I6 soundness; any external directory stamp mismatch falls back to `read_dir`.
   - On POSIX, call `fsync()` on the affected parent directory fd after `renameat()`, `move_entry_if_unchanged()`, and `delete_entry_if_unchanged()`.
   - **Honest Local TOCTOU Limit:** Local POSIX/Windows filesystems do not provide atomic version-CAS across `stat + rename/unlink`. `LocalEndpoint` enforces pre-op `ExpectedEntryState` check (and no-clobber `Move` via `RENAME_NOREPLACE` / `MoveFileExW` without replace flag when `expected_target.exists == false`) and relies on **versioning before destructive ops** and crash recovery to prevent data loss from microsecond concurrent races.
7. **Dynamic Case-Sensitivity Probing in `probe_root` (macOS APFS and non-native Linux mounts):** Start probed local roots on conservative `CaseFoldingMode::UnicodeFull` capabilities (`EndpointCapabilities::macos_apfs()`). When writable, `LocalEndpoint::probe_root` probes volume case sensitivity using two temporary case-differing probe files (narrowing to `CaseFoldingMode::None` on case-sensitive volumes so legitimate `Readme.md`/`readme.md` pairs are not blocked, and falling back conservatively to `CaseFoldingMode::UnicodeFull` if read-only or probing fails). On Linux, `statfs.f_type` classification gates probing:
   - **Native case-sensitive filesystems** (`ext4`/`ext2`/`ext3`, `btrfs`, `xfs`, `tmpfs`, `overlayfs`, `zfs`) retain the zero-probe `linux_ext4()` fast path (`CaseFoldingMode::None`).
   - **Case-insensitive filesystems** (`vfat`, `exfat`) statically use `fat32_usb()` capabilities without probing.
   - **Mount-dependent and unknown filesystems** (`9p`/v9fs — Docker Desktop / WSL2 bind mounts, `cifs`/`smb`/`smb2` NAS shares, `ntfs`/`ntfs3`, FUSE/fuseblk, unrecognized magics, and failed `statfs`) start conservatively and probe dynamically, because their case sensitivity depends on the server or mount options (e.g. CIFS `casesensitive`, ntfs3 `casesensitive=1`) rather than the magic alone. A read-only or unprobable mount retains `CaseFoldingMode::UnicodeFull` (`supports_case_only_rename: false`) so §6.6.2 `CaseCollision` fires accurately at plan time instead of planning copies that can never converge (invariants I1/I6).

### 4.2 `MemoryEndpoint` (Chaos Test Harness)
Located in `sumsync-storage::memory`. Implements `StorageEndpoint` in-memory with:
- **Raw-name storage:** Stores entries by their raw (non-normalized) segment names rather than pre-normalized `RelPath` keys, applying the exact same NFC normalization-collision detection, sparse `RelPath -> raw` resolution, case-alias checks, and `file_id` preconditions as `LocalEndpoint` so `proptest` and chaos invariants (**I3, I5, I11**) exercise real raw-name resolution and races.
- Capability presets: `linux_ext4()`, `windows_ntfs()`, `macos_apfs()`, `fat32_usb()`, `onedrive_business()`, `smb_nas()`, `non_atomic_webdav()`.
- Fault hooks: `fail_after_bytes(n)`, `fail_on_op_index(k)`, `crash_after_write_before_ack(op_index)`, `inject_clock_skew_ms(delta)`, `mutate_target_during_execution(path, bytes)`, `mutate_source_during_read(path, after_bytes, bytes)`, `simulate_unmounted_root()`, `simulate_permission_denied_dir(path)`, `simulate_normalization_collision(parent, nfc_name, nfd_name)`.
- **Scan pruning:** implements `scan_with_options` with the same pruning semantics as `LocalEndpoint` (§4.3) so the runner's `proptest` invariants exercise pruned scans, and exposes `scanned_dir_count()` (directories, including the root, whose children were listed by the most recent full snapshot scan) so tests can assert that pruned subtrees were never entered.

### 4.3 Scan Pruning of Excluded Directory Subtrees (`scan_with_options`, issue #104)
Traversing subtrees the planner excludes wholesale (`**/node_modules/**`, `**/.git/**`, `.sumsync-versions`) can dominate scan time and snapshot memory while contributing nothing to the plan. `scan_with_options` lets the caller hand the scanner the job's `CompiledFilterRules` so such subtrees are skipped. `sumsync-storage` already depends on `sumsync-model`, so this needs no DAG change.

1. **Contract.** When `options.prune_rules` is `Some(rules)`, a full scan evaluates `rules.classify_directory_prune(dir)` (`docs/specs/model.md` §3.3) for every directory **after** emitting its `FileEntry` into `entries`, and:
   - `Traverse`: descends as usual.
   - `PruneSystemExcluded` (version trash folder, reserved temp artifacts): does not descend. The bare directory entry stays in `entries`; nothing is recorded, because the planner ignores system-excluded paths wholesale.
   - `PruneUserExcluded`: does not descend and inserts `dir` into `EndpointSnapshot::pruned_excluded_dirs`. The bare directory entry MUST stay in `entries` — it is what keeps the planner's safety passes sound (`docs/specs/engine.md` §6.1.5).

   With `prune_rules == None` the result is identical to `scan(cursor)`. `scan(cursor)` itself never prunes, so callers that need a complete listing (version-root enumeration, Startup Reconciliation, standalone storage tests) are unaffected.
2. **Never opened.** A pruned directory is not listed at all. Consequently an unreadable pruned directory, and unreadable entries, NFC collisions, or unrepresentable names anywhere inside it, raise no `ScanIssue`. Unreadable directories outside pruned subtrees keep their `PermissionDenied` barrier (§4.1.3, **I10**).
3. **NFC collisions on the directory itself.** Siblings are grouped by NFC-normalized name *before* the prune check, so two raw directories normalizing to the same excluded `RelPath` are reported as `ScanIssue::NormalizationCollision` and omitted from `entries`, exactly as without pruning; neither is recorded as pruned.
4. **`SymlinkPolicy::Follow`.** Pruning is decided by the entry's own `RelPath`, never by where a symlink points:
   - a symlink whose own `RelPath` is excluded (e.g. `app/node_modules -> ../real_dir`) is emitted as a bare dereferenced `EntryKind::Directory` (after the usual containment and cycle guards) and not followed;
   - a symlink outside any excluded directory that points *into* one (e.g. `src/dep -> ../node_modules`) has a non-excluded `RelPath` and is traversed normally.
5. **Raw-name exception cache.** `LocalEndpoint` rebuilds its sparse `RelPath -> raw` exception map from each scan, so non-NFC names inside pruned subtrees are not cached. Direct operations on such paths still resolve correctly through the parent-directory NFC-equivalent fallback (§4.1.2).
6. **Delta feeds are not pruned by the endpoint.** `ScanResult::Delta` batches stay complete so `remote_item_index` remains faithful to the delta cursor; `sumsync-runner` applies the same pruning while reconstructing the `EndpointSnapshot` (`docs/specs/runner.md` §8.7). Endpoints that do not override `scan_with_options` simply return unpruned results, which is always safe.
7. **Discovery counter (issue #149).** When `options.discovered` is set, scanners add entries to it (relaxed atomic) as they are listed: per entry (local; S3 as `ListObjectsV2` pages arrive), per `readdir` batch (SFTP), per `QUERY_DIRECTORY` batch (SMB), per delta page (OneDrive), or per directory where the listing arrives as a single response (WebDAV `PROPFIND`; the in-memory endpoint reports once per scan); endpoints that do not override `scan_with_options` report nothing. The count is raw and indicative and must not influence results.

### 4.4 Raw Probe Operations (`CaseProbeOps`, issue #107 / `docs/specs/remote.md` §8.3.1)

Dynamic capability probing (the shared two-file case-sensitivity probe in `sumsync_remote::common::probe_case_sensitivity`, Invariant **I6**) is driven through a thin raw probe-operation trait `CaseProbeOps` (`sumsync_storage::CaseProbeOps`) instead of `StorageEndpoint::write_stream` / `cleanup_temp_files`:

1. **`probe_write(path, content)`** exclusively creates the reserved probe file DIRECTLY at `path` without following symlinks/reparse points (`O_CREAT | O_EXCL | O_NOFOLLOW` / `FILE_CREATE` + `FILE_OPEN_REPARSE_POINT` / `If-None-Match: *`) — no `.sumsync.tmp.<job8>.<op_id>` staging rename (a staged temp whose op-id equals the probe filename is created AT the target path and is then detected as an "existing" entry by the no-clobber commit precondition, self-colliding the probe), and **no case-folding preconditions** (the probe IS the case-behavior detector; applying `ExpectedEntryState` / case-collision checks would pin every not-yet-probed endpoint — all start at `CaseFoldingMode::UnicodeFull` per `docs/specs/remote.md` §8.3.1 — to the fallback even on case-sensitive roots).
2. **`probe_read(path)`** reads the full regular non-symlink probe file content without following symlinks/reparse points, bounded by `CASE_PROBE_MAX_BYTES` (probe markers are short nonce-tagged tokens; anything larger indicates interference/corruption — fail closed).
3. **`probe_exists(path)`** returns `true` iff a regular file exists at `path` (`Ok(false)` when absent; other access errors propagate so the probe fails closed).
4. **`probe_remove(path)`** verifies the entry is a regular non-symlink file before deleting the single reserved probe file in O(1) (idempotent; `Ok(())` when absent; refuses symlinks and non-regular entries) — recursive `cleanup_temp_files` scans must never run per `probe_root()`.

Implementations: `LocalEndpoint` (direct filesystem ops on the canonical root; `RelPath` forbids `..` / leading `/`, so probe paths are always root-contained) and the `sumsync-remote` protocol backends (SFTP/WebDAV/SMB/S3 raw object ops, Steps 8b–8e). The probe driver itself lives in `sumsync-remote` and is generic over the trait; `LocalEndpoint::probe_root` keeps its own native APFS/mount-dependent probe mechanism.
