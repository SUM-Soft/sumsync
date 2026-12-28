//! Core local filesystem [`StorageEndpoint`] implementation (`LocalEndpoint`).
//!
//! Implements cross-platform local storage across Linux, Windows, and macOS (`docs/specs/storage.md` §4.1):
//! - Job-scoped atomic writes (`.sumsync.tmp.<job8>.<op_id>`) opened with `O_CREAT | O_EXCL | O_NOFOLLOW`
//!   on POSIX, with full durability (`flush` -> `sync_all` -> `set_mtime` -> `sync_all` -> `before_commit`
//!   -> optional `VerifyReadBack` -> atomic rename + POSIX parent directory `fsync` / Windows
//!   `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with bounded sharing-violation retry).
//! - Pre-op `ExpectedEntryState` verification (omitting `size` / `mtime_ms` for directories) and
//!   no-clobber `move_entry_if_unchanged` (`renameat2(RENAME_NOREPLACE)` on Linux,
//!   `renamex_np(RENAME_EXCL)` on macOS, `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows).
//! - Windows `\\?\` / `\\?\UNC\` extended-length paths (`> 260` characters).
//! - Unreadable directory barriers (`ScanIssue::PermissionDenied { is_directory: true, .. }`).
//! - Filesystem-specific `file_id` (mount-scoped POSIX `ino`, Windows NTFS `FileId`, `None` on `FAT32`/`exFAT`).
//! - Symlink containment (`Skip` + `O_NOFOLLOW`, `Follow` root-contained + `(dev, ino)` cycle guard,
//!   `PreserveIfSupported` + `create_symlink`).
//! - NFC normalization-collision detection (`ScanIssue::NormalizationCollision` on POSIX and NTFS),
//!   sparse `RelPath (NFC) -> raw OS basename` exception cache (`raw != NFC` only), case-insensitive
//!   FS exact-basename anti-aliasing guard (`FindFirstFileW` / `read_dir`), fail-closed `> 1` sibling
//!   resolution, post-resolve `file_id` verification, and no-duplicate-sibling overwrites.
//! - Root verification, stable volume/root fingerprinting, local filesystem detection, and
//!   dynamic macOS APFS case-sensitivity probing in `probe_root` (narrowing to
//!   `CaseFoldingMode::None` on writable case-sensitive APFS volumes and falling back conservatively
//!   to `CaseFoldingMode::UnicodeFull` when case-insensitive, read-only, or probing fails).

pub(crate) mod os;
mod resolve;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use sumsync_model::{
    CaseFoldingMode, ContentHash, EndpointCapabilities, EndpointSnapshot, EntryKind,
    ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue, SymlinkPolicy,
    VerifyPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unicode_normalization::UnicodeNormalization;

use crate::endpoint::StorageEndpoint;
use crate::error::StorageError;
use crate::hash::ContentHasher;
use crate::probe::{CASE_PROBE_MAX_BYTES, CaseProbeOps};
use crate::temp::{is_matching_temp_file, job_prefix, temp_file_name};
use crate::types::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanOptions, ScanResult,
    WriteReceipt, should_descend,
};

pub use os::LockRetryConfig;

const STREAM_CHUNK_SIZE: usize = 64 * 1024;
static SYMLINK_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct RuntimeRootState {
    platform: os::RootPlatformInfo,
    capabilities: EndpointCapabilities,
    capabilities_overridden: bool,
    volatile_file_ids_overridden: Option<bool>,
    #[cfg(test)]
    force_dynamic_case_probe: bool,
}

/// Local filesystem [`StorageEndpoint`] supporting Linux, Windows, and macOS.
#[derive(Debug, Clone)]
pub struct LocalEndpoint {
    id: String,
    canonical_root: PathBuf,
    #[cfg(unix)]
    root_anchor: Arc<os::RootAnchor>,
    #[cfg(windows)]
    root_identity: Option<(u64, u128)>,
    runtime_state: Arc<RwLock<RuntimeRootState>>,
    job8: String,
    symlink_policy: SymlinkPolicy,
    lock_retry: LockRetryConfig,
    raw_name_exceptions: resolve::RawNameExceptions,
}

impl LocalEndpoint {
    /// Opens a `LocalEndpoint` rooted at `root`, canonicalizing the sync root once on open
    /// and detecting host filesystem capabilities and volume identity.
    pub fn new(id: impl Into<String>, root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root_ref = root.as_ref();
        let extended_input = os::to_extended_path(root_ref);
        let canonical = fs::canonicalize(&extended_input).map_err(|err| {
            if os::is_root_unavailable_error(&err) {
                StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    root_ref.display()
                ))
            } else {
                os::map_io_error(&err, root_ref.display())
            }
        })?;
        let canonical_root = os::to_extended_path(&canonical);
        let platform = os::detect_root_platform_info(&canonical_root)?;
        let capabilities = platform.capabilities.clone();
        #[cfg(unix)]
        let root_anchor = Arc::new(os::open_root_anchor(&canonical_root)?);
        #[cfg(windows)]
        let root_identity = platform.root_identity;

        Ok(Self {
            id: id.into(),
            canonical_root,
            #[cfg(unix)]
            root_anchor,
            #[cfg(windows)]
            root_identity,
            runtime_state: Arc::new(RwLock::new(RuntimeRootState {
                platform,
                capabilities,
                capabilities_overridden: false,
                volatile_file_ids_overridden: None,
                #[cfg(test)]
                force_dynamic_case_probe: false,
            })),
            job8: job_prefix("default0"),
            symlink_policy: SymlinkPolicy::Skip,
            lock_retry: LockRetryConfig::default(),
            raw_name_exceptions: resolve::RawNameExceptions::new(),
        })
    }

    #[cfg(unix)]
    fn root_guard(&self) -> RootGuard {
        RootGuard {
            canonical_root: self.canonical_root.clone(),
            anchor: Arc::clone(&self.root_anchor),
        }
    }

    #[cfg(windows)]
    fn root_guard(&self) -> RootGuard {
        RootGuard {
            canonical_root: self.canonical_root.clone(),
            identity: self.root_identity,
        }
    }

    fn runtime_state_snapshot(&self) -> RuntimeRootState {
        self.runtime_state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Configures the job identifier used to derive the 8-character `<job8>` prefix for
    /// `.sumsync.tmp.<job8>.<op_id>` temp files.
    #[must_use]
    pub fn with_job_id(mut self, job_id: &str) -> Self {
        self.job8 = job_prefix(job_id);
        self
    }

    /// Configures the [`SymlinkPolicy`] applied during scanning and file access.
    #[must_use]
    pub const fn with_symlink_policy(mut self, policy: SymlinkPolicy) -> Self {
        self.symlink_policy = policy;
        self
    }

    /// Overrides the detected [`EndpointCapabilities`] (primarily for testing or explicit mounts).
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: EndpointCapabilities) -> Self {
        let mut state = self.runtime_state_snapshot();
        state.capabilities = capabilities;
        state.capabilities_overridden = true;
        self.runtime_state = Arc::new(RwLock::new(state));
        self
    }

    /// Overrides the bounded Windows lock-retry policy (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
    #[must_use]
    pub const fn with_lock_retry_config(mut self, lock_retry: LockRetryConfig) -> Self {
        self.lock_retry = lock_retry;
        self
    }

    /// Overrides whether `file_id` values are emitted (useful for simulating `FAT32`/`exFAT` in tests).
    #[must_use]
    pub fn with_volatile_file_ids(mut self, volatile: bool) -> Self {
        let mut state = self.runtime_state_snapshot();
        state.platform.emit_file_ids = !volatile;
        state.volatile_file_ids_overridden = Some(volatile);
        self.runtime_state = Arc::new(RwLock::new(state));
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_forced_dynamic_case_probe(mut self) -> Self {
        let mut state = self.runtime_state_snapshot();
        state.capabilities = EndpointCapabilities::macos_apfs();
        state.capabilities_overridden = false;
        state.force_dynamic_case_probe = true;
        self.runtime_state = Arc::new(RwLock::new(state));
        self
    }

    /// Returns the canonicalized sync root path (with `\\?\` prefix on Windows).
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Returns the derived 8-character `<job8>` temp-file prefix.
    pub fn job8(&self) -> &str {
        &self.job8
    }

    /// Returns the configured [`SymlinkPolicy`].
    pub const fn symlink_policy(&self) -> SymlinkPolicy {
        self.symlink_policy
    }

    /// Returns the bounded retry configuration used for transient Windows sharing locks.
    pub const fn lock_retry_config(&self) -> LockRetryConfig {
        self.lock_retry
    }

    /// Converts an absolute path to the platform's extended-length form (`\\?\` / `\\?\UNC\` on Windows).
    pub fn to_extended_path(path: &Path) -> PathBuf {
        os::to_extended_path(path)
    }

    /// Returns a stable physical directory identity token (`dev:ino` on Unix, `vol:file_id` or
    /// canonical path on Windows) if `path` exists as a real non-symlink/non-reparse directory.
    ///
    /// Checks `symlink_metadata` strictly BEFORE `fs::canonicalize` so a symlink/junction root is
    /// never dereferenced. Returns `Ok(None)` if missing, a symlink/reparse point, or not a dir.
    pub fn dir_identity_if_real(path: &Path) -> Result<Option<String>, StorageError> {
        let ext = os::to_extended_path(path);
        let meta = match std::fs::symlink_metadata(&ext) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(os::map_io_error(&err, path.display())),
        };
        if os::is_symlink_or_junction(&ext, &meta) || !meta.is_dir() {
            return Ok(None);
        }
        let canonical = match std::fs::canonicalize(&ext) {
            Ok(p) => os::to_extended_path(&p),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(os::map_io_error(&err, path.display())),
        };
        let canon_meta = match std::fs::symlink_metadata(&canonical) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(os::map_io_error(&err, path.display())),
        };
        if os::is_symlink_or_junction(&canonical, &canon_meta) || !canon_meta.is_dir() {
            return Ok(None);
        }
        Ok(Some(format!(
            "{:?}",
            os::dir_identity(&canonical, &canon_meta, &canonical)
        )))
    }

    /// Iteratively removes `<local_root>/<folder_name>/<bucket_name>` without following symlinks
    /// or junctions (`openat(O_DIRECTORY | O_NOFOLLOW)` + `unlinkat` on Unix; `symlink_metadata` +
    /// `is_symlink_or_junction` + `GetFinalPathNameByHandleW` containment on Windows).
    ///
    /// Returns `Ok(true)` if the bucket existed and was removed, `Ok(false)` if missing or unsafe.
    pub fn remove_dir_tree_nofollow(
        local_root: &Path,
        folder_name: &str,
        bucket_name: &str,
    ) -> Result<bool, StorageError> {
        os::validate_host_segment(folder_name)?;
        os::validate_host_segment(bucket_name)?;
        if folder_name.contains('\\') || bucket_name.contains('\\') {
            return Err(StorageError::Permanent(format!(
                "invalid path segment in remove_dir_tree_nofollow: '{folder_name}/{bucket_name}'"
            )));
        }
        os::remove_dir_tree_nofollow(local_root, folder_name, bucket_name)
    }

    /// Returns a snapshot of the sparse `RelPath (NFC) -> raw OS basename` exception cache.
    ///
    /// Contains ONLY nodes whose raw on-disk basename differs from Unicode NFC (`raw != NFC`).
    pub fn raw_name_exceptions_snapshot(&self) -> HashMap<RelPath, OsString> {
        self.raw_name_exceptions.snapshot()
    }
}

// ============================================================================
// Pure / Blocking Helpers
// ============================================================================

/// Immutable root identity handle captured once at `LocalEndpoint::new`.
#[derive(Debug, Clone)]
struct RootGuard {
    canonical_root: PathBuf,
    #[cfg(unix)]
    anchor: Arc<os::RootAnchor>,
    #[cfg(windows)]
    identity: Option<(u64, u128)>,
}

impl RootGuard {
    fn ensure_available(&self) -> Result<(), StorageError> {
        #[cfg(unix)]
        {
            os::ensure_root_available_verified(
                &self.canonical_root,
                self.anchor.dev(),
                self.anchor.ino(),
            )
        }
        #[cfg(windows)]
        {
            os::ensure_root_available_verified(&self.canonical_root, self.identity)
        }
    }

    #[cfg(unix)]
    fn raw_fd(&self) -> std::os::fd::RawFd {
        self.anchor.as_raw_fd()
    }
}

/// Checks whether a root directory path matches a previously captured [`RootGuard`].
fn ensure_root_available(guard: &RootGuard) -> Result<(), StorageError> {
    guard.ensure_available()
}

/// Captures the high-precision parent-directory stamp (if directory-stamp trust is enabled).
#[cfg(windows)]
fn capture_dir_stamp(dir_path: &Path, trust: bool) -> Option<os::DirStamp> {
    if trust { os::dir_stamp(dir_path) } else { None }
}

#[cfg(unix)]
fn capture_dir_stamp_fd(fd: std::os::fd::RawFd, trust: bool) -> Option<os::DirStamp> {
    if trust {
        os::fstat_fd(fd).ok().map(|m| m.dir_stamp())
    } else {
        None
    }
}

/// Unlinks a job-scoped temp file ONLY after re-verifying root containment, non-symlink
/// ancestors, and that the target entry is a regular file (not a symlink or swapped dir).
fn cleanup_temp_verified(
    guard: &RootGuard,
    path: &RelPath,
    temp_name: &OsStr,
    temp_path: &Path,
    capabilities: &EndpointCapabilities,
    cache: &resolve::RawNameExceptions,
    trust_dir_stamp: bool,
) {
    if ensure_root_available(guard).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let _ = temp_path;
        let Ok(parent) = resolve::resolve_parent_dir_no_follow_at(
            guard.raw_fd(),
            &guard.canonical_root,
            path,
            capabilities,
            cache,
            trust_dir_stamp,
        ) else {
            return;
        };
        let Ok(meta) = os::fstatat_nofollow(parent.fd.as_raw_fd(), temp_name) else {
            return;
        };
        if !meta.is_file() || meta.is_symlink() {
            return;
        }
        let pre_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
        if os::unlinkat_entry(parent.fd.as_raw_fd(), temp_name, false).is_ok() {
            let post_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
            cache.note_dir_mutation(
                path.parent().as_ref(),
                pre_stamp.as_ref(),
                post_stamp,
                None,
                Some(temp_name),
                capabilities,
            );
        }
    }
    #[cfg(windows)]
    {
        let Ok(parent_dir) =
            resolve::resolve_parent_dir_no_follow(&guard.canonical_root, path, capabilities, cache)
        else {
            return;
        };
        let expected_temp = os::to_extended_path(&parent_dir.join(temp_name));
        if expected_temp != temp_path {
            return;
        }
        let pre_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
        if matches!(
            os::remove_temp_entry_contained(&expected_temp, false, &guard.canonical_root),
            Ok(true)
        ) {
            let post_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
            cache.note_dir_mutation(
                path.parent().as_ref(),
                pre_stamp.as_ref(),
                post_stamp,
                None,
                Some(temp_name),
                capabilities,
            );
        }
    }
}

/// Applies a dynamic volume case-sensitivity probe outcome to conservative
/// [`CaseFoldingMode::UnicodeFull`] capabilities (e.g. macOS APFS).
///
/// - `Some(true)` -> narrows to [`CaseFoldingMode::None`] (`supports_case_only_rename: true`)
/// - `Some(false)` or `None` (read-only / probe failed) -> keeps conservative
///   [`CaseFoldingMode::UnicodeFull`] (`supports_case_only_rename: false`)
pub(crate) const fn apply_case_sensitivity_probe(
    capabilities: &mut EndpointCapabilities,
    is_case_sensitive: Option<bool>,
) {
    if matches!(is_case_sensitive, Some(true)) {
        capabilities.case_folding = CaseFoldingMode::None;
        capabilities.supports_case_only_rename = true;
    } else {
        capabilities.case_folding = CaseFoldingMode::UnicodeFull;
        capabilities.supports_case_only_rename = false;
    }
}

fn temp_path_in_parent(
    parent_dir: &Path,
    job8: &str,
    op_id: &str,
) -> Result<PathBuf, StorageError> {
    os::validate_host_segment(op_id)?;
    Ok(os::to_extended_path(
        &parent_dir.join(temp_file_name(job8, op_id)),
    ))
}

fn read_symlink_target_string(path: &Path) -> Result<String, StorageError> {
    let target = fs::read_link(path).map_err(|err| os::map_io_error(&err, path.display()))?;
    target.to_str().map(ToOwned::to_owned).ok_or_else(|| {
        StorageError::Permanent(format!(
            "symlink target at '{}' is not valid UTF-8",
            path.display()
        ))
    })
}

fn build_file_entry(
    full_path: &Path,
    rel_path: RelPath,
    meta: &Metadata,
    follow_symlinks: bool,
    platform: &os::RootPlatformInfo,
) -> Result<FileEntry, StorageError> {
    let mtime_ms = os::metadata_mtime_ms(meta);
    let file_id = os::entry_file_id(full_path, meta, follow_symlinks, platform);

    if !follow_symlinks && os::is_symlink_or_junction(full_path, meta) {
        let target = read_symlink_target_string(full_path)?;
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: Some(target),
            unix_mode: os::entry_unix_mode(meta),
        });
    }

    if meta.is_dir() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Directory,
            size: 0,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        });
    }

    if meta.is_file() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::File,
            size: meta.len(),
            mtime_ms,
            file_id,
            etag: os::entry_etag(full_path, meta, follow_symlinks),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: os::entry_unix_mode(meta),
        });
    }

    Err(StorageError::Permanent(format!(
        "unsupported special filesystem entry at '{rel_path}'"
    )))
}

#[cfg(unix)]
fn build_file_entry_at(
    parent_fd: std::os::fd::RawFd,
    raw_name: &OsStr,
    rel_path: RelPath,
    meta: &os::UnixEntryMeta,
    platform: &os::RootPlatformInfo,
) -> Result<FileEntry, StorageError> {
    let mtime_ms = meta.mtime_ms();
    let file_id = if platform.emit_file_ids && meta.dev() == platform.root_dev {
        Some(meta.ino().to_string())
    } else {
        None
    };

    if meta.is_symlink() {
        let target_os = os::readlinkat_os(parent_fd, raw_name)
            .map_err(|err| os::map_io_error(&err, &rel_path))?;
        let target = target_os.to_str().map(ToOwned::to_owned).ok_or_else(|| {
            StorageError::Permanent(format!("symlink target at '{rel_path}' is not valid UTF-8"))
        })?;
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: Some(target),
            unix_mode: Some(meta.mode()),
        });
    }

    if meta.is_dir() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::Directory,
            size: 0,
            mtime_ms,
            file_id,
            etag: None,
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        });
    }

    if meta.is_file() {
        return Ok(FileEntry {
            path: rel_path,
            kind: EntryKind::File,
            size: meta.len(),
            mtime_ms,
            file_id,
            etag: meta.etag_for_regular_file(),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: Some(meta.mode()),
        });
    }

    Err(StorageError::Permanent(format!(
        "unsupported special filesystem entry at '{rel_path}'"
    )))
}

fn stat_entry_sync(
    guard: &RootGuard,
    path: &RelPath,
    symlink_policy: SymlinkPolicy,
    capabilities: &EndpointCapabilities,
    cache: &resolve::RawNameExceptions,
    platform: &os::RootPlatformInfo,
) -> Result<Option<FileEntry>, StorageError> {
    ensure_root_available(guard)?;
    let canonical_root = &guard.canonical_root;
    if symlink_policy != SymlinkPolicy::Follow {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let Some(resolved) = resolve::resolve_existing_no_follow_at(
                guard.raw_fd(),
                canonical_root,
                path,
                capabilities,
                cache,
                platform.emit_file_ids,
            )?
            else {
                return Ok(None);
            };
            return build_file_entry_at(
                resolved.parent_fd.as_raw_fd(),
                &resolved.leaf.raw_name,
                path.clone(),
                &resolved.leaf.meta,
                platform,
            )
            .map(Some);
        }
        #[cfg(windows)]
        {
            let Some(resolved) =
                resolve::resolve_existing_no_follow(canonical_root, path, capabilities, cache)?
            else {
                return Ok(None);
            };
            return build_file_entry(
                &resolved.path,
                path.clone(),
                &resolved.meta,
                false,
                platform,
            )
            .map(Some);
        }
    }

    // Under `SymlinkPolicy::Follow`, verify ancestor containment BEFORE touching the leaf.
    let Some((leaf, any_ancestor_symlink)) =
        resolve::resolve_follow_leaf(canonical_root, path, capabilities, cache)?
    else {
        return Ok(None);
    };

    let is_leaf_symlink = os::is_symlink_or_junction(&leaf.path, &leaf.meta);
    if !is_leaf_symlink && !any_ancestor_symlink {
        return build_file_entry(&leaf.path, path.clone(), &leaf.meta, false, platform).map(Some);
    }

    match fs::canonicalize(&leaf.path) {
        Ok(canonical_target) => {
            let canonical_target = os::to_extended_path(&canonical_target);
            if !canonical_target.starts_with(canonical_root) {
                return Err(StorageError::PermissionDenied(format!(
                    "symlink target for '{path}' escapes canonical sync root"
                )));
            }
            let tmeta =
                fs::metadata(&canonical_target).map_err(|err| os::map_io_error(&err, path))?;
            build_file_entry(&canonical_target, path.clone(), &tmeta, true, platform).map(Some)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if is_leaf_symlink {
                // Broken/dangling in-root symlink under `Follow`: report raw symlink so planner skips safely.
                build_file_entry(&leaf.path, path.clone(), &leaf.meta, false, platform).map(Some)
            } else {
                // Regular file vanished between `symlink_metadata` and `canonicalize`.
                Ok(None)
            }
        }
        Err(err) => Err(os::map_io_error(&err, path)),
    }
}

fn verify_expected_state(
    path: &RelPath,
    expected: &ExpectedEntryState,
    actual: Option<&FileEntry>,
    case_collision_exists: bool,
    capabilities: &EndpointCapabilities,
) -> Result<(), StorageError> {
    if !expected.exists {
        if let Some(existing) = actual {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected entry to be absent, but {:?} exists",
                    existing.kind
                ),
            });
        }
        if !capabilities.is_case_sensitive() && case_collision_exists {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "expected entry to be absent, but a case-colliding sibling exists"
                    .to_owned(),
            });
        }
        return Ok(());
    }

    let Some(actual) = actual else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "expected entry to exist, but it is absent".to_owned(),
        });
    };

    if let Some(expected_kind) = expected.kind
        && actual.kind != expected_kind
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected kind {expected_kind:?}, found {:?}", actual.kind),
        });
    }

    // Spec (§4): for EntryKind::Directory, size and mtime_ms MUST NOT be compared
    // because creating/deleting children mutates parent directory timestamps.
    if actual.kind != EntryKind::Directory {
        if let Some(expected_size) = expected.size
            && actual.size != expected_size
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("expected size {expected_size}, found {}", actual.size),
            });
        }
        if let Some(expected_mtime) = expected.mtime_ms
            && actual.mtime_ms != expected_mtime
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "expected mtime_ms {expected_mtime}, found {}",
                    actual.mtime_ms
                ),
            });
        }
    }

    if let Some(ref expected_fid) = expected.file_id
        && actual.file_id.as_deref() != Some(expected_fid.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!(
                "expected file_id '{expected_fid}', found {:?}",
                actual.file_id
            ),
        });
    }

    if let Some(ref expected_etag) = expected.etag
        && actual.etag.as_deref() != Some(expected_etag.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected etag '{expected_etag}', found {:?}", actual.etag),
        });
    }

    if let Some(ref expected_ctag) = expected.ctag
        && actual.ctag.as_deref() != Some(expected_ctag.as_str())
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("expected ctag '{expected_ctag}', found {:?}", actual.ctag),
        });
    }

    Ok(())
}

fn verify_expected_state_with_hash<F>(
    path: &RelPath,
    expected: &ExpectedEntryState,
    actual: Option<&FileEntry>,
    case_collision_exists: bool,
    capabilities: &EndpointCapabilities,
    open_for_hash: F,
) -> Result<(), StorageError>
where
    F: FnOnce() -> Result<fs::File, StorageError>,
{
    verify_expected_state(path, expected, actual, case_collision_exists, capabilities)?;

    if expected.exists
        && let Some(ref exp_hash) = expected.expected_hash
        && let Some(actual_entry) = actual
        && actual_entry.kind == EntryKind::File
    {
        if let Some(ref live_hash) = actual_entry.hash {
            if live_hash != exp_hash {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected content hash {:?}, found {:?}",
                        exp_hash.value, live_hash.value
                    ),
                });
            }
        } else if capabilities.supported_hashes.contains(&exp_hash.alg) {
            let file = open_for_hash()?;
            let live_hash = hash_file_sync(file, exp_hash.alg, path)?;
            if live_hash != *exp_hash {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "expected content hash {}, found {}",
                        exp_hash.value, live_hash.value
                    ),
                });
            }
        }
    }

    Ok(())
}

fn hash_file_sync(
    mut file: fs::File,
    alg: HashAlgorithm,
    path: &RelPath,
) -> Result<ContentHash, StorageError> {
    let mut hasher = ContentHasher::new(alg);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| os::map_io_error(&err, path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Re-verifies on Unix that a subdirectory being scanned is still a live (`st_nlink > 0`),
/// non-symlink directory linked at `raw_segments` under `root_fd` with the exact same
/// `(dev, ino)` observed when it was discovered in its parent (Item 1, Invariant I10).
#[cfg(unix)]
fn verify_scan_dir_still_anchored(
    root_fd: std::os::fd::RawFd,
    raw_segments: &[OsString],
    opened_fd: std::os::fd::RawFd,
    expected_id: &os::DirIdentity,
    rel: &RelPath,
) -> Result<(), StorageError> {
    use std::os::fd::AsRawFd;

    let fd_meta = os::fstat_fd(opened_fd).map_err(|err| {
        StorageError::Transient(format!(
            "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {err}"
        ))
    })?;
    let fd_id = os::DirIdentity::DevIno(fd_meta.dev(), fd_meta.ino());
    if !fd_meta.is_dir() || fd_meta.nlink() == 0 || &fd_id != expected_id {
        return Err(StorageError::Transient(format!(
            "subdirectory '{rel}' was unlinked or replaced during scan; aborting to prevent false deletions (I10)"
        )));
    }
    let reopened = os::open_dir_nofollow_segments(root_fd, raw_segments).map_err(|err| {
        StorageError::Transient(format!(
            "subdirectory '{rel}' vanished or moved during scan; aborting to prevent false deletions (I10): {err}"
        ))
    })?;
    let path_meta = os::fstat_fd(reopened.as_raw_fd()).map_err(|err| {
        StorageError::Transient(format!(
            "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {err}"
        ))
    })?;
    let path_id = os::DirIdentity::DevIno(path_meta.dev(), path_meta.ino());
    if !path_meta.is_dir() || path_meta.nlink() == 0 || &path_id != expected_id {
        return Err(StorageError::Transient(format!(
            "subdirectory '{rel}' identity changed during scan; aborting to prevent false deletions (I10)"
        )));
    }
    Ok(())
}

/// Iterative (heap-stack) directory scanner avoiding call-stack overflow on deep trees
/// (Item 7), failing closed with [`StorageError::Transient`] on mid-scan vanished subdirectories
/// (Item 1, Invariant I10), and populating warm [`resolve::DirCaseSummary`] entries for O(1)
/// flat-directory probes.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn scan_dir_iterative(
    guard: &RootGuard,
    capabilities: &EndpointCapabilities,
    symlink_policy: SymlinkPolicy,
    platform: &os::RootPlatformInfo,
    options: &ScanOptions,
    active_dirs: &mut HashSet<os::DirIdentity>,
    snapshot: &mut EndpointSnapshot,
    raw_exceptions: &mut HashMap<RelPath, OsString>,
    known_collisions: &mut HashSet<RelPath>,
    dir_case: &mut HashMap<Option<RelPath>, resolve::DirCaseSummary>,
) -> Result<(), StorageError> {
    #[cfg(unix)]
    type UnixDirListing = (
        Option<std::os::fd::OwnedFd>,
        Option<os::DirStamp>,
        Vec<(OsString, PathBuf, Option<os::DirEntryKind>)>,
    );
    #[cfg(windows)]
    type WinDirListing = (
        Option<os::DirStamp>,
        Vec<(OsString, PathBuf, Option<fs::FileType>)>,
        bool,
    );
    enum ScanTask {
        Enter {
            dir_path: PathBuf,
            parent_rel: Option<RelPath>,
            enter_dir_id: Option<os::DirIdentity>,
            #[cfg(unix)]
            raw_segments: Vec<OsString>,
            /// `true` when this task enters a symlink-followed directory (path-based containment
            /// already verified; no `O_NOFOLLOW` `raw_segments` chain from `root_fd`).
            #[cfg(unix)]
            via_follow_symlink: bool,
        },
        Exit {
            dir_id: os::DirIdentity,
        },
    }

    let canonical_root = &guard.canonical_root;
    let mut stack: Vec<ScanTask> = vec![ScanTask::Enter {
        dir_path: canonical_root.clone(),
        parent_rel: None,
        enter_dir_id: None,
        #[cfg(unix)]
        raw_segments: Vec::new(),
        #[cfg(unix)]
        via_follow_symlink: false,
    }];

    while let Some(task) = stack.pop() {
        let (dir_path, parent_rel, enter_dir_id, raw_segments, via_follow_symlink) = match task {
            ScanTask::Exit { dir_id } => {
                active_dirs.remove(&dir_id);
                continue;
            }
            ScanTask::Enter {
                dir_path,
                parent_rel,
                enter_dir_id,
                #[cfg(unix)]
                raw_segments,
                #[cfg(unix)]
                via_follow_symlink,
            } => (
                dir_path,
                parent_rel,
                enter_dir_id,
                #[cfg(unix)]
                raw_segments,
                #[cfg(not(unix))]
                (),
                #[cfg(unix)]
                via_follow_symlink,
                #[cfg(not(unix))]
                false,
            ),
        };
        let _ = (&raw_segments, via_follow_symlink);
        // Mark this directory active ONLY while inside its subtree (matching recursive DFS
        // enter/exit semantics so two sibling junctions/symlinks to the same target both traverse).
        if let Some(ref did) = enter_dir_id {
            if !active_dirs.insert(did.clone()) {
                continue;
            }
            stack.push(ScanTask::Exit {
                dir_id: did.clone(),
            });
        }

        // On Unix, open directory handle via `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
        // unless this frame entered an already-canonicalized in-root `SymlinkPolicy::Follow` target.
        #[cfg(unix)]
        let (dir_fd_opt, dir_stamp, raw_entries): UnixDirListing = {
            if via_follow_symlink {
                let pre_stamp = if platform.emit_file_ids {
                    os::open_root_anchor(&dir_path)
                        .ok()
                        .and_then(|a| os::fstat_fd(a.as_raw_fd()).ok().map(|m| m.dir_stamp()))
                } else {
                    None
                };
                let read_dir = match fs::read_dir(&dir_path) {
                    Ok(rd) => rd,
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        if let Some(ref rel) = parent_rel {
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: rel.clone(),
                                is_directory: true,
                                message: err.to_string(),
                            });
                            continue;
                        }
                        return Err(StorageError::PermissionDenied(format!(
                            "root '{}' is unreadable: {err}",
                            canonical_root.display()
                        )));
                    }
                    Err(err) if os::is_root_unavailable_error(&err) => {
                        if let Some(ref rel) = parent_rel {
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {err}"
                            )));
                        }
                        return Err(StorageError::RootUnavailable(format!(
                            "root '{}' vanished during scan",
                            canonical_root.display()
                        )));
                    }
                    Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                };
                let mut entries = Vec::new();
                let mut denied = false;
                for item in read_dir {
                    match item {
                        Ok(entry) => {
                            let kind = entry.file_type().ok().map(|ft| {
                                if ft.is_file() {
                                    os::DirEntryKind::File
                                } else if ft.is_dir() {
                                    os::DirEntryKind::Directory
                                } else if ft.is_symlink() {
                                    os::DirEntryKind::Symlink
                                } else {
                                    os::DirEntryKind::Other
                                }
                            });
                            entries.push((entry.file_name(), entry.path(), kind));
                        }
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            if let Some(ref rel) = parent_rel {
                                snapshot.issues.push(ScanIssue::PermissionDenied {
                                    path: rel.clone(),
                                    is_directory: true,
                                    message: err.to_string(),
                                });
                                denied = true;
                                break;
                            }
                            return Err(StorageError::PermissionDenied(format!(
                                "error reading root '{}': {err}",
                                canonical_root.display()
                            )));
                        }
                        Err(err) if os::is_root_unavailable_error(&err) => {
                            if let Some(ref rel) = parent_rel {
                                return Err(StorageError::Transient(format!(
                                    "subdirectory '{rel}' vanished during enumeration; aborting to prevent false deletions (I10): {err}"
                                )));
                            }
                            return Err(StorageError::RootUnavailable(format!(
                                "root '{}' vanished during scan",
                                canonical_root.display()
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                    }
                }
                if denied {
                    continue;
                }
                (None, pre_stamp, entries)
            } else {
                // Open each directory lazily when popped (never holding pre-opened sibling fds
                // across earlier sibling subtrees) and verify `(dev, ino)` + `st_nlink > 0` before
                // and after enumeration so moved/unlinked subdirectories abort with `Transient`.
                let opened_fd = match os::open_dir_nofollow_segments(guard.raw_fd(), &raw_segments)
                {
                    Ok(fd) => fd,
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        if let Some(ref rel) = parent_rel {
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: rel.clone(),
                                is_directory: true,
                                message: err.to_string(),
                            });
                            continue;
                        }
                        return Err(StorageError::PermissionDenied(format!(
                            "root '{}' is unreadable: {err}",
                            canonical_root.display()
                        )));
                    }
                    Err(err)
                        if os::is_root_unavailable_error(&err)
                            || err.raw_os_error() == Some(libc::ELOOP) =>
                    {
                        if let Some(ref rel) = parent_rel {
                            // Item 1 (I10): fail closed if a previously-observed subdirectory
                            // vanished or was swapped for a symlink mid-scan.
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{rel}' vanished or changed during scan; aborting to prevent false deletions (I10): {err}"
                            )));
                        }
                        return Err(StorageError::RootUnavailable(format!(
                            "root '{}' vanished during scan",
                            canonical_root.display()
                        )));
                    }
                    Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                };
                let pre_meta = {
                    use std::os::fd::AsRawFd;
                    match os::fstat_fd(opened_fd.as_raw_fd()) {
                        Ok(m) => m,
                        Err(err) if os::is_root_unavailable_error(&err) => {
                            if let Some(ref rel) = parent_rel {
                                return Err(StorageError::Transient(format!(
                                    "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {err}"
                                )));
                            }
                            return Err(StorageError::RootUnavailable(format!(
                                "root '{}' vanished during scan",
                                canonical_root.display()
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                    }
                };
                if let Some(ref rel) = parent_rel {
                    if !pre_meta.is_dir() || pre_meta.nlink() == 0 {
                        return Err(StorageError::Transient(format!(
                            "subdirectory '{rel}' was unlinked or replaced before enumeration; aborting to prevent false deletions (I10)"
                        )));
                    }
                    if let Some(ref expected_id) = enter_dir_id {
                        let live_id = os::DirIdentity::DevIno(pre_meta.dev(), pre_meta.ino());
                        if &live_id != expected_id {
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{rel}' identity changed during scan; aborting to prevent false deletions (I10)"
                            )));
                        }
                    }
                }
                let pre_stamp = if platform.emit_file_ids {
                    Some(pre_meta.dir_stamp())
                } else {
                    None
                };
                let list = {
                    use std::os::fd::AsRawFd;
                    match os::read_dir_fd_with(opened_fd.as_raw_fd(), || {
                        options.record_discovered(1);
                    }) {
                        Ok(items) => items,
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            if let Some(ref rel) = parent_rel {
                                snapshot.issues.push(ScanIssue::PermissionDenied {
                                    path: rel.clone(),
                                    is_directory: true,
                                    message: err.to_string(),
                                });
                                continue;
                            }
                            return Err(StorageError::PermissionDenied(format!(
                                "error reading root '{}': {err}",
                                canonical_root.display()
                            )));
                        }
                        Err(err) if os::is_root_unavailable_error(&err) => {
                            if let Some(ref rel) = parent_rel {
                                return Err(StorageError::Transient(format!(
                                    "subdirectory '{rel}' vanished during enumeration; aborting to prevent false deletions (I10): {err}"
                                )));
                            }
                            return Err(StorageError::RootUnavailable(format!(
                                "root '{}' vanished during scan",
                                canonical_root.display()
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                    }
                };
                if list.is_empty()
                    && let (Some(rel), Some(expected_id)) =
                        (parent_rel.as_ref(), enter_dir_id.as_ref())
                {
                    use std::os::fd::AsRawFd;
                    verify_scan_dir_still_anchored(
                        guard.raw_fd(),
                        &raw_segments,
                        opened_fd.as_raw_fd(),
                        expected_id,
                        rel,
                    )?;
                }
                let entries = list
                    .into_iter()
                    .map(|(name, kind)| {
                        let p = dir_path.join(&name);
                        (name, p, kind)
                    })
                    .collect();
                (Some(opened_fd), pre_stamp, entries)
            }
        };

        #[cfg(windows)]
        let (dir_stamp, raw_entries, dir_read_denied): WinDirListing = {
            // Re-verify non-reparse directory & root containment before every `fs::read_dir`
            // so mid-traversal junction swaps cannot escape the sync root (Item 5).
            match os::verify_dir_contained(&dir_path, canonical_root)? {
                os::DirContainment::Contained => {}
                os::DirContainment::PermissionDenied(message) => {
                    if let Some(ref rel) = parent_rel {
                        snapshot.issues.push(ScanIssue::PermissionDenied {
                            path: rel.clone(),
                            is_directory: true,
                            message,
                        });
                        continue;
                    }
                    return Err(StorageError::PermissionDenied(format!(
                        "root '{}' is unreadable: {message}",
                        canonical_root.display()
                    )));
                }
                os::DirContainment::Missing | os::DirContainment::EscapedOrLink(_) => {
                    if let Some(ref rel) = parent_rel {
                        return Err(StorageError::Transient(format!(
                            "subdirectory '{rel}' vanished or was swapped during scan; aborting to prevent false deletions (I10)"
                        )));
                    }
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' vanished or was swapped during scan",
                        canonical_root.display()
                    )));
                }
            }
            let pre_stamp = capture_dir_stamp(&dir_path, platform.emit_file_ids);
            let read_dir = match fs::read_dir(&dir_path) {
                Ok(rd) => rd,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    if let Some(ref rel) = parent_rel {
                        snapshot.issues.push(ScanIssue::PermissionDenied {
                            path: rel.clone(),
                            is_directory: true,
                            message: err.to_string(),
                        });
                        continue;
                    }
                    return Err(StorageError::PermissionDenied(format!(
                        "root '{}' is unreadable: {err}",
                        canonical_root.display()
                    )));
                }
                Err(err) if os::is_root_unavailable_error(&err) => {
                    if let Some(ref rel) = parent_rel {
                        // Item 1 (I10): fail closed if a previously-observed subdirectory
                        // vanished before enumeration completed.
                        return Err(StorageError::Transient(format!(
                            "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {err}"
                        )));
                    }
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' vanished during scan",
                        canonical_root.display()
                    )));
                }
                Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
            };
            let mut entries = Vec::new();
            let mut denied = false;
            for item in read_dir {
                match item {
                    Ok(entry) => {
                        entries.push((entry.file_name(), entry.path(), entry.file_type().ok()));
                        options.record_discovered(1);
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        if let Some(ref rel) = parent_rel {
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: rel.clone(),
                                is_directory: true,
                                message: err.to_string(),
                            });
                            denied = true;
                            break;
                        }
                        return Err(StorageError::PermissionDenied(format!(
                            "error reading root '{}': {err}",
                            canonical_root.display()
                        )));
                    }
                    Err(err) if os::is_root_unavailable_error(&err) => {
                        if let Some(ref rel) = parent_rel {
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{rel}' vanished during enumeration; aborting to prevent false deletions (I10): {err}"
                            )));
                        }
                        return Err(StorageError::RootUnavailable(format!(
                            "root '{}' vanished during scan",
                            canonical_root.display()
                        )));
                    }
                    Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
                }
            }
            (pre_stamp, entries, denied)
        };
        #[cfg(windows)]
        if dir_read_denied {
            continue;
        }

        let prune_rules = options.prune_rules.as_deref();

        let mut raw_entries = raw_entries;
        raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

        // Record warm per-directory case-collision summary when `dir_stamp` is available.
        if platform.emit_file_ids && dir_stamp.is_some() {
            let summary = resolve::DirCaseSummary::from_raw_names(
                raw_entries.iter().map(|(n, _, _)| n.as_os_str()),
                capabilities,
                dir_stamp,
            );
            dir_case.insert(parent_rel.clone(), summary);
        }

        let mut groups: BTreeMap<String, Vec<(OsString, String, PathBuf, _)>> = BTreeMap::new();
        for (os_name, full_path, file_type) in raw_entries {
            let Some(raw_str) = os_name.to_str() else {
                let lossy = os_name.to_string_lossy();
                let raw_path = match parent_rel {
                    Some(ref p) => format!("{p}/{lossy}"),
                    None => lossy.into_owned(),
                };
                snapshot.issues.push(ScanIssue::InvalidLocalPath {
                    raw_path,
                    reason: "non-UTF-8 filename".to_owned(),
                });
                continue;
            };
            let nfc_name: String = raw_str.nfc().collect();
            let raw_owned = raw_str.to_owned();
            groups
                .entry(nfc_name)
                .or_default()
                .push((os_name, raw_owned, full_path, file_type));
        }

        let mut pending_children: Vec<(os::DirIdentity, ScanTask)> = Vec::new();

        for (nfc_name, siblings) in groups {
            let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
                for (_, raw_name, _, _) in siblings {
                    let raw_path = match parent_rel {
                        Some(ref p) => format!("{p}/{raw_name}"),
                        None => raw_name,
                    };
                    snapshot.issues.push(ScanIssue::InvalidLocalPath {
                        raw_path,
                        reason: "segment could not be converted to RelPath".to_owned(),
                    });
                }
                continue;
            };

            let child_rel = match parent_rel {
                Some(ref p) => p.join_path(&seg_rel),
                None => seg_rel,
            };

            if siblings.len() > 1 {
                let raw_names = siblings.into_iter().map(|(_, r, _, _)| r).collect();
                known_collisions.insert(child_rel.clone());
                snapshot.issues.push(ScanIssue::NormalizationCollision {
                    normalized_path: child_rel,
                    raw_names,
                });
                continue;
            }

            let (raw_os, raw_name, child_path_raw, dir_entry_ft) = &siblings[0];
            let _ = raw_os;
            let child_path = os::to_extended_path(child_path_raw);
            let is_non_nfc = raw_name.as_str() != nfc_name.as_str();

            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let (entry_res, is_sym, is_dir_real, is_file_real, child_dir_id) = if let Some(
                    ref pfd,
                ) = dir_fd_opt
                {
                    let umeta = match os::fstatat_nofollow(pfd.as_raw_fd(), raw_os) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            // Fail closed when `d_type` is `Directory` or `DT_UNKNOWN` (`None`,
                            // e.g. XFS `ftype=0`, FUSE, NFS, CIFS) so a vanished subdirectory
                            // never drops silently (I10).
                            if matches!(dir_entry_ft, Some(os::DirEntryKind::Directory) | None) {
                                return Err(StorageError::Transient(format!(
                                    "entry '{child_rel}' (dir or unknown type) vanished before stat during scan (I10)"
                                )));
                            }
                            if let (Some(rel), Some(expected_id)) =
                                (parent_rel.as_ref(), enter_dir_id.as_ref())
                            {
                                verify_scan_dir_still_anchored(
                                    guard.raw_fd(),
                                    &raw_segments,
                                    pfd.as_raw_fd(),
                                    expected_id,
                                    rel,
                                )?;
                            }
                            continue;
                        }
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            let is_directory = match dir_entry_ft {
                                Some(os::DirEntryKind::File) => false,
                                Some(os::DirEntryKind::Symlink)
                                    if symlink_policy != SymlinkPolicy::Follow =>
                                {
                                    false
                                }
                                _ => true,
                            };
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: child_rel,
                                is_directory,
                                message: err.to_string(),
                            });
                            continue;
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    let sym = umeta.is_symlink();
                    let dr = umeta.is_dir();
                    let fl = umeta.is_file();
                    let did = os::DirIdentity::DevIno(umeta.dev(), umeta.ino());
                    let fe = if sym && symlink_policy == SymlinkPolicy::Follow {
                        None
                    } else if sym || dr || fl {
                        Some(build_file_entry_at(
                            pfd.as_raw_fd(),
                            raw_os,
                            child_rel.clone(),
                            &umeta,
                            platform,
                        ))
                    } else {
                        None
                    };
                    (fe, sym, dr, fl, Some(did))
                } else {
                    let lmeta = match fs::symlink_metadata(&child_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            // Fail closed when `d_type` is `Directory` or `DT_UNKNOWN` (`None`,
                            // e.g. XFS `ftype=0`, FUSE, NFS, CIFS) so a vanished subdirectory
                            // never drops silently (I10).
                            if matches!(dir_entry_ft, Some(os::DirEntryKind::Directory) | None) {
                                return Err(StorageError::Transient(format!(
                                    "entry '{child_rel}' (dir or unknown type) vanished before stat during scan (I10)"
                                )));
                            }
                            continue;
                        }
                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                            let is_directory = match dir_entry_ft {
                                Some(os::DirEntryKind::File) => false,
                                Some(os::DirEntryKind::Symlink)
                                    if symlink_policy != SymlinkPolicy::Follow =>
                                {
                                    false
                                }
                                _ => true,
                            };
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: child_rel,
                                is_directory,
                                message: err.to_string(),
                            });
                            continue;
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    let sym = os::is_symlink_or_junction(&child_path, &lmeta);
                    let dr = lmeta.is_dir();
                    let fl = lmeta.is_file();
                    let did = os::dir_identity(&child_path, &lmeta, &child_path);
                    let fe = if sym && symlink_policy == SymlinkPolicy::Follow {
                        None
                    } else if sym || dr || fl {
                        Some(build_file_entry(
                            &child_path,
                            child_rel.clone(),
                            &lmeta,
                            false,
                            platform,
                        ))
                    } else {
                        None
                    };
                    (fe, sym, dr, fl, Some(did))
                };

                if is_sym {
                    match symlink_policy {
                        SymlinkPolicy::Skip | SymlinkPolicy::PreserveIfSupported => {
                            if let Some(res) = entry_res {
                                match res {
                                    Ok(entry) => {
                                        if is_non_nfc {
                                            raw_exceptions.insert(
                                                child_rel.clone(),
                                                OsString::from(raw_name),
                                            );
                                        }
                                        snapshot.entries.insert(child_rel, entry);
                                    }
                                    Err(StorageError::PermissionDenied(message)) => {
                                        snapshot.issues.push(ScanIssue::PermissionDenied {
                                            path: child_rel,
                                            is_directory: false,
                                            message,
                                        });
                                    }
                                    Err(err) => {
                                        if fs::symlink_metadata(&child_path)
                                            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
                                        {
                                            continue;
                                        }
                                        snapshot.issues.push(ScanIssue::InvalidLocalPath {
                                            raw_path: child_rel.as_str().to_owned(),
                                            reason: err.to_string(),
                                        });
                                    }
                                }
                            }
                        }
                        SymlinkPolicy::Follow => {
                            let lmeta = match fs::symlink_metadata(&child_path) {
                                Ok(m) => m,
                                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                    snapshot.issues.push(ScanIssue::PermissionDenied {
                                        path: child_rel,
                                        is_directory: true,
                                        message: err.to_string(),
                                    });
                                    continue;
                                }
                                Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                            };
                            match fs::canonicalize(&child_path) {
                                Ok(canonical_target) => {
                                    let canonical_target = os::to_extended_path(&canonical_target);
                                    if !canonical_target.starts_with(canonical_root) {
                                        if record_raw_symlink_or_issue(
                                            &child_path,
                                            child_rel.clone(),
                                            &lmeta,
                                            platform,
                                            snapshot,
                                        ) && is_non_nfc
                                        {
                                            raw_exceptions
                                                .insert(child_rel, OsString::from(raw_name));
                                        }
                                        continue;
                                    }
                                    let tmeta = match fs::metadata(&canonical_target) {
                                        Ok(m) => m,
                                        Err(err) if err.kind() == ErrorKind::NotFound => {
                                            if record_raw_symlink_or_issue(
                                                &child_path,
                                                child_rel.clone(),
                                                &lmeta,
                                                platform,
                                                snapshot,
                                            ) && is_non_nfc
                                            {
                                                raw_exceptions
                                                    .insert(child_rel, OsString::from(raw_name));
                                            }
                                            continue;
                                        }
                                        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                                path: child_rel,
                                                is_directory: true,
                                                message: err.to_string(),
                                            });
                                            continue;
                                        }
                                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                                    };
                                    if tmeta.is_dir() {
                                        let dir_id = os::dir_identity(
                                            &canonical_target,
                                            &tmeta,
                                            &canonical_target,
                                        );
                                        if active_dirs.contains(&dir_id) {
                                            if record_raw_symlink_or_issue(
                                                &child_path,
                                                child_rel.clone(),
                                                &lmeta,
                                                platform,
                                                snapshot,
                                            ) && is_non_nfc
                                            {
                                                raw_exceptions
                                                    .insert(child_rel, OsString::from(raw_name));
                                            }
                                            continue;
                                        }
                                        let entry = build_file_entry(
                                            &canonical_target,
                                            child_rel.clone(),
                                            &tmeta,
                                            true,
                                            platform,
                                        )?;
                                        if is_non_nfc {
                                            raw_exceptions.insert(
                                                child_rel.clone(),
                                                OsString::from(raw_name),
                                            );
                                        }
                                        snapshot.entries.insert(child_rel.clone(), entry);
                                        if !should_descend(prune_rules, &child_rel, snapshot) {
                                            continue;
                                        }
                                        pending_children.push((
                                            dir_id.clone(),
                                            ScanTask::Enter {
                                                dir_path: canonical_target,
                                                parent_rel: Some(child_rel),
                                                enter_dir_id: Some(dir_id),
                                                raw_segments: Vec::new(),
                                                via_follow_symlink: true,
                                            },
                                        ));
                                    } else if tmeta.is_file() {
                                        let entry = build_file_entry(
                                            &canonical_target,
                                            child_rel.clone(),
                                            &tmeta,
                                            true,
                                            platform,
                                        )?;
                                        if is_non_nfc {
                                            raw_exceptions.insert(
                                                child_rel.clone(),
                                                OsString::from(raw_name),
                                            );
                                        }
                                        snapshot.entries.insert(child_rel, entry);
                                    } else {
                                        snapshot.issues.push(ScanIssue::InvalidLocalPath {
                                            raw_path: child_rel.as_str().to_owned(),
                                            reason:
                                                "symlink target is an unsupported special entry"
                                                    .to_owned(),
                                        });
                                    }
                                }
                                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                    snapshot.issues.push(ScanIssue::PermissionDenied {
                                        path: child_rel,
                                        is_directory: true,
                                        message: err.to_string(),
                                    });
                                }
                                Err(_) => {
                                    if record_raw_symlink_or_issue(
                                        &child_path,
                                        child_rel.clone(),
                                        &lmeta,
                                        platform,
                                        snapshot,
                                    ) && is_non_nfc
                                    {
                                        raw_exceptions.insert(child_rel, OsString::from(raw_name));
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                if is_dir_real {
                    let entry = entry_res.expect("dir entry built")?;
                    if is_non_nfc {
                        raw_exceptions.insert(child_rel.clone(), OsString::from(raw_name));
                    }
                    snapshot.entries.insert(child_rel.clone(), entry);
                    if !should_descend(prune_rules, &child_rel, snapshot) {
                        continue;
                    }
                    let dir_id = child_dir_id.expect("dir_id set");
                    if !active_dirs.contains(&dir_id) {
                        let mut child_segs = raw_segments.clone();
                        child_segs.push(raw_os.clone());
                        pending_children.push((
                            dir_id.clone(),
                            ScanTask::Enter {
                                dir_path: child_path,
                                parent_rel: Some(child_rel),
                                enter_dir_id: Some(dir_id),
                                raw_segments: child_segs,
                                via_follow_symlink,
                            },
                        ));
                    }
                } else if is_file_real {
                    let entry = entry_res.expect("file entry built")?;
                    if is_non_nfc {
                        raw_exceptions.insert(child_rel.clone(), OsString::from(raw_name));
                    }
                    snapshot.entries.insert(child_rel, entry);
                } else {
                    snapshot.issues.push(ScanIssue::InvalidLocalPath {
                        raw_path: child_rel.as_str().to_owned(),
                        reason: "unsupported special filesystem entry".to_owned(),
                    });
                }
            }

            #[cfg(windows)]
            {
                let lmeta = match fs::symlink_metadata(&child_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        if dir_entry_ft.as_ref().is_some_and(fs::FileType::is_dir) {
                            return Err(StorageError::Transient(format!(
                                "subdirectory '{child_rel}' vanished before metadata check during scan (I10)"
                            )));
                        }
                        // On path-based Windows scans, if a child listed by `read_dir` returns
                        // `NotFound` before `symlink_metadata`, the parent directory may have
                        // been renamed away (and possibly renamed back) mid-enumeration. Fail
                        // closed with `Transient` so a torn scan never presents a non-empty
                        // directory as empty (I10).
                        if let Some(ref rel) = parent_rel {
                            return Err(StorageError::Transient(format!(
                                "entry '{child_rel}' vanished while scanning subdirectory '{rel}'; aborting to prevent torn snapshot (I10)"
                            )));
                        }
                        continue;
                    }
                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                        let is_directory = match dir_entry_ft {
                            Some(ft) if ft.is_file() => false,
                            Some(ft)
                                if ft.is_symlink() && symlink_policy != SymlinkPolicy::Follow =>
                            {
                                false
                            }
                            _ => true,
                        };
                        snapshot.issues.push(ScanIssue::PermissionDenied {
                            path: child_rel,
                            is_directory,
                            message: err.to_string(),
                        });
                        continue;
                    }
                    Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                };

                let is_sym = os::is_symlink_or_junction(&child_path, &lmeta);
                if is_sym {
                    match symlink_policy {
                        SymlinkPolicy::Skip | SymlinkPolicy::PreserveIfSupported => {
                            if record_raw_symlink_or_issue(
                                &child_path,
                                child_rel.clone(),
                                &lmeta,
                                platform,
                                snapshot,
                            ) && is_non_nfc
                            {
                                raw_exceptions.insert(child_rel, OsString::from(raw_name));
                            }
                        }
                        SymlinkPolicy::Follow => match fs::canonicalize(&child_path) {
                            Ok(canonical_target) => {
                                let canonical_target = os::to_extended_path(&canonical_target);
                                if !canonical_target.starts_with(canonical_root) {
                                    if record_raw_symlink_or_issue(
                                        &child_path,
                                        child_rel.clone(),
                                        &lmeta,
                                        platform,
                                        snapshot,
                                    ) && is_non_nfc
                                    {
                                        raw_exceptions.insert(child_rel, OsString::from(raw_name));
                                    }
                                    continue;
                                }
                                let tmeta = match fs::metadata(&canonical_target) {
                                    Ok(m) => m,
                                    Err(err) if err.kind() == ErrorKind::NotFound => {
                                        if record_raw_symlink_or_issue(
                                            &child_path,
                                            child_rel.clone(),
                                            &lmeta,
                                            platform,
                                            snapshot,
                                        ) && is_non_nfc
                                        {
                                            raw_exceptions
                                                .insert(child_rel, OsString::from(raw_name));
                                        }
                                        continue;
                                    }
                                    Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                        snapshot.issues.push(ScanIssue::PermissionDenied {
                                            path: child_rel,
                                            is_directory: true,
                                            message: err.to_string(),
                                        });
                                        continue;
                                    }
                                    Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                                };
                                if tmeta.is_dir() {
                                    let dir_id = os::dir_identity(
                                        &canonical_target,
                                        &tmeta,
                                        &canonical_target,
                                    );
                                    if active_dirs.contains(&dir_id) {
                                        if record_raw_symlink_or_issue(
                                            &child_path,
                                            child_rel.clone(),
                                            &lmeta,
                                            platform,
                                            snapshot,
                                        ) && is_non_nfc
                                        {
                                            raw_exceptions
                                                .insert(child_rel, OsString::from(raw_name));
                                        }
                                        continue;
                                    }
                                    let entry = build_file_entry(
                                        &canonical_target,
                                        child_rel.clone(),
                                        &tmeta,
                                        true,
                                        platform,
                                    )?;
                                    if is_non_nfc {
                                        raw_exceptions
                                            .insert(child_rel.clone(), OsString::from(raw_name));
                                    }
                                    snapshot.entries.insert(child_rel.clone(), entry);
                                    if !should_descend(prune_rules, &child_rel, snapshot) {
                                        continue;
                                    }
                                    pending_children.push((
                                        dir_id.clone(),
                                        ScanTask::Enter {
                                            dir_path: canonical_target,
                                            parent_rel: Some(child_rel),
                                            enter_dir_id: Some(dir_id),
                                        },
                                    ));
                                } else if tmeta.is_file() {
                                    let entry = build_file_entry(
                                        &canonical_target,
                                        child_rel.clone(),
                                        &tmeta,
                                        true,
                                        platform,
                                    )?;
                                    if is_non_nfc {
                                        raw_exceptions
                                            .insert(child_rel.clone(), OsString::from(raw_name));
                                    }
                                    snapshot.entries.insert(child_rel, entry);
                                } else {
                                    snapshot.issues.push(ScanIssue::InvalidLocalPath {
                                        raw_path: child_rel.as_str().to_owned(),
                                        reason: "symlink target is an unsupported special entry"
                                            .to_owned(),
                                    });
                                }
                            }
                            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                snapshot.issues.push(ScanIssue::PermissionDenied {
                                    path: child_rel,
                                    is_directory: true,
                                    message: err.to_string(),
                                });
                            }
                            Err(_) => {
                                if record_raw_symlink_or_issue(
                                    &child_path,
                                    child_rel.clone(),
                                    &lmeta,
                                    platform,
                                    snapshot,
                                ) && is_non_nfc
                                {
                                    raw_exceptions.insert(child_rel, OsString::from(raw_name));
                                }
                            }
                        },
                    }
                    continue;
                }

                if lmeta.is_dir() {
                    let entry =
                        build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
                    if is_non_nfc {
                        raw_exceptions.insert(child_rel.clone(), OsString::from(raw_name));
                    }
                    snapshot.entries.insert(child_rel.clone(), entry);
                    if !should_descend(prune_rules, &child_rel, snapshot) {
                        continue;
                    }
                    let dir_id = os::dir_identity(&child_path, &lmeta, &child_path);
                    if !active_dirs.contains(&dir_id) {
                        pending_children.push((
                            dir_id.clone(),
                            ScanTask::Enter {
                                dir_path: child_path,
                                parent_rel: Some(child_rel),
                                enter_dir_id: Some(dir_id),
                            },
                        ));
                    }
                } else if lmeta.is_file() {
                    let entry =
                        build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
                    if is_non_nfc {
                        raw_exceptions.insert(child_rel.clone(), OsString::from(raw_name));
                    }
                    snapshot.entries.insert(child_rel, entry);
                } else {
                    snapshot.issues.push(ScanIssue::InvalidLocalPath {
                        raw_path: child_rel.as_str().to_owned(),
                        reason: "unsupported special filesystem entry".to_owned(),
                    });
                }
            }
        }

        // Release this directory's open fd before descending so we stay bounded on deep trees.
        #[cfg(unix)]
        drop(dir_fd_opt);

        // Push child directories in reverse order so DFS visits them in deterministic sorted order.
        for (dir_id, enter_task) in pending_children.into_iter().rev() {
            if !active_dirs.contains(&dir_id) {
                stack.push(enter_task);
            }
        }
    }

    Ok(())
}

fn record_raw_symlink_or_issue(
    child_path: &Path,
    child_rel: RelPath,
    lmeta: &Metadata,
    platform: &os::RootPlatformInfo,
    snapshot: &mut EndpointSnapshot,
) -> bool {
    match build_file_entry(child_path, child_rel.clone(), lmeta, false, platform) {
        Ok(entry) => {
            snapshot.entries.insert(child_rel, entry);
            true
        }
        Err(StorageError::PermissionDenied(message)) => {
            snapshot.issues.push(ScanIssue::PermissionDenied {
                path: child_rel,
                is_directory: false,
                message,
            });
            false
        }
        Err(err) => {
            // If the symlink vanished concurrently between `symlink_metadata` and `read_link`,
            // skip it cleanly rather than emitting a blocking `InvalidLocalPath`.
            if fs::symlink_metadata(child_path).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
                return false;
            }
            snapshot.issues.push(ScanIssue::InvalidLocalPath {
                raw_path: child_rel.as_str().to_owned(),
                reason: err.to_string(),
            });
            false
        }
    }
}

/// Iterative (heap-stack) cleanup removing ONLY `.sumsync.tmp.<job8>.*` partial temp files.
/// Anchored to `root_anchor` on Unix via `openat(O_DIRECTORY | O_NOFOLLOW)` + `unlinkat`.
#[allow(clippy::too_many_lines)]
fn cleanup_temps_iterative(
    guard: &RootGuard,
    job8: &str,
    op_id_filter: Option<&str>,
    removed: &mut usize,
) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut stack: Vec<Vec<OsString>> = vec![Vec::new()];
        while let Some(rel_segs) = stack.pop() {
            let dir_fd = match os::open_dir_nofollow_segments(guard.raw_fd(), &rel_segs) {
                Ok(fd) => fd,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::NotFound
                    ) || err.raw_os_error() == Some(libc::ELOOP) =>
                {
                    continue;
                }
                Err(err) => return Err(os::map_io_error(&err, guard.canonical_root.display())),
            };
            let entries = match os::read_dir_fd(dir_fd.as_raw_fd()) {
                Ok(list) => list,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(os::map_io_error(&err, guard.canonical_root.display())),
            };
            let mut removed_in_this_dir = false;
            for (os_name, kind) in entries {
                let is_real_dir = match kind {
                    Some(os::DirEntryKind::Directory) => true,
                    Some(os::DirEntryKind::File | os::DirEntryKind::Symlink) => false,
                    _ => matches!(
                        os::fstatat_nofollow(dir_fd.as_raw_fd(), &os_name),
                        Ok(m) if m.is_dir() && !m.is_symlink()
                    ),
                };
                if is_real_dir {
                    let mut child_segs = rel_segs.clone();
                    child_segs.push(os_name);
                    stack.push(child_segs);
                    continue;
                }
                let Some(name_str) = os_name.to_str() else {
                    continue;
                };
                if is_matching_temp_file(name_str, job8, op_id_filter) {
                    let Ok(meta) = os::fstatat_nofollow(dir_fd.as_raw_fd(), &os_name) else {
                        continue;
                    };
                    if !meta.is_symlink() && !meta.is_file() {
                        continue;
                    }
                    match os::unlinkat_entry(dir_fd.as_raw_fd(), &os_name, false) {
                        Ok(()) => {
                            *removed += 1;
                            removed_in_this_dir = true;
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => return Err(os::map_io_error(&err, name_str)),
                    }
                }
            }
            if removed_in_this_dir {
                let _ = os::sync_fd(dir_fd.as_raw_fd());
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let mut stack: Vec<PathBuf> = vec![guard.canonical_root.clone()];
        while let Some(dir_path) = stack.pop() {
            // Re-verify non-reparse directory & handle containment before every `read_dir` so
            // mid-cleanup junction swaps cannot delete temps outside the sync root (Item 5).
            if !matches!(
                os::verify_dir_contained(&dir_path, &guard.canonical_root),
                Ok(os::DirContainment::Contained)
            ) {
                continue;
            }
            let entries = match fs::read_dir(&dir_path) {
                Ok(rd) => rd,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(os::map_io_error(&err, dir_path.display())),
            };

            let mut removed_in_this_dir = false;
            for entry in entries {
                let Ok(entry) = entry else {
                    continue;
                };
                let path = os::to_extended_path(&entry.path());
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let is_sym = os::is_symlink_or_junction(&path, &meta);
                if !is_sym && meta.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !is_sym && !meta.is_file() {
                    continue;
                }
                let os_name = entry.file_name();
                let Some(name_str) = os_name.to_str() else {
                    continue;
                };
                // Strictly removes ONLY `.sumsync.tmp.<job8>.*` (regular files OR stranded temp symlinks),
                // NEVER `.sumsync.swap.*`, `.sumsync.case.*`, or non-temp symlinks, and NEVER recurses into symlinks.
                if is_matching_temp_file(name_str, job8, op_id_filter) {
                    match os::remove_temp_entry_contained(&path, is_sym, &guard.canonical_root) {
                        Ok(true) => {
                            *removed += 1;
                            removed_in_this_dir = true;
                        }
                        Ok(false) => {}
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => return Err(os::map_io_error(&err, path.display())),
                    }
                }
            }

            if removed_in_this_dir {
                let _ = os::sync_dir(&dir_path);
            }
        }
        Ok(())
    }
}

async fn run_blocking<T, F>(f: F) -> Result<T, StorageError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StorageError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| StorageError::Transient(format!("blocking filesystem task failed: {err}")))?
}

// ============================================================================
// CaseProbeOps Implementation (raw, non-staging probe operations)
// ============================================================================

#[async_trait]
impl CaseProbeOps for LocalEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        let content = content.to_vec();
        run_blocking(move || {
            ensure_root_available(&guard)?;
            // Direct create/overwrite at the probe path (NO temp staging, NO case-folding
            // preconditions): the probe itself is the case-behavior detector (§8.3.1).
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::fd::AsRawFd;
                let mut cur_fd = os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                    .map_err(|err| os::map_io_error(&err, &path))?;
                for anc in path.ancestors() {
                    cur_fd = os::open_dir_nofollow_at(
                        cur_fd.as_raw_fd(),
                        OsStr::new(anc.file_name()),
                    )
                    .map_err(|err| {
                        if err.raw_os_error() == Some(libc::ELOOP) {
                            StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink ancestor '{anc}' for probe '{path}'"
                            ))
                        } else {
                            os::map_io_error(&err, &path)
                        }
                    })?;
                }
                let mut file = os::open_temp_file_exclusive_at(
                    cur_fd.as_raw_fd(),
                    OsStr::new(path.file_name()),
                )
                .map_err(|err| {
                    if err.kind() == ErrorKind::AlreadyExists {
                        StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: format!(
                                "probe file '{path}' already exists (exclusive no-follow create)"
                            ),
                        }
                    } else if err.raw_os_error() == Some(libc::ELOOP) {
                        StorageError::PermissionDenied(format!(
                            "refusing to write through symlink probe path '{path}'"
                        ))
                    } else {
                        os::map_io_error(&err, &path)
                    }
                })?;
                file.write_all(&content)
                    .map_err(|err| os::map_io_error(&err, &path))?;
                file.flush().map_err(|err| os::map_io_error(&err, &path))?;
                Ok(())
            }
            #[cfg(windows)]
            {
                use std::io::Write;
                let mut cur = guard.canonical_root.clone();
                for anc in path.ancestors() {
                    cur = os::to_extended_path(&cur.join(anc.file_name()));
                    match os::verify_dir_contained(&cur, &guard.canonical_root)? {
                        os::DirContainment::Contained => {}
                        os::DirContainment::Missing => {
                            return Err(StorageError::Permanent(format!(
                                "parent directory does not exist for probe '{path}'"
                            )));
                        }
                        os::DirContainment::PermissionDenied(msg)
                        | os::DirContainment::EscapedOrLink(msg) => {
                            return Err(StorageError::PermissionDenied(msg));
                        }
                    }
                }
                let full = os::to_extended_path(&cur.join(path.file_name()));
                let mut file =
                    os::open_temp_file_exclusive_contained(&full, &guard.canonical_root, &path)?;
                file.write_all(&content)
                    .map_err(|err| os::map_io_error(&err, full.display()))?;
                file.flush()
                    .map_err(|err| os::map_io_error(&err, full.display()))?;
                Ok(())
            }
        })
        .await
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        let lock_retry = self.lock_retry;
        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let _ = lock_retry;
                let mut cur_fd = os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                    .map_err(|err| os::map_io_error(&err, &path))?;
                for anc in path.ancestors() {
                    cur_fd =
                        os::open_dir_nofollow_at(cur_fd.as_raw_fd(), OsStr::new(anc.file_name()))
                            .map_err(|err| os::map_io_error(&err, &path))?;
                }
                let leaf = OsStr::new(path.file_name());
                let meta = os::fstatat_nofollow(cur_fd.as_raw_fd(), leaf)
                    .map_err(|err| os::map_io_error(&err, &path))?;
                if !meta.is_file() {
                    return Err(StorageError::Permanent(format!(
                        "probe path '{path}' is not a regular file"
                    )));
                }
                if meta.len() > CASE_PROBE_MAX_BYTES {
                    return Err(StorageError::Permanent(format!(
                        "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
                    )));
                }
                let file = os::open_regular_file_readonly_at(cur_fd.as_raw_fd(), leaf, &path)?;
                let mut buf = Vec::new();
                file.take(CASE_PROBE_MAX_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|err| os::map_io_error(&err, &path))?;
                if buf.len() as u64 > CASE_PROBE_MAX_BYTES {
                    return Err(StorageError::Permanent(format!(
                        "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
                    )));
                }
                Ok(buf)
            }
            #[cfg(windows)]
            {
                let mut cur = guard.canonical_root.clone();
                for anc in path.ancestors() {
                    cur = os::to_extended_path(&cur.join(anc.file_name()));
                    match os::verify_dir_contained(&cur, &guard.canonical_root)? {
                        os::DirContainment::Contained => {}
                        os::DirContainment::Missing => {
                            return Err(StorageError::Permanent(format!(
                                "parent directory does not exist for probe '{path}'"
                            )));
                        }
                        os::DirContainment::PermissionDenied(msg)
                        | os::DirContainment::EscapedOrLink(msg) => {
                            return Err(StorageError::PermissionDenied(msg));
                        }
                    }
                }
                let full = os::to_extended_path(&cur.join(path.file_name()));
                let file = os::open_regular_file_readonly(
                    &full,
                    false,
                    &guard.canonical_root,
                    &path,
                    lock_retry,
                )?;
                let meta = file
                    .metadata()
                    .map_err(|err| os::map_io_error(&err, full.display()))?;
                if meta.len() > CASE_PROBE_MAX_BYTES {
                    return Err(StorageError::Permanent(format!(
                        "probe file '{}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget",
                        full.display()
                    )));
                }
                let mut buf = Vec::new();
                file.take(CASE_PROBE_MAX_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|err| os::map_io_error(&err, full.display()))?;
                if buf.len() as u64 > CASE_PROBE_MAX_BYTES {
                    return Err(StorageError::Permanent(format!(
                        "probe file '{}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget",
                        full.display()
                    )));
                }
                Ok(buf)
            }
        })
        .await
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let mut cur_fd = os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                    .map_err(|err| os::map_io_error(&err, &path))?;
                for anc in path.ancestors() {
                    cur_fd = match os::open_dir_nofollow_at(
                        cur_fd.as_raw_fd(),
                        OsStr::new(anc.file_name()),
                    ) {
                        Ok(fd) => fd,
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) =>
                        {
                            return Ok(false);
                        }
                        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink ancestor '{anc}' for probe '{path}'"
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, &path)),
                    };
                }
                match os::fstatat_nofollow(cur_fd.as_raw_fd(), OsStr::new(path.file_name())) {
                    Ok(meta) => Ok(meta.is_file()),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(os::map_io_error(&err, &path)),
                }
            }
            #[cfg(windows)]
            {
                let mut cur = guard.canonical_root.clone();
                for anc in path.ancestors() {
                    cur = os::to_extended_path(&cur.join(anc.file_name()));
                    match os::verify_dir_contained(&cur, &guard.canonical_root)? {
                        os::DirContainment::Contained => {}
                        os::DirContainment::Missing => return Ok(false),
                        os::DirContainment::PermissionDenied(msg)
                        | os::DirContainment::EscapedOrLink(msg) => {
                            return Err(StorageError::PermissionDenied(msg));
                        }
                    }
                }
                let full = os::to_extended_path(&cur.join(path.file_name()));
                match fs::symlink_metadata(&full) {
                    Ok(meta) => Ok(!os::is_symlink_or_junction(&full, &meta) && meta.is_file()),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(os::map_io_error(&err, full.display())),
                }
            }
        })
        .await
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        run_blocking(move || {
            ensure_root_available(&guard)?;
            // O(1) direct remove (idempotent); NEVER a recursive cleanup_temp_files scan.
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let mut cur_fd = os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                    .map_err(|err| os::map_io_error(&err, &path))?;
                for anc in path.ancestors() {
                    cur_fd = match os::open_dir_nofollow_at(
                        cur_fd.as_raw_fd(),
                        OsStr::new(anc.file_name()),
                    ) {
                        Ok(fd) => fd,
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) =>
                        {
                            return Ok(());
                        }
                        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink ancestor '{anc}' for probe '{path}'"
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, &path)),
                    };
                }
                let leaf = OsStr::new(path.file_name());
                match os::fstatat_nofollow(cur_fd.as_raw_fd(), leaf) {
                    Ok(meta) if !meta.is_file() => {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to remove non-regular probe path '{path}'"
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                }
                match os::unlinkat_entry(cur_fd.as_raw_fd(), leaf, false) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(os::map_io_error(&err, &path)),
                }
            }
            #[cfg(windows)]
            {
                let mut cur = guard.canonical_root.clone();
                for anc in path.ancestors() {
                    cur = os::to_extended_path(&cur.join(anc.file_name()));
                    match os::verify_dir_contained(&cur, &guard.canonical_root)? {
                        os::DirContainment::Contained => {}
                        os::DirContainment::Missing => return Ok(()),
                        os::DirContainment::PermissionDenied(msg)
                        | os::DirContainment::EscapedOrLink(msg) => {
                            return Err(StorageError::PermissionDenied(msg));
                        }
                    }
                }
                let full = os::to_extended_path(&cur.join(path.file_name()));
                match fs::symlink_metadata(&full) {
                    Ok(meta) if os::is_symlink_or_junction(&full, &meta) || !meta.is_file() => {
                        Err(StorageError::PermissionDenied(format!(
                            "refusing to remove non-regular probe path '{}'",
                            full.display()
                        )))
                    }
                    Ok(_) => match fs::remove_file(&full) {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                        Err(err) => Err(os::map_io_error(&err, full.display())),
                    },
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(os::map_io_error(&err, full.display())),
                }
            }
        })
        .await
    }
}

// ============================================================================
// StorageEndpoint Implementation
// ============================================================================

#[async_trait]
impl StorageEndpoint for LocalEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.runtime_state_snapshot().capabilities
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let root_guard = self.root_guard();
        let canonical_root = self.canonical_root.clone();
        let job8 = self.job8.clone();
        let runtime_state = Arc::clone(&self.runtime_state);
        let raw_name_exceptions = self.raw_name_exceptions.clone();

        run_blocking(move || {
            ensure_root_available(&root_guard)?;
            let (capabilities_overridden, volatile_override, forced_probe) = {
                let guard = runtime_state.read().unwrap_or_else(PoisonError::into_inner);
                #[cfg(test)]
                let forced = guard.force_dynamic_case_probe;
                #[cfg(not(test))]
                let forced = false;
                (
                    guard.capabilities_overridden,
                    guard.volatile_file_ids_overridden,
                    forced,
                )
            };

            let mut info = os::detect_root_platform_info(&canonical_root)?;
            if let Some(volatile) = volatile_override {
                info.emit_file_ids = !volatile;
            }

            if (!capabilities_overridden && info.needs_case_sensitivity_probe) || forced_probe {
                // Start probed local roots (macOS APFS volumes and non-native/unknown Linux
                // mounts) on the safe conservative default (`UnicodeFull`) before probing so
                // remounted or newly read-only roots never retain stale narrowing (issue #89).
                info.capabilities = EndpointCapabilities::macos_apfs();
                let probe_result = if info.is_read_only_mount {
                    None
                } else {
                    os::probe_directory_case_sensitivity(&canonical_root, &job8)
                };
                apply_case_sensitivity_probe(&mut info.capabilities, probe_result);
            }

            let fingerprint = info.root_fingerprint.clone();
            let fingerprint_changed = {
                let mut guard = runtime_state
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let changed = guard.platform.root_fingerprint != info.root_fingerprint;
                let update_caps = !guard.capabilities_overridden || forced_probe;
                let new_caps = info.capabilities.clone();
                guard.platform = info;
                if update_caps {
                    guard.capabilities = new_caps;
                }
                changed
            };
            if fingerprint_changed {
                raw_name_exceptions.clear();
            }

            Ok(RootInfo {
                fingerprint,
                root_id: None,
            })
        })
        .await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let guard = self.root_guard();
        let symlink_policy = self.symlink_policy;
        let state = self.runtime_state_snapshot();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let options = options.clone();

        let snapshot = run_blocking(move || {
            ensure_root_available(&guard)?;
            let root_meta = fs::symlink_metadata(&guard.canonical_root)
                .map_err(|err| os::map_io_error(&err, guard.canonical_root.display()))?;
            let root_id =
                os::dir_identity(&guard.canonical_root, &root_meta, &guard.canonical_root);

            let mut active_dirs = HashSet::new();
            active_dirs.insert(root_id);

            let mut snapshot = EndpointSnapshot::default();
            let mut new_exceptions = HashMap::new();
            let mut new_collisions = HashSet::new();
            let mut new_dir_case = HashMap::new();
            scan_dir_iterative(
                &guard,
                &capabilities,
                symlink_policy,
                &platform,
                &options,
                &mut active_dirs,
                &mut snapshot,
                &mut new_exceptions,
                &mut new_collisions,
                &mut new_dir_case,
            )?;
            cache.replace_scan_state(new_exceptions, new_collisions, new_dir_case);
            Ok(snapshot)
        })
        .await?;

        Ok(ScanResult::Full {
            snapshot,
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        let symlink_policy = self.symlink_policy;
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let platform = state.platform;

        run_blocking(move || {
            stat_entry_sync(
                &guard,
                &path,
                symlink_policy,
                &capabilities,
                &cache,
                &platform,
            )
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let platform = state.platform;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            let canonical_root = &guard.canonical_root;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let Some(resolved) = resolve::resolve_existing_no_follow_at(
                    guard.raw_fd(),
                    canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                    platform.emit_file_ids,
                )?
                else {
                    return Ok(None);
                };
                if resolved.leaf.meta.is_symlink() || !resolved.leaf.meta.is_dir() {
                    return Ok(None);
                }
                let dir_fd = match os::open_dir_nofollow_at(
                    resolved.parent_fd.as_raw_fd(),
                    &resolved.leaf.raw_name,
                ) {
                    Ok(fd) => fd,
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(err) if err.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                };
                let entries = match os::read_dir_fd(dir_fd.as_raw_fd()) {
                    Ok(list) => list,
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                };
                let mut children = Vec::with_capacity(entries.len());
                let mut seen_nfc: HashSet<RelPath> = HashSet::with_capacity(entries.len());
                for (child_os_name, _) in entries {
                    let Some(name_str) = child_os_name.to_str() else {
                        return Err(StorageError::Permanent(format!(
                            "non-UTF-8 child entry found inside '{path}'"
                        )));
                    };
                    let child_seg = RelPath::from_segments([name_str]).map_err(|err| {
                        StorageError::Permanent(format!(
                            "invalid child name '{name_str}' inside '{path}': {err}"
                        ))
                    })?;
                    let child_rel = path.join_path(&child_seg);
                    if !seen_nfc.insert(child_rel.clone()) {
                        return Err(StorageError::Permanent(format!(
                            "NFC normalization collision at '{child_rel}' inside '{path}'"
                        )));
                    }
                    let meta = match os::fstatat_nofollow(dir_fd.as_raw_fd(), &child_os_name) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            return Err(StorageError::PreconditionFailed {
                                path: child_rel,
                                reason: "child vanished concurrently during list_dir".to_owned(),
                            });
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    children.push(build_file_entry_at(
                        dir_fd.as_raw_fd(),
                        &child_os_name,
                        child_rel,
                        &meta,
                        &platform,
                    )?);
                }
                Ok(Some(children))
            }
            #[cfg(windows)]
            {
                let Some(resolved) = resolve::resolve_existing_no_follow(
                    canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                )?
                else {
                    return Ok(None);
                };
                if os::is_symlink_or_junction(&resolved.path, &resolved.meta)
                    || !resolved.meta.is_dir()
                {
                    return Ok(None);
                }
                let dir_path = os::to_extended_path(&resolved.path);
                let read_dir = match fs::read_dir(&dir_path) {
                    Ok(rd) => rd,
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                };
                let mut children = Vec::new();
                let mut seen_nfc: HashSet<RelPath> = HashSet::new();
                for item in read_dir {
                    let entry = item.map_err(|err| os::map_io_error(&err, &path))?;
                    let child_os_name = entry.file_name();
                    let Some(name_str) = child_os_name.to_str() else {
                        return Err(StorageError::Permanent(format!(
                            "non-UTF-8 child entry found inside '{path}'"
                        )));
                    };
                    let child_seg = RelPath::from_segments([name_str]).map_err(|err| {
                        StorageError::Permanent(format!(
                            "invalid child name '{name_str}' inside '{path}': {err}"
                        ))
                    })?;
                    let child_rel = path.join_path(&child_seg);
                    if !seen_nfc.insert(child_rel.clone()) {
                        return Err(StorageError::Permanent(format!(
                            "NFC normalization collision at '{child_rel}' inside '{path}'"
                        )));
                    }
                    let child_path = os::to_extended_path(&entry.path());
                    let meta = match fs::symlink_metadata(&child_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            return Err(StorageError::PreconditionFailed {
                                path: child_rel,
                                reason: "child vanished concurrently during list_dir".to_owned(),
                            });
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    children.push(build_file_entry(
                        &child_path,
                        child_rel,
                        &meta,
                        false,
                        &platform,
                    )?);
                }
                Ok(Some(children))
            }
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        let guard = self.root_guard();
        let state = self.runtime_state_snapshot();
        let platform = state.platform;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            let canonical_root = &guard.canonical_root;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let dir_fd =
                    os::open_dir_nofollow_segments(guard.raw_fd(), &[]).map_err(|err| {
                        if err.kind() == ErrorKind::NotFound {
                            StorageError::RootUnavailable(format!(
                                "root '{}' unavailable: {err}",
                                canonical_root.display()
                            ))
                        } else {
                            os::map_io_error(&err, canonical_root.display())
                        }
                    })?;
                let entries = os::read_dir_fd(dir_fd.as_raw_fd()).map_err(|err| {
                    if err.kind() == ErrorKind::NotFound {
                        StorageError::RootUnavailable(format!(
                            "root '{}' unavailable: {err}",
                            canonical_root.display()
                        ))
                    } else {
                        os::map_io_error(&err, canonical_root.display())
                    }
                })?;
                let mut children = Vec::with_capacity(entries.len());
                let mut seen_nfc: HashSet<RelPath> = HashSet::with_capacity(entries.len());
                for (child_os_name, _) in entries {
                    let Some(name_str) = child_os_name.to_str() else {
                        return Err(StorageError::Permanent(
                            "non-UTF-8 child entry found inside endpoint root".to_owned(),
                        ));
                    };
                    let child_rel = RelPath::from_segments([name_str]).map_err(|err| {
                        StorageError::Permanent(format!(
                            "invalid child name '{name_str}' inside endpoint root: {err}"
                        ))
                    })?;
                    if !seen_nfc.insert(child_rel.clone()) {
                        return Err(StorageError::Permanent(format!(
                            "NFC normalization collision at '{child_rel}' inside endpoint root"
                        )));
                    }
                    let meta = match os::fstatat_nofollow(dir_fd.as_raw_fd(), &child_os_name) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            return Err(StorageError::PreconditionFailed {
                                path: child_rel,
                                reason: "child vanished concurrently during list_root_dir"
                                    .to_owned(),
                            });
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    children.push(build_file_entry_at(
                        dir_fd.as_raw_fd(),
                        &child_os_name,
                        child_rel,
                        &meta,
                        &platform,
                    )?);
                }
                Ok(children)
            }
            #[cfg(windows)]
            {
                let dir_path = os::to_extended_path(canonical_root);
                let read_dir = fs::read_dir(&dir_path).map_err(|err| {
                    if err.kind() == ErrorKind::NotFound {
                        StorageError::RootUnavailable(format!(
                            "root '{}' unavailable: {err}",
                            canonical_root.display()
                        ))
                    } else {
                        os::map_io_error(&err, canonical_root.display())
                    }
                })?;
                let mut children = Vec::new();
                let mut seen_nfc: HashSet<RelPath> = HashSet::new();
                for item in read_dir {
                    let entry =
                        item.map_err(|err| os::map_io_error(&err, canonical_root.display()))?;
                    let child_os_name = entry.file_name();
                    let Some(name_str) = child_os_name.to_str() else {
                        return Err(StorageError::Permanent(
                            "non-UTF-8 child entry found inside endpoint root".to_owned(),
                        ));
                    };
                    let child_rel = RelPath::from_segments([name_str]).map_err(|err| {
                        StorageError::Permanent(format!(
                            "invalid child name '{name_str}' inside endpoint root: {err}"
                        ))
                    })?;
                    if !seen_nfc.insert(child_rel.clone()) {
                        return Err(StorageError::Permanent(format!(
                            "NFC normalization collision at '{child_rel}' inside endpoint root"
                        )));
                    }
                    let child_path = os::to_extended_path(&entry.path());
                    let meta = match fs::symlink_metadata(&child_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            return Err(StorageError::PreconditionFailed {
                                path: child_rel,
                                reason: "child vanished concurrently during list_root_dir"
                                    .to_owned(),
                            });
                        }
                        Err(err) => return Err(os::map_io_error(&err, &child_rel)),
                    };
                    children.push(build_file_entry(
                        &child_path,
                        child_rel,
                        &meta,
                        false,
                        &platform,
                    )?);
                }
                Ok(children)
            }
        })
        .await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let guard = self.root_guard();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let trust_dir_stamp = state.platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let lock_retry = self.lock_retry;

        let std_file = run_blocking(move || {
            ensure_root_available(&guard)?;
            let canonical_root = &guard.canonical_root;
            let mut file = if follow {
                let Some((resolved, _)) =
                    resolve::resolve_follow_leaf(canonical_root, &path, &capabilities, &cache)?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                os::open_regular_file_readonly(
                    &resolved.path,
                    true,
                    canonical_root,
                    &path,
                    lock_retry,
                )?
            } else {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let Some(resolved) = resolve::resolve_existing_no_follow_at(
                        guard.raw_fd(),
                        canonical_root,
                        &path,
                        &capabilities,
                        &cache,
                        trust_dir_stamp,
                    )?
                    else {
                        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                    };
                    os::open_regular_file_readonly_at(
                        resolved.parent_fd.as_raw_fd(),
                        &resolved.leaf.raw_name,
                        &path,
                    )?
                }
                #[cfg(windows)]
                {
                    let _ = trust_dir_stamp;
                    let Some(resolved) = resolve::resolve_existing_no_follow(
                        canonical_root,
                        &path,
                        &capabilities,
                        &cache,
                    )?
                    else {
                        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                    };
                    os::open_regular_file_readonly(
                        &resolved.path,
                        false,
                        canonical_root,
                        &path,
                        lock_retry,
                    )?
                }
            };
            let len = file
                .metadata()
                .map_err(|err| os::map_io_error(&err, &path))?
                .len();
            if offset > len {
                return Err(StorageError::Permanent(format!(
                    "read offset {offset} exceeds file length {len} for '{path}'"
                )));
            }
            if offset > 0 {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|err| os::map_io_error(&err, &path))?;
            }
            Ok(file)
        })
        .await?;

        let tokio_file = tokio::fs::File::from_std(std_file);
        Ok(Box::pin(tokio_file))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let guard = self.root_guard();
        let state = self.runtime_state_snapshot();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let trust_dir_stamp = platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let op_id_owned = op_id.to_owned();
        let path_owned = path.clone();
        let expected_cloned = expected_target.cloned();
        let preferred_hash = capabilities.preferred_hash;
        let lock_retry = self.lock_retry;

        let temp_name_os = {
            os::validate_host_segment(&op_id_owned)?;
            OsString::from(temp_file_name(&job8, &op_id_owned))
        };

        // Phase 1: Pre-op validation, `ExpectedEntryState` check, and exclusive temp creation
        // (`O_CREAT | O_EXCL | O_NOFOLLOW` via `openat` on POSIX; contained handle check on Windows).
        let (temp_path, std_temp_file) = {
            let guard_c = guard.clone();
            let path_c = path_owned.clone();
            let platform_c = platform.clone();
            let caps_c = capabilities.clone();
            let cache_c = cache.clone();
            let job8_c = job8.clone();
            let op_id_c = op_id_owned.clone();
            let expected_c = expected_cloned.clone();
            let temp_name_c = temp_name_os.clone();

            run_blocking(move || {
                ensure_root_available(&guard_c)?;
                let check_case = expected_c.as_ref().is_none_or(|e| !e.exists);
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let parent = resolve::resolve_parent_dir_no_follow_at(
                        guard_c.raw_fd(),
                        &guard_c.canonical_root,
                        &path_c,
                        &caps_c,
                        &cache_c,
                        trust_dir_stamp,
                    )?;
                    let temp_path = temp_path_in_parent(&parent.path, &job8_c, &op_id_c)?;
                    let probe = resolve::probe_segment_at(
                        parent.fd.as_raw_fd(),
                        &parent.path,
                        &path_c,
                        path_c.file_name(),
                        &caps_c,
                        &cache_c,
                        check_case,
                        None,
                        trust_dir_stamp,
                    )?;
                    let existing_entry = match probe.matched {
                        Some(ref resolved) => Some(build_file_entry_at(
                            parent.fd.as_raw_fd(),
                            &resolved.raw_name,
                            path_c.clone(),
                            &resolved.meta,
                            &platform_c,
                        )?),
                        None => None,
                    };
                    if let Some(ref entry) = existing_entry
                        && entry.kind == EntryKind::Directory
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: "cannot overwrite a directory with a file".to_owned(),
                        });
                    }
                    if let Some(ref exp) = expected_c {
                        let raw_for_hash = probe.matched.as_ref().map(|m| m.raw_name.as_os_str());
                        verify_expected_state_with_hash(
                            &path_c,
                            exp,
                            existing_entry.as_ref(),
                            probe.case_collision,
                            &caps_c,
                            || {
                                let name = raw_for_hash.ok_or_else(|| {
                                    StorageError::PreconditionFailed {
                                        path: path_c.clone(),
                                        reason: "expected entry to exist, but it is absent"
                                            .to_owned(),
                                    }
                                })?;
                                os::open_regular_file_readonly_at(
                                    parent.fd.as_raw_fd(),
                                    name,
                                    &path_c,
                                )
                            },
                        )?;
                    } else if existing_entry.is_none()
                        && !caps_c.is_case_sensitive()
                        && probe.case_collision
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: "case-colliding sibling exists at target".to_owned(),
                        });
                    }

                    let pre_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                    let file = os::open_temp_file_exclusive_at(parent.fd.as_raw_fd(), &temp_name_c)
                        .map_err(|err| {
                            if err.kind() == ErrorKind::AlreadyExists {
                                StorageError::PreconditionFailed {
                                    path: path_c.clone(),
                                    reason: format!(
                                        "temp file '{}' already exists (O_EXCL)",
                                        temp_path.display()
                                    ),
                                }
                            } else {
                                os::map_io_error(&err, &path_c)
                            }
                        })?;
                    let post_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                    cache_c.note_dir_mutation(
                        path_c.parent().as_ref(),
                        pre_stamp.as_ref(),
                        post_stamp,
                        Some(&temp_name_c),
                        None,
                        &caps_c,
                    );
                    Ok((temp_path, file))
                }
                #[cfg(windows)]
                {
                    let parent_dir = resolve::resolve_parent_dir_no_follow(
                        &guard_c.canonical_root,
                        &path_c,
                        &caps_c,
                        &cache_c,
                    )?;
                    let temp_path = temp_path_in_parent(&parent_dir, &job8_c, &op_id_c)?;
                    let probe = resolve::probe_segment_with_trust(
                        &parent_dir,
                        &path_c,
                        path_c.file_name(),
                        &caps_c,
                        &cache_c,
                        check_case,
                        None,
                        trust_dir_stamp,
                    )?;
                    let existing_entry = match probe.matched {
                        Some(ref resolved) => Some(build_file_entry(
                            &resolved.path,
                            path_c.clone(),
                            &resolved.meta,
                            false,
                            &platform_c,
                        )?),
                        None => None,
                    };
                    if let Some(ref entry) = existing_entry
                        && entry.kind == EntryKind::Directory
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: "cannot overwrite a directory with a file".to_owned(),
                        });
                    }
                    if let Some(ref exp) = expected_c {
                        let target_for_hash = probe.matched.as_ref().map(|m| m.path.as_path());
                        verify_expected_state_with_hash(
                            &path_c,
                            exp,
                            existing_entry.as_ref(),
                            probe.case_collision,
                            &caps_c,
                            || {
                                let p = target_for_hash.ok_or_else(|| {
                                    StorageError::PreconditionFailed {
                                        path: path_c.clone(),
                                        reason: "expected entry to exist, but it is absent"
                                            .to_owned(),
                                    }
                                })?;
                                os::open_regular_file_readonly(
                                    p,
                                    false,
                                    &guard_c.canonical_root,
                                    &path_c,
                                    lock_retry,
                                )
                            },
                        )?;
                    } else if existing_entry.is_none()
                        && !caps_c.is_case_sensitive()
                        && probe.case_collision
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_c.clone(),
                            reason: "case-colliding sibling exists at target".to_owned(),
                        });
                    }

                    let pre_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                    let file = os::open_temp_file_exclusive_contained(
                        &temp_path,
                        &guard_c.canonical_root,
                        &path_c,
                    )?;
                    let post_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                    cache_c.note_dir_mutation(
                        path_c.parent().as_ref(),
                        pre_stamp.as_ref(),
                        post_stamp,
                        Some(&temp_name_c),
                        None,
                        &caps_c,
                    );
                    Ok((temp_path, file))
                }
            })
            .await?
        };

        let cleanup_guard = guard.clone();
        let cleanup_path = path_owned.clone();
        let cleanup_temp_name = temp_name_os.clone();
        let cleanup_caps = capabilities.clone();
        let cleanup_cache = cache.clone();
        let cleanup_temp = |tp: PathBuf| async move {
            let _ = tokio::task::spawn_blocking(move || {
                cleanup_temp_verified(
                    &cleanup_guard,
                    &cleanup_path,
                    &cleanup_temp_name,
                    &tp,
                    &cleanup_caps,
                    &cleanup_cache,
                    trust_dir_stamp,
                );
            })
            .await;
        };

        // Phase 2: Stream source bytes in bounded 64 KiB chunks into the temp file + streaming hash.
        let streaming_alg = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => preferred_hash,
            VerifyPolicy::VerifyReadBack => Some(preferred_hash.unwrap_or(HashAlgorithm::Blake3)),
        };
        let mut streaming_hasher = streaming_alg.map(ContentHasher::new);
        let mut tokio_file = tokio::fs::File::from_std(std_temp_file);
        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        let mut bytes_written: u64 = 0;

        let stream_result: Result<(), StorageError> = async {
            loop {
                let n = stream.read(&mut chunk).await.map_err(|err| {
                    StorageError::Transient(format!(
                        "failed reading source stream for '{path_owned}': {err}"
                    ))
                })?;
                if n == 0 {
                    break;
                }
                let next_total = bytes_written.saturating_add(n as u64);
                if next_total > total_size {
                    return Err(StorageError::VerificationMismatch {
                        path: path_owned.clone(),
                        expected: format!("{total_size} bytes"),
                        actual: format!("at least {next_total} bytes"),
                    });
                }
                let slice = &chunk[..n];
                tokio_file
                    .write_all(slice)
                    .await
                    .map_err(|err| os::map_io_error(&err, &path_owned))?;
                bytes_written = next_total;
                if let Some(ref mut hasher) = streaming_hasher {
                    hasher.update(slice);
                }
            }
            // Durability Step 1: flush()
            tokio_file
                .flush()
                .await
                .map_err(|err| os::map_io_error(&err, &path_owned))?;
            Ok(())
        }
        .await;

        if let Err(err) = stream_result {
            drop(tokio_file);
            cleanup_temp(temp_path).await;
            return Err(err);
        }

        if bytes_written != total_size {
            drop(tokio_file);
            cleanup_temp(temp_path).await;
            return Err(StorageError::VerificationMismatch {
                path: path_owned,
                expected: format!("{total_size} bytes"),
                actual: format!("{bytes_written} bytes"),
            });
        }

        // Phase 3: Durability Steps 2-4 on the open handle:
        // `sync_all()` -> `set_mtime()` -> `sync_all()` again -> close handle.
        let std_file = tokio_file.into_std().await;
        let path_for_sync = path_owned.clone();
        let sync_result = run_blocking(move || {
            std_file
                .sync_all()
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            os::set_file_handle_mtime(&std_file, mtime_ms)
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            std_file
                .sync_all()
                .map_err(|err| os::map_io_error(&err, &path_for_sync))?;
            drop(std_file);
            Ok(())
        })
        .await;

        if let Err(err) = sync_result {
            cleanup_temp(temp_path).await;
            return Err(err);
        }

        // Phase 4: Invoke `before_commit` strictly AFTER temp durability and BEFORE atomic rename.
        let source_hash = match before_commit.run().await {
            Ok(hash) => hash,
            Err(err) => {
                cleanup_temp(temp_path).await;
                return Err(err);
            }
        };

        // Phase 5: Content verification according to `VerifyPolicy`.
        let verified_hash: Option<ContentHash> = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => {
                if let Some(expected_hash) = source_hash {
                    let computed = match streaming_hasher {
                        Some(h) if preferred_hash == Some(expected_hash.alg) => h.finalize(),
                        _ => {
                            let tp = temp_path.clone();
                            let guard_c = guard.clone();
                            let path_c = path_owned.clone();
                            let caps_c = capabilities.clone();
                            let cache_c = cache.clone();
                            let temp_name_c = temp_name_os.clone();
                            let alg = expected_hash.alg;
                            match run_blocking(move || {
                                ensure_root_available(&guard_c)?;
                                #[cfg(unix)]
                                let f = {
                                    use std::os::fd::AsRawFd;
                                    let _ = (&tp, lock_retry);
                                    let parent = resolve::resolve_parent_dir_no_follow_at(
                                        guard_c.raw_fd(),
                                        &guard_c.canonical_root,
                                        &path_c,
                                        &caps_c,
                                        &cache_c,
                                        trust_dir_stamp,
                                    )?;
                                    os::open_regular_file_readonly_at(
                                        parent.fd.as_raw_fd(),
                                        &temp_name_c,
                                        &path_c,
                                    )?
                                };
                                #[cfg(windows)]
                                let f = {
                                    let _ = &temp_name_c;
                                    let _ = resolve::resolve_parent_dir_no_follow(
                                        &guard_c.canonical_root,
                                        &path_c,
                                        &caps_c,
                                        &cache_c,
                                    )?;
                                    os::open_regular_file_readonly(
                                        &tp,
                                        false,
                                        &guard_c.canonical_root,
                                        &path_c,
                                        lock_retry,
                                    )?
                                };
                                hash_file_sync(f, alg, &path_c)
                            })
                            .await
                            {
                                Ok(h) => h,
                                Err(err) => {
                                    cleanup_temp(temp_path).await;
                                    return Err(err);
                                }
                            }
                        }
                    };
                    if computed != expected_hash {
                        cleanup_temp(temp_path).await;
                        return Err(StorageError::VerificationMismatch {
                            path: path_owned,
                            expected: expected_hash.value,
                            actual: computed.value,
                        });
                    }
                    Some(computed)
                } else {
                    streaming_hasher.map(ContentHasher::finalize)
                }
            }
            VerifyPolicy::VerifyReadBack => {
                let alg = source_hash
                    .as_ref()
                    .map(|h| h.alg)
                    .or(preferred_hash)
                    .unwrap_or(HashAlgorithm::Blake3);
                // Always verify disk read-back against `source_hash` if provided, or against the
                // exact streaming digest of written bytes when `before_commit` returned `Ok(None)`.
                let expected_hash = source_hash.or_else(|| {
                    streaming_hasher
                        .map(ContentHasher::finalize)
                        .filter(|h| h.alg == alg)
                });
                let tp = temp_path.clone();
                let guard_c = guard.clone();
                let path_c = path_owned.clone();
                let caps_c = capabilities.clone();
                let cache_c = cache.clone();
                let temp_name_c = temp_name_os.clone();
                let computed = match run_blocking(move || {
                    ensure_root_available(&guard_c)?;
                    #[cfg(unix)]
                    let f = {
                        use std::os::fd::AsRawFd;
                        let _ = (&tp, lock_retry);
                        let parent = resolve::resolve_parent_dir_no_follow_at(
                            guard_c.raw_fd(),
                            &guard_c.canonical_root,
                            &path_c,
                            &caps_c,
                            &cache_c,
                            trust_dir_stamp,
                        )?;
                        os::open_regular_file_readonly_at(
                            parent.fd.as_raw_fd(),
                            &temp_name_c,
                            &path_c,
                        )?
                    };
                    #[cfg(windows)]
                    let f = {
                        let _ = &temp_name_c;
                        let _ = resolve::resolve_parent_dir_no_follow(
                            &guard_c.canonical_root,
                            &path_c,
                            &caps_c,
                            &cache_c,
                        )?;
                        os::open_regular_file_readonly(
                            &tp,
                            false,
                            &guard_c.canonical_root,
                            &path_c,
                            lock_retry,
                        )?
                    };
                    hash_file_sync(f, alg, &path_c)
                })
                .await
                {
                    Ok(h) => h,
                    Err(err) => {
                        cleanup_temp(temp_path).await;
                        return Err(err);
                    }
                };
                if let Some(expected_hash) = expected_hash
                    && computed != expected_hash
                {
                    cleanup_temp(temp_path).await;
                    return Err(StorageError::VerificationMismatch {
                        path: path_owned,
                        expected: expected_hash.value,
                        actual: computed.value,
                    });
                }
                Some(computed)
            }
        };

        // Phase 6: Final precondition check + atomic rename (+ POSIX parent dir `fsync` /
        // Windows `MoveFileExW` with bounded sharing-violation retry that re-verifies
        // `ExpectedEntryState` before every retry attempt).
        let verified_for_entry = verified_hash.clone();
        let entry = run_blocking(move || {
            let commit_res: Result<FileEntry, StorageError> = (|| {
                ensure_root_available(&guard)?;
                let check_case = expected_cloned.as_ref().is_none_or(|e| !e.exists);
                let no_clobber = expected_cloned.as_ref().is_some_and(|e| !e.exists);

                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let parent = resolve::resolve_parent_dir_no_follow_at(
                        guard.raw_fd(),
                        &guard.canonical_root,
                        &path_owned,
                        &capabilities,
                        &cache,
                        trust_dir_stamp,
                    )?;
                    let probe = resolve::probe_segment_at(
                        parent.fd.as_raw_fd(),
                        &parent.path,
                        &path_owned,
                        path_owned.file_name(),
                        &capabilities,
                        &cache,
                        check_case,
                        Some(&temp_name_os),
                        trust_dir_stamp,
                    )?;
                    let existing_entry = match probe.matched {
                        Some(ref resolved) => Some(build_file_entry_at(
                            parent.fd.as_raw_fd(),
                            &resolved.raw_name,
                            path_owned.clone(),
                            &resolved.meta,
                            &platform,
                        )?),
                        None => None,
                    };
                    if let Some(ref e) = existing_entry
                        && e.kind == EntryKind::Directory
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_owned.clone(),
                            reason: "target became a directory before commit".to_owned(),
                        });
                    }
                    if let Some(ref exp) = expected_cloned {
                        let raw_for_hash = probe.matched.as_ref().map(|m| m.raw_name.as_os_str());
                        verify_expected_state_with_hash(
                            &path_owned,
                            exp,
                            existing_entry.as_ref(),
                            probe.case_collision,
                            &capabilities,
                            || {
                                let name = raw_for_hash.ok_or_else(|| {
                                    StorageError::PreconditionFailed {
                                        path: path_owned.clone(),
                                        reason: "expected entry to exist, but it is absent"
                                            .to_owned(),
                                    }
                                })?;
                                os::open_regular_file_readonly_at(
                                    parent.fd.as_raw_fd(),
                                    name,
                                    &path_owned,
                                )
                            },
                        )?;
                    } else if existing_entry.is_none()
                        && !capabilities.is_case_sensitive()
                        && probe.case_collision
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path_owned.clone(),
                            reason: "case-colliding sibling appeared before commit".to_owned(),
                        });
                    }

                    let (had_existing, target_raw_name) = match probe.matched {
                        Some(existing) => (true, existing.raw_name),
                        None => (false, OsString::from(path_owned.file_name())),
                    };
                    let pre_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                    if no_clobber {
                        os::renameat_noreplace(
                            parent.fd.as_raw_fd(),
                            &temp_name_os,
                            parent.fd.as_raw_fd(),
                            &target_raw_name,
                            &path_owned,
                        )?;
                    } else {
                        os::renameat_replace(
                            parent.fd.as_raw_fd(),
                            &temp_name_os,
                            parent.fd.as_raw_fd(),
                            &target_raw_name,
                            &path_owned,
                        )?;
                    }
                    let post_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                    cache.note_dir_mutation(
                        path_owned.parent().as_ref(),
                        pre_stamp.as_ref(),
                        post_stamp,
                        if had_existing {
                            None
                        } else {
                            Some(&target_raw_name)
                        },
                        Some(&temp_name_os),
                        &capabilities,
                    );
                    cache.record(&path_owned, path_owned.file_name(), &target_raw_name);

                    let committed_meta = os::fstatat_nofollow(
                        parent.fd.as_raw_fd(),
                        &target_raw_name,
                    )
                    .map_err(|err| {
                        if err.kind() == ErrorKind::NotFound {
                            StorageError::Transient(format!(
                                "committed file '{path_owned}' vanished immediately after rename"
                            ))
                        } else {
                            os::map_io_error(&err, &path_owned)
                        }
                    })?;
                    let mut committed = build_file_entry_at(
                        parent.fd.as_raw_fd(),
                        &target_raw_name,
                        path_owned.clone(),
                        &committed_meta,
                        &platform,
                    )?;
                    committed.hash = verified_for_entry;
                    Ok(committed)
                }

                #[cfg(windows)]
                {
                    let parent_dir = resolve::resolve_parent_dir_no_follow(
                        &guard.canonical_root,
                        &path_owned,
                        &capabilities,
                        &cache,
                    )?;
                    let verify_target = || -> Result<(PathBuf, OsString, bool), StorageError> {
                        ensure_root_available(&guard)?;
                        let pdir = resolve::resolve_parent_dir_no_follow(
                            &guard.canonical_root,
                            &path_owned,
                            &capabilities,
                            &cache,
                        )?;
                        let probe = resolve::probe_segment_with_trust(
                            &pdir,
                            &path_owned,
                            path_owned.file_name(),
                            &capabilities,
                            &cache,
                            check_case,
                            Some(&temp_name_os),
                            trust_dir_stamp,
                        )?;
                        let existing_entry = match probe.matched {
                            Some(ref resolved) => Some(build_file_entry(
                                &resolved.path,
                                path_owned.clone(),
                                &resolved.meta,
                                false,
                                &platform,
                            )?),
                            None => None,
                        };
                        if let Some(ref e) = existing_entry
                            && e.kind == EntryKind::Directory
                        {
                            return Err(StorageError::PreconditionFailed {
                                path: path_owned.clone(),
                                reason: "target became a directory before commit".to_owned(),
                            });
                        }
                        if let Some(ref exp) = expected_cloned {
                            let target_for_hash = probe.matched.as_ref().map(|m| m.path.as_path());
                            verify_expected_state_with_hash(
                                &path_owned,
                                exp,
                                existing_entry.as_ref(),
                                probe.case_collision,
                                &capabilities,
                                || {
                                    let p = target_for_hash.ok_or_else(|| {
                                        StorageError::PreconditionFailed {
                                            path: path_owned.clone(),
                                            reason: "expected entry to exist, but it is absent"
                                                .to_owned(),
                                        }
                                    })?;
                                    os::open_regular_file_readonly(
                                        p,
                                        false,
                                        &guard.canonical_root,
                                        &path_owned,
                                        lock_retry,
                                    )
                                },
                            )?;
                        } else if existing_entry.is_none()
                            && !capabilities.is_case_sensitive()
                            && probe.case_collision
                        {
                            return Err(StorageError::PreconditionFailed {
                                path: path_owned.clone(),
                                reason: "case-colliding sibling appeared before commit".to_owned(),
                            });
                        }
                        match probe.matched {
                            Some(existing) => Ok((existing.path, existing.raw_name, true)),
                            None => Ok((
                                os::to_extended_path(&pdir.join(path_owned.file_name())),
                                OsString::from(path_owned.file_name()),
                                false,
                            )),
                        }
                    };

                    let (target_path, target_raw_name, had_existing) = verify_target()?;
                    let pre_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                    let reverify = || -> Result<(), StorageError> {
                        let (re_path, re_raw, _) = verify_target()?;
                        if re_path != target_path || re_raw != target_raw_name {
                            return Err(StorageError::PreconditionFailed {
                                path: path_owned.clone(),
                                reason: "target path changed during lock retry".to_owned(),
                            });
                        }
                        Ok(())
                    };
                    if no_clobber {
                        os::rename_noreplace(
                            &temp_path,
                            &target_path,
                            &path_owned,
                            lock_retry,
                            reverify,
                        )?;
                    } else {
                        os::atomic_rename_replace(
                            &temp_path,
                            &target_path,
                            &path_owned,
                            lock_retry,
                            reverify,
                        )?;
                    }
                    let post_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                    cache.note_dir_mutation(
                        path_owned.parent().as_ref(),
                        pre_stamp.as_ref(),
                        post_stamp,
                        if had_existing {
                            None
                        } else {
                            Some(&target_raw_name)
                        },
                        Some(&temp_name_os),
                        &capabilities,
                    );
                    cache.record(&path_owned, path_owned.file_name(), &target_raw_name);

                    let committed_meta = fs::symlink_metadata(&target_path).map_err(|err| {
                        if err.kind() == ErrorKind::NotFound {
                            StorageError::Transient(format!(
                                "committed file '{path_owned}' vanished immediately after rename"
                            ))
                        } else {
                            os::map_io_error(&err, &path_owned)
                        }
                    })?;
                    let mut committed = build_file_entry(
                        &target_path,
                        path_owned.clone(),
                        &committed_meta,
                        false,
                        &platform,
                    )?;
                    committed.hash = verified_for_entry;
                    Ok(committed)
                }
            })();

            if commit_res.is_err() {
                cleanup_temp_verified(
                    &guard,
                    &path_owned,
                    &temp_name_os,
                    &temp_path,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                );
            }
            commit_res
        })
        .await?;

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let guard = self.root_guard();
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let trust_dir_stamp = state.platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let path = path.clone();

        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let mut cur_fd = os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                    .map_err(|err| os::map_io_error(&err, guard.canonical_root.display()))?;
                let mut cur_path = guard.canonical_root.clone();
                let mut rel_prefix: Option<RelPath> = None;

                for seg in path.segments() {
                    os::validate_host_segment(seg)?;
                    let seg_rel = RelPath::from_segments([seg]).map_err(|err| {
                        StorageError::Permanent(format!("invalid path segment '{seg}': {err}"))
                    })?;
                    let step_rel = match rel_prefix {
                        Some(ref prev) => prev.join_path(&seg_rel),
                        None => seg_rel,
                    };

                    let probe = resolve::probe_segment_at(
                        cur_fd.as_raw_fd(),
                        &cur_path,
                        &step_rel,
                        seg,
                        &capabilities,
                        &cache,
                        true,
                        None,
                        trust_dir_stamp,
                    )?;
                    let raw_to_open = if let Some(resolved) = probe.matched {
                        if resolved.meta.is_symlink() {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink/junction while creating '{path}'"
                            )));
                        }
                        if !resolved.meta.is_dir() {
                            return Err(StorageError::PreconditionFailed {
                                path: path.clone(),
                                reason: format!(
                                    "non-directory entry exists at segment '{seg}' of '{path}'"
                                ),
                            });
                        }
                        resolved.raw_name
                    } else {
                        if !capabilities.is_case_sensitive() && probe.case_collision {
                            return Err(StorageError::PreconditionFailed {
                                path: step_rel,
                                reason: "case-colliding sibling exists when creating directory"
                                    .to_owned(),
                            });
                        }
                        let pre_stamp = capture_dir_stamp_fd(cur_fd.as_raw_fd(), trust_dir_stamp);
                        let seg_os = OsStr::new(seg);
                        match os::mkdirat_dir(cur_fd.as_raw_fd(), seg_os) {
                            Ok(()) => {
                                os::sync_fd(cur_fd.as_raw_fd())
                                    .map_err(|e| os::map_io_error(&e, &path))?;
                                let post_stamp =
                                    capture_dir_stamp_fd(cur_fd.as_raw_fd(), trust_dir_stamp);
                                cache.note_dir_mutation(
                                    rel_prefix.as_ref(),
                                    pre_stamp.as_ref(),
                                    post_stamp,
                                    Some(seg_os),
                                    None,
                                    &capabilities,
                                );
                                cache.record(&step_rel, seg, seg_os);
                                OsString::from(seg)
                            }
                            Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                                let reprobe = resolve::probe_segment_at(
                                    cur_fd.as_raw_fd(),
                                    &cur_path,
                                    &step_rel,
                                    seg,
                                    &capabilities,
                                    &cache,
                                    true,
                                    None,
                                    trust_dir_stamp,
                                )?;
                                if let Some(resolved) = reprobe.matched {
                                    if resolved.meta.is_symlink() {
                                        return Err(StorageError::PermissionDenied(format!(
                                            "refusing to traverse symlink/junction while creating '{path}'"
                                        )));
                                    }
                                    if !resolved.meta.is_dir() {
                                        return Err(StorageError::PreconditionFailed {
                                            path: path.clone(),
                                            reason: format!(
                                                "non-directory entry appeared at segment '{seg}' of '{path}'"
                                            ),
                                        });
                                    }
                                    resolved.raw_name
                                } else {
                                    return Err(StorageError::PreconditionFailed {
                                        path: step_rel,
                                        reason: format!(
                                            "conflicting sibling appeared at segment '{seg}' of '{path}'"
                                        ),
                                    });
                                }
                            }
                            Err(create_err) => return Err(os::map_io_error(&create_err, &path)),
                        }
                    };
                    cur_fd = match os::open_dir_nofollow_at(cur_fd.as_raw_fd(), &raw_to_open) {
                        Ok(fd) => fd,
                        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink while creating '{path}'"
                            )));
                        }
                        Err(err) => return Err(os::map_io_error(&err, &path)),
                    };
                    cur_path = cur_path.join(&raw_to_open);
                    rel_prefix = Some(step_rel);
                }
                Ok(())
            }
            #[cfg(windows)]
            {
                let mut cur = guard.canonical_root.clone();
                let mut rel_prefix: Option<RelPath> = None;

                for seg in path.segments() {
                    os::validate_host_segment(seg)?;
                    let seg_rel = RelPath::from_segments([seg]).map_err(|err| {
                        StorageError::Permanent(format!("invalid path segment '{seg}': {err}"))
                    })?;
                    let step_rel = match rel_prefix {
                        Some(ref prev) => prev.join_path(&seg_rel),
                        None => seg_rel,
                    };

                    let probe = resolve::probe_segment_with_trust(
                        &cur,
                        &step_rel,
                        seg,
                        &capabilities,
                        &cache,
                        true,
                        None,
                        trust_dir_stamp,
                    )?;

                    if let Some(resolved) = probe.matched {
                        if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink/junction while creating '{path}'"
                            )));
                        }
                        if !resolved.meta.is_dir() {
                            return Err(StorageError::PreconditionFailed {
                                path: path.clone(),
                                reason: format!(
                                    "non-directory entry exists at segment '{seg}' of '{path}'"
                                ),
                            });
                        }
                        cur = resolved.path;
                    } else {
                        if !capabilities.is_case_sensitive() && probe.case_collision {
                            return Err(StorageError::PreconditionFailed {
                                path: step_rel,
                                reason: "case-colliding sibling exists when creating directory"
                                    .to_owned(),
                            });
                        }
                        let new_dir = os::to_extended_path(&cur.join(seg));
                        let pre_stamp = capture_dir_stamp(&cur, trust_dir_stamp);
                        match fs::create_dir(&new_dir) {
                            Ok(()) => {
                                os::sync_parent_dir(&new_dir)
                                    .map_err(|e| os::map_io_error(&e, &path))?;
                                let post_stamp = capture_dir_stamp(&cur, trust_dir_stamp);
                                cache.note_dir_mutation(
                                    rel_prefix.as_ref(),
                                    pre_stamp.as_ref(),
                                    post_stamp,
                                    Some(OsStr::new(seg)),
                                    None,
                                    &capabilities,
                                );
                                cache.record(&step_rel, seg, OsStr::new(seg));
                                cur = new_dir;
                            }
                            Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                                let reprobe = resolve::probe_segment_with_trust(
                                    &cur,
                                    &step_rel,
                                    seg,
                                    &capabilities,
                                    &cache,
                                    true,
                                    None,
                                    trust_dir_stamp,
                                )?;
                                if let Some(resolved) = reprobe.matched {
                                    if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
                                        return Err(StorageError::PermissionDenied(format!(
                                            "refusing to traverse symlink/junction while creating '{path}'"
                                        )));
                                    }
                                    if !resolved.meta.is_dir() {
                                        return Err(StorageError::PreconditionFailed {
                                            path: path.clone(),
                                            reason: format!(
                                                "non-directory entry appeared at segment '{seg}' of '{path}'"
                                            ),
                                        });
                                    }
                                    cur = resolved.path;
                                } else {
                                    return Err(StorageError::PreconditionFailed {
                                        path: step_rel,
                                        reason: format!(
                                            "conflicting sibling appeared at segment '{seg}' of '{path}'"
                                        ),
                                    });
                                }
                            }
                            Err(create_err) => return Err(os::map_io_error(&create_err, &path)),
                        }
                    }
                    rel_prefix = Some(step_rel);
                }
                Ok(())
            }
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let state = self.runtime_state_snapshot();
        if !state.capabilities.supports_symlinks {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "create_symlink".to_owned(),
            });
        }

        let guard = self.root_guard();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let trust_dir_stamp = platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let path = path.clone();
        let target = target.to_owned();
        let expected_target = expected_target.clone();
        #[cfg(windows)]
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let parent = resolve::resolve_parent_dir_no_follow_at(
                    guard.raw_fd(),
                    &guard.canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                )?;
                let probe = resolve::probe_segment_at(
                    parent.fd.as_raw_fd(),
                    &parent.path,
                    &path,
                    path.file_name(),
                    &capabilities,
                    &cache,
                    !expected_target.exists,
                    None,
                    trust_dir_stamp,
                )?;
                let existing_entry = match probe.matched {
                    Some(ref resolved) => Some(build_file_entry_at(
                        parent.fd.as_raw_fd(),
                        &resolved.raw_name,
                        path.clone(),
                        &resolved.meta,
                        &platform,
                    )?),
                    None => None,
                };
                if let Some(ref entry) = existing_entry
                    && entry.kind == EntryKind::Directory
                {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: "cannot replace a directory with a symlink".to_owned(),
                    });
                }
                let raw_for_hash = probe.matched.as_ref().map(|m| m.raw_name.as_os_str());
                verify_expected_state_with_hash(
                    &path,
                    &expected_target,
                    existing_entry.as_ref(),
                    probe.case_collision,
                    &capabilities,
                    || {
                        let name = raw_for_hash.ok_or_else(|| StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "expected entry to exist, but it is absent".to_owned(),
                        })?;
                        os::open_regular_file_readonly_at(parent.fd.as_raw_fd(), name, &path)
                    },
                )?;

                let (had_existing, target_raw_name) = match probe.matched {
                    Some(existing) => (true, existing.raw_name),
                    None => (false, OsString::from(path.file_name())),
                };
                let pre_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                if expected_target.exists {
                    let seq = SYMLINK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_name =
                        OsString::from(temp_file_name(&job8, &format!("sym_{}_{seq}", std::process::id())));
                    os::symlinkat_entry(&target, parent.fd.as_raw_fd(), &tmp_name)
                        .map_err(|err| os::map_io_error(&err, &path))?;
                    if let Err(rename_err) = os::renameat_replace(
                        parent.fd.as_raw_fd(),
                        &tmp_name,
                        parent.fd.as_raw_fd(),
                        &target_raw_name,
                        &path,
                    ) {
                        let _ = os::unlinkat_entry(parent.fd.as_raw_fd(), &tmp_name, false);
                        return Err(rename_err);
                    }
                } else {
                    os::symlinkat_entry(&target, parent.fd.as_raw_fd(), &target_raw_name).map_err(
                        |err| {
                            if err.kind() == ErrorKind::AlreadyExists {
                                StorageError::PreconditionFailed {
                                    path: path.clone(),
                                    reason: "target already exists while creating symlink"
                                        .to_owned(),
                                }
                            } else {
                                os::map_io_error(&err, &path)
                            }
                        },
                    )?;
                    os::sync_fd(parent.fd.as_raw_fd())
                        .map_err(|err| os::map_io_error(&err, &path))?;
                }
                let post_stamp = capture_dir_stamp_fd(parent.fd.as_raw_fd(), trust_dir_stamp);
                cache.note_dir_mutation(
                    path.parent().as_ref(),
                    pre_stamp.as_ref(),
                    post_stamp,
                    if had_existing {
                        None
                    } else {
                        Some(&target_raw_name)
                    },
                    None,
                    &capabilities,
                );
                cache.record(&path, path.file_name(), &target_raw_name);

                let meta = os::fstatat_nofollow(parent.fd.as_raw_fd(), &target_raw_name).map_err(
                    |err| {
                        if err.kind() == ErrorKind::NotFound {
                            StorageError::Transient(format!(
                                "symlink '{path}' vanished immediately after creation"
                            ))
                        } else {
                            os::map_io_error(&err, &path)
                        }
                    },
                )?;
                build_file_entry_at(parent.fd.as_raw_fd(), &target_raw_name, path, &meta, &platform)
            }
            #[cfg(windows)]
            {
                let parent_dir = resolve::resolve_parent_dir_no_follow(
                    &guard.canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                )?;
                let verify_target = || -> Result<(Option<resolve::ResolvedSegment>, PathBuf, OsString), StorageError> {
                    ensure_root_available(&guard)?;
                    let pdir = resolve::resolve_parent_dir_no_follow(
                        &guard.canonical_root,
                        &path,
                        &capabilities,
                        &cache,
                    )?;
                    let probe = resolve::probe_segment_with_trust(
                        &pdir,
                        &path,
                        path.file_name(),
                        &capabilities,
                        &cache,
                        !expected_target.exists,
                        None,
                        trust_dir_stamp,
                    )?;
                    let existing_entry = match probe.matched {
                        Some(ref resolved) => Some(build_file_entry(
                            &resolved.path,
                            path.clone(),
                            &resolved.meta,
                            false,
                            &platform,
                        )?),
                        None => None,
                    };
                    if let Some(ref entry) = existing_entry
                        && entry.kind == EntryKind::Directory
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "cannot replace a directory with a symlink".to_owned(),
                        });
                    }
                    let target_for_hash = probe.matched.as_ref().map(|m| m.path.as_path());
                    verify_expected_state_with_hash(
                        &path,
                        &expected_target,
                        existing_entry.as_ref(),
                        probe.case_collision,
                        &capabilities,
                        || {
                            let p = target_for_hash.ok_or_else(|| {
                                StorageError::PreconditionFailed {
                                    path: path.clone(),
                                    reason: "expected entry to exist, but it is absent".to_owned(),
                                }
                            })?;
                            os::open_regular_file_readonly(
                                p,
                                false,
                                &guard.canonical_root,
                                &path,
                                lock_retry,
                            )
                        },
                    )?;
                    let (fp, raw) = match probe.matched {
                        Some(ref existing) => (existing.path.clone(), existing.raw_name.clone()),
                        None => (
                            os::to_extended_path(&pdir.join(path.file_name())),
                            OsString::from(path.file_name()),
                        ),
                    };
                    Ok((probe.matched, fp, raw))
                };

                let (old_existing, full_path, target_raw_name) = verify_target()?;
                let had_existing = old_existing.is_some();
                let pre_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                let reverify = || -> Result<(), StorageError> {
                    let (_, re_fp, re_raw) = verify_target()?;
                    if re_fp != full_path || re_raw != target_raw_name {
                        return Err(StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "symlink target path changed during lock retry".to_owned(),
                        });
                    }
                    Ok(())
                };

                if expected_target.exists {
                    let seq = SYMLINK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_name = temp_file_name(&job8, &format!("sym_{}_{seq}", std::process::id()));
                    let tmp_path = os::to_extended_path(&parent_dir.join(&tmp_name));
                    os::create_platform_symlink(&tmp_path, &target)
                        .map_err(|err| os::map_io_error(&err, &path))?;

                    if let Err(rename_err) = os::atomic_rename_replace(
                        &tmp_path,
                        &full_path,
                        &path,
                        lock_retry,
                        reverify,
                    ) {
                        if ensure_root_available(&guard).is_ok()
                            && let Ok(resolved_parent) = resolve::resolve_parent_dir_no_follow(
                                &guard.canonical_root,
                                &path,
                                &capabilities,
                                &cache,
                            )
                            && matches!(
                                os::verify_dir_contained(&resolved_parent, &guard.canonical_root),
                                Ok(os::DirContainment::Contained)
                            )
                        {
                            let expected_tmp =
                                os::to_extended_path(&resolved_parent.join(&tmp_name));
                            if expected_tmp == tmp_path
                                && let Ok(meta) = fs::symlink_metadata(&expected_tmp)
                                && os::is_symlink_or_junction(&expected_tmp, &meta)
                            {
                                let _ = os::remove_temp_entry(&expected_tmp, &meta, true);
                            }
                        }
                        if matches!(rename_err, StorageError::PermissionDenied(_)) {
                            if let Some(ref old) = old_existing {
                                reverify()?;
                                os::remove_entry_non_dir(
                                    &old.path,
                                    &old.meta,
                                    &path,
                                    &guard.canonical_root,
                                    lock_retry,
                                    reverify,
                                )?;
                                os::create_platform_symlink(&full_path, &target)
                                    .map_err(|err| os::map_io_error(&err, &path))?;
                            } else {
                                return Err(rename_err);
                            }
                        } else {
                            return Err(rename_err);
                        }
                    }
                } else {
                    os::create_platform_symlink(&full_path, &target).map_err(|err| {
                        if err.kind() == ErrorKind::AlreadyExists {
                            StorageError::PreconditionFailed {
                                path: path.clone(),
                                reason: "target already exists while creating symlink".to_owned(),
                            }
                        } else {
                            os::map_io_error(&err, &path)
                        }
                    })?;
                }
                let post_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                cache.note_dir_mutation(
                    path.parent().as_ref(),
                    pre_stamp.as_ref(),
                    post_stamp,
                    if had_existing {
                        None
                    } else {
                        Some(&target_raw_name)
                    },
                    None,
                    &capabilities,
                );
                cache.record(&path, path.file_name(), &target_raw_name);

                let meta = fs::symlink_metadata(&full_path).map_err(|err| {
                    if err.kind() == ErrorKind::NotFound {
                        StorageError::Transient(format!(
                            "symlink '{path}' vanished immediately after creation"
                        ))
                    } else {
                        os::map_io_error(&err, &path)
                    }
                })?;
                build_file_entry(&full_path, path, &meta, false, &platform)
            }
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let state = self.runtime_state_snapshot();
        if !state.capabilities.supports_server_side_move {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged".to_owned(),
            });
        }

        let is_case_only = state.capabilities.is_case_only_rename(from, to);
        if is_case_only && !state.capabilities.supports_case_only_rename {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "case_only_rename".to_owned(),
            });
        }

        let guard = self.root_guard();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let trust_dir_stamp = platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let id = self.id.clone();
        let from = from.clone();
        let to = to.clone();
        let expected_source = expected_source.clone();
        let expected_target = expected_target.clone();
        #[cfg(windows)]
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let src_resolved = resolve::resolve_existing_no_follow_at(
                    guard.raw_fd(),
                    &guard.canonical_root,
                    &from,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                )?;
                let src_entry = match src_resolved {
                    Some(ref resolved) => Some(build_file_entry_at(
                        resolved.parent_fd.as_raw_fd(),
                        &resolved.leaf.raw_name,
                        from.clone(),
                        &resolved.leaf.meta,
                        &platform,
                    )?),
                    None => None,
                };
                verify_expected_state_with_hash(
                    &from,
                    &expected_source,
                    src_entry.as_ref(),
                    false,
                    &capabilities,
                    || {
                        let resolved = src_resolved.as_ref().ok_or_else(|| {
                            StorageError::PreconditionFailed {
                                path: from.clone(),
                                reason: "move source does not exist".to_owned(),
                            }
                        })?;
                        os::open_regular_file_readonly_at(
                            resolved.parent_fd.as_raw_fd(),
                            &resolved.leaf.raw_name,
                            &from,
                        )
                    },
                )?;
                let (Some(src_resolved), Some(src_entry)) = (src_resolved, src_entry) else {
                    return Err(StorageError::PreconditionFailed {
                        path: from.clone(),
                        reason: "move source does not exist".to_owned(),
                    });
                };

                if src_entry.kind == EntryKind::Directory {
                    if !capabilities.supports_dir_move {
                        return Err(StorageError::Unsupported {
                            endpoint: id,
                            op: "move_directory".to_owned(),
                        });
                    }
                    if to.is_descendant_of(&from) {
                        return Err(StorageError::Permanent(format!(
                            "cannot move directory '{from}' into its own descendant '{to}'"
                        )));
                    }
                }

                let dst_parent = resolve::resolve_parent_dir_no_follow_at(
                    guard.raw_fd(),
                    &guard.canonical_root,
                    &to,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                )?;
                let same_parent = src_resolved.parent_path == dst_parent.path;
                let exclude_for_case = if is_case_only && same_parent {
                    Some(src_resolved.leaf.raw_name.as_os_str())
                } else {
                    None
                };
                let dst_probe = resolve::probe_segment_at(
                    dst_parent.fd.as_raw_fd(),
                    &dst_parent.path,
                    &to,
                    to.file_name(),
                    &capabilities,
                    &cache,
                    !expected_target.exists,
                    exclude_for_case,
                    trust_dir_stamp,
                )?;
                let dst_entry = match dst_probe.matched {
                    Some(ref resolved) => Some(build_file_entry_at(
                        dst_parent.fd.as_raw_fd(),
                        &resolved.raw_name,
                        to.clone(),
                        &resolved.meta,
                        &platform,
                    )?),
                    None => None,
                };
                let dst_raw_for_hash = dst_probe.matched.as_ref().map(|m| m.raw_name.as_os_str());
                verify_expected_state_with_hash(
                    &to,
                    &expected_target,
                    dst_entry.as_ref(),
                    dst_probe.case_collision,
                    &capabilities,
                    || {
                        let name =
                            dst_raw_for_hash.ok_or_else(|| StorageError::PreconditionFailed {
                                path: to.clone(),
                                reason: "expected entry to exist, but it is absent".to_owned(),
                            })?;
                        os::open_regular_file_readonly_at(dst_parent.fd.as_raw_fd(), name, &to)
                    },
                )?;

                if from == to {
                    return Ok(src_entry);
                }
                if let Some(ref existing_dst) = dst_entry {
                    if existing_dst.kind == EntryKind::Directory {
                        return Err(StorageError::PreconditionFailed {
                            path: to.clone(),
                            reason: "cannot overwrite an existing directory via move".to_owned(),
                        });
                    }
                    if src_entry.kind == EntryKind::Directory {
                        return Err(StorageError::PreconditionFailed {
                            path: to.clone(),
                            reason:
                                "cannot replace a non-directory entry with a directory via move"
                                    .to_owned(),
                        });
                    }
                }

                let (had_dst, to_raw_name) = match dst_probe.matched {
                    Some(existing_dst) => (true, existing_dst.raw_name),
                    None => (false, OsString::from(to.file_name())),
                };
                let src_pre_stamp =
                    capture_dir_stamp_fd(src_resolved.parent_fd.as_raw_fd(), trust_dir_stamp);
                let dst_pre_stamp = if same_parent {
                    src_pre_stamp.clone()
                } else {
                    capture_dir_stamp_fd(dst_parent.fd.as_raw_fd(), trust_dir_stamp)
                };

                if expected_target.exists {
                    os::renameat_replace(
                        src_resolved.parent_fd.as_raw_fd(),
                        &src_resolved.leaf.raw_name,
                        dst_parent.fd.as_raw_fd(),
                        &to_raw_name,
                        &to,
                    )?;
                } else {
                    os::renameat_noreplace(
                        src_resolved.parent_fd.as_raw_fd(),
                        &src_resolved.leaf.raw_name,
                        dst_parent.fd.as_raw_fd(),
                        &to_raw_name,
                        &to,
                    )?;
                }

                if same_parent {
                    let post_stamp =
                        capture_dir_stamp_fd(dst_parent.fd.as_raw_fd(), trust_dir_stamp);
                    cache.note_dir_mutation(
                        to.parent().as_ref(),
                        dst_pre_stamp.as_ref(),
                        post_stamp,
                        if had_dst { None } else { Some(&to_raw_name) },
                        Some(&src_resolved.leaf.raw_name),
                        &capabilities,
                    );
                } else {
                    let src_post =
                        capture_dir_stamp_fd(src_resolved.parent_fd.as_raw_fd(), trust_dir_stamp);
                    let dst_post = capture_dir_stamp_fd(dst_parent.fd.as_raw_fd(), trust_dir_stamp);
                    cache.note_dir_mutation(
                        from.parent().as_ref(),
                        src_pre_stamp.as_ref(),
                        src_post,
                        None,
                        Some(&src_resolved.leaf.raw_name),
                        &capabilities,
                    );
                    cache.note_dir_mutation(
                        to.parent().as_ref(),
                        dst_pre_stamp.as_ref(),
                        dst_post,
                        if had_dst { None } else { Some(&to_raw_name) },
                        None,
                        &capabilities,
                    );
                }

                if src_entry.kind == EntryKind::Directory {
                    cache.remap_moved_subtree(&from, &to, &to_raw_name);
                } else {
                    cache.evict_subtree(&from);
                    cache.evict_subtree(&to);
                    cache.record(&to, to.file_name(), &to_raw_name);
                }

                let moved_meta = os::fstatat_nofollow(dst_parent.fd.as_raw_fd(), &to_raw_name)
                    .map_err(|err| {
                        if err.kind() == ErrorKind::NotFound {
                            StorageError::Transient(format!(
                                "moved entry '{to}' vanished immediately after rename"
                            ))
                        } else {
                            os::map_io_error(&err, &to)
                        }
                    })?;
                build_file_entry_at(
                    dst_parent.fd.as_raw_fd(),
                    &to_raw_name,
                    to,
                    &moved_meta,
                    &platform,
                )
            }
            #[cfg(windows)]
            {
                let verify_move = || -> Result<
                    (
                        resolve::ResolvedSegment,
                        FileEntry,
                        PathBuf,
                        PathBuf,
                        OsString,
                        bool,
                        bool,
                    ),
                    StorageError,
                > {
                    ensure_root_available(&guard)?;
                    let src_resolved = resolve::resolve_existing_no_follow(
                        &guard.canonical_root,
                        &from,
                        &capabilities,
                        &cache,
                    )?;
                    let src_entry = match src_resolved {
                        Some(ref resolved) => Some(build_file_entry(
                            &resolved.path,
                            from.clone(),
                            &resolved.meta,
                            false,
                            &platform,
                        )?),
                        None => None,
                    };
                    let src_path_for_hash = src_resolved.as_ref().map(|r| r.path.as_path());
                    verify_expected_state_with_hash(
                        &from,
                        &expected_source,
                        src_entry.as_ref(),
                        false,
                        &capabilities,
                        || {
                            let p = src_path_for_hash.ok_or_else(|| {
                                StorageError::PreconditionFailed {
                                    path: from.clone(),
                                    reason: "move source does not exist".to_owned(),
                                }
                            })?;
                            os::open_regular_file_readonly(
                                p,
                                false,
                                &guard.canonical_root,
                                &from,
                                lock_retry,
                            )
                        },
                    )?;
                    let (Some(src_resolved), Some(src_entry)) = (src_resolved, src_entry) else {
                        return Err(StorageError::PreconditionFailed {
                            path: from.clone(),
                            reason: "move source does not exist".to_owned(),
                        });
                    };
                    if src_entry.kind == EntryKind::Directory {
                        if !capabilities.supports_dir_move {
                            return Err(StorageError::Unsupported {
                                endpoint: id.clone(),
                                op: "move_directory".to_owned(),
                            });
                        }
                        if to.is_descendant_of(&from) {
                            return Err(StorageError::Permanent(format!(
                                "cannot move directory '{from}' into its own descendant '{to}'"
                            )));
                        }
                    }

                    let dst_parent = resolve::resolve_parent_dir_no_follow(
                        &guard.canonical_root,
                        &to,
                        &capabilities,
                        &cache,
                    )?;
                    let same_parent = src_resolved.path.parent() == Some(dst_parent.as_path());
                    let exclude_for_case = if is_case_only && same_parent {
                        Some(src_resolved.raw_name.as_os_str())
                    } else {
                        None
                    };
                    let dst_probe = resolve::probe_segment_with_trust(
                        &dst_parent,
                        &to,
                        to.file_name(),
                        &capabilities,
                        &cache,
                        !expected_target.exists,
                        exclude_for_case,
                        trust_dir_stamp,
                    )?;
                    let dst_entry = match dst_probe.matched {
                        Some(ref resolved) => Some(build_file_entry(
                            &resolved.path,
                            to.clone(),
                            &resolved.meta,
                            false,
                            &platform,
                        )?),
                        None => None,
                    };
                    let dst_path_for_hash = dst_probe.matched.as_ref().map(|m| m.path.as_path());
                    verify_expected_state_with_hash(
                        &to,
                        &expected_target,
                        dst_entry.as_ref(),
                        dst_probe.case_collision,
                        &capabilities,
                        || {
                            let p = dst_path_for_hash.ok_or_else(|| {
                                StorageError::PreconditionFailed {
                                    path: to.clone(),
                                    reason: "expected entry to exist, but it is absent".to_owned(),
                                }
                            })?;
                            os::open_regular_file_readonly(
                                p,
                                false,
                                &guard.canonical_root,
                                &to,
                                lock_retry,
                            )
                        },
                    )?;
                    if let Some(ref existing_dst) = dst_entry
                        && from != to
                    {
                        if existing_dst.kind == EntryKind::Directory {
                            return Err(StorageError::PreconditionFailed {
                                path: to.clone(),
                                reason: "cannot overwrite an existing directory via move"
                                    .to_owned(),
                            });
                        }
                        if src_entry.kind == EntryKind::Directory {
                            return Err(StorageError::PreconditionFailed {
                                path: to.clone(),
                                reason:
                                    "cannot replace a non-directory entry with a directory via move"
                                        .to_owned(),
                            });
                        }
                    }
                    let (to_path, to_raw_name, had_dst) = match dst_probe.matched {
                        Some(existing_dst) => (existing_dst.path, existing_dst.raw_name, true),
                        None => (
                            os::to_extended_path(&dst_parent.join(to.file_name())),
                            OsString::from(to.file_name()),
                            false,
                        ),
                    };
                    Ok((
                        src_resolved,
                        src_entry,
                        dst_parent,
                        to_path,
                        to_raw_name,
                        had_dst,
                        same_parent,
                    ))
                };

                let (
                    src_resolved,
                    src_entry,
                    dst_parent,
                    to_path,
                    to_raw_name,
                    had_dst,
                    same_parent,
                ) = verify_move()?;
                if from == to {
                    return Ok(src_entry);
                }

                let src_parent_path = src_resolved.path.parent().map(Path::to_path_buf);
                let src_pre_stamp = src_parent_path
                    .as_deref()
                    .and_then(|p| capture_dir_stamp(p, trust_dir_stamp));
                let dst_pre_stamp = if same_parent {
                    src_pre_stamp.clone()
                } else {
                    capture_dir_stamp(&dst_parent, trust_dir_stamp)
                };

                let reverify = || -> Result<(), StorageError> {
                    let (re_src, _, _, re_to_path, re_to_raw, _, _) = verify_move()?;
                    if re_src.path != src_resolved.path
                        || re_to_path != to_path
                        || re_to_raw != to_raw_name
                    {
                        return Err(StorageError::PreconditionFailed {
                            path: to.clone(),
                            reason: "move source or destination path changed during lock retry"
                                .to_owned(),
                        });
                    }
                    Ok(())
                };

                if expected_target.exists {
                    os::atomic_rename_replace(
                        &src_resolved.path,
                        &to_path,
                        &to,
                        lock_retry,
                        reverify,
                    )?;
                } else {
                    os::rename_noreplace(&src_resolved.path, &to_path, &to, lock_retry, reverify)?;
                }

                if same_parent {
                    let post_stamp = capture_dir_stamp(&dst_parent, trust_dir_stamp);
                    cache.note_dir_mutation(
                        to.parent().as_ref(),
                        dst_pre_stamp.as_ref(),
                        post_stamp,
                        if had_dst { None } else { Some(&to_raw_name) },
                        Some(&src_resolved.raw_name),
                        &capabilities,
                    );
                } else {
                    if let Some(sp) = src_parent_path.as_deref() {
                        let src_post = capture_dir_stamp(sp, trust_dir_stamp);
                        cache.note_dir_mutation(
                            from.parent().as_ref(),
                            src_pre_stamp.as_ref(),
                            src_post,
                            None,
                            Some(&src_resolved.raw_name),
                            &capabilities,
                        );
                    }
                    let dst_post = capture_dir_stamp(&dst_parent, trust_dir_stamp);
                    cache.note_dir_mutation(
                        to.parent().as_ref(),
                        dst_pre_stamp.as_ref(),
                        dst_post,
                        if had_dst { None } else { Some(&to_raw_name) },
                        None,
                        &capabilities,
                    );
                }

                if src_entry.kind == EntryKind::Directory {
                    cache.remap_moved_subtree(&from, &to, &to_raw_name);
                } else {
                    cache.evict_subtree(&from);
                    cache.evict_subtree(&to);
                    cache.record(&to, to.file_name(), &to_raw_name);
                }

                let moved_meta = fs::symlink_metadata(&to_path).map_err(|err| {
                    if err.kind() == ErrorKind::NotFound {
                        StorageError::Transient(format!(
                            "moved entry '{to}' vanished immediately after rename"
                        ))
                    } else {
                        os::map_io_error(&err, &to)
                    }
                })?;
                build_file_entry(&to_path, to, &moved_meta, false, &platform)
            }
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let guard = self.root_guard();
        let state = self.runtime_state_snapshot();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let trust_dir_stamp = platform.emit_file_ids;
        let cache = self.raw_name_exceptions.clone();
        let path = path.clone();
        let expected = expected.clone();
        #[cfg(windows)]
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let actual = resolve::resolve_existing_no_follow_at(
                    guard.raw_fd(),
                    &guard.canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                )?;
                let actual_entry = match actual {
                    Some(ref resolved) => Some(build_file_entry_at(
                        resolved.parent_fd.as_raw_fd(),
                        &resolved.leaf.raw_name,
                        path.clone(),
                        &resolved.leaf.meta,
                        &platform,
                    )?),
                    None => None,
                };
                verify_expected_state_with_hash(
                    &path,
                    &expected,
                    actual_entry.as_ref(),
                    false,
                    &capabilities,
                    || {
                        let resolved =
                            actual
                                .as_ref()
                                .ok_or_else(|| StorageError::PreconditionFailed {
                                    path: path.clone(),
                                    reason: "expected entry to exist, but it is absent".to_owned(),
                                })?;
                        os::open_regular_file_readonly_at(
                            resolved.parent_fd.as_raw_fd(),
                            &resolved.leaf.raw_name,
                            &path,
                        )
                    },
                )?;
                let (Some(resolved), Some(entry)) = (actual, actual_entry) else {
                    return Ok(());
                };
                let pre_stamp =
                    capture_dir_stamp_fd(resolved.parent_fd.as_raw_fd(), trust_dir_stamp);
                let is_dir = entry.kind == EntryKind::Directory;
                os::unlinkat_entry(
                    resolved.parent_fd.as_raw_fd(),
                    &resolved.leaf.raw_name,
                    is_dir,
                )
                .map_err(|err| {
                    if is_dir && os::is_dir_not_empty(&err) {
                        StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "cannot delete non-empty directory".to_owned(),
                        }
                    } else {
                        os::map_io_error(&err, &path)
                    }
                })?;
                os::sync_fd(resolved.parent_fd.as_raw_fd())
                    .map_err(|err| os::map_io_error(&err, &path))?;
                let post_stamp =
                    capture_dir_stamp_fd(resolved.parent_fd.as_raw_fd(), trust_dir_stamp);
                cache.note_dir_mutation(
                    path.parent().as_ref(),
                    pre_stamp.as_ref(),
                    post_stamp,
                    None,
                    Some(&resolved.leaf.raw_name),
                    &capabilities,
                );
                cache.evict_subtree(&path);
                Ok(())
            }
            #[cfg(windows)]
            {
                let verify_del =
                    || -> Result<Option<(resolve::ResolvedSegment, FileEntry)>, StorageError> {
                        ensure_root_available(&guard)?;
                        let actual = resolve::resolve_existing_no_follow(
                            &guard.canonical_root,
                            &path,
                            &capabilities,
                            &cache,
                        )?;
                        let actual_entry = match actual {
                            Some(ref resolved) => Some(build_file_entry(
                                &resolved.path,
                                path.clone(),
                                &resolved.meta,
                                false,
                                &platform,
                            )?),
                            None => None,
                        };
                        let path_for_hash = actual.as_ref().map(|r| r.path.as_path());
                        verify_expected_state_with_hash(
                            &path,
                            &expected,
                            actual_entry.as_ref(),
                            false,
                            &capabilities,
                            || {
                                let p = path_for_hash.ok_or_else(|| {
                                    StorageError::PreconditionFailed {
                                        path: path.clone(),
                                        reason: "expected entry to exist, but it is absent"
                                            .to_owned(),
                                    }
                                })?;
                                os::open_regular_file_readonly(
                                    p,
                                    false,
                                    &guard.canonical_root,
                                    &path,
                                    lock_retry,
                                )
                            },
                        )?;
                        Ok(actual.zip(actual_entry))
                    };

                let Some((resolved, entry)) = verify_del()? else {
                    return Ok(());
                };
                let parent_path = resolved.path.parent().map(Path::to_path_buf);
                let pre_stamp = parent_path
                    .as_deref()
                    .and_then(|p| capture_dir_stamp(p, trust_dir_stamp));
                let reverify = || -> Result<(), StorageError> {
                    match verify_del()? {
                        Some((re_res, _)) if re_res.path == resolved.path => Ok(()),
                        _ => Err(StorageError::PreconditionFailed {
                            path: path.clone(),
                            reason: "delete target changed during lock retry".to_owned(),
                        }),
                    }
                };
                if entry.kind == EntryKind::Directory {
                    os::remove_empty_dir(&resolved.path, &path, lock_retry, reverify)?;
                } else {
                    os::remove_entry_non_dir(
                        &resolved.path,
                        &resolved.meta,
                        &path,
                        &guard.canonical_root,
                        lock_retry,
                        reverify,
                    )?;
                }
                if let Some(pp) = parent_path.as_deref() {
                    let post_stamp = capture_dir_stamp(pp, trust_dir_stamp);
                    cache.note_dir_mutation(
                        path.parent().as_ref(),
                        pre_stamp.as_ref(),
                        post_stamp,
                        None,
                        Some(&resolved.raw_name),
                        &capabilities,
                    );
                }
                cache.evict_subtree(&path);
                Ok(())
            }
        })
        .await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let guard = self.root_guard();
        let job8 = self.job8.clone();
        let filter = op_id_filter.map(ToOwned::to_owned);

        run_blocking(move || {
            ensure_root_available(&guard)?;
            let mut removed = 0usize;
            cleanup_temps_iterative(&guard, &job8, filter.as_deref(), &mut removed)?;
            Ok(removed)
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn cleanup_temp_file(
        &self,
        target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let trust_dir_stamp = state.platform.emit_file_ids;
        let guard = self.root_guard();
        let job8 = self.job8.clone();
        let path = target_path.clone();
        let op_id = op_id.to_owned();
        let cache = self.raw_name_exceptions.clone();

        run_blocking(move || {
            ensure_root_available(&guard)?;
            os::validate_host_segment(&op_id)?;
            let temp_name_str = temp_file_name(&job8, &op_id);
            os::validate_host_segment(&temp_name_str)?;
            let temp_name = OsStr::new(&temp_name_str);

            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let parent_fd = match path.parent() {
                    Some(parent_rel) => {
                        let Some(resolved) = resolve::resolve_existing_no_follow_at(
                            guard.raw_fd(),
                            &guard.canonical_root,
                            &parent_rel,
                            &capabilities,
                            &cache,
                            trust_dir_stamp,
                        )?
                        else {
                            return Ok(false);
                        };
                        if resolved.leaf.meta.is_symlink() {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink parent '{parent_rel}' for temp cleanup of '{path}'"
                            )));
                        }
                        if !resolved.leaf.meta.is_dir() {
                            return Ok(false);
                        }
                        match os::open_dir_nofollow_at(
                            resolved.parent_fd.as_raw_fd(),
                            &resolved.leaf.raw_name,
                        ) {
                            Ok(fd) => fd,
                            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                                return Err(StorageError::PermissionDenied(format!(
                                    "refusing to traverse symlink parent '{parent_rel}' for temp cleanup of '{path}'"
                                )));
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    ErrorKind::NotFound | ErrorKind::NotADirectory
                                ) =>
                            {
                                return Ok(false);
                            }
                            Err(err) => return Err(os::map_io_error(&err, &parent_rel)),
                        }
                    }
                    None => os::open_dir_nofollow_segments(guard.raw_fd(), &[])
                        .map_err(|err| os::map_io_error(&err, guard.canonical_root.display()))?,
                };

                match os::fstatat_nofollow(parent_fd.as_raw_fd(), temp_name) {
                    Ok(meta) if !meta.is_file() || meta.is_symlink() => {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to remove non-regular or symlink temp file '{temp_name_str}' for '{path}'"
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                    Err(err) => return Err(os::map_io_error(&err, &path)),
                }

                let pre_stamp = capture_dir_stamp_fd(parent_fd.as_raw_fd(), trust_dir_stamp);
                match os::unlinkat_entry(parent_fd.as_raw_fd(), temp_name, false) {
                    Ok(()) => {
                        let post_stamp =
                            capture_dir_stamp_fd(parent_fd.as_raw_fd(), trust_dir_stamp);
                        cache.note_dir_mutation(
                            path.parent().as_ref(),
                            pre_stamp.as_ref(),
                            post_stamp,
                            None,
                            Some(temp_name),
                            &capabilities,
                        );
                        Ok(true)
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(os::map_io_error(&err, &path)),
                }
            }
            #[cfg(windows)]
            {
                let parent_dir = match path.parent() {
                    Some(parent_rel) => {
                        let Some(resolved) = resolve::resolve_existing_no_follow(
                            &guard.canonical_root,
                            &parent_rel,
                            &capabilities,
                            &cache,
                        )?
                        else {
                            return Ok(false);
                        };
                        if os::is_symlink_or_junction(&resolved.path, &resolved.meta) {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse symlink/junction parent '{parent_rel}' for temp cleanup of '{path}'"
                            )));
                        }
                        if !resolved.meta.is_dir() {
                            return Ok(false);
                        }
                        resolved.path
                    }
                    None => guard.canonical_root.clone(),
                };

                let expected_temp = os::to_extended_path(&parent_dir.join(temp_name));
                match fs::symlink_metadata(&expected_temp) {
                    Ok(meta)
                        if os::is_symlink_or_junction(&expected_temp, &meta) || !meta.is_file() =>
                    {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to remove non-regular or symlink temp file '{}' for '{path}'",
                            expected_temp.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
                    Err(err) => return Err(os::map_io_error(&err, expected_temp.display())),
                }

                let pre_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                match os::remove_temp_entry_contained(
                    &expected_temp,
                    false,
                    &guard.canonical_root,
                ) {
                    Ok(true) => {
                        let post_stamp = capture_dir_stamp(&parent_dir, trust_dir_stamp);
                        cache.note_dir_mutation(
                            path.parent().as_ref(),
                            pre_stamp.as_ref(),
                            post_stamp,
                            None,
                            Some(temp_name),
                            &capabilities,
                        );
                        Ok(true)
                    }
                    Ok(false) => Ok(false),
                    Err(err) => Err(os::map_io_error(&err, expected_temp.display())),
                }
            }
        })
        .await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let trust_dir_stamp = state.platform.emit_file_ids;
        if !capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_hash({alg:?})"),
            });
        }

        let guard = self.root_guard();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        let cache = self.raw_name_exceptions.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            let canonical_root = &guard.canonical_root;
            let file = if follow {
                let Some((resolved, _)) =
                    resolve::resolve_follow_leaf(canonical_root, &path, &capabilities, &cache)?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                os::open_regular_file_readonly(
                    &resolved.path,
                    true,
                    canonical_root,
                    &path,
                    lock_retry,
                )?
            } else {
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    let Some(resolved) = resolve::resolve_existing_no_follow_at(
                        guard.raw_fd(),
                        canonical_root,
                        &path,
                        &capabilities,
                        &cache,
                        trust_dir_stamp,
                    )?
                    else {
                        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                    };
                    os::open_regular_file_readonly_at(
                        resolved.parent_fd.as_raw_fd(),
                        &resolved.leaf.raw_name,
                        &path,
                    )?
                }
                #[cfg(windows)]
                {
                    let _ = trust_dir_stamp;
                    let Some(resolved) = resolve::resolve_existing_no_follow(
                        canonical_root,
                        &path,
                        &capabilities,
                        &cache,
                    )?
                    else {
                        return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                    };
                    os::open_regular_file_readonly(
                        &resolved.path,
                        false,
                        canonical_root,
                        &path,
                        lock_retry,
                    )?
                }
            };
            hash_file_sync(file, alg, &path)
        })
        .await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let trust_dir_stamp = state.platform.emit_file_ids;
        if !capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_temp_hash({alg:?})"),
            });
        }

        let guard = self.root_guard();
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let op_id = op_id.to_owned();
        let path = path.clone();
        #[cfg(windows)]
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&guard)?;
            let canonical_root = &guard.canonical_root;
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                os::validate_host_segment(&op_id)?;
                let parent = resolve::resolve_parent_dir_no_follow_at(
                    guard.raw_fd(),
                    canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                    trust_dir_stamp,
                )?;
                let tmp_name = OsString::from(temp_file_name(&job8, &op_id));
                let file =
                    os::open_regular_file_readonly_at(parent.fd.as_raw_fd(), &tmp_name, &path)?;
                hash_file_sync(file, alg, &path)
            }
            #[cfg(windows)]
            {
                let _ = trust_dir_stamp;
                let parent_dir = resolve::resolve_parent_dir_no_follow(
                    canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                )?;
                let temp_path = temp_path_in_parent(&parent_dir, &job8, &op_id)?;
                let file = os::open_regular_file_readonly(
                    &temp_path,
                    false,
                    canonical_root,
                    &path,
                    lock_retry,
                )?;
                hash_file_sync(file, alg, &path)
            }
        })
        .await
    }
}

/// Convenience helper for configuring custom retry policies in callers and tests.
impl LockRetryConfig {
    /// Creates a custom bounded retry policy.
    #[must_use]
    pub const fn new(max_attempts: usize, base_delay: Duration, max_delay: Duration) -> Self {
        Self {
            max_attempts,
            base_delay,
            max_delay,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct UnitTempDir {
        path: PathBuf,
    }

    impl UnitTempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "sumsync_local_unit_{tag}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create unit temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
            }
            #[cfg(windows)]
            {
                use std::process::Command;
                let _ = Command::new("icacls")
                    .arg(&self.path)
                    .args(["/remove:d", "*S-1-1-0"])
                    .status();
            }
            let _ = fs::remove_dir_all(os::to_extended_path(&self.path));
        }
    }

    fn make_dir_read_only(path: &Path) -> bool {
        if os::is_running_as_root() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 temp root");
            true
        }
        #[cfg(windows)]
        {
            use std::process::Command;
            let status = Command::new("icacls")
                .arg(path)
                .args(["/deny", "*S-1-1-0:(WD,AD)"])
                .status()
                .expect("invoke icacls /deny WD,AD");
            assert!(status.success(), "icacls /deny WD,AD failed: {status}");
            true
        }
    }

    #[test]
    fn apply_case_sensitivity_probe_narrows_and_falls_back_conservatively() {
        let mut caps = EndpointCapabilities::macos_apfs();
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!caps.supports_case_only_rename);
        assert!(!caps.is_case_sensitive());

        // Case-sensitive volume -> narrow to None and enable direct case-only rename.
        apply_case_sensitivity_probe(&mut caps, Some(true));
        assert_eq!(caps.case_folding, CaseFoldingMode::None);
        assert!(caps.supports_case_only_rename);
        assert!(caps.is_case_sensitive());

        // Case-insensitive collision -> conservative UnicodeFull.
        apply_case_sensitivity_probe(&mut caps, Some(false));
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!caps.supports_case_only_rename);
        assert!(!caps.is_case_sensitive());

        // Narrow again, then simulate read-only / failed probe (`None`) -> must revert to UnicodeFull.
        apply_case_sensitivity_probe(&mut caps, Some(true));
        assert_eq!(caps.case_folding, CaseFoldingMode::None);
        apply_case_sensitivity_probe(&mut caps, None);
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!caps.supports_case_only_rename);
        assert!(!caps.is_case_sensitive());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn probe_root_dynamic_case_probe_end_to_end_and_read_only_fallback() {
        let dir = UnitTempDir::new("dyn_case_probe");
        let ep = LocalEndpoint::new("dyn_probe", dir.path())
            .expect("open LocalEndpoint")
            .with_job_id("probejob")
            .with_forced_dynamic_case_probe();

        // Starts on the safe conservative default `EndpointCapabilities::macos_apfs()` (`UnicodeFull`).
        assert_eq!(ep.capabilities(), EndpointCapabilities::macos_apfs());
        assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!ep.capabilities().supports_case_only_rename);

        // Clone before probing shares the runtime state so all clones observe probed capabilities.
        let ep_clone = ep.clone();

        let info = ep.probe_root().await.expect("probe_root succeeds");
        assert_ne!(info.fingerprint, "");
        assert!(info.root_id.is_none());

        // Zero probe temp files may remain on disk.
        let leftover: Vec<_> = fs::read_dir(dir.path())
            .expect("read_dir after probe_root")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert!(
            leftover.is_empty(),
            "probe_root must clean up all probe temp files, found {leftover:?}"
        );

        // Verify probed capabilities match actual host FS behavior and update all clones.
        assert_eq!(ep.capabilities(), ep_clone.capabilities());
        let expected_case_sensitive =
            os::probe_directory_case_sensitivity(dir.path(), "chkprobe").expect("writable dir");

        let upper = RelPath::new("Readme.md").unwrap();
        let lower = RelPath::new("readme.md").unwrap();

        ep.write_stream(
            "op-upper",
            &upper,
            5,
            1_700_000_000_000,
            Box::pin(Cursor::new(&b"UPPER"[..])),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("write Readme.md");

        if expected_case_sensitive {
            assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::None);
            assert!(ep.capabilities().supports_case_only_rename);
            assert!(ep.capabilities().is_case_sensitive());

            // Legitimate Readme.md / readme.md pair must coexist without false collision.
            ep.write_stream(
                "op-lower",
                &lower,
                5,
                1_700_000_000_000,
                Box::pin(Cursor::new(&b"lower"[..])),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect("case-sensitive probe narrowing must allow Readme.md and readme.md to coexist");
        } else {
            assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
            assert!(!ep.capabilities().supports_case_only_rename);
            assert!(!ep.capabilities().is_case_sensitive());

            // Case-insensitive volume must block colliding readme.md cleanly.
            let err = ep
                .write_stream(
                    "op-lower",
                    &lower,
                    5,
                    1_700_000_000_000,
                    Box::pin(Cursor::new(&b"lower"[..])),
                    Some(&ExpectedEntryState::absent()),
                    VerifyPolicy::StreamHash,
                    None,
                    CheckpointCallback::noop(),
                    PreCommitHook::noop(),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, StorageError::PreconditionFailed { .. }));
        }

        // Making the root read-only MUST fall back conservatively to `CaseFoldingMode::UnicodeFull`
        // (even if previously narrowed to `CaseFoldingMode::None`).
        if make_dir_read_only(dir.path()) {
            let info_ro = ep
                .probe_root()
                .await
                .expect("probe_root succeeds on read-only root");
            assert_eq!(info_ro, info);
            assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);
            assert!(!ep.capabilities().supports_case_only_rename);
            assert!(!ep.capabilities().is_case_sensitive());

            let has_probe_temps = fs::read_dir(dir.path())
                .expect("read_dir on read-only root")
                .any(|e| {
                    e.expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .starts_with(crate::temp::TMP_PREFIX)
                });
            assert!(!has_probe_temps, "read-only probe_root must leave no temps");
        }
    }

    #[tokio::test]
    async fn probe_root_preserves_explicit_capability_override_and_clone_isolation() {
        let dir = UnitTempDir::new("cap_override");
        let base_ep = LocalEndpoint::new("base", dir.path()).expect("open LocalEndpoint");
        let base_caps = base_ep.capabilities();

        // Cloned builder override must NOT mutate the original endpoint's capabilities.
        let custom_ep = base_ep
            .clone()
            .with_capabilities(EndpointCapabilities::fat32_usb())
            .with_volatile_file_ids(true);
        assert_eq!(base_ep.capabilities(), base_caps);
        assert_eq!(custom_ep.capabilities(), EndpointCapabilities::fat32_usb());

        // Calling probe_root on the overridden endpoint preserves its explicit capability override.
        let info = custom_ep.probe_root().await.expect("probe_root succeeds");
        assert_ne!(info.fingerprint, "");
        assert_eq!(custom_ep.capabilities(), EndpointCapabilities::fat32_usb());

        // Volatile file_id override is also preserved across probe_root.
        fs::write(dir.path().join("sample.txt"), b"ok").unwrap();
        let entry = custom_ep
            .stat(&RelPath::new("sample.txt").unwrap())
            .await
            .unwrap()
            .expect("sample.txt exists");
        assert!(entry.file_id.is_none());
    }

    #[tokio::test]
    async fn flat_directory_case_insensitive_probes_do_not_trigger_quadratic_read_dir() {
        let dir = UnitTempDir::new("flat_linear_scale");
        let count = 80usize;
        // Include 's' / 'k' in filenames (which previously forced `read_dir` on every write on NTFS)
        // and simulate a case-insensitive endpoint (`windows_ntfs` / `macos_apfs`).
        for i in 0..count {
            fs::write(dir.path().join(format!("notes_key_{i:04}.txt")), b"x").unwrap();
        }

        let caps = if cfg!(windows) {
            EndpointCapabilities::windows_ntfs()
        } else {
            EndpointCapabilities::macos_apfs()
        };
        let ep = LocalEndpoint::new("flat", dir.path())
            .expect("open LocalEndpoint")
            .with_capabilities(caps);

        // Warm scan seeds the sparse DirCaseSummary for the root directory.
        let _ = ep.scan(None).await.expect("warm scan succeeds");

        ep.raw_name_exceptions.reset_read_dir_probe_count();
        for i in 0..count {
            let p = RelPath::new(format!("notes_key_{i:04}.txt")).unwrap();
            let entry = ep.stat(&p).await.expect("stat ok");
            assert!(entry.is_some());
        }
        // Now write `count` new files containing 's'/'k' to vacant slots.
        for i in count..(count * 2) {
            let p = RelPath::new(format!("notes_key_{i:04}.txt")).unwrap();
            ep.write_stream(
                &format!("op-{i}"),
                &p,
                3,
                1_700_000_000_000,
                Box::pin(Cursor::new(&b"abc"[..])),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect("vacant-slot write succeeds");
        }
        let rd_count = ep.raw_name_exceptions.read_dir_probe_count();
        assert!(
            rd_count <= 2,
            "expected O(1) read_dir probes across {count} stats + {count} vacant writes on warm dir, got {rd_count}"
        );
    }
}
