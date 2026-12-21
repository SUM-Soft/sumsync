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
    CaseFoldingMode, CompiledFilterRules, ContentHash, EndpointCapabilities, EndpointSnapshot,
    EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue,
    SymlinkPolicy, VerifyPolicy,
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

        Ok(Self {
            id: id.into(),
            canonical_root,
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

fn ensure_root_available(canonical_root: &Path) -> Result<(), StorageError> {
    match fs::metadata(canonical_root) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(StorageError::RootUnavailable(format!(
            "root '{}' is no longer a directory",
            canonical_root.display()
        ))),
        Err(err) if os::is_root_unavailable_error(&err) => {
            Err(StorageError::RootUnavailable(format!(
                "root '{}' is missing or unmounted: {err}",
                canonical_root.display()
            )))
        }
        Err(err) => Err(os::map_io_error(&err, canonical_root.display())),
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
            etag: None,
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

fn stat_entry_sync(
    canonical_root: &Path,
    path: &RelPath,
    symlink_policy: SymlinkPolicy,
    capabilities: &EndpointCapabilities,
    cache: &resolve::RawNameExceptions,
    platform: &os::RootPlatformInfo,
) -> Result<Option<FileEntry>, StorageError> {
    ensure_root_available(canonical_root)?;
    if symlink_policy != SymlinkPolicy::Follow {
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

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn scan_dir_recursive(
    canonical_root: &Path,
    dir_path: &Path,
    parent_rel: Option<&RelPath>,
    symlink_policy: SymlinkPolicy,
    platform: &os::RootPlatformInfo,
    prune_rules: Option<&CompiledFilterRules>,
    active_dirs: &mut HashSet<os::DirIdentity>,
    snapshot: &mut EndpointSnapshot,
    raw_exceptions: &mut HashMap<RelPath, OsString>,
    known_collisions: &mut HashSet<RelPath>,
) -> Result<(), StorageError> {
    let read_dir = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            if let Some(rel) = parent_rel {
                snapshot.issues.push(ScanIssue::PermissionDenied {
                    path: rel.clone(),
                    is_directory: true,
                    message: err.to_string(),
                });
                return Ok(());
            }
            return Err(StorageError::PermissionDenied(format!(
                "root '{}' is unreadable: {err}",
                canonical_root.display()
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if parent_rel.is_none() {
                return Err(StorageError::RootUnavailable(format!(
                    "root '{}' vanished during scan",
                    canonical_root.display()
                )));
            }
            return Ok(());
        }
        Err(err) => {
            return Err(os::map_io_error(&err, dir_path.display()));
        }
    };

    // Collect raw entries (retaining `DirEntry::file_type()` for fail-closed I10 barriers)
    // and group by NFC-normalized basename for collision detection and deterministic order.
    let mut raw_entries: Vec<(std::ffi::OsString, PathBuf, Option<fs::FileType>)> = Vec::new();
    for item in read_dir {
        match item {
            Ok(entry) => {
                raw_entries.push((entry.file_name(), entry.path(), entry.file_type().ok()));
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                if let Some(rel) = parent_rel {
                    snapshot.issues.push(ScanIssue::PermissionDenied {
                        path: rel.clone(),
                        is_directory: true,
                        message: err.to_string(),
                    });
                    return Ok(());
                }
                return Err(StorageError::PermissionDenied(format!(
                    "error reading root '{}': {err}",
                    canonical_root.display()
                )));
            }
            Err(err) => {
                return Err(os::map_io_error(&err, dir_path.display()));
            }
        }
    }
    raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut groups: BTreeMap<String, Vec<(String, PathBuf, Option<fs::FileType>)>> =
        BTreeMap::new();
    for (os_name, full_path, file_type) in raw_entries {
        let Some(raw_str) = os_name.to_str() else {
            let lossy = os_name.to_string_lossy();
            let raw_path = match parent_rel {
                Some(p) => format!("{p}/{lossy}"),
                None => lossy.into_owned(),
            };
            snapshot.issues.push(ScanIssue::InvalidLocalPath {
                raw_path,
                reason: "non-UTF-8 filename".to_owned(),
            });
            continue;
        };
        let nfc_name: String = raw_str.nfc().collect();
        groups
            .entry(nfc_name)
            .or_default()
            .push((raw_str.to_owned(), full_path, file_type));
    }

    for (nfc_name, siblings) in groups {
        let Ok(seg_rel) = RelPath::from_segments([nfc_name.as_str()]) else {
            for (raw_name, _, _) in siblings {
                let raw_path = match parent_rel {
                    Some(p) => format!("{p}/{raw_name}"),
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
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };

        if siblings.len() > 1 {
            let raw_names = siblings.into_iter().map(|(r, _, _)| r).collect();
            known_collisions.insert(child_rel.clone());
            snapshot.issues.push(ScanIssue::NormalizationCollision {
                normalized_path: child_rel,
                raw_names,
            });
            continue;
        }

        let (raw_name, child_path, dir_entry_ft) = &siblings[0];
        let child_path = os::to_extended_path(child_path);

        let lmeta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                // Fail closed with a subtree-protecting directory barrier (I10) unless `file_type()`
                // affirmatively confirms a regular file or non-followed symlink (e.g., POSIX `0o400`
                // parent dirs fail `lstat` on child dirs with `EACCES`).
                let is_directory = match dir_entry_ft {
                    Some(ft) if ft.is_file() => false,
                    Some(ft) if ft.is_symlink() && symlink_policy != SymlinkPolicy::Follow => false,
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

        let is_non_nfc = raw_name.as_str() != nfc_name.as_str();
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
                SymlinkPolicy::Follow => {
                    match fs::canonicalize(&child_path) {
                        Ok(canonical_target) => {
                            let canonical_target = os::to_extended_path(&canonical_target);
                            if !canonical_target.starts_with(canonical_root) {
                                // Containment guard: symlink escapes canonical sync root.
                                // Never dereference or descend; emit raw Symlink for safe skip.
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
                                        raw_exceptions.insert(child_rel, OsString::from(raw_name));
                                    }
                                    continue;
                                }
                                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                                    // Under `Follow`, an inaccessible symlink target may be a
                                    // previously-synced directory; emit a subtree barrier (I10).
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
                                let dir_id =
                                    os::dir_identity(&canonical_target, &tmeta, &canonical_target);
                                if active_dirs.contains(&dir_id) {
                                    // Cycle guard: ancestor `(dev, ino)` already active.
                                    // Emit raw Symlink and stop recursion.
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
                                // A dereferenced directory is pruned by its own `RelPath`,
                                // wherever the symlink points.
                                if !should_descend(prune_rules, &child_rel, snapshot) {
                                    continue;
                                }
                                active_dirs.insert(dir_id.clone());
                                scan_dir_recursive(
                                    canonical_root,
                                    &canonical_target,
                                    Some(&child_rel),
                                    symlink_policy,
                                    platform,
                                    prune_rules,
                                    active_dirs,
                                    snapshot,
                                    raw_exceptions,
                                    known_collisions,
                                )?;
                                active_dirs.remove(&dir_id);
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
                            // Under `Follow`, an inaccessible symlink target may be a
                            // previously-synced directory; emit a subtree barrier (I10).
                            snapshot.issues.push(ScanIssue::PermissionDenied {
                                path: child_rel,
                                is_directory: true,
                                message: err.to_string(),
                            });
                        }
                        Err(_) => {
                            // Broken/dangling symlink or ELOOP: emit raw Symlink for safe skip.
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

        if lmeta.is_dir() {
            let entry = build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
            if is_non_nfc {
                raw_exceptions.insert(child_rel.clone(), OsString::from(raw_name));
            }
            snapshot.entries.insert(child_rel.clone(), entry);

            if !should_descend(prune_rules, &child_rel, snapshot) {
                continue;
            }

            let dir_id = os::dir_identity(&child_path, &lmeta, &child_path);
            if active_dirs.insert(dir_id.clone()) {
                scan_dir_recursive(
                    canonical_root,
                    &child_path,
                    Some(&child_rel),
                    symlink_policy,
                    platform,
                    prune_rules,
                    active_dirs,
                    snapshot,
                    raw_exceptions,
                    known_collisions,
                )?;
                active_dirs.remove(&dir_id);
            }
        } else if lmeta.is_file() {
            let entry = build_file_entry(&child_path, child_rel.clone(), &lmeta, false, platform)?;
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

fn cleanup_temps_recursive(
    dir_path: &Path,
    job8: &str,
    op_id_filter: Option<&str>,
    removed: &mut usize,
) -> Result<(), StorageError> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::NotFound
            ) =>
        {
            return Ok(());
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
            cleanup_temps_recursive(&path, job8, op_id_filter, removed)?;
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
            match os::remove_temp_entry(&path, &meta, is_sym) {
                Ok(()) => {
                    *removed += 1;
                    removed_in_this_dir = true;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(os::map_io_error(&err, path.display())),
            }
        }
    }

    if removed_in_this_dir {
        let _ = os::sync_dir(dir_path);
    }

    Ok(())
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

/// Resolves the absolute path of a reserved probe file under `root` for a probe `RelPath`.
/// `RelPath` forbids `..` / leading `/`, so the joined path is always root-contained; the
/// canonical root is already in extended-length form on Windows.
fn resolve_probe_path(root: &Path, path: &RelPath) -> PathBuf {
    let mut full = root.to_path_buf();
    for segment in path.segments() {
        full.push(segment);
    }
    full
}

#[async_trait]
impl CaseProbeOps for LocalEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let root = self.canonical_root.clone();
        let path = path.clone();
        let content = content.to_vec();
        run_blocking(move || {
            let full = resolve_probe_path(&root, &path);
            // Direct create/overwrite at the probe path (NO temp staging, NO case-folding
            // preconditions): the probe itself is the case-behavior detector (§8.3.1).
            fs::write(&full, &content).map_err(|err| os::map_io_error(&err, full.display()))?;
            Ok(())
        })
        .await
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let root = self.canonical_root.clone();
        let path = path.clone();
        run_blocking(move || {
            let full = resolve_probe_path(&root, &path);
            let meta = fs::symlink_metadata(&full)
                .map_err(|err| os::map_io_error(&err, full.display()))?;
            if !meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "probe path '{}' is not a regular file",
                    full.display()
                )));
            }
            if meta.len() > CASE_PROBE_MAX_BYTES {
                return Err(StorageError::Permanent(format!(
                    "probe file '{}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget",
                    full.display()
                )));
            }
            let mut file =
                std::fs::File::open(&full).map_err(|err| os::map_io_error(&err, full.display()))?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|err| os::map_io_error(&err, full.display()))?;
            Ok(buf)
        })
        .await
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let root = self.canonical_root.clone();
        let path = path.clone();
        run_blocking(move || {
            let full = resolve_probe_path(&root, &path);
            match fs::symlink_metadata(&full) {
                Ok(meta) => Ok(meta.is_file()),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                Err(err) => Err(os::map_io_error(&err, full.display())),
            }
        })
        .await
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let root = self.canonical_root.clone();
        let path = path.clone();
        run_blocking(move || {
            let full = resolve_probe_path(&root, &path);
            // O(1) direct remove (idempotent); NEVER a recursive cleanup_temp_files scan.
            match fs::remove_file(&full) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                Err(err) => Err(os::map_io_error(&err, full.display())),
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
        let canonical_root = self.canonical_root.clone();
        let job8 = self.job8.clone();
        let runtime_state = Arc::clone(&self.runtime_state);
        let raw_name_exceptions = self.raw_name_exceptions.clone();

        run_blocking(move || {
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
        let canonical_root = self.canonical_root.clone();
        let symlink_policy = self.symlink_policy;
        let platform = self.runtime_state_snapshot().platform;
        let cache = self.raw_name_exceptions.clone();
        let prune_rules = options.prune_rules.clone();

        let snapshot = run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let root_meta = fs::metadata(&canonical_root)
                .map_err(|err| os::map_io_error(&err, canonical_root.display()))?;
            let root_id = os::dir_identity(&canonical_root, &root_meta, &canonical_root);

            let mut active_dirs = HashSet::new();
            active_dirs.insert(root_id);

            let mut snapshot = EndpointSnapshot::default();
            let mut new_exceptions = HashMap::new();
            let mut new_collisions = HashSet::new();
            scan_dir_recursive(
                &canonical_root,
                &canonical_root,
                None,
                symlink_policy,
                &platform,
                prune_rules.as_deref(),
                &mut active_dirs,
                &mut snapshot,
                &mut new_exceptions,
                &mut new_collisions,
            )?;
            cache.replace_scan_state(new_exceptions, new_collisions);
            Ok(snapshot)
        })
        .await?;

        Ok(ScanResult::Full {
            snapshot,
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let symlink_policy = self.symlink_policy;
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let platform = state.platform;

        run_blocking(move || {
            stat_entry_sync(
                &canonical_root,
                &path,
                symlink_policy,
                &capabilities,
                &cache,
                &platform,
            )
        })
        .await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let state = self.runtime_state_snapshot();
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let platform = state.platform;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let Some(resolved) =
                resolve::resolve_existing_no_follow(&canonical_root, &path, &capabilities, &cache)?
            else {
                return Ok(None);
            };
            if os::is_symlink_or_junction(&resolved.path, &resolved.meta) || !resolved.meta.is_dir()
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
            for item in read_dir {
                let entry = item.map_err(|err| os::map_io_error(&err, &path))?;
                let child_os_name = entry.file_name();
                let Some(name_str) = child_os_name.to_str() else {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!("non-UTF-8 child entry found inside '{path}'"),
                    });
                };
                let child_seg = RelPath::from_segments([name_str]).map_err(|err| {
                    StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!("invalid child name '{name_str}' inside '{path}': {err}"),
                    }
                })?;
                let child_rel = path.join_path(&child_seg);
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
        })
        .await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        let capabilities = self.runtime_state_snapshot().capabilities;
        let cache = self.raw_name_exceptions.clone();

        let std_file = run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let full = if follow {
                let Some((resolved, _)) =
                    resolve::resolve_follow_leaf(&canonical_root, &path, &capabilities, &cache)?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved.path
            } else {
                let Some(resolved) = resolve::resolve_existing_no_follow(
                    &canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                )?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved.path
            };
            let mut file = os::open_regular_file_readonly(&full, follow, &canonical_root)?;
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
        let canonical_root = self.canonical_root.clone();
        let state = self.runtime_state_snapshot();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let op_id_owned = op_id.to_owned();
        let path_owned = path.clone();
        let expected_cloned = expected_target.cloned();
        let preferred_hash = capabilities.preferred_hash;
        let lock_retry = self.lock_retry;

        // Phase 1: Pre-op validation, `ExpectedEntryState` check, and exclusive temp creation
        // (`O_CREAT | O_EXCL | O_NOFOLLOW` on POSIX).
        let (temp_path, std_temp_file) = {
            let root_c = canonical_root.clone();
            let path_c = path_owned.clone();
            let platform_c = platform.clone();
            let caps_c = capabilities.clone();
            let cache_c = cache.clone();
            let job8_c = job8.clone();
            let op_id_c = op_id_owned.clone();
            let expected_c = expected_cloned.clone();

            run_blocking(move || {
                ensure_root_available(&root_c)?;
                let parent_dir =
                    resolve::resolve_parent_dir_no_follow(&root_c, &path_c, &caps_c, &cache_c)?;
                let temp_path = temp_path_in_parent(&parent_dir, &job8_c, &op_id_c)?;

                let check_case = expected_c.as_ref().is_none_or(|e| !e.exists);
                let probe = resolve::probe_segment(
                    &parent_dir,
                    &path_c,
                    path_c.file_name(),
                    &caps_c,
                    &cache_c,
                    check_case,
                    None,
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
                    verify_expected_state(
                        &path_c,
                        exp,
                        existing_entry.as_ref(),
                        probe.case_collision,
                        &caps_c,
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

                let file = os::open_temp_file_exclusive(&temp_path).map_err(|err| {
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

                Ok((temp_path, file))
            })
            .await?
        };

        let cleanup_temp = |tp: PathBuf| async move {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = fs::remove_file(&tp);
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
                            let root_c = canonical_root.clone();
                            let path_c = path_owned.clone();
                            let alg = expected_hash.alg;
                            match run_blocking(move || {
                                let f = os::open_regular_file_readonly(&tp, false, &root_c)?;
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
                let root_c = canonical_root.clone();
                let path_c = path_owned.clone();
                let computed = match run_blocking(move || {
                    let f = os::open_regular_file_readonly(&tp, false, &root_c)?;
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
        // Windows `MoveFileExW` with bounded sharing-violation retry).
        let verified_for_entry = verified_hash.clone();
        let entry = run_blocking(move || {
            let commit_res: Result<FileEntry, StorageError> = (|| {
                ensure_root_available(&canonical_root)?;
                let parent_dir = resolve::resolve_parent_dir_no_follow(
                    &canonical_root,
                    &path_owned,
                    &capabilities,
                    &cache,
                )?;

                let check_case = expected_cloned.as_ref().is_none_or(|e| !e.exists);
                let probe = resolve::probe_segment(
                    &parent_dir,
                    &path_owned,
                    path_owned.file_name(),
                    &capabilities,
                    &cache,
                    check_case,
                    None,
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
                    verify_expected_state(
                        &path_owned,
                        exp,
                        existing_entry.as_ref(),
                        probe.case_collision,
                        &capabilities,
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

                // In-place overwrite replaces the resolved existing raw path (preventing duplicate
                // NFC+NFD siblings); newly created entries write canonical NFC inside parent's raw dir.
                let (target_path, target_raw_name) = match probe.matched {
                    Some(existing) => (existing.path, existing.raw_name),
                    None => (
                        os::to_extended_path(&parent_dir.join(path_owned.file_name())),
                        OsString::from(path_owned.file_name()),
                    ),
                };

                let no_clobber = expected_cloned.as_ref().is_some_and(|e| !e.exists);
                if no_clobber {
                    os::rename_noreplace(&temp_path, &target_path, &path_owned, lock_retry)?;
                } else {
                    os::atomic_rename_replace(&temp_path, &target_path, &path_owned, lock_retry)?;
                }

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
            })();

            if commit_res.is_err() {
                let _ = fs::remove_file(&temp_path);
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
        let canonical_root = self.canonical_root.clone();
        let capabilities = self.runtime_state_snapshot().capabilities;
        let cache = self.raw_name_exceptions.clone();
        let path = path.clone();

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let mut cur = canonical_root.clone();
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

                let probe = resolve::probe_segment(
                    &cur,
                    &step_rel,
                    seg,
                    &capabilities,
                    &cache,
                    true,
                    None,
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
                    match fs::create_dir(&new_dir) {
                        Ok(()) => {
                            os::sync_parent_dir(&new_dir)
                                .map_err(|e| os::map_io_error(&e, &path))?;
                            cache.record(&step_rel, seg, OsStr::new(seg));
                            cur = new_dir;
                        }
                        Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                            let reprobe = resolve::probe_segment(
                                &cur,
                                &step_rel,
                                seg,
                                &capabilities,
                                &cache,
                                true,
                                None,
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

        let canonical_root = self.canonical_root.clone();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let path = path.clone();
        let target = target.to_owned();
        let expected_target = expected_target.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let parent_dir = resolve::resolve_parent_dir_no_follow(
                &canonical_root,
                &path,
                &capabilities,
                &cache,
            )?;

            let probe = resolve::probe_segment(
                &parent_dir,
                &path,
                path.file_name(),
                &capabilities,
                &cache,
                !expected_target.exists,
                None,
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
            verify_expected_state(
                &path,
                &expected_target,
                existing_entry.as_ref(),
                probe.case_collision,
                &capabilities,
            )?;

            let (full_path, target_raw_name, old_existing) = match probe.matched {
                Some(existing) => {
                    let p = existing.path.clone();
                    let raw = existing.raw_name.clone();
                    (p, raw, Some(existing))
                }
                None => (
                    os::to_extended_path(&parent_dir.join(path.file_name())),
                    OsString::from(path.file_name()),
                    None,
                ),
            };

            if expected_target.exists {
                // Atomic symlink replacement via job-scoped temp symlink + atomic rename.
                let seq = SYMLINK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_name = temp_file_name(&job8, &format!("sym_{}_{seq}", std::process::id()));
                let tmp_path = os::to_extended_path(&parent_dir.join(tmp_name));

                os::create_platform_symlink(&tmp_path, &target)
                    .map_err(|err| os::map_io_error(&err, &path))?;

                if let Err(rename_err) =
                    os::atomic_rename_replace(&tmp_path, &full_path, &path, lock_retry)
                {
                    let _ = fs::remove_file(&tmp_path).or_else(|_| fs::remove_dir(&tmp_path));

                    // On Windows, replacing a directory symlink with a file symlink (or vice versa)
                    // via MoveFileExW can fail with PermissionDenied; fall back to remove + create
                    // only after precondition verification succeeded above.
                    #[cfg(windows)]
                    if matches!(rename_err, StorageError::PermissionDenied(_)) {
                        if let Some(ref old) = old_existing {
                            os::remove_entry_non_dir(&old.path, &old.meta, &path, lock_retry)?;
                            os::create_platform_symlink(&full_path, &target)
                                .map_err(|err| os::map_io_error(&err, &path))?;
                        } else {
                            return Err(rename_err);
                        }
                    } else {
                        return Err(rename_err);
                    }

                    #[cfg(not(windows))]
                    {
                        let _ = &old_existing;
                        return Err(rename_err);
                    }
                }
            } else {
                let _ = &old_existing;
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

        let canonical_root = self.canonical_root.clone();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let id = self.id.clone();
        let from = from.clone();
        let to = to.clone();
        let expected_source = expected_source.clone();
        let expected_target = expected_target.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;

            let src_resolved =
                resolve::resolve_existing_no_follow(&canonical_root, &from, &capabilities, &cache)?;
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
            verify_expected_state(
                &from,
                &expected_source,
                src_entry.as_ref(),
                false,
                &capabilities,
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

            let dst_parent =
                resolve::resolve_parent_dir_no_follow(&canonical_root, &to, &capabilities, &cache)?;
            let same_parent = src_resolved.path.parent() == Some(dst_parent.as_path());
            let exclude_for_case = if is_case_only && same_parent {
                Some(src_resolved.raw_name.as_os_str())
            } else {
                None
            };

            let dst_probe = resolve::probe_segment(
                &dst_parent,
                &to,
                to.file_name(),
                &capabilities,
                &cache,
                !expected_target.exists,
                exclude_for_case,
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
            verify_expected_state(
                &to,
                &expected_target,
                dst_entry.as_ref(),
                dst_probe.case_collision,
                &capabilities,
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
                        reason: "cannot replace a non-directory entry with a directory via move"
                            .to_owned(),
                    });
                }
            }

            let (to_path, to_raw_name) = match dst_probe.matched {
                Some(existing_dst) => (existing_dst.path, existing_dst.raw_name),
                None => (
                    os::to_extended_path(&dst_parent.join(to.file_name())),
                    OsString::from(to.file_name()),
                ),
            };

            if expected_target.exists {
                os::atomic_rename_replace(&src_resolved.path, &to_path, &to, lock_retry)?;
            } else {
                os::rename_noreplace(&src_resolved.path, &to_path, &to, lock_retry)?;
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
        })
        .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let canonical_root = self.canonical_root.clone();
        let state = self.runtime_state_snapshot();
        let platform = state.platform;
        let capabilities = state.capabilities;
        let cache = self.raw_name_exceptions.clone();
        let path = path.clone();
        let expected = expected.clone();
        let lock_retry = self.lock_retry;

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let actual =
                resolve::resolve_existing_no_follow(&canonical_root, &path, &capabilities, &cache)?;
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
            verify_expected_state(
                &path,
                &expected,
                actual_entry.as_ref(),
                false,
                &capabilities,
            )?;

            let (Some(resolved), Some(entry)) = (actual, actual_entry) else {
                // `expected.exists == false` and entry is already absent: idempotent success.
                return Ok(());
            };

            if entry.kind == EntryKind::Directory {
                os::remove_empty_dir(&resolved.path, &path, lock_retry)?;
            } else {
                os::remove_entry_non_dir(&resolved.path, &resolved.meta, &path, lock_retry)?;
            }
            cache.evict_subtree(&path);
            Ok(())
        })
        .await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let canonical_root = self.canonical_root.clone();
        let job8 = self.job8.clone();
        let filter = op_id_filter.map(ToOwned::to_owned);

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let mut removed = 0usize;
            cleanup_temps_recursive(&canonical_root, &job8, filter.as_deref(), &mut removed)?;
            Ok(removed)
        })
        .await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let capabilities = self.runtime_state_snapshot().capabilities;
        if !capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_hash({alg:?})"),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let path = path.clone();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        let cache = self.raw_name_exceptions.clone();

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let full = if follow {
                let Some((resolved, _)) =
                    resolve::resolve_follow_leaf(&canonical_root, &path, &capabilities, &cache)?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved.path
            } else {
                let Some(resolved) = resolve::resolve_existing_no_follow(
                    &canonical_root,
                    &path,
                    &capabilities,
                    &cache,
                )?
                else {
                    return Err(StorageError::Permanent(format!("file not found: '{path}'")));
                };
                resolved.path
            };
            let file = os::open_regular_file_readonly(&full, follow, &canonical_root)?;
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
        let capabilities = self.runtime_state_snapshot().capabilities;
        if !capabilities.supported_hashes.contains(&alg) {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: format!("compute_temp_hash({alg:?})"),
            });
        }

        let canonical_root = self.canonical_root.clone();
        let cache = self.raw_name_exceptions.clone();
        let job8 = self.job8.clone();
        let op_id = op_id.to_owned();
        let path = path.clone();

        run_blocking(move || {
            ensure_root_available(&canonical_root)?;
            let parent_dir = resolve::resolve_parent_dir_no_follow(
                &canonical_root,
                &path,
                &capabilities,
                &cache,
            )?;
            let temp_path = temp_path_in_parent(&parent_dir, &job8, &op_id)?;
            let file = os::open_regular_file_readonly(&temp_path, false, &canonical_root)?;
            hash_file_sync(file, alg, &path)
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
}
