//! Core domain entities for `sumsync-model`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::HashError;
use crate::path::RelPath;

/// One of the two synchronized sides in a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Left,
    Right,
}

impl Side {
    /// Returns the opposite side (`Left` <-> `Right`).
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Filesystem or cloud object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

/// Integrity classification of a [`HashAlgorithm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashStrength {
    /// Cryptographically collision-resistant integrity hash (BLAKE3, SHA-256).
    CryptographicIntegrity,
    /// Non-cryptographic backend checksum used for fast cloud comparison (OneDrive QuickXorHash).
    ProviderChecksum,
}

/// Supported content-hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Blake3,
    /// Canonical cross-OneDrive 160-bit provider checksum (Personal + Business + SharePoint).
    QuickXor,
    Sha256,
}

impl HashAlgorithm {
    /// Classifies whether this algorithm provides cryptographic integrity or a provider checksum.
    #[must_use]
    pub const fn strength(self) -> HashStrength {
        match self {
            Self::Blake3 | Self::Sha256 => HashStrength::CryptographicIntegrity,
            Self::QuickXor => HashStrength::ProviderChecksum,
        }
    }
}

/// Typed content digest paired with its algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash {
    pub alg: HashAlgorithm,
    /// Lowercase hex (`Blake3` / `Sha256`) or standard base64 (`QuickXor`).
    pub value: String,
}

impl ContentHash {
    /// Constructs and validates a [`ContentHash`].
    pub fn new(alg: HashAlgorithm, value: impl Into<String>) -> Result<Self, HashError> {
        let value = value.into();
        let candidate = Self { alg, value };
        candidate.validate()?;
        Ok(candidate)
    }

    /// Validates that `value` matches the canonical encoding for `alg`.
    pub fn validate(&self) -> Result<(), HashError> {
        match self.alg {
            HashAlgorithm::Blake3 | HashAlgorithm::Sha256 => {
                if self.value.len() != 64 {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: format!(
                            "expected 64 lowercase hex chars, got {}",
                            self.value.len()
                        ),
                    });
                }
                if !self
                    .value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: "expected lowercase hexadecimal characters only".to_owned(),
                    });
                }
            }
            HashAlgorithm::QuickXor => {
                // 20-byte (160-bit) QuickXorHash encodes to exactly 28 standard base64 chars ending in '='.
                if self.value.len() != 28 {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: format!(
                            "expected 28 standard base64 chars for 160-bit QuickXorHash, got {}",
                            self.value.len()
                        ),
                    });
                }
                let bytes = self.value.as_bytes();
                let body_ok = bytes[..27]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/');
                if !body_ok || bytes[27] != b'=' {
                    return Err(HashError::InvalidFormat {
                        alg: self.alg,
                        reason: "expected valid standard base64 with trailing '=' padding"
                            .to_owned(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Metadata snapshot of a single entry scanned from one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix epoch milliseconds UTC.
    pub mtime_ms: i64,
    /// Stable backend ID (OneDrive `item_id`, mount-scoped POSIX `ino`, Windows NTFS `FileId`; `None` on FAT32/exFAT).
    pub file_id: Option<String>,
    /// Metadata + content revision tag (OneDrive `eTag`, S3/WebDAV `ETag`; used for `If-Match`).
    pub etag: Option<String>,
    /// Optional content-only change tag (OneDrive `cTag`; may be omitted on folders or Business delta).
    pub ctag: Option<String>,
    /// Content hash if returned cheaply by the endpoint or computed on demand.
    pub hash: Option<ContentHash>,
    /// Populated only when `kind == EntryKind::Symlink`.
    pub symlink_target: Option<String>,
    /// Informational/diagnostic POSIX mode bits ONLY in `v0.1`-`v0.5` (not part of diff equality).
    pub unix_mode: Option<u32>,
}

/// Canonical last-synced baseline record persisted in SQLite (`baseline_entries`).
///
/// Represents ONLY the last verified, mutually consistent state between Left and Right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub left_file_id: Option<String>,
    pub right_file_id: Option<String>,
    pub left_mtime_ms: i64,
    pub right_mtime_ms: i64,
    pub left_etag: Option<String>,
    pub right_etag: Option<String>,
    pub left_ctag: Option<String>,
    pub right_ctag: Option<String>,
    pub hash: Option<ContentHash>,
    /// Persisted when `kind == EntryKind::Symlink` so `PreserveIfSupported` is stateful.
    pub symlink_target: Option<String>,
    pub synced_at_ms: i64,
}

impl BaselineEntry {
    pub fn file_id_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_file_id.as_deref(),
            Side::Right => self.right_file_id.as_deref(),
        }
    }

    pub const fn mtime_ms_on(&self, side: Side) -> i64 {
        match side {
            Side::Left => self.left_mtime_ms,
            Side::Right => self.right_mtime_ms,
        }
    }

    pub fn etag_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_etag.as_deref(),
            Side::Right => self.right_etag.as_deref(),
        }
    }

    pub fn ctag_on(&self, side: Side) -> Option<&str> {
        match side {
            Side::Left => self.left_ctag.as_deref(),
            Side::Right => self.right_ctag.as_deref(),
        }
    }
}

/// Target or source precondition passed to conditional `StorageEndpoint` mutation methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedEntryState {
    pub exists: bool,
    pub kind: Option<EntryKind>,
    pub size: Option<u64>,
    pub mtime_ms: Option<i64>,
    pub file_id: Option<String>,
    pub etag: Option<String>,
    pub ctag: Option<String>,
    /// Optional content-hash precondition for volatile-`file_id` (e.g. `FAT32`/`exFAT`) or
    /// `ContentHashAlways` endpoints where same-size/same-mtime edits can escape metadata checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<ContentHash>,
}

impl ExpectedEntryState {
    /// Precondition asserting that no entry exists at the path (no-clobber create/move).
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            exists: false,
            kind: None,
            size: None,
            mtime_ms: None,
            file_id: None,
            etag: None,
            ctag: None,
            expected_hash: None,
        }
    }

    /// Builds a precondition snapshot from a scanned [`FileEntry`].
    ///
    /// For [`EntryKind::Directory`], `size`, `mtime_ms`, and `expected_hash` are intentionally left
    /// `None` because creating or deleting children mutates parent directory timestamps.
    #[must_use]
    pub fn from_entry(entry: &FileEntry) -> Self {
        let is_dir = entry.kind == EntryKind::Directory;
        Self {
            exists: true,
            kind: Some(entry.kind),
            size: if is_dir { None } else { Some(entry.size) },
            mtime_ms: if is_dir { None } else { Some(entry.mtime_ms) },
            file_id: entry.file_id.clone(),
            etag: entry.etag.clone(),
            ctag: entry.ctag.clone(),
            expected_hash: if is_dir { None } else { entry.hash.clone() },
        }
    }
}

/// Non-fatal scan observations propagated into the pure planner so no entry is silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanIssue {
    /// Two or more raw sibling names normalized to the same Unicode NFC [`RelPath`].
    NormalizationCollision {
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    /// Access was denied during scanning.
    ///
    /// When `is_directory == true`, acts as an unreadable subtree barrier blocking `path`
    /// and ALL descendants so unreadable directories never cause deletions on the opposite side.
    PermissionDenied {
        path: RelPath,
        is_directory: bool,
        message: String,
    },
    /// An OS path could not be represented as a valid [`RelPath`] (e.g. non-UTF-8 bytes).
    InvalidLocalPath { raw_path: String, reason: String },
}

/// Complete immutable scan snapshot of one endpoint fed into the pure planner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSnapshot {
    pub entries: BTreeMap<RelPath, FileEntry>,
    pub issues: Vec<ScanIssue>,
    /// User-excluded directories whose contents were intentionally not traversed during
    /// scan (issue #104). Every path here MUST also be present in `entries` as
    /// [`EntryKind::Directory`]; the planner fails closed on any path that is not.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pruned_excluded_dirs: BTreeSet<RelPath>,
}

/// Lightweight root identity returned by `StorageEndpoint::probe_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInfo {
    /// Stable volume/drive fingerprint used to detect swapped USB drives or remounted shares.
    pub fingerprint: String,
    /// Optional remote root item identifier (e.g. OneDrive `root_item_id`).
    pub root_id: Option<String>,
}

/// Pathless remote item metadata returned by delta-capable endpoints before `sumsync-runner`
/// reconstructs [`RelPath`] from `remote_item_index`.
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

/// Raw delta item returned by delta-capable endpoints (`sumsync-onedrive`) without depending
/// on `sumsync-state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaItem {
    pub item_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub deleted: bool,
    /// Present when `!deleted`; `RelPath` is reconstructed by `sumsync-runner` from `remote_item_index`.
    pub metadata: Option<RemoteItemMetadata>,
}

/// Paginated, deduplicated delta feed returned by `StorageEndpoint::scan`.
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
