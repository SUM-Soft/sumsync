//! Endpoint capability descriptors and case-folding strategies shared between
//! `sumsync-storage` and `sumsync-engine`.

use serde::{Deserialize, Serialize};

use crate::path::RelPath;
use crate::types::HashAlgorithm;

/// Case-folding strategy applied by an endpoint for filename collision and case-only rename checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseFoldingMode {
    /// Case-sensitive endpoint (e.g., Linux `ext4`): paths compare verbatim with zero folding.
    None,
    /// 1-to-1 Unicode Simple Case Folding (`CaseFolding.txt` `C+S`, NFC-normalized):
    /// approximates Windows NTFS (`$UpCase`), FAT32/exFAT, and OneDrive/SharePoint so distinct
    /// German names like `Maße.txt` / `Masse.txt` or `Straße.txt` / `STRASSE.txt` do NOT produce
    /// false `CaseCollision` errors.
    ///
    /// Note: NTFS `$UpCase` is a fixed volume-format table rather than a full Unicode engine
    /// (e.g. Kelvin Sign `U+212A` folds to `k` here even if an NTFS volume treats them distinctly),
    /// which errs conservatively in the safe (block rather than overwrite) direction.
    UnicodeSimple,
    /// Multi-character Unicode Full Case Folding (`CaseFolding.txt` `C+F`, NFC-normalized):
    /// folds `ß`/`ẞ` -> `ss`, ligatures `ﬁ` -> `fi`, `İ` -> `i\u{0307}`, etc.
    /// Used as the safe conservative default for macOS APFS and remote endpoints whose
    /// underlying server filesystem rules are unknown (e.g., SMB NAS, SFTP, WebDAV).
    UnicodeFull,
}

/// Declarative capability profile of a storage endpoint.
///
/// Consumed by the pure planner (`sumsync-engine`) for comparison tolerance,
/// rename eligibility, endpoint-accurate case-collision detection, and filename validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct EndpointCapabilities {
    /// Single source of truth for case sensitivity and endpoint-specific case folding.
    /// Use [`Self::is_case_sensitive`] to query case sensitivity.
    pub case_folding: CaseFoldingMode,
    pub supports_server_side_move: bool,
    pub supports_dir_move: bool,
    /// `false` on case-insensitive backends requiring a 2-step temporary rename for case-only changes.
    pub supports_case_only_rename: bool,
    pub supports_delta_scan: bool,
    pub preserves_mtime: bool,
    /// Timestamp granularity in milliseconds (`2000` for FAT32, `1000` for SFTP/OneDrive, `1` for ext4/NTFS).
    pub mtime_granularity_ms: u64,
    pub supports_atomic_rename: bool,
    pub supports_symlinks: bool,
    pub preferred_hash: Option<HashAlgorithm>,
    /// Algorithms this endpoint can compute via `compute_hash`.
    pub supported_hashes: Vec<HashAlgorithm>,
    /// Full decoded drive-relative path length limit (UTF-16 code units; e.g., `Some(400)` for OneDrive).
    pub max_path_len: Option<usize>,
    /// UTF-16 length of the sync root prefix inside the remote drive (for accurate `max_path_len` checks).
    pub root_prefix_len: usize,
    pub max_component_len: Option<usize>,
    pub disallowed_chars: String,
    pub forbids_leading_space: bool,
    pub forbids_trailing_space_or_dot: bool,
    pub forbids_windows_reserved_names: bool,
    /// OneDrive/SharePoint extra reserved names (`.lock`, `desktop.ini`, `_vti_`, `~$` prefix, SharePoint root `forms`).
    pub forbids_onedrive_reserved_names: bool,
}

impl EndpointCapabilities {
    /// Preset for local Linux `ext4` / POSIX filesystems.
    pub fn linux_ext4() -> Self {
        Self {
            case_folding: CaseFoldingMode::None,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: true,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1,
            supports_atomic_rename: true,
            supports_symlinks: true,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: None,
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: String::new(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for local Windows `NTFS` filesystems (with `\\?\` extended-length paths).
    pub fn windows_ntfs() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeSimple,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1,
            supports_atomic_rename: true,
            supports_symlinks: true,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: Some(32_767),
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for `FAT32` / `exFAT` removable USB drives (2-second mtime granularity, no symlinks).
    pub fn fat32_usb() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeSimple,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 2_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: Some(260),
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for Microsoft OneDrive Personal / OneDrive for Business / SharePoint.
    pub fn onedrive_business() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeSimple,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: true,
            preserves_mtime: true,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: Some(HashAlgorithm::QuickXor),
            supported_hashes: vec![HashAlgorithm::QuickXor],
            max_path_len: Some(400),
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_leading_space: true,
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: true,
        }
    }

    /// Preset for SMB2/3 NAS shares.
    ///
    /// Defaults conservatively to [`CaseFoldingMode::UnicodeFull`] because server-side case
    /// folding varies across Samba, ZFS, Btrfs, macOS SMB, and Windows Server.
    pub fn smb_nas() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeFull,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: None,
            supported_hashes: Vec::new(),
            max_path_len: Some(4_096),
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: "\"*:<>?/\\|".to_owned(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: true,
            forbids_windows_reserved_names: true,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for macOS APFS (default case-insensitive, normalization-insensitive volume).
    ///
    /// Defaults conservatively to [`CaseFoldingMode::UnicodeFull`]; `LocalEndpoint::probe_root`
    /// may narrow this to [`CaseFoldingMode::None`] on explicitly case-sensitive APFS volumes.
    pub fn macos_apfs() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeFull,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: true,
            mtime_granularity_ms: 1,
            supports_atomic_rename: true,
            supports_symlinks: true,
            preferred_hash: Some(HashAlgorithm::Blake3),
            supported_hashes: vec![
                HashAlgorithm::Blake3,
                HashAlgorithm::QuickXor,
                HashAlgorithm::Sha256,
            ],
            max_path_len: None,
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: String::new(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for non-atomic WebDAV / legacy SFTP servers without atomic replace support.
    ///
    /// Defaults conservatively to [`CaseFoldingMode::UnicodeFull`] because servers such as
    /// Windows OpenSSH-SFTP, IIS WebDAV, and SharePoint WebDAV are case-insensitive.
    /// Remote backends should dynamically probe case sensitivity in `probe_root` when writable
    /// and fall back to [`CaseFoldingMode::UnicodeFull`] when probing is unavailable.
    pub fn non_atomic_webdav() -> Self {
        Self {
            case_folding: CaseFoldingMode::UnicodeFull,
            supports_server_side_move: true,
            supports_dir_move: true,
            supports_case_only_rename: false,
            supports_delta_scan: false,
            preserves_mtime: false,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: false,
            supports_symlinks: false,
            preferred_hash: None,
            supported_hashes: Vec::new(),
            max_path_len: Some(1_024),
            root_prefix_len: 0,
            max_component_len: Some(255),
            disallowed_chars: String::new(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Preset for S3 and S3-compatible object stores (AWS S3, `MinIO`, R2, B2, Garage, Hetzner).
    ///
    /// Object keys are strictly UTF-8 byte case-sensitive (`CaseFoldingMode::None`), uploads are
    /// atomically visible on `PutObject` / `CompleteMultipartUpload`, single-file server-side
    /// move is supported via `CopyObject` + `DeleteObject`, and directory rename is NOT supported
    /// (`supports_dir_move = false`, activating per-file versioning and Startup Reconciliation
    /// fallbacks in `sumsync-runner`). `ETag` is NOT a cryptographic content hash and S3
    /// `LastModified` is server upload time (`preserves_mtime = false`).
    pub fn s3_object_store() -> Self {
        Self {
            case_folding: CaseFoldingMode::None,
            supports_server_side_move: true,
            supports_dir_move: false,
            supports_case_only_rename: true,
            supports_delta_scan: false,
            preserves_mtime: false,
            mtime_granularity_ms: 1_000,
            supports_atomic_rename: true,
            supports_symlinks: false,
            preferred_hash: None,
            supported_hashes: Vec::new(),
            max_path_len: Some(1_024),
            root_prefix_len: 0,
            max_component_len: None,
            disallowed_chars: String::new(),
            forbids_leading_space: false,
            forbids_trailing_space_or_dot: false,
            forbids_windows_reserved_names: false,
            forbids_onedrive_reserved_names: false,
        }
    }

    /// Returns `true` iff this endpoint is strictly case-sensitive (`case_folding == None`).
    #[must_use]
    pub const fn is_case_sensitive(&self) -> bool {
        matches!(self.case_folding, CaseFoldingMode::None)
    }

    /// Computes the endpoint-specific case-comparison key for `path` according to `self.case_folding`.
    ///
    /// For bulk post-plan collision checks (up to 500k paths), compute this **once per path**
    /// and group by key in `O(N)` rather than calling [`Self::paths_case_collide`] pairwise.
    pub fn case_fold(&self, path: &RelPath) -> String {
        path.case_folded_with(self.case_folding)
    }

    /// Returns `true` when two distinct paths collide under this endpoint's [`CaseFoldingMode`].
    ///
    /// Always returns `false` when `self.is_case_sensitive()` is `true`.
    pub fn paths_case_collide(&self, a: &RelPath, b: &RelPath) -> bool {
        !self.is_case_sensitive() && a != b && self.case_fold(a) == self.case_fold(b)
    }

    /// Returns `true` when renaming `from -> to` changes only character casing under this
    /// endpoint's [`CaseFoldingMode`] (requiring 2-step `.sumsync.case.*` renaming when
    /// `!self.supports_case_only_rename`).
    pub fn is_case_only_rename(&self, from: &RelPath, to: &RelPath) -> bool {
        self.paths_case_collide(from, to)
    }

    /// Computes the decoded UTF-16 path length relative to the remote drive root, avoiding an
    /// off-by-one separator when `root_prefix_len == 0`.
    pub fn full_remote_utf16_len(&self, path: &RelPath) -> usize {
        let rel_len = path.as_str().encode_utf16().count();
        if self.root_prefix_len == 0 {
            rel_len
        } else {
            self.root_prefix_len + 1 + rel_len
        }
    }

    /// Computes the full remote path length in UTF-8 bytes relative to the remote root
    /// (used by byte-limited stores such as S3's 1,024-byte object key limit), avoiding an
    /// off-by-one separator when `root_prefix_len == 0`.
    #[must_use]
    pub fn full_remote_utf8_len(&self, path: &RelPath) -> usize {
        let rel_len = path.as_str().len();
        if self.root_prefix_len == 0 {
            rel_len
        } else {
            self.root_prefix_len + 1 + rel_len
        }
    }

    /// Selects a common content-hash algorithm supported by both endpoints, if one exists.
    ///
    /// Prefers `QuickXor` whenever either side prefers it (e.g. OneDrive paired with Local),
    /// then `Blake3`, then the first algorithm present in both `supported_hashes` lists.
    pub fn common_hash_algorithm(&self, other: &Self) -> Option<HashAlgorithm> {
        let both_support = |alg: HashAlgorithm| {
            self.supported_hashes.contains(&alg) && other.supported_hashes.contains(&alg)
        };

        if (self.preferred_hash == Some(HashAlgorithm::QuickXor)
            || other.preferred_hash == Some(HashAlgorithm::QuickXor))
            && both_support(HashAlgorithm::QuickXor)
        {
            return Some(HashAlgorithm::QuickXor);
        }

        if both_support(HashAlgorithm::Blake3) {
            return Some(HashAlgorithm::Blake3);
        }

        self.supported_hashes
            .iter()
            .copied()
            .find(|&alg| other.supported_hashes.contains(&alg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_object_store_preset_matches_spec() {
        let caps = EndpointCapabilities::s3_object_store();
        assert_eq!(caps.case_folding, CaseFoldingMode::None);
        assert!(caps.is_case_sensitive());
        assert!(caps.supports_case_only_rename);
        assert!(caps.supports_atomic_rename);
        assert!(caps.supports_server_side_move);
        assert!(!caps.supports_dir_move);
        assert!(!caps.supports_delta_scan);
        assert!(!caps.preserves_mtime);
        assert_eq!(caps.mtime_granularity_ms, 1_000);
        assert!(!caps.supports_symlinks);
        assert_eq!(caps.preferred_hash, None);
        assert_eq!(caps.supported_hashes, [] as [HashAlgorithm; 0]);
        assert_eq!(caps.max_path_len, Some(1_024));
        assert_eq!(caps.max_component_len, None);
        assert_eq!(caps.root_prefix_len, 0);
        assert_eq!(caps.disallowed_chars, "");
        assert!(!caps.forbids_leading_space);
        assert!(!caps.forbids_trailing_space_or_dot);
        assert!(!caps.forbids_windows_reserved_names);
        assert!(!caps.forbids_onedrive_reserved_names);
    }

    #[test]
    fn full_remote_utf8_len_counts_bytes_without_off_by_one() {
        let mut caps = EndpointCapabilities::s3_object_store();
        let path = RelPath::new("café/a").unwrap(); // "café/a" = 7 UTF-8 bytes, 6 UTF-16 units
        assert_eq!(caps.full_remote_utf8_len(&path), 7);
        assert_eq!(caps.full_remote_utf16_len(&path), 6);

        caps.root_prefix_len = "backups/team".len(); // 12 bytes
        assert_eq!(caps.full_remote_utf8_len(&path), 12 + 1 + 7);
    }
}
