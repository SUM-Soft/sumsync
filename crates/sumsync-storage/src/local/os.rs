//! OS-specific filesystem primitives for [`crate::LocalEndpoint`].
//!
//! This module isolates all platform FFI calls (`renameat2` / `renamex_np` / `statfs` on POSIX;
//! `MoveFileExW` / `CreateFileW` / `GetFileInformationByHandleEx` / `GetVolumeInformationW` on
//! Windows) behind small, safe Rust wrappers.

#![allow(unsafe_code)]

use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sumsync_model::EndpointCapabilities;

use crate::error::StorageError;

static CASE_PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Bounded retry backoff configuration for transient Windows sharing/AV-scanner locks
/// (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRetryConfig {
    /// Maximum total attempts (including the initial try). Always clamped to `>= 1`.
    pub max_attempts: usize,
    /// Initial sleep delay before the first retry.
    pub base_delay: Duration,
    /// Upper bound on exponential backoff delay between attempts.
    pub max_delay: Duration,
}

impl Default for LockRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            base_delay: Duration::from_millis(15),
            max_delay: Duration::from_millis(250),
        }
    }
}

/// Platform-detected root characteristics computed when opening or probing a [`crate::LocalEndpoint`].
#[derive(Debug, Clone)]
pub struct RootPlatformInfo {
    pub capabilities: EndpointCapabilities,
    pub emit_file_ids: bool,
    pub root_fingerprint: String,
    /// `true` when the volume has mount- or volume-dependent case sensitivity that should be
    /// dynamically probed in `LocalEndpoint::probe_root` (macOS APFS volumes; non-native or
    /// unknown Linux `statfs.f_type` mounts such as `9p`, `cifs`, `ntfs3`, and FUSE).
    pub needs_case_sensitivity_probe: bool,
    /// `true` when OS volume flags already indicate a read-only mount.
    pub is_read_only_mount: bool,
    #[cfg(unix)]
    pub root_dev: u64,
    #[cfg(windows)]
    pub root_volume_serial: Option<u64>,
    #[cfg(windows)]
    pub root_identity: Option<(u64, u128)>,
}

/// High-precision directory modification/change stamp used to detect external mutations in a
/// warm-scanned directory before skipping `read_dir` during case-collision checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirStamp {
    #[cfg(unix)]
    Posix {
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    },
    #[cfg(windows)]
    Windows { last_write: i64, change_time: i64 },
}

/// Lightweight directory entry kind reported by POSIX `d_type` during `dirfd` enumeration.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Case-sensitivity classification of a Linux `statfs.f_type` mount.
///
/// Only the known native POSIX case-sensitive filesystems keep the zero-probe fast path;
/// everything else (network/virtualized mounts and unrecognized magics) is mount-dependent
/// and must be probed dynamically so case-insensitive mounts never masquerade as
/// case-sensitive (issue #89, invariants I1/I6).
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxFsCaseClass {
    /// Definitively case-insensitive (`vfat` / `exfat`): static `fat32_usb` capabilities,
    /// no probe needed.
    FatOrExFat,
    /// Known native POSIX case-sensitive filesystems: zero-probe `linux_ext4` fast path.
    NativeCaseSensitive,
    /// Mount-dependent or unknown (`9p`, `cifs`/`smb`/`smb2`, `ntfs`/`ntfs3`, FUSE,
    /// unrecognized magics, failed `statfs`): case sensitivity depends on the server or
    /// mount options (e.g. CIFS `casesensitive`, ntfs3 `casesensitive=1`), so start on
    /// conservative `CaseFoldingMode::UnicodeFull` capabilities and probe dynamically in
    /// `LocalEndpoint::probe_root`.
    MountDependent,
}

/// Classifies a Linux `statfs.f_type` magic number into `(optional_label, case_class)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) const fn classify_linux_fs_magic(
    f_type: u64,
) -> (Option<&'static str>, LinuxFsCaseClass) {
    const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
    const EXFAT_SUPER_MAGIC: u64 = 0x2011_bab0;
    const EXT4_SUPER_MAGIC: u64 = 0xef53;
    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    const XFS_SUPER_MAGIC: u64 = 0x5846_5342;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
    const ZFS_SUPER_MAGIC: u64 = 0x2fc1_2fc1;
    // Mount-dependent network/virtualized filesystems whose case sensitivity depends on the
    // server or mount options rather than the magic alone.
    const V9FS_SUPER_MAGIC: u64 = 0x0102_1997;
    const CIFS_SUPER_MAGIC: u64 = 0xff53_4d42;
    const SMB2_SUPER_MAGIC: u64 = 0xfe53_4d42;
    const SMB_SUPER_MAGIC: u64 = 0x517b;
    const NTFS_SUPER_MAGIC: u64 = 0x5346_544e;
    const NTFS3_SUPER_MAGIC: u64 = 0x7366_746e;
    const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

    match f_type {
        MSDOS_SUPER_MAGIC => (Some("vfat"), LinuxFsCaseClass::FatOrExFat),
        EXFAT_SUPER_MAGIC => (Some("exfat"), LinuxFsCaseClass::FatOrExFat),
        EXT4_SUPER_MAGIC => (Some("ext4"), LinuxFsCaseClass::NativeCaseSensitive),
        BTRFS_SUPER_MAGIC => (Some("btrfs"), LinuxFsCaseClass::NativeCaseSensitive),
        XFS_SUPER_MAGIC => (Some("xfs"), LinuxFsCaseClass::NativeCaseSensitive),
        TMPFS_MAGIC => (Some("tmpfs"), LinuxFsCaseClass::NativeCaseSensitive),
        OVERLAYFS_SUPER_MAGIC => (Some("overlayfs"), LinuxFsCaseClass::NativeCaseSensitive),
        ZFS_SUPER_MAGIC => (Some("zfs"), LinuxFsCaseClass::NativeCaseSensitive),
        V9FS_SUPER_MAGIC => (Some("9p"), LinuxFsCaseClass::MountDependent),
        CIFS_SUPER_MAGIC => (Some("cifs"), LinuxFsCaseClass::MountDependent),
        SMB2_SUPER_MAGIC => (Some("smb2"), LinuxFsCaseClass::MountDependent),
        SMB_SUPER_MAGIC => (Some("smb"), LinuxFsCaseClass::MountDependent),
        NTFS_SUPER_MAGIC => (Some("ntfs"), LinuxFsCaseClass::MountDependent),
        NTFS3_SUPER_MAGIC => (Some("ntfs3"), LinuxFsCaseClass::MountDependent),
        FUSE_SUPER_MAGIC => (Some("fuse"), LinuxFsCaseClass::MountDependent),
        _ => (None, LinuxFsCaseClass::MountDependent),
    }
}

/// Maps a Linux filesystem case class to `(capabilities, emit_file_ids, needs_case_sensitivity_probe)`.
///
/// `MountDependent` / unknown mounts start on the conservative local POSIX preset
/// ([`EndpointCapabilities::macos_apfs`]: `UnicodeFull` folding, no case-only rename) so
/// `LocalEndpoint::probe_root` either narrows to `CaseFoldingMode::None` on case-sensitive
/// writable volumes or keeps the conservative default when read-only or unprobable
/// (issue #89).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn linux_root_probe_policy(
    case_class: LinuxFsCaseClass,
) -> (EndpointCapabilities, bool, bool) {
    match case_class {
        LinuxFsCaseClass::FatOrExFat => (EndpointCapabilities::fat32_usb(), false, false),
        LinuxFsCaseClass::NativeCaseSensitive => (EndpointCapabilities::linux_ext4(), true, false),
        LinuxFsCaseClass::MountDependent => (EndpointCapabilities::macos_apfs(), true, true),
    }
}

/// Classifies a macOS `statfs.f_fstypename` into
/// `(capabilities, emit_file_ids, needs_case_sensitivity_probe)`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_fs_name(fs_name: Option<&str>) -> (EndpointCapabilities, bool, bool) {
    let is_fat_or_exfat = fs_name.is_some_and(|name| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "msdos" | "fat" | "fat32" | "exfat"
        )
    });
    if is_fat_or_exfat {
        (EndpointCapabilities::fat32_usb(), false, false)
    } else {
        (EndpointCapabilities::macos_apfs(), true, true)
    }
}

/// Classifies a Windows `GetVolumeInformationW` filesystem name into
/// `(capabilities, emit_file_ids)`.
#[cfg(any(windows, test))]
pub(crate) fn classify_windows_fs_name(fs_name: Option<&str>) -> (EndpointCapabilities, bool) {
    let is_volatile = fs_name.is_some_and(|name| {
        matches!(
            name.to_ascii_uppercase().as_str(),
            "FAT" | "FAT32" | "EXFAT"
        )
    });
    if is_volatile {
        (EndpointCapabilities::fat32_usb(), false)
    } else {
        (EndpointCapabilities::windows_ntfs(), true)
    }
}

struct ProbeFileGuard {
    path: Option<PathBuf>,
}

impl ProbeFileGuard {
    const fn unarmed() -> Self {
        Self { path: None }
    }

    fn arm(&mut self, path: PathBuf) {
        self.path = Some(path);
    }
}

impl Drop for ProbeFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Dynamically probes whether `dir` is case-sensitive by creating two job-scoped temporary
/// probe files differing strictly by ASCII case (`.sumsync.tmp.<job8>.probe_<pid>_<seq>_<ns>_{a,A}`)
/// and removing both immediately on exit.
///
/// Returns:
/// - `Some(true)` if both probe files coexist as distinct entries (case-sensitive volume)
/// - `Some(false)` if the second probe collides with the first (case-insensitive volume)
/// - `None` if `dir` is read-only or probing fails for any reason (caller MUST fall back
///   conservatively to `CaseFoldingMode::UnicodeFull`)
pub fn probe_directory_case_sensitivity(dir: &Path, job8: &str) -> Option<bool> {
    let pid = std::process::id();
    let seq = CASE_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let lower_name = crate::temp::temp_file_name(job8, &format!("probe_{pid}_{seq}_{nanos}_a"));
    let upper_name = crate::temp::temp_file_name(job8, &format!("probe_{pid}_{seq}_{nanos}_A"));

    let lower_path = to_extended_path(&dir.join(&lower_name));
    let upper_path = to_extended_path(&dir.join(&upper_name));

    // Declare cleanup guards BEFORE file handles so handles are always closed before `remove_file`
    // runs on drop (required on Windows, safe on POSIX), even on early return or panic.
    let mut lower_guard = ProbeFileGuard::unarmed();
    let mut upper_guard = ProbeFileGuard::unarmed();

    let lower_file = match open_temp_file_exclusive(&lower_path) {
        Ok(file) => {
            lower_guard.arm(lower_path.clone());
            file
        }
        Err(_) => return None,
    };

    match open_temp_file_exclusive(&upper_path) {
        Ok(upper_file) => {
            upper_guard.arm(upper_path.clone());
            let distinct = imp::are_probe_files_distinct(
                &lower_path,
                &lower_file,
                &lower_name,
                &upper_path,
                &upper_file,
                &upper_name,
            );
            drop(upper_file);
            drop(lower_file);
            distinct
        }
        Err(err) if imp::is_already_exists_error(&err) => {
            let lower_still_present =
                lower_file.metadata().is_ok() && fs::symlink_metadata(&lower_path).is_ok();
            drop(lower_file);
            lower_still_present.then_some(false)
        }
        Err(_) => {
            drop(lower_file);
            None
        }
    }
}

/// Returns `true` when the current process runs as Unix `root` (`euid == 0`), which bypasses
/// POSIX DAC mode bits in permission tests.
#[cfg(test)]
pub fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Stable directory identity used by the `SymlinkPolicy::Follow` cycle guard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DirIdentity {
    #[cfg(unix)]
    DevIno(u64, u64),
    #[cfg(windows)]
    VolumeFileId(u64, u128),
    #[cfg(windows)]
    CanonicalPath(PathBuf),
}

/// Converts a [`SystemTime`] to Unix epoch milliseconds UTC (flooring sub-millisecond fractions).
pub fn system_time_to_mtime_ms(st: SystemTime) -> i64 {
    match st.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
        Err(err) => {
            let dur = err.duration();
            let whole_ms = dur.as_millis();
            let extra = u128::from(dur.subsec_nanos() % 1_000_000 != 0);
            let mag = whole_ms.saturating_add(extra);
            i64::try_from(mag).map_or(i64::MIN, i64::saturating_neg)
        }
    }
}

/// Converts a filesystem modification timestamp in [`Metadata`] to Unix epoch milliseconds UTC.
pub fn metadata_mtime_ms(meta: &Metadata) -> i64 {
    meta.modified().map_or(0, system_time_to_mtime_ms)
}

/// Converts Unix epoch milliseconds UTC (including negative pre-1970 values) to a [`SystemTime`].
pub fn mtime_ms_to_system_time(mtime_ms: i64) -> io::Result<SystemTime> {
    let maybe = if mtime_ms >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_millis(mtime_ms.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_millis(mtime_ms.unsigned_abs()))
    };
    maybe.ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("mtime_ms {mtime_ms} is outside OS SystemTime range"),
        )
    })
}

/// Sets modification time on an already-open [`File`] handle.
pub fn set_file_handle_mtime(file: &File, mtime_ms: i64) -> io::Result<()> {
    let st = mtime_ms_to_system_time(mtime_ms)?;
    file.set_modified(st)
}

/// Maps an [`io::Error`] into a semantically accurate [`StorageError`].
pub fn map_io_error(err: &io::Error, context: impl std::fmt::Display) -> StorageError {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
        if matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        ) {
            return StorageError::Transient(format!("{context}: {err}"));
        }
    }
    match err.kind() {
        ErrorKind::PermissionDenied => StorageError::PermissionDenied(format!("{context}: {err}")),
        ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            StorageError::Transient(format!("{context}: {err}"))
        }
        _ => StorageError::Permanent(format!("{context}: {err}")),
    }
}

/// Returns `true` when `err` indicates that a directory removal failed because it is non-empty.
pub fn is_dir_not_empty(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::DirectoryNotEmpty {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::ERROR_DIR_NOT_EMPTY;
        err.raw_os_error() == Some(i32::try_from(ERROR_DIR_NOT_EMPTY).unwrap_or(145))
    }
}

/// Validates that a raw filename segment is legal and safe on the host OS.
pub fn validate_host_segment(seg: &str) -> Result<(), StorageError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') || seg.contains('/') {
        return Err(StorageError::Permanent(format!(
            "invalid path segment '{seg}'"
        )));
    }
    #[cfg(windows)]
    if seg.contains('\\') || seg.contains(':') {
        return Err(StorageError::Permanent(format!(
            "invalid Windows path segment containing '\\' or ':': '{seg}'"
        )));
    }
    Ok(())
}

// ============================================================================
// POSIX Implementation (Linux, macOS, other Unix)
// ============================================================================

#[cfg(unix)]
mod imp {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    use sumsync_model::EndpointCapabilities;
    use sumsync_model::RelPath;

    use super::{
        DirEntryKind, DirIdentity, DirStamp, LockRetryConfig, RootPlatformInfo, map_io_error,
    };
    use crate::error::StorageError;

    const MAX_REMOVE_OPEN_FDS: usize = 64;

    /// Immutable `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` anchor for a `LocalEndpoint` root on Unix.
    #[derive(Debug)]
    pub struct RootAnchor {
        fd: OwnedFd,
        dev: u64,
        ino: u64,
    }

    impl RootAnchor {
        pub fn as_raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        pub const fn dev(&self) -> u64 {
            self.dev
        }

        pub const fn ino(&self) -> u64 {
            self.ino
        }
    }

    /// Lightweight wrapper around `libc::stat` returned by `fstatat` / `fstat`.
    #[derive(Debug, Clone)]
    pub struct UnixEntryMeta {
        stat: libc::stat,
    }

    impl UnixEntryMeta {
        pub const fn is_dir(&self) -> bool {
            (self.stat.st_mode & libc::S_IFMT) == libc::S_IFDIR
        }

        pub const fn is_file(&self) -> bool {
            (self.stat.st_mode & libc::S_IFMT) == libc::S_IFREG
        }

        pub const fn is_symlink(&self) -> bool {
            (self.stat.st_mode & libc::S_IFMT) == libc::S_IFLNK
        }

        #[allow(
            clippy::cast_lossless,
            clippy::cast_sign_loss,
            clippy::unnecessary_cast
        )]
        pub const fn len(&self) -> u64 {
            if self.stat.st_size < 0 {
                0
            } else {
                self.stat.st_size as u64
            }
        }

        #[allow(
            clippy::cast_lossless,
            clippy::cast_sign_loss,
            clippy::unnecessary_cast
        )]
        pub const fn dev(&self) -> u64 {
            self.stat.st_dev as u64
        }

        #[allow(
            clippy::cast_lossless,
            clippy::cast_sign_loss,
            clippy::unnecessary_cast
        )]
        pub const fn ino(&self) -> u64 {
            self.stat.st_ino as u64
        }

        #[allow(
            clippy::cast_lossless,
            clippy::cast_sign_loss,
            clippy::unnecessary_cast
        )]
        pub const fn nlink(&self) -> u64 {
            self.stat.st_nlink as u64
        }

        #[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
        pub const fn mode(&self) -> u32 {
            (self.stat.st_mode as u32) & 0o7777
        }

        #[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
        pub const fn mtime_sec(&self) -> i64 {
            self.stat.st_mtime as i64
        }

        #[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
        pub const fn mtime_nsec(&self) -> i64 {
            self.stat.st_mtime_nsec as i64
        }

        #[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
        pub const fn ctime_sec(&self) -> i64 {
            self.stat.st_ctime as i64
        }

        #[allow(clippy::cast_lossless, clippy::unnecessary_cast)]
        pub const fn ctime_nsec(&self) -> i64 {
            self.stat.st_ctime_nsec as i64
        }

        pub const fn mtime_ms(&self) -> i64 {
            let secs = self.mtime_sec();
            let nsecs = self.mtime_nsec();
            let sub_ms = nsecs.div_euclid(1_000_000);
            secs.saturating_mul(1_000).saturating_add(sub_ms)
        }

        pub fn etag_for_regular_file(&self) -> Option<String> {
            self.is_file().then(|| {
                format!(
                    "m:{}:{}:c:{}:{}",
                    self.mtime_sec(),
                    self.mtime_nsec(),
                    self.ctime_sec(),
                    self.ctime_nsec()
                )
            })
        }

        pub const fn dir_stamp(&self) -> DirStamp {
            DirStamp::Posix {
                mtime_sec: self.mtime_sec(),
                mtime_nsec: self.mtime_nsec(),
                ctime_sec: self.ctime_sec(),
                ctime_nsec: self.ctime_nsec(),
            }
        }
    }

    fn cstr_from_os(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "path component contains NUL byte")
        })
    }

    fn clear_errno() {
        #[cfg(target_os = "linux")]
        // SAFETY: `__errno_location()` returns the calling thread's writable errno slot.
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        // SAFETY: `__error()` returns the calling thread's writable errno slot.
        unsafe {
            *libc::__error() = 0;
        }
    }

    fn current_errno() -> i32 {
        #[cfg(target_os = "linux")]
        // SAFETY: `__errno_location()` returns the calling thread's errno slot.
        unsafe {
            *libc::__errno_location()
        }
        #[cfg(target_os = "macos")]
        // SAFETY: `__error()` returns the calling thread's errno slot.
        unsafe {
            *libc::__error()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        }
    }

    struct OwnedDir(*mut libc::DIR);

    impl Drop for OwnedDir {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `fdopendir` and is owned exclusively.
                unsafe {
                    let _ = libc::closedir(self.0);
                }
            }
        }
    }

    pub fn open_root_anchor(canonical_root: &Path) -> Result<RootAnchor, StorageError> {
        let c_root = cstr_from_os(canonical_root.as_os_str())
            .map_err(|err| map_io_error(&err, canonical_root.display()))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c_root` is a valid NUL-terminated path.
        let fd = unsafe { libc::open(c_root.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return if is_root_unavailable_error(&err) || err.raw_os_error() == Some(libc::ELOOP) {
                Err(StorageError::RootUnavailable(format!(
                    "root '{}' is missing, unmounted, or a symlink: {err}",
                    canonical_root.display()
                )))
            } else {
                Err(map_io_error(&err, canonical_root.display()))
            };
        }
        // SAFETY: `fd` is a valid newly opened directory file descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let meta = fstat_fd(owned.as_raw_fd())
            .map_err(|err| map_io_error(&err, canonical_root.display()))?;
        if !meta.is_dir() {
            return Err(StorageError::RootUnavailable(format!(
                "root '{}' is not a directory",
                canonical_root.display()
            )));
        }
        Ok(RootAnchor {
            fd: owned,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    pub fn fstat_fd(fd: RawFd) -> io::Result<UnixEntryMeta> {
        // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is an open file descriptor and `st` is writable.
        let rc = unsafe { libc::fstat(fd, &raw mut st) };
        if rc == 0 {
            Ok(UnixEntryMeta { stat: st })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn fstatat_nofollow(dirfd: RawFd, name: &OsStr) -> io::Result<UnixEntryMeta> {
        let c_name = cstr_from_os(name)?;
        // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dirfd` is valid, `c_name` is NUL-terminated, `st` is writable.
        let rc = unsafe {
            libc::fstatat(
                dirfd,
                c_name.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            Ok(UnixEntryMeta { stat: st })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn open_dir_nofollow_at(parent_fd: RawFd, name: &OsStr) -> io::Result<OwnedFd> {
        let c_name = cstr_from_os(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `parent_fd` is an open directory fd and `c_name` is NUL-terminated.
        let fd = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `fd` is a valid newly opened directory file descriptor.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    pub fn open_dir_nofollow_segments(
        root_fd: RawFd,
        raw_segs: &[OsString],
    ) -> io::Result<OwnedFd> {
        if raw_segs.is_empty() {
            let dup_fd = unsafe { libc::fcntl(root_fd, libc::F_DUPFD_CLOEXEC, 0) };
            if dup_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `dup_fd` is a valid duplicated file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) });
        }
        let mut cur = open_dir_nofollow_at(root_fd, &raw_segs[0])?;
        for seg in &raw_segs[1..] {
            cur = open_dir_nofollow_at(cur.as_raw_fd(), seg)?;
        }
        Ok(cur)
    }

    pub fn read_dir_fd(dir_fd: RawFd) -> io::Result<Vec<(OsString, Option<DirEntryKind>)>> {
        read_dir_fd_with(dir_fd, || {})
    }

    /// [`read_dir_fd`], calling `on_entry` as each entry is enumerated (live scan progress).
    pub fn read_dir_fd_with(
        dir_fd: RawFd,
        mut on_entry: impl FnMut(),
    ) -> io::Result<Vec<(OsString, Option<DirEntryKind>)>> {
        // SAFETY: `F_DUPFD_CLOEXEC` creates an independent fd so `fdopendir`/`closedir` never
        // closes the caller's `dir_fd`.
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_fd` is a valid directory fd; ownership transfers to `fdopendir` on success.
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
            unsafe {
                let _ = libc::close(dup_fd);
            }
            return Err(err);
        }
        let _guard = OwnedDir(dirp);
        // SAFETY: `dirp` is a valid `DIR*` owned by `_guard`; rewind to offset 0 in case the
        // caller reused the fd's open file description.
        unsafe {
            libc::rewinddir(dirp);
        }

        let mut out = Vec::new();
        loop {
            clear_errno();
            // SAFETY: `dirp` is valid and used exclusively by this thread.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                let errno = current_errno();
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                break;
            }
            // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated C string.
            let name_bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            // SAFETY: `entry` is non-null.
            let d_type = unsafe { (*entry).d_type };
            let kind = match d_type {
                libc::DT_REG => Some(DirEntryKind::File),
                libc::DT_DIR => Some(DirEntryKind::Directory),
                libc::DT_LNK => Some(DirEntryKind::Symlink),
                libc::DT_UNKNOWN => None,
                _ => Some(DirEntryKind::Other),
            };
            out.push((OsString::from_vec(name_bytes.to_vec()), kind));
            on_entry();
        }
        Ok(out)
    }

    pub fn readlinkat_os(dirfd: RawFd, name: &OsStr) -> io::Result<OsString> {
        let c_name = cstr_from_os(name)?;
        let mut buf = vec![0u8; 256];
        loop {
            // SAFETY: `dirfd` is valid, `c_name` is NUL-terminated, `buf` is writable.
            let n = unsafe {
                libc::readlinkat(dirfd, c_name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let len = usize::try_from(n).unwrap_or(buf.len());
            if len < buf.len() {
                buf.truncate(len);
                return Ok(OsString::from_vec(buf));
            }
            buf.resize(buf.len().saturating_mul(2), 0);
        }
    }

    pub fn open_temp_file_exclusive_at(dirfd: RawFd, name: &OsStr) -> io::Result<File> {
        let c_name = cstr_from_os(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `dirfd` is valid and `c_name` is NUL-terminated; mode 0o666 respects process umask.
        let fd =
            unsafe { libc::openat(dirfd, c_name.as_ptr(), flags, libc::c_uint::from(0o666u16)) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `fd` is a valid newly opened file descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    pub fn open_regular_file_readonly_at(
        dirfd: RawFd,
        name: &OsStr,
        rel_path: &RelPath,
    ) -> Result<File, StorageError> {
        let c_name = cstr_from_os(name).map_err(|err| map_io_error(&err, rel_path))?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `dirfd` is valid and `c_name` is NUL-terminated.
        let fd = unsafe { libc::openat(dirfd, c_name.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::ELOOP) {
                Err(StorageError::Permanent(format!(
                    "refusing to follow symlink at '{rel_path}' (O_NOFOLLOW)"
                )))
            } else {
                Err(map_io_error(&err, rel_path))
            };
        }
        // SAFETY: `fd` is a valid newly opened file descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = fstat_fd(file.as_raw_fd()).map_err(|err| map_io_error(&err, rel_path))?;
        if !meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{rel_path}' is not a regular file"
            )));
        }
        Ok(file)
    }

    pub fn sync_fd(fd: RawFd) -> io::Result<()> {
        loop {
            // SAFETY: `fd` is an open directory or file descriptor.
            let rc = unsafe { libc::fsync(fd) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub fn unlinkat_entry(dirfd: RawFd, name: &OsStr, is_dir: bool) -> io::Result<()> {
        let c_name = cstr_from_os(name)?;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `dirfd` is valid and `c_name` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(dirfd, c_name.as_ptr(), flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn mkdirat_dir(dirfd: RawFd, name: &OsStr) -> io::Result<()> {
        let c_name = cstr_from_os(name)?;
        // SAFETY: `dirfd` is valid and `c_name` is NUL-terminated.
        let rc = unsafe { libc::mkdirat(dirfd, c_name.as_ptr(), 0o777) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn symlinkat_entry(target: &str, dirfd: RawFd, name: &OsStr) -> io::Result<()> {
        let c_target = CString::new(target.as_bytes()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "symlink target contains NUL byte")
        })?;
        let c_name = cstr_from_os(name)?;
        // SAFETY: `c_target` and `c_name` are NUL-terminated and `dirfd` is valid.
        let rc = unsafe { libc::symlinkat(c_target.as_ptr(), dirfd, c_name.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn renameat_replace(
        from_dirfd: RawFd,
        from_name: &OsStr,
        to_dirfd: RawFd,
        to_name: &OsStr,
        rel_path: &RelPath,
    ) -> Result<(), StorageError> {
        let from_c = cstr_from_os(from_name).map_err(|err| map_io_error(&err, rel_path))?;
        let to_c = cstr_from_os(to_name).map_err(|err| map_io_error(&err, rel_path))?;
        // SAFETY: dirfds are valid and both CStrings are NUL-terminated.
        let rc = unsafe { libc::renameat(from_dirfd, from_c.as_ptr(), to_dirfd, to_c.as_ptr()) };
        if rc != 0 {
            return Err(map_io_error(&io::Error::last_os_error(), rel_path));
        }
        sync_fd(to_dirfd).map_err(|err| map_io_error(&err, rel_path))?;
        if from_dirfd != to_dirfd {
            sync_fd(from_dirfd).map_err(|err| map_io_error(&err, rel_path))?;
        }
        Ok(())
    }

    pub fn renameat_noreplace(
        from_dirfd: RawFd,
        from_name: &OsStr,
        to_dirfd: RawFd,
        to_name: &OsStr,
        rel_path: &RelPath,
    ) -> Result<(), StorageError> {
        let from_c = cstr_from_os(from_name).map_err(|err| map_io_error(&err, rel_path))?;
        let to_c = cstr_from_os(to_name).map_err(|err| map_io_error(&err, rel_path))?;

        #[cfg(target_os = "linux")]
        let noreplace_res: Result<(), io::Error> = {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            // SAFETY: dirfds are valid and both CStrings are NUL-terminated.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    from_dirfd,
                    from_c.as_ptr(),
                    to_dirfd,
                    to_c.as_ptr(),
                    RENAME_NOREPLACE,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(target_os = "macos")]
        let noreplace_res: Result<(), io::Error> = {
            // SAFETY: dirfds are valid and both CStrings are NUL-terminated.
            let rc = unsafe {
                libc::renameatx_np(
                    from_dirfd,
                    from_c.as_ptr(),
                    to_dirfd,
                    to_c.as_ptr(),
                    libc::RENAME_EXCL,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let noreplace_res: Result<(), io::Error> = {
            let _ = (&from_c, &to_c);
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        };

        match noreplace_res {
            Ok(()) => {}
            Err(err)
                if err.kind() == ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(libc::EEXIST) =>
            {
                return Err(StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "target already exists (no-clobber rename)".to_owned(),
                });
            }
            Err(err) if is_noreplace_unsupported_error(&err) => {
                match fstatat_nofollow(to_dirfd, to_name) {
                    Ok(_) => {
                        return Err(StorageError::PreconditionFailed {
                            path: rel_path.clone(),
                            reason: "target already exists (no-clobber pre-check)".to_owned(),
                        });
                    }
                    Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => {}
                    Err(meta_err) => return Err(map_io_error(&meta_err, rel_path)),
                }
                // SAFETY: dirfds are valid and both CStrings are NUL-terminated.
                let rc =
                    unsafe { libc::renameat(from_dirfd, from_c.as_ptr(), to_dirfd, to_c.as_ptr()) };
                if rc != 0 {
                    return Err(map_io_error(&io::Error::last_os_error(), rel_path));
                }
            }
            Err(err) => return Err(map_io_error(&err, rel_path)),
        }

        sync_fd(to_dirfd).map_err(|err| map_io_error(&err, rel_path))?;
        if from_dirfd != to_dirfd {
            sync_fd(from_dirfd).map_err(|err| map_io_error(&err, rel_path))?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn exact_on_disk_basename_at(
        parent_fd: RawFd,
        name: &OsStr,
    ) -> io::Result<Option<OsString>> {
        let c_name = cstr_from_os(name)?;
        // `O_EVTONLY` opens metadata without requiring read permission; `O_SYMLINK` opens
        // symlinks themselves without dereferencing (do NOT combine with `O_NOFOLLOW`, which
        // takes precedence on XNU and returns `ELOOP` on symlinks); `O_NONBLOCK` avoids hanging
        // on FIFOs.
        let flags = libc::O_EVTONLY | libc::O_SYMLINK | libc::O_CLOEXEC | libc::O_NONBLOCK;
        // SAFETY: `parent_fd` is valid and `c_name` is NUL-terminated.
        let fd = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
                return Ok(None);
            }
            return Err(err);
        }
        // SAFETY: `fd` is a valid open file descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut buf = vec![0u8; usize::try_from(libc::PATH_MAX).unwrap_or(1024).max(1024)];
        // SAFETY: `owned` is valid and `buf` has at least `PATH_MAX` bytes for `F_GETPATH`.
        let rc = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let resolved = Path::new(OsStr::from_bytes(&buf[..nul_pos]));
        Ok(resolved.file_name().map(OsStr::to_os_string))
    }

    /// Verifies that `canonical_root` is still a real directory (not a symlink) matching the
    /// `(dev, ino)` recorded when the `LocalEndpoint` was opened.
    pub fn ensure_root_available_verified(
        canonical_root: &Path,
        expected_dev: u64,
        expected_ino: u64,
    ) -> Result<(), StorageError> {
        match fs::symlink_metadata(canonical_root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' was replaced by a symlink",
                        canonical_root.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' is no longer a directory",
                        canonical_root.display()
                    )));
                }
                if meta.dev() != expected_dev || meta.ino() != expected_ino {
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' identity changed (expected dev={expected_dev} ino={expected_ino}, got dev={} ino={})",
                        canonical_root.display(),
                        meta.dev(),
                        meta.ino()
                    )));
                }
                Ok(())
            }
            Err(err) if is_root_unavailable_error(&err) => {
                Err(StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                )))
            }
            Err(err) => Err(map_io_error(&err, canonical_root.display())),
        }
    }

    /// Iteratively removes `<root_path>/<folder_name>/<bucket_name>` strictly via
    /// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and `unlinkat`, never following symlinks.
    ///
    /// Returns `Ok(true)` if the bucket directory existed and was removed, `Ok(false)` if missing
    /// or not a real directory (e.g. a symlink or non-directory entry).
    #[allow(clippy::too_many_lines)]
    pub fn remove_dir_tree_nofollow(
        root_path: &Path,
        folder_name: &str,
        bucket_name: &str,
    ) -> Result<bool, StorageError> {
        // Iterative post-order directory removal with bounded open file descriptors.
        struct Frame {
            rel_segs: Vec<OsString>,
            fd: Option<OwnedFd>,
            subdirs_pushed: bool,
        }

        let root_anchor = match open_root_anchor(root_path) {
            Ok(a) => a,
            Err(StorageError::RootUnavailable(_)) => return Ok(false),
            Err(err) => return Err(err),
        };
        let folder_fd = match open_dir_nofollow_at(root_anchor.as_raw_fd(), OsStr::new(folder_name))
        {
            Ok(fd) => fd,
            Err(err)
                if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                    || err.raw_os_error() == Some(libc::ELOOP) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(map_io_error(&err, folder_name)),
        };
        let bucket_os = OsStr::new(bucket_name);
        match fstatat_nofollow(folder_fd.as_raw_fd(), bucket_os) {
            Ok(meta) if meta.is_dir() && !meta.is_symlink() => {}
            Ok(_) => return Ok(false),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(map_io_error(&err, bucket_name)),
        }

        let mut stack: Vec<Frame> = vec![Frame {
            rel_segs: vec![bucket_os.to_os_string()],
            fd: None,
            subdirs_pushed: false,
        }];

        while !stack.is_empty() {
            let stack_len = stack.len();
            let frame = stack.last_mut().expect("stack non-empty");
            if frame.subdirs_pushed {
                let done = stack.pop().expect("stack non-empty");
                if done.rel_segs.len() == 1 {
                    match unlinkat_entry(folder_fd.as_raw_fd(), &done.rel_segs[0], true) {
                        Ok(()) => {}
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => return Err(map_io_error(&err, bucket_name)),
                    }
                } else {
                    let parent_segs = &done.rel_segs[..done.rel_segs.len() - 1];
                    let leaf_name = &done.rel_segs[done.rel_segs.len() - 1];
                    match open_dir_nofollow_segments(folder_fd.as_raw_fd(), parent_segs) {
                        Ok(pfd) => match unlinkat_entry(pfd.as_raw_fd(), leaf_name, true) {
                            Ok(()) => {}
                            Err(err) if err.kind() == ErrorKind::NotFound => {}
                            Err(err) => return Err(map_io_error(&err, bucket_name)),
                        },
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => return Err(map_io_error(&err, bucket_name)),
                    }
                }
            } else {
                let opened = match frame.fd.take() {
                    Some(fd) => fd,
                    None => {
                        match open_dir_nofollow_segments(folder_fd.as_raw_fd(), &frame.rel_segs) {
                            Ok(fd) => fd,
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    ErrorKind::NotFound | ErrorKind::NotADirectory
                                ) || err.raw_os_error() == Some(libc::ELOOP) =>
                            {
                                stack.pop();
                                continue;
                            }
                            Err(err) => return Err(map_io_error(&err, bucket_name)),
                        }
                    }
                };
                let entries = read_dir_fd(opened.as_raw_fd())
                    .map_err(|err| map_io_error(&err, bucket_name))?;
                let mut child_dirs = Vec::new();
                for (name, kind) in entries {
                    let is_real_dir = match kind {
                        Some(DirEntryKind::Directory) => true,
                        Some(DirEntryKind::File | DirEntryKind::Symlink | DirEntryKind::Other) => {
                            false
                        }
                        None => matches!(
                            fstatat_nofollow(opened.as_raw_fd(), &name),
                            Ok(m) if m.is_dir() && !m.is_symlink()
                        ),
                    };
                    if is_real_dir {
                        let mut child_segs = frame.rel_segs.clone();
                        child_segs.push(name);
                        child_dirs.push(child_segs);
                    } else {
                        match unlinkat_entry(opened.as_raw_fd(), &name, false) {
                            Ok(()) => {}
                            Err(err) if err.kind() == ErrorKind::NotFound => {}
                            Err(err) => return Err(map_io_error(&err, bucket_name)),
                        }
                    }
                }
                frame.subdirs_pushed = true;
                if stack_len < MAX_REMOVE_OPEN_FDS && child_dirs.len() == 1 {
                    frame.fd = Some(opened);
                } else {
                    drop(opened);
                }
                for child_segs in child_dirs {
                    stack.push(Frame {
                        rel_segs: child_segs,
                        fd: None,
                        subdirs_pushed: false,
                    });
                }
            }
        }

        let _ = sync_fd(folder_fd.as_raw_fd());
        Ok(true)
    }

    pub fn to_extended_path(path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    pub fn is_root_unavailable_error(err: &io::Error) -> bool {
        if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
            return true;
        }
        matches!(
            err.raw_os_error(),
            Some(
                libc::ENOENT
                    | libc::ENOTDIR
                    | libc::ENOTCONN
                    | libc::ESTALE
                    | libc::ENODEV
                    | libc::ENXIO
            )
        )
    }

    pub fn is_already_exists_error(err: &io::Error) -> bool {
        err.kind() == ErrorKind::AlreadyExists || err.raw_os_error() == Some(libc::EEXIST)
    }

    pub fn are_probe_files_distinct(
        lower_path: &Path,
        lower_file: &File,
        _lower_name: &str,
        upper_path: &Path,
        upper_file: &File,
        _upper_name: &str,
    ) -> Option<bool> {
        let lower_fd_meta = lower_file.metadata().ok()?;
        let upper_fd_meta = upper_file.metadata().ok()?;
        if lower_fd_meta.nlink() == 0 || upper_fd_meta.nlink() == 0 {
            return None;
        }
        // Verify both probe paths remain linked on disk as non-symlinks matching their open
        // handles. If an external process or concurrent cleanup unlinked/replaced `lower_path`
        // before `upper_path` was created on a case-insensitive volume, fail closed with `None`
        // so `probe_root` falls back conservatively to `CaseFoldingMode::UnicodeFull`.
        let lower_disk_meta = fs::symlink_metadata(lower_path).ok()?;
        let upper_disk_meta = fs::symlink_metadata(upper_path).ok()?;
        if lower_disk_meta.file_type().is_symlink() || upper_disk_meta.file_type().is_symlink() {
            return None;
        }
        let lower_matches = lower_disk_meta.dev() == lower_fd_meta.dev()
            && lower_disk_meta.ino() == lower_fd_meta.ino();
        let upper_matches = upper_disk_meta.dev() == upper_fd_meta.dev()
            && upper_disk_meta.ino() == upper_fd_meta.ino();
        if !lower_matches || !upper_matches {
            return None;
        }
        Some(
            lower_fd_meta.dev() != upper_fd_meta.dev()
                || lower_fd_meta.ino() != upper_fd_meta.ino(),
        )
    }

    struct PosixFsInfo {
        fs_label: String,
        #[cfg(target_os = "linux")]
        linux_case_class: super::LinuxFsCaseClass,
        is_read_only_mount: bool,
    }

    fn query_posix_vfs_info(path: &Path) -> Option<(Option<u64>, bool)> {
        let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `libc::statvfs` is a C POD struct for which all-zero bit patterns are valid.
        let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statvfs`.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut buf) };
        if rc != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        let fsid = buf.f_fsid as u64;
        let is_read_only = (buf.f_flag & libc::ST_RDONLY) != 0;
        Some(((fsid != 0).then_some(fsid), is_read_only))
    }

    pub fn detect_root_platform_info(
        canonical_root: &Path,
    ) -> Result<RootPlatformInfo, StorageError> {
        let meta = fs::metadata(canonical_root).map_err(|err| {
            if is_root_unavailable_error(&err) {
                StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;
        if !meta.is_dir() {
            return Err(StorageError::RootUnavailable(format!(
                "root '{}' is not a directory",
                canonical_root.display()
            )));
        }

        // Verify the root directory itself is readable/accessible (catches `chmod 000` or
        // disconnected FUSE mounts where `stat` via parent might succeed or fail with `ENOTCONN`).
        let _rd = fs::read_dir(canonical_root).map_err(|err| {
            if is_root_unavailable_error(&err) {
                StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;

        let root_dev = meta.dev();
        let root_ino = meta.ino();
        let fs_info = query_posix_fs_info(canonical_root);
        let (fsid, vfs_read_only) = query_posix_vfs_info(canonical_root).unwrap_or((None, false));

        #[cfg(target_os = "macos")]
        let (capabilities, emit_file_ids, needs_case_sensitivity_probe) = {
            let opt_name = (fs_info.fs_label != "unknown").then_some(fs_info.fs_label.as_str());
            super::classify_macos_fs_name(opt_name)
        };

        #[cfg(target_os = "linux")]
        let (capabilities, emit_file_ids, needs_case_sensitivity_probe) =
            super::linux_root_probe_policy(fs_info.linux_case_class);

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (capabilities, emit_file_ids, needs_case_sensitivity_probe) =
            (EndpointCapabilities::linux_ext4(), true, false);

        let os_tag = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            "posix"
        };

        let vol_token = match fsid {
            Some(id) => format!("fsid:{id:016x}"),
            None => format!("dev:{root_dev:016x}"),
        };
        let dir_token = if emit_file_ids {
            format!("{root_ino:016x}")
        } else {
            let path_hash = blake3::hash(canonical_root.as_os_str().as_bytes()).to_hex();
            path_hash[..16].to_owned()
        };

        Ok(RootPlatformInfo {
            capabilities,
            emit_file_ids,
            root_fingerprint: format!(
                "local:{os_tag}:{}:{vol_token}:{dir_token}",
                fs_info.fs_label
            ),
            needs_case_sensitivity_probe,
            is_read_only_mount: fs_info.is_read_only_mount || vfs_read_only,
            root_dev,
        })
    }

    #[cfg(target_os = "linux")]
    fn query_posix_fs_info(path: &Path) -> PosixFsInfo {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            // `statfs` input unavailable: fail closed with a mount-dependent classification so
            // `probe_root` probes case sensitivity instead of assuming case-sensitive (issue #89).
            return PosixFsInfo {
                fs_label: "unknown".to_owned(),
                linux_case_class: super::LinuxFsCaseClass::MountDependent,
                is_read_only_mount: false,
            };
        };
        // SAFETY: `libc::statfs` is a C POD struct for which all-zero bit patterns are valid.
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statfs`.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut buf) };
        if rc != 0 {
            // Unreadable `statfs`: treat as mount-dependent/unknown and probe dynamically.
            return PosixFsInfo {
                fs_label: "unknown".to_owned(),
                linux_case_class: super::LinuxFsCaseClass::MountDependent,
                is_read_only_mount: false,
            };
        }
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let f_type = (buf.f_type as u64) & 0xffff_ffff;
        let (known_label, case_class) = super::classify_linux_fs_magic(f_type);
        let fs_label = known_label.map_or_else(|| format!("0x{f_type:x}"), ToOwned::to_owned);
        PosixFsInfo {
            fs_label,
            linux_case_class: case_class,
            is_read_only_mount: false,
        }
    }

    #[cfg(target_os = "macos")]
    fn query_posix_fs_info(path: &Path) -> PosixFsInfo {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return PosixFsInfo {
                fs_label: "unknown".to_owned(),
                is_read_only_mount: false,
            };
        };
        // SAFETY: `libc::statfs` is a C POD struct for which all-zero bit patterns are valid.
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a writable `libc::statfs`.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut buf) };
        if rc != 0 {
            return PosixFsInfo {
                fs_label: "unknown".to_owned(),
                is_read_only_mount: false,
            };
        }
        let name_bytes: Vec<u8> = buf
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| {
                #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
                {
                    c as u8
                }
            })
            .collect();
        let raw_name = String::from_utf8_lossy(&name_bytes).to_ascii_lowercase();
        let fs_label = if raw_name.is_empty() {
            "unknown".to_owned()
        } else {
            raw_name
        };
        let rdonly_flag = u32::try_from(libc::MNT_RDONLY).unwrap_or(1);
        let is_read_only_mount = (buf.f_flags & rdonly_flag) != 0;
        PosixFsInfo {
            fs_label,
            is_read_only_mount,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn query_posix_fs_info(_path: &Path) -> PosixFsInfo {
        PosixFsInfo {
            fs_label: "unix".to_owned(),
            is_read_only_mount: false,
        }
    }

    pub fn entry_file_id(
        _path: &Path,
        meta: &Metadata,
        _follow_symlinks: bool,
        platform: &RootPlatformInfo,
    ) -> Option<String> {
        if !platform.emit_file_ids {
            return None;
        }
        if meta.dev() == platform.root_dev {
            Some(meta.ino().to_string())
        } else {
            None
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn entry_unix_mode(meta: &Metadata) -> Option<u32> {
        Some(meta.mode() & 0o7777)
    }

    pub fn entry_etag(_path: &Path, meta: &Metadata, _follow_symlinks: bool) -> Option<String> {
        meta.is_file().then(|| {
            format!(
                "m:{}:{}:c:{}:{}",
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec()
            )
        })
    }

    pub fn dir_identity(_path: &Path, meta: &Metadata, _canonical_path: &Path) -> DirIdentity {
        DirIdentity::DevIno(meta.dev(), meta.ino())
    }

    pub fn is_symlink_or_junction(_path: &Path, meta: &Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    pub fn open_temp_file_exclusive(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    pub fn open_regular_file_readonly(
        path: &Path,
        follow_symlinks: bool,
        canonical_root: &Path,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
    ) -> Result<File, StorageError> {
        let _ = rel_path;
        if !follow_symlinks {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|err| {
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        StorageError::Permanent(format!(
                            "refusing to follow symlink at '{}' (O_NOFOLLOW)",
                            path.display()
                        ))
                    } else {
                        map_io_error(&err, path.display())
                    }
                })?;
            let meta = file
                .metadata()
                .map_err(|err| map_io_error(&err, path.display()))?;
            if !meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(file);
        }

        // Under `SymlinkPolicy::Follow`: canonicalize first, verify containment inside
        // `canonical_root`, then open the canonicalized leaf with `O_NOFOLLOW` so a concurrent
        // swap of the leaf to an outside symlink fails immediately with `ELOOP`, and re-verify
        // both `(dev, ino)` and parent containment after open.
        let canonical = fs::canonicalize(path).map_err(|err| map_io_error(&err, path.display()))?;
        if !canonical.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escapes canonical sync root",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&canonical)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    StorageError::Transient(format!(
                        "concurrent symlink swap detected while opening '{}'",
                        path.display()
                    ))
                } else {
                    map_io_error(&err, path.display())
                }
            })?;
        let opened_meta = file
            .metadata()
            .map_err(|err| map_io_error(&err, path.display()))?;
        if !opened_meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        let recheck_canonical =
            fs::canonicalize(&canonical).map_err(|err| map_io_error(&err, path.display()))?;
        if !recheck_canonical.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escaped canonical sync root during open",
                path.display()
            )));
        }
        let expected_meta = fs::symlink_metadata(&recheck_canonical)
            .map_err(|err| map_io_error(&err, path.display()))?;
        if expected_meta.file_type().is_symlink()
            || opened_meta.dev() != expected_meta.dev()
            || opened_meta.ino() != expected_meta.ino()
        {
            return Err(StorageError::Transient(format!(
                "concurrent target swap detected while opening '{}'",
                path.display()
            )));
        }
        Ok(file)
    }

    #[cfg(test)]
    pub fn sync_dir(dir: &Path) -> io::Result<()> {
        let handle = File::open(dir)?;
        handle.sync_all()
    }

    #[cfg(test)]
    pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        sync_dir(parent)
    }

    fn is_noreplace_unsupported_error(err: &io::Error) -> bool {
        let Some(code) = err.raw_os_error() else {
            return false;
        };
        if matches!(code, libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) {
            return true;
        }
        // On macOS, `ENOTSUP` (45) is distinct from `EOPNOTSUPP` (102) and is returned by
        // `renamex_np(RENAME_EXCL)` on volumes without atomic no-clobber support (e.g. FAT32/SMB).
        #[cfg(target_os = "macos")]
        if code == libc::ENOTSUP {
            return true;
        }
        false
    }

    #[cfg(test)]
    pub fn rename_noreplace<V>(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        _retry: LockRetryConfig,
        _reverify: V,
    ) -> Result<(), StorageError>
    where
        V: FnMut() -> Result<(), StorageError>,
    {
        let from_c = CString::new(from.as_os_str().as_bytes()).map_err(|_| {
            StorageError::Permanent(format!(
                "source path contains NUL byte: '{}'",
                from.display()
            ))
        })?;
        let to_c = CString::new(to.as_os_str().as_bytes()).map_err(|_| {
            StorageError::Permanent(format!("target path contains NUL byte: '{}'", to.display()))
        })?;

        #[cfg(target_os = "linux")]
        let noreplace_res: Result<(), io::Error> = {
            const RENAME_NOREPLACE: libc::c_uint = 1;
            // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    from_c.as_ptr(),
                    libc::AT_FDCWD,
                    to_c.as_ptr(),
                    RENAME_NOREPLACE,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(target_os = "macos")]
        let noreplace_res: Result<(), io::Error> = {
            // SAFETY: `from_c` and `to_c` are valid NUL-terminated C strings.
            let rc = unsafe { libc::renamex_np(from_c.as_ptr(), to_c.as_ptr(), libc::RENAME_EXCL) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let noreplace_res: Result<(), io::Error> = {
            let _ = (&from_c, &to_c);
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        };

        match noreplace_res {
            Ok(()) => {}
            Err(err)
                if err.kind() == ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(libc::EEXIST) =>
            {
                return Err(StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "target already exists (no-clobber rename)".to_owned(),
                });
            }
            Err(err) if is_noreplace_unsupported_error(&err) => {
                // Filesystem does not support atomic RENAME_NOREPLACE / RENAME_EXCL;
                // fall back to lstat pre-check + rename.
                match fs::symlink_metadata(to) {
                    Ok(_) => {
                        return Err(StorageError::PreconditionFailed {
                            path: rel_path.clone(),
                            reason: "target already exists (no-clobber pre-check)".to_owned(),
                        });
                    }
                    Err(meta_err) if meta_err.kind() == ErrorKind::NotFound => {}
                    Err(meta_err) => return Err(map_io_error(&meta_err, rel_path)),
                }
                fs::rename(from, to).map_err(|rename_err| map_io_error(&rename_err, rel_path))?;
            }
            Err(err) => return Err(map_io_error(&err, rel_path)),
        }

        sync_parent_dir(to).map_err(|err| map_io_error(&err, rel_path))?;
        if from.parent() != to.parent() {
            sync_parent_dir(from).map_err(|err| map_io_error(&err, rel_path))?;
        }
        Ok(())
    }
}

// ============================================================================
// Windows Implementation
// ============================================================================

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr;

    use sumsync_model::RelPath;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BAD_NET_NAME,
        ERROR_BAD_NETPATH, ERROR_DEV_NOT_EXIST, ERROR_DIRECTORY, ERROR_FILE_EXISTS,
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
        ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES, ERROR_NOT_READY, ERROR_NOT_SUPPORTED,
        ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SHARING_VIOLATION,
        ERROR_UNRECOGNIZED_VOLUME, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo, FileBasicInfo,
        FileDispositionInfo, FileDispositionInfoEx, FileIdInfo, FindClose, FindFirstFileW,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
        GetVolumeInformationW, GetVolumePathNameW, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, SetFileInformationByHandle,
        VOLUME_NAME_DOS, WIN32_FIND_DATAW,
    };

    use super::{DirIdentity, DirStamp, LockRetryConfig, RootPlatformInfo, map_io_error};
    use crate::error::StorageError;

    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

    pub fn is_root_unavailable_error(err: &io::Error) -> bool {
        if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
            return true;
        }
        matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(
                ERROR_FILE_NOT_FOUND
                    | ERROR_PATH_NOT_FOUND
                    | ERROR_INVALID_DRIVE
                    | ERROR_NOT_READY
                    | ERROR_BAD_NETPATH
                    | ERROR_DEV_NOT_EXIST
                    | ERROR_BAD_NET_NAME
                    | ERROR_UNRECOGNIZED_VOLUME
                    | ERROR_DIRECTORY
            )
        )
    }

    pub fn is_already_exists_error(err: &io::Error) -> bool {
        is_already_exists_win(err)
    }

    pub fn are_probe_files_distinct(
        lower_path: &Path,
        lower_file: &File,
        lower_name: &str,
        upper_path: &Path,
        upper_file: &File,
        upper_name: &str,
    ) -> Option<bool> {
        use std::ffi::OsStr;
        use std::os::windows::io::AsRawHandle;

        let lower_exact = exact_on_disk_basename(lower_path).ok()??;
        let upper_exact = exact_on_disk_basename(upper_path).ok()??;
        if lower_exact != OsStr::new(lower_name) || upper_exact != OsStr::new(upper_name) {
            return Some(false);
        }
        let id_a = query_handle_file_identity(lower_file.as_raw_handle().cast()).ok()?;
        let id_b = query_handle_file_identity(upper_file.as_raw_handle().cast()).ok()?;
        let disk_a = query_file_identity(lower_path, false).ok()?;
        let disk_b = query_file_identity(upper_path, false).ok()?;
        if disk_a != id_a || disk_b != id_b {
            return None;
        }
        Some(id_a != id_b)
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedFindHandle(HANDLE);

    impl Drop for OwnedFindHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is a valid search handle returned by `FindFirstFileW`.
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    /// Queries the exact on-disk basename of `path` using `FindFirstFileW` without following
    /// symlinks/junctions or opening the file handle (so locked files are still inspectable).
    ///
    /// Returns `Ok(None)` if the entry does not exist or if the leaf contains wildcard characters.
    pub fn exact_on_disk_basename(path: &Path) -> io::Result<Option<OsString>> {
        use std::os::windows::ffi::OsStringExt;

        let Some(leaf) = path.file_name() else {
            return Ok(None);
        };
        // Guard against both Win32 (`*`, `?`) and DOS (`<`, `>`, `"`) wildcard characters.
        if leaf.encode_wide().any(|u| {
            u == u16::from(b'*')
                || u == u16::from(b'?')
                || u == u16::from(b'<')
                || u == u16::from(b'>')
                || u == u16::from(b'"')
        }) {
            return Ok(None);
        }

        let ext = to_extended_path(path);
        let wide = encode_wide_nul(&ext);
        // SAFETY: `WIN32_FIND_DATAW` is a Win32 POD struct valid when zero-initialized.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `wide` is NUL-terminated UTF-16 and `data` is a writable `WIN32_FIND_DATAW`.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &raw mut data) };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0));
            if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
                || matches!(
                    code,
                    Some(
                        ERROR_FILE_NOT_FOUND
                            | ERROR_PATH_NOT_FOUND
                            | ERROR_NO_MORE_FILES
                            | ERROR_DIRECTORY
                    )
                )
            {
                return Ok(None);
            }
            return Err(err);
        }
        let _guard = OwnedFindHandle(handle);

        let nul_pos = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        Ok(Some(OsString::from_wide(&data.cFileName[..nul_pos])))
    }

    fn encode_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// Converts an absolute Windows path into an extended-length `\\?\` or `\\?\UNC\` path,
    /// collapsing `.` and `..` components and normalizing `/` to `\`.
    pub fn to_extended_path(path: &Path) -> PathBuf {
        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        // Already verbatim (`\\?\...`) or Win32 device namespace (`\\.\...`).
        let is_already_prefixed = raw_wide.len() >= 4
            && raw_wide[0] == u16::from(b'\\')
            && raw_wide[1] == u16::from(b'\\')
            && (raw_wide[2] == u16::from(b'?') || raw_wide[2] == u16::from(b'.'))
            && raw_wide[3] == u16::from(b'\\');
        if is_already_prefixed {
            return path.to_path_buf();
        }

        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
        };

        let mut prefix_str = OsString::new();
        let mut normals: Vec<OsString> = Vec::new();
        let mut has_supported_prefix = false;
        let mut is_disk_prefix = false;
        let mut has_root_dir = false;

        for comp in abs.components() {
            match comp {
                Component::Prefix(pref) => match pref.kind() {
                    Prefix::Verbatim(_)
                    | Prefix::VerbatimDisk(_)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(_) => {
                        return abs;
                    }
                    Prefix::Disk(drive) => {
                        prefix_str.push(r"\\?\");
                        prefix_str.push(format!("{}:", char::from(drive)));
                        has_supported_prefix = true;
                        is_disk_prefix = true;
                    }
                    Prefix::UNC(server, share) => {
                        prefix_str.push(r"\\?\UNC\");
                        prefix_str.push(server);
                        prefix_str.push(r"\");
                        prefix_str.push(share);
                        has_supported_prefix = true;
                    }
                },
                Component::RootDir => {
                    has_root_dir = true;
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    let _ = normals.pop();
                }
                Component::Normal(seg) => {
                    normals.push(seg.to_os_string());
                }
            }
        }

        // Drive-relative paths like `C:subdir` lack `Component::RootDir`; leave them untouched
        // so Win32 / `fs::canonicalize` resolves the per-drive current directory accurately.
        if !has_supported_prefix || (is_disk_prefix && !has_root_dir) {
            return abs;
        }

        let mut out = prefix_str;
        if normals.is_empty() {
            out.push(r"\");
        } else {
            for seg in normals {
                out.push(r"\");
                out.push(seg);
            }
        }
        PathBuf::from(out)
    }

    fn open_metadata_handle(path: &Path, follow_symlinks: bool) -> io::Result<OwnedHandle> {
        let ext = to_extended_path(path);
        let wide = encode_wide_nul(&ext);
        let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
        if !follow_symlinks {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        // SAFETY: `wide` is NUL-terminated UTF-16; `dwDesiredAccess = 0` queries metadata without
        // requesting read/write access or conflicting with sharing modes.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle(handle))
    }

    pub(crate) fn is_handle_info_fallback_error(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
        )
    }

    fn query_handle_file_identity(handle: HANDLE) -> io::Result<(u64, u128)> {
        // SAFETY: `FILE_ID_INFO` is a Win32 POD struct for which all-zero bit patterns are valid.
        let mut id_info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<FILE_ID_INFO>()).unwrap_or(24);
        // SAFETY: `handle` is open and `id_info` is writable for `size` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, FileIdInfo, (&raw mut id_info).cast(), size)
        };
        if ok != 0 {
            let fid = u128::from_le_bytes(id_info.FileId.Identifier);
            return Ok((id_info.VolumeSerialNumber, fid));
        }
        let err = io::Error::last_os_error();
        if !is_handle_info_fallback_error(&err) {
            return Err(err);
        }

        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a Win32 POD struct valid when zero-initialized.
        let mut basic: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is open and `basic` is writable.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut basic) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let fid = (u128::from(basic.nFileIndexHigh) << 32) | u128::from(basic.nFileIndexLow);
        Ok((u64::from(basic.dwVolumeSerialNumber), fid))
    }

    fn query_file_identity(path: &Path, follow_symlinks: bool) -> io::Result<(u64, u128)> {
        let handle = open_metadata_handle(path, follow_symlinks)?;
        query_handle_file_identity(handle.0)
    }

    pub(crate) fn resolve_attribute_tag_fallback(
        original_err: io::Error,
        basic_attrs: io::Result<u32>,
    ) -> io::Result<(u32, Option<u32>)> {
        if !is_handle_info_fallback_error(&original_err) {
            return Err(original_err);
        }
        let attrs = basic_attrs?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // Fail closed: the entry is a reparse point, so without `FileAttributeTagInfo` we
            // cannot prove it is not a symlink or junction.
            return Err(original_err);
        }
        Ok((attrs, None))
    }

    fn query_handle_attribute_tag(handle: HANDLE) -> io::Result<(u32, Option<u32>)> {
        // SAFETY: `FILE_ATTRIBUTE_TAG_INFO` is a Win32 POD struct valid when zero-initialized.
        let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(8);
        // SAFETY: `handle` is open and `tag_info` is writable for `size` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&raw mut tag_info).cast(),
                size,
            )
        };
        if ok != 0 {
            let tag = (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                .then_some(tag_info.ReparseTag);
            return Ok((tag_info.FileAttributes, tag));
        }
        let err = io::Error::last_os_error();
        if !is_handle_info_fallback_error(&err) {
            return Err(err);
        }
        // FAT32 (`fastfat.sys`), exFAT (`exfat.sys`), and some network filesystems do not
        // implement `FileAttributeTagInfo` and return `ERROR_INVALID_PARAMETER` (87) /
        // `ERROR_INVALID_FUNCTION` (1) / `ERROR_NOT_SUPPORTED` (50). Fall back to
        // `GetFileInformationByHandle` to inspect `dwFileAttributes`, failing closed if
        // `FILE_ATTRIBUTE_REPARSE_POINT` is set.
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a Win32 POD struct valid when zero-initialized.
        let mut basic: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is open and `basic` is writable.
        let basic_ok = unsafe { GetFileInformationByHandle(handle, &raw mut basic) };
        let basic_attrs = if basic_ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(basic.dwFileAttributes)
        };
        resolve_attribute_tag_fallback(err, basic_attrs)
    }

    fn query_handle_reparse_tag(handle: HANDLE) -> io::Result<Option<u32>> {
        query_handle_attribute_tag(handle).map(|(_, tag)| tag)
    }

    fn mark_handle_for_delete(handle: HANDLE) -> io::Result<()> {
        // Prefer `FileDispositionInfoEx` with `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS` so NTFS
        // unlinks the name immediately even when another `FILE_SHARE_DELETE` handle is open
        // (matching Rust stdlib's `fs::remove_file`), falling back to `FileDispositionInfo` on
        // filesystems or older Windows versions that do not support it.
        let disp_ex = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        let ex_size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO_EX>()).unwrap_or(4);
        // SAFETY: `handle` is an open handle with `DELETE` access and `disp_ex` is valid for `ex_size` bytes.
        let ex_ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfoEx,
                (&raw const disp_ex).cast(),
                ex_size,
            )
        };
        if ex_ok != 0 {
            return Ok(());
        }
        let ex_err = io::Error::last_os_error();
        if !is_handle_info_fallback_error(&ex_err) {
            return Err(ex_err);
        }

        let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(1);
        // SAFETY: `handle` is an open handle with `DELETE` access and `disp` is valid for `size` bytes.
        let ok = unsafe {
            SetFileInformationByHandle(handle, FileDispositionInfo, (&raw const disp).cast(), size)
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn query_reparse_tag(path: &Path) -> io::Result<Option<u32>> {
        let handle = open_metadata_handle(path, false)?;
        query_handle_reparse_tag(handle.0)
    }

    fn query_handle_basic_info(handle: HANDLE) -> io::Result<(i64, i64)> {
        // SAFETY: `FILE_BASIC_INFO` is a Win32 POD struct valid when zero-initialized.
        let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        let size = u32::try_from(std::mem::size_of::<FILE_BASIC_INFO>()).unwrap_or(40);
        // SAFETY: `handle` is open and `basic` is writable for `size` bytes.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut basic).cast(), size)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((basic.LastWriteTime, basic.ChangeTime))
    }

    pub fn dir_stamp(path: &Path) -> Option<DirStamp> {
        let handle = open_metadata_handle(path, false).ok()?;
        let (last_write, change_time) = query_handle_basic_info(handle.0).ok()?;
        Some(DirStamp::Windows {
            last_write,
            change_time,
        })
    }

    pub fn entry_etag(path: &Path, meta: &Metadata, follow_symlinks: bool) -> Option<String> {
        if !meta.is_file() {
            return None;
        }
        let handle = open_metadata_handle(path, follow_symlinks).ok()?;
        let (last_write, change_time) = query_handle_basic_info(handle.0).ok()?;
        Some(format!("w:{last_write}:c:{change_time}"))
    }

    /// Fail-closed classification of a reparse-point tag query.
    ///
    /// Returns `true` for symlink and mount-point/junction tags AND on `Err(_)` so unqueryable
    /// reparse points are never traversed or deleted as ordinary directories.
    pub(crate) const fn classify_reparse_point_tag(tag_result: &io::Result<Option<u32>>) -> bool {
        match tag_result {
            Ok(Some(tag)) => *tag == IO_REPARSE_TAG_SYMLINK || *tag == IO_REPARSE_TAG_MOUNT_POINT,
            Ok(None) => false,
            Err(_) => true,
        }
    }

    /// Verifies that `canonical_root` is still a real directory (not a symlink or junction/reparse
    /// point) matching the `(VolumeSerialNumber, FileId)` recorded when `LocalEndpoint` opened.
    ///
    /// Note on residual Win32 race window: Win32 path-based mutation APIs (`MoveFileExW`,
    /// `DeleteFileW`, `RemoveDirectoryW`) do not accept an NT `RootDirectory` handle directly
    /// without invoking `NtSetInformationFile` / `FileRenameInformationEx`. `LocalEndpoint`
    /// mitigates this by verifying root identity + non-reparse ancestors via `symlink_metadata`
    /// and checking `GetFinalPathNameByHandleW` containment on every opened file/temp handle.
    pub fn ensure_root_available_verified(
        canonical_root: &Path,
        expected_identity: Option<(u64, u128)>,
    ) -> Result<(), StorageError> {
        let ext = to_extended_path(canonical_root);
        match fs::symlink_metadata(&ext) {
            Ok(meta) => {
                if is_symlink_or_junction(&ext, &meta) {
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' was replaced by a symlink or junction",
                        canonical_root.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(StorageError::RootUnavailable(format!(
                        "root '{}' is no longer a directory",
                        canonical_root.display()
                    )));
                }
                if let Some(expected_id) = expected_identity {
                    let live_id = query_file_identity(&ext, false).map_err(|err| {
                        if is_root_unavailable_error(&err) {
                            StorageError::RootUnavailable(format!(
                                "root '{}' identity unavailable: {err}",
                                canonical_root.display()
                            ))
                        } else {
                            map_io_error(&err, canonical_root.display())
                        }
                    })?;
                    if live_id != expected_id {
                        return Err(StorageError::RootUnavailable(format!(
                            "root '{}' identity changed (expected {expected_id:?}, got {live_id:?})",
                            canonical_root.display()
                        )));
                    }
                }
                Ok(())
            }
            Err(err) if is_root_unavailable_error(&err) => {
                Err(StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                )))
            }
            Err(err) => Err(map_io_error(&err, canonical_root.display())),
        }
    }

    fn query_handle_final_path(handle: HANDLE) -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;

        let mut buf = vec![0u16; 512];
        loop {
            let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `handle` is open and `buf` is writable for `cap` UTF-16 code units.
            let len = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), cap, VOLUME_NAME_DOS)
            };
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
            if len_usize < buf.len() {
                let os = OsString::from_wide(&buf[..len_usize]);
                return Ok(to_extended_path(Path::new(&os)));
            }
            buf.resize(len_usize.saturating_add(1), 0);
        }
    }

    fn query_volume_info(path: &Path) -> io::Result<(String, u32, u32)> {
        let wide_path = encode_wide_nul(path);
        let mut vol_root = vec![0u16; wide_path.len().saturating_add(2).max(260)];
        let vol_root_len = u32::try_from(vol_root.len()).unwrap_or(u32::MAX);

        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_root` has `vol_root_len` u16s.
        let ok =
            unsafe { GetVolumePathNameW(wide_path.as_ptr(), vol_root.as_mut_ptr(), vol_root_len) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut serial: u32 = 0;
        let mut fs_flags: u32 = 0;
        let mut fs_name = [0u16; 64];
        let fs_name_len = u32::try_from(fs_name.len()).unwrap_or(64);
        // SAFETY: `vol_root` is NUL-terminated UTF-16 written by `GetVolumePathNameW`,
        // `serial`, `fs_flags`, and `fs_name` are valid writable out-parameters.
        let ok = unsafe {
            GetVolumeInformationW(
                vol_root.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut serial,
                ptr::null_mut(),
                &raw mut fs_flags,
                fs_name.as_mut_ptr(),
                fs_name_len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let nul_pos = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        Ok((
            String::from_utf16_lossy(&fs_name[..nul_pos]),
            serial,
            fs_flags,
        ))
    }

    pub fn detect_root_platform_info(
        canonical_root: &Path,
    ) -> Result<RootPlatformInfo, StorageError> {
        let ext = to_extended_path(canonical_root);
        let meta = fs::metadata(&ext).map_err(|err| {
            if is_root_unavailable_error(&err) {
                StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;
        if !meta.is_dir() {
            return Err(StorageError::RootUnavailable(format!(
                "root '{}' is not a directory",
                canonical_root.display()
            )));
        }

        // Verify the root directory itself is readable/accessible (catches ACL read-deny or
        // disconnected volumes where cached attributes might still succeed).
        let _rd = fs::read_dir(&ext).map_err(|err| {
            if is_root_unavailable_error(&err) {
                StorageError::RootUnavailable(format!(
                    "root '{}' is missing or unmounted: {err}",
                    canonical_root.display()
                ))
            } else {
                map_io_error(&err, canonical_root.display())
            }
        })?;

        let (fs_name, vol_serial_32, fs_flags) = match query_volume_info(&ext) {
            Ok((name, serial, flags)) => {
                let name = (!name.is_empty()).then_some(name);
                (name, Some(serial), Some(flags))
            }
            Err(_) => (None, None, None),
        };

        let (capabilities, emit_file_ids) = super::classify_windows_fs_name(fs_name.as_deref());
        let is_read_only_mount = fs_flags.is_some_and(|flags| flags & FILE_READ_ONLY_VOLUME != 0);

        let root_identity = query_file_identity(&ext, true).ok();
        let root_volume_serial = root_identity
            .map(|(vol, _)| vol)
            .or_else(|| vol_serial_32.map(u64::from));

        let hash_extended_path = |path: &Path| -> String {
            let mut hasher = blake3::Hasher::new();
            for unit in path.as_os_str().encode_wide() {
                hasher.update(&unit.to_le_bytes());
            }
            hasher.finalize().to_hex()[..16].to_owned()
        };

        let fs_label = fs_name.as_deref().unwrap_or("unknown");
        let root_fingerprint = match (root_identity, vol_serial_32) {
            (Some((vol, fid)), _) if emit_file_ids && fid != 0 => {
                format!("local:win:{fs_label}:{vol:016x}:{fid:032x}")
            }
            (_, Some(serial)) => {
                let path_hash = hash_extended_path(&ext);
                format!("local:win:{fs_label}:{serial:08x}:{path_hash}")
            }
            _ => {
                let path_hash = hash_extended_path(&ext);
                format!("local:win:{fs_label}:{path_hash}")
            }
        };

        Ok(RootPlatformInfo {
            capabilities,
            emit_file_ids,
            root_fingerprint,
            needs_case_sensitivity_probe: false,
            is_read_only_mount,
            root_volume_serial,
            root_identity: root_identity.filter(|&(_, fid)| emit_file_ids && fid != 0),
        })
    }

    pub fn entry_file_id(
        path: &Path,
        _meta: &Metadata,
        follow_symlinks: bool,
        platform: &RootPlatformInfo,
    ) -> Option<String> {
        if !platform.emit_file_ids {
            return None;
        }
        let (vol, fid) = query_file_identity(path, follow_symlinks).ok()?;
        if fid == 0 {
            return None;
        }
        if let Some(root_vol) = platform.root_volume_serial
            && vol != root_vol
        {
            return None;
        }
        Some(format!("{fid:032x}"))
    }

    pub fn entry_unix_mode(_meta: &Metadata) -> Option<u32> {
        None
    }

    pub fn dir_identity(path: &Path, _meta: &Metadata, canonical_path: &Path) -> DirIdentity {
        match query_file_identity(path, true) {
            Ok((vol, fid)) if fid != 0 => DirIdentity::VolumeFileId(vol, fid),
            _ => DirIdentity::CanonicalPath(canonical_path.to_path_buf()),
        }
    }

    pub fn is_symlink_or_junction(path: &Path, meta: &Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return classify_reparse_point_tag(&query_reparse_tag(path));
        }
        false
    }

    pub fn open_temp_file_exclusive(path: &Path) -> io::Result<File> {
        let ext = to_extended_path(path);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&ext)
    }

    /// Result of verifying a Windows directory before `fs::read_dir` traversal.
    #[derive(Debug)]
    pub enum DirContainment {
        /// Confirmed real non-reparse directory residing strictly inside `canonical_root`.
        Contained,
        /// Directory does not exist or is no longer a directory.
        Missing,
        /// Directory could not be opened due to ACL/permission denial (emits `PermissionDenied` barrier).
        PermissionDenied(String),
        /// Directory is a symlink/junction or its final path escaped `canonical_root`.
        EscapedOrLink(String),
    }

    /// Verifies that `dir_path` is a real non-reparse directory whose final path stays inside
    /// `canonical_root`, distinguishing ACL `PermissionDenied` from symlink/junction escapes.
    pub fn verify_dir_contained(
        dir_path: &Path,
        canonical_root: &Path,
    ) -> Result<DirContainment, StorageError> {
        let ext = to_extended_path(dir_path);
        let root_ext = to_extended_path(canonical_root);
        let meta = match fs::symlink_metadata(&ext) {
            Ok(m) => m,
            Err(err) if is_root_unavailable_error(&err) => {
                return Ok(DirContainment::Missing);
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return Ok(DirContainment::PermissionDenied(err.to_string()));
            }
            Err(err) => return Err(map_io_error(&err, dir_path.display())),
        };
        if is_symlink_or_junction(&ext, &meta) {
            return Ok(DirContainment::EscapedOrLink(format!(
                "refusing to traverse symlink/junction directory '{}'",
                dir_path.display()
            )));
        }
        if !meta.is_dir() {
            return Ok(DirContainment::Missing);
        }
        let handle = match open_metadata_handle(&ext, false) {
            Ok(h) => h,
            Err(err) if is_root_unavailable_error(&err) => {
                return Ok(DirContainment::Missing);
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return Ok(DirContainment::PermissionDenied(err.to_string()));
            }
            Err(err) => return Err(map_io_error(&err, dir_path.display())),
        };
        let final_path = match query_handle_final_path(handle.0) {
            Ok(p) => p,
            Err(err) if is_root_unavailable_error(&err) => {
                return Ok(DirContainment::Missing);
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return Ok(DirContainment::PermissionDenied(err.to_string()));
            }
            Err(err) => return Err(map_io_error(&err, dir_path.display())),
        };
        if !final_path.starts_with(&root_ext) {
            return Ok(DirContainment::EscapedOrLink(format!(
                "directory '{}' escaped canonical sync root",
                dir_path.display()
            )));
        }
        Ok(DirContainment::Contained)
    }

    pub fn open_temp_file_exclusive_contained(
        path: &Path,
        canonical_root: &Path,
        rel_path: &RelPath,
    ) -> Result<File, StorageError> {
        use std::os::windows::io::AsRawHandle;

        let ext = to_extended_path(path);
        // Include `DELETE` access so that if `GetFinalPathNameByHandleW` shows the newly created
        // `CREATE_NEW` handle escaped `canonical_root`, we can unlink that exact object via
        // `FileDispositionInfo` before returning `Err(PermissionDenied)`.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&ext)
            .map_err(|err| {
                if err.kind() == ErrorKind::AlreadyExists {
                    StorageError::PreconditionFailed {
                        path: rel_path.clone(),
                        reason: format!("temp file '{}' already exists (O_EXCL)", ext.display()),
                    }
                } else {
                    map_io_error(&err, rel_path)
                }
            })?;
        let final_path = match query_handle_final_path(file.as_raw_handle().cast()) {
            Ok(p) => p,
            Err(err) => {
                let _ = mark_handle_for_delete(file.as_raw_handle().cast());
                return Err(map_io_error(&err, rel_path));
            }
        };
        let root_ext = to_extended_path(canonical_root);
        if !final_path.starts_with(&root_ext) {
            let _ = mark_handle_for_delete(file.as_raw_handle().cast());
            return Err(StorageError::PermissionDenied(format!(
                "opened temp file handle for '{rel_path}' escaped canonical sync root"
            )));
        }
        Ok(file)
    }

    fn retry_open_sharing<F>(
        rel_path: &RelPath,
        retry: LockRetryConfig,
        mut open_once: F,
    ) -> Result<File, StorageError>
    where
        F: FnMut() -> Result<File, StorageError>,
    {
        let attempts = retry.max_attempts.max(1);
        let mut delay = retry.base_delay;
        for attempt in 0..attempts {
            match open_once() {
                Ok(file) => return Ok(file),
                Err(StorageError::TargetLocked(_) | StorageError::Transient(_))
                    if attempt + 1 < attempts =>
                {
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                        delay = delay.saturating_mul(2).min(retry.max_delay);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(StorageError::TargetLocked(rel_path.clone()))
    }

    fn map_open_io_error(err: &io::Error, rel_path: &RelPath, path: &Path) -> StorageError {
        if is_sharing_or_lock_violation(err) {
            StorageError::TargetLocked(rel_path.clone())
        } else {
            map_io_error(err, path.display())
        }
    }

    pub fn open_regular_file_readonly(
        path: &Path,
        follow_symlinks: bool,
        canonical_root: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
    ) -> Result<File, StorageError> {
        let ext = to_extended_path(path);
        retry_open_sharing(rel_path, retry, || {
            if follow_symlinks {
                open_regular_file_follow(path, &ext, canonical_root, rel_path)
            } else {
                open_regular_file_nofollow(path, &ext, canonical_root, rel_path)
            }
        })
    }

    fn open_regular_file_nofollow(
        path: &Path,
        ext: &Path,
        canonical_root: &Path,
        rel_path: &RelPath,
    ) -> Result<File, StorageError> {
        use std::os::windows::io::AsRawHandle;

        let root_ext = to_extended_path(canonical_root);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(ext)
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        let final_path = query_handle_final_path(file.as_raw_handle().cast())
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        if !final_path.starts_with(&root_ext) {
            return Err(StorageError::PermissionDenied(format!(
                "opened handle for '{}' escaped canonical sync root",
                path.display()
            )));
        }
        let meta = file
            .metadata()
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            // Inspect the already-opened handle directly and fail closed on query error.
            let tag = query_handle_reparse_tag(file.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if matches!(
                tag,
                Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
            ) {
                return Err(StorageError::Permanent(format!(
                    "refusing to follow symlink/junction at '{}'",
                    path.display()
                )));
            }
            // Confirmed non-symlink reparse point (e.g. cloud placeholder or deduplication):
            // reopen normally and verify handle identity + containment match.
            let orig_id = query_handle_file_identity(file.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            drop(file);
            let normal = OpenOptions::new()
                .read(true)
                .open(ext)
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            let normal_id = query_handle_file_identity(normal.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            let normal_final = query_handle_final_path(normal.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if normal_id != orig_id || !normal_final.starts_with(&root_ext) {
                return Err(StorageError::Transient(format!(
                    "concurrent target swap detected while reopening '{}'",
                    path.display()
                )));
            }
            let normal_meta = normal
                .metadata()
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if !normal_meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(normal);
        }
        if !meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    fn open_regular_file_follow(
        path: &Path,
        ext: &Path,
        canonical_root: &Path,
        rel_path: &RelPath,
    ) -> Result<File, StorageError> {
        use std::os::windows::io::AsRawHandle;

        // Under `SymlinkPolicy::Follow`: canonicalize first, open the canonicalized leaf with
        // `FILE_FLAG_OPEN_REPARSE_POINT` so a concurrent swap to a symlink/junction is caught,
        // and verify `GetFinalPathNameByHandleW` on the opened handle stays inside `canonical_root`.
        let canonical =
            fs::canonicalize(ext).map_err(|err| map_open_io_error(&err, rel_path, path))?;
        let canonical_ext = to_extended_path(&canonical);
        if !canonical_ext.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "symlink target '{}' escapes canonical sync root",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&canonical_ext)
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        let opened_meta = file
            .metadata()
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        let final_path = query_handle_final_path(file.as_raw_handle().cast())
            .map_err(|err| map_open_io_error(&err, rel_path, path))?;
        if !final_path.starts_with(canonical_root) {
            return Err(StorageError::PermissionDenied(format!(
                "opened handle for '{}' escaped canonical sync root",
                path.display()
            )));
        }
        if opened_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            let tag = query_handle_reparse_tag(file.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if matches!(
                tag,
                Some(IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT)
            ) {
                return Err(StorageError::Transient(format!(
                    "concurrent symlink/junction swap detected while opening '{}'",
                    path.display()
                )));
            }
            // Confirmed non-symlink reparse point (e.g. cloud placeholder or deduplication):
            // reopen normally so Windows hydrates/reads actual file bytes, verifying handle
            // identity and final path containment remain unchanged.
            let orig_id = query_handle_file_identity(file.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            drop(file);
            let normal = OpenOptions::new()
                .read(true)
                .open(&canonical_ext)
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            let normal_id = query_handle_file_identity(normal.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            let normal_final = query_handle_final_path(normal.as_raw_handle().cast())
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if normal_id != orig_id || !normal_final.starts_with(canonical_root) {
                return Err(StorageError::Transient(format!(
                    "concurrent target swap detected while reopening '{}'",
                    path.display()
                )));
            }
            let normal_meta = normal
                .metadata()
                .map_err(|err| map_open_io_error(&err, rel_path, path))?;
            if !normal_meta.is_file() {
                return Err(StorageError::Permanent(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            return Ok(normal);
        }
        if !opened_meta.is_file() {
            return Err(StorageError::Permanent(format!(
                "path '{}' is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn sync_dir(_dir: &Path) -> io::Result<()> {
        Ok(())
    }

    #[allow(clippy::unnecessary_wraps)]
    pub fn sync_parent_dir(_path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn is_sharing_or_lock_violation(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
    }

    fn is_access_denied_win(err: &io::Error) -> bool {
        err.kind() == ErrorKind::PermissionDenied
            || err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0))
                == Some(ERROR_ACCESS_DENIED)
    }

    /// Probes whether `path` is actively held open by another process without `FILE_SHARE_DELETE`
    /// (which causes `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` to surface as
    /// `ERROR_ACCESS_DENIED` rather than `ERROR_SHARING_VIOLATION` on Windows NTFS).
    fn is_path_locked_by_another_handle(path: &Path) -> bool {
        let ext = to_extended_path(path);
        // A read-only attribute causes genuine PermissionDenied, not a process lock.
        if let Ok(meta) = fs::symlink_metadata(&ext)
            && meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
        {
            return false;
        }
        let wide = encode_wide_nul(&ext);
        // SAFETY: `wide` is NUL-terminated UTF-16; probing `DELETE` access with share_mode = 0
        // returns `ERROR_SHARING_VIOLATION` iff another handle holds the file open without
        // allowing exclusive delete access.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            is_sharing_or_lock_violation(&io::Error::last_os_error())
        } else {
            let _guard = OwnedHandle(handle);
            false
        }
    }

    fn is_already_exists_win(err: &io::Error) -> bool {
        err.kind() == ErrorKind::AlreadyExists
            || matches!(
                err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0)),
                Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)
            )
    }

    /// Retries transient Windows sharing/AV-scanner locks with bounded exponential backoff.
    ///
    /// **Safety (Invariants I2/I12):** Before EVERY retry attempt (`attempt > 0`), invokes
    /// `reverify()` so any concurrent modification made while another process held an exclusive
    /// handle aborts immediately with [`StorageError::PreconditionFailed`] instead of overwriting
    /// or deleting new edits.
    fn retry_windows_lock<T, F, V, M>(
        probe_paths: &[&Path],
        rel_path: &RelPath,
        retry: LockRetryConfig,
        mut reverify: V,
        mut map_special: M,
        mut op: F,
    ) -> Result<T, StorageError>
    where
        F: FnMut() -> io::Result<T>,
        V: FnMut() -> Result<(), StorageError>,
        M: FnMut(&io::Error) -> Option<StorageError>,
    {
        let attempts = retry.max_attempts.max(1);
        let mut delay = retry.base_delay;
        for attempt in 0..attempts {
            if attempt > 0 {
                reverify()?;
            }
            match op() {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if let Some(mapped) = map_special(&err) {
                        return Err(mapped);
                    }
                    if is_sharing_or_lock_violation(&err) {
                        if attempt + 1 >= attempts {
                            return Err(StorageError::TargetLocked(rel_path.clone()));
                        }
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                            delay = delay.saturating_mul(2).min(retry.max_delay);
                        }
                    } else if is_access_denied_win(&err) {
                        // On Windows NTFS, `MoveFileExW` replacing an open target file (or a file
                        // briefly scanned by Windows Defender) returns `ERROR_ACCESS_DENIED` (5).
                        let locked = probe_paths
                            .iter()
                            .any(|p| is_path_locked_by_another_handle(p));
                        if attempt + 1 >= attempts {
                            return if locked {
                                Err(StorageError::TargetLocked(rel_path.clone()))
                            } else {
                                Err(map_io_error(&err, rel_path))
                            };
                        }
                        if !locked {
                            // Do not waste retry budget on genuinely read-only files.
                            let any_readonly = probe_paths.iter().any(|p| {
                                fs::symlink_metadata(to_extended_path(p)).is_ok_and(|meta| {
                                    meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
                                })
                            });
                            if any_readonly {
                                return Err(map_io_error(&err, rel_path));
                            }
                        }
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                            delay = delay.saturating_mul(2).min(retry.max_delay);
                        }
                    } else {
                        return Err(map_io_error(&err, rel_path));
                    }
                }
            }
        }
        Err(StorageError::TargetLocked(rel_path.clone()))
    }

    fn move_file_ex_raw(from: &Path, to: &Path, flags: u32) -> io::Result<()> {
        let from_ext = to_extended_path(from);
        let to_ext = to_extended_path(to);
        let from_w = encode_wide_nul(&from_ext);
        let to_w = encode_wide_nul(&to_ext);
        // SAFETY: `from_w` and `to_w` are valid NUL-terminated UTF-16 paths.
        let ok = unsafe { MoveFileExW(from_w.as_ptr(), to_w.as_ptr(), flags) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn atomic_rename_replace<V>(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
        reverify: V,
    ) -> Result<(), StorageError>
    where
        V: FnMut() -> Result<(), StorageError>,
    {
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        retry_windows_lock(
            &[to, from],
            rel_path,
            retry,
            reverify,
            |_| None,
            || move_file_ex_raw(from, to, flags),
        )
    }

    pub fn rename_noreplace<V>(
        from: &Path,
        to: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
        reverify: V,
    ) -> Result<(), StorageError>
    where
        V: FnMut() -> Result<(), StorageError>,
    {
        retry_windows_lock(
            &[from, to],
            rel_path,
            retry,
            reverify,
            |err| {
                is_already_exists_win(err).then(|| StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "target already exists (MoveFileExW no-clobber)".to_owned(),
                })
            },
            || move_file_ex_raw(from, to, MOVEFILE_WRITE_THROUGH),
        )
    }

    pub fn create_platform_symlink(link_path: &Path, target: &str) -> io::Result<()> {
        let ext_link = to_extended_path(link_path);
        let target_path = Path::new(target);
        let probe_target = if target_path.is_absolute() {
            to_extended_path(target_path)
        } else if let Some(parent) = ext_link.parent() {
            // Strip `\\?\` before joining relative `target` (which may contain `/` or `..`),
            // then re-normalize into an extended-length path so Win32 resolves `..` properly.
            let stripped_parent = strip_extended_prefix(parent);
            to_extended_path(&stripped_parent.join(target_path))
        } else {
            target_path.to_path_buf()
        };
        let target_is_dir = fs::metadata(&probe_target).is_ok_and(|m| m.is_dir());
        let res = if target_is_dir {
            std::os::windows::fs::symlink_dir(target, &ext_link)
        } else {
            std::os::windows::fs::symlink_file(target, &ext_link)
        };
        res.map_err(|err| {
            if err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0))
                == Some(ERROR_PRIVILEGE_NOT_HELD)
            {
                io::Error::new(ErrorKind::PermissionDenied, err)
            } else {
                err
            }
        })
    }

    fn strip_extended_prefix(path: &Path) -> PathBuf {
        use std::os::windows::ffi::OsStringExt;

        const UNC_PREFIX: [u16; 8] = [
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ];
        const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];

        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if let Some(rest) = wide.strip_prefix(&UNC_PREFIX) {
            let mut out = Vec::with_capacity(rest.len() + 2);
            out.push(u16::from(b'\\'));
            out.push(u16::from(b'\\'));
            out.extend_from_slice(rest);
            PathBuf::from(OsString::from_wide(&out))
        } else if let Some(rest) = wide.strip_prefix(&VERBATIM_PREFIX) {
            PathBuf::from(OsString::from_wide(rest))
        } else {
            path.to_path_buf()
        }
    }

    pub fn remove_temp_entry(path: &Path, meta: &Metadata, is_sym: bool) -> io::Result<()> {
        let ext = to_extended_path(path);
        if is_sym && meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
            fs::remove_dir(&ext)
        } else {
            fs::remove_file(&ext)
        }
    }

    /// Deletes a matching `.sumsync.tmp.<job8>.*` entry through a `DELETE |
    /// FILE_FLAG_OPEN_REPARSE_POINT` handle after confirming via `GetFinalPathNameByHandleW` that
    /// the opened handle stays strictly inside `canonical_root` (zero path-based TOCTOU).
    ///
    /// Returns `Ok(true)` if the entry was deleted, `Ok(false)` if missing, escaped, or of a
    /// different kind than expected.
    pub fn remove_temp_entry_contained(
        path: &Path,
        is_sym: bool,
        canonical_root: &Path,
    ) -> io::Result<bool> {
        let ext = to_extended_path(path);
        let root_ext = to_extended_path(canonical_root);
        let wide = encode_wide_nul(&ext);
        let flags = if is_sym {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        // SAFETY: `wide` is NUL-terminated UTF-16; opening with `DELETE | FILE_READ_ATTRIBUTES` +
        // `OPEN_REPARSE_POINT` binds containment verification, attribute inspection, and deletion
        // to the exact same kernel file object.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().map(|c| u32::try_from(c).unwrap_or(0));
            if matches!(
                code,
                Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_DIRECTORY)
            ) || err.kind() == ErrorKind::NotFound
            {
                return Ok(false);
            }
            return Err(err);
        }
        let handle = OwnedHandle(handle);

        let final_path = query_handle_final_path(handle.0)?;
        if !final_path.starts_with(&root_ext) || final_path == root_ext {
            return Ok(false);
        }
        let (attrs, tag) = query_handle_attribute_tag(handle.0)?;
        let handle_is_link = tag.is_some_and(|t| classify_reparse_point_tag(&Ok(Some(t))));
        if is_sym {
            if !handle_is_link {
                return Ok(false);
            }
        } else if (attrs & FILE_ATTRIBUTE_DIRECTORY != 0) || handle_is_link {
            return Ok(false);
        }
        mark_handle_for_delete(handle.0)?;
        Ok(true)
    }

    pub fn remove_entry_non_dir<V>(
        path: &Path,
        meta: &Metadata,
        rel_path: &RelPath,
        canonical_root: &Path,
        retry: LockRetryConfig,
        reverify: V,
    ) -> Result<(), StorageError>
    where
        V: FnMut() -> Result<(), StorageError>,
    {
        let ext = to_extended_path(path);
        let root_ext = to_extended_path(canonical_root);
        let wide = encode_wide_nul(&ext);
        // On Windows, directory symlinks require `FILE_FLAG_BACKUP_SEMANTICS` when opening for delete.
        let is_dir_symlink = meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0;
        let flags = if is_dir_symlink {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        retry_windows_lock(
            &[&ext],
            rel_path,
            retry,
            reverify,
            |_| None,
            || {
                // SAFETY: `wide` is NUL-terminated UTF-16; opening with
                // `DELETE | FILE_READ_ATTRIBUTES` + `FILE_FLAG_OPEN_REPARSE_POINT` binds
                // containment verification, attribute inspection, and deletion to the exact same
                // kernel file object (eliminating path-based junction-swap TOCTOU).
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        DELETE | FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        ptr::null(),
                        OPEN_EXISTING,
                        flags,
                        ptr::null_mut(),
                    )
                };
                if handle == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                let handle = OwnedHandle(handle);
                let final_path = query_handle_final_path(handle.0)?;
                if !final_path.starts_with(&root_ext) || final_path == root_ext {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("delete target '{rel_path}' escaped canonical sync root"),
                    ));
                }
                let (attrs, tag) = query_handle_attribute_tag(handle.0)?;
                let handle_is_link = tag.is_some_and(|t| classify_reparse_point_tag(&Ok(Some(t))));
                if is_dir_symlink {
                    if !handle_is_link {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!("refusing to delete non-link directory target at '{rel_path}'"),
                        ));
                    }
                } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("refusing to delete directory target at '{rel_path}'"),
                    ));
                }
                mark_handle_for_delete(handle.0)
            },
        )
    }

    pub fn remove_empty_dir<V>(
        path: &Path,
        rel_path: &RelPath,
        retry: LockRetryConfig,
        reverify: V,
    ) -> Result<(), StorageError>
    where
        V: FnMut() -> Result<(), StorageError>,
    {
        let ext = to_extended_path(path);
        retry_windows_lock(
            &[&ext],
            rel_path,
            retry,
            reverify,
            |err| {
                super::is_dir_not_empty(err).then(|| StorageError::PreconditionFailed {
                    path: rel_path.clone(),
                    reason: "cannot delete non-empty directory".to_owned(),
                })
            },
            || fs::remove_dir(&ext),
        )
    }

    /// Iteratively removes `<root_path>/<folder_name>/<bucket_name>` verifying at every step
    /// that neither the version root, the bucket directory, nor any descendant is a symlink or
    /// reparse point, and that opened directory handles resolve inside `canonical_root`.
    ///
    /// Returns `Ok(true)` if the bucket existed and was removed, `Ok(false)` if absent or unsafe.
    #[allow(clippy::too_many_lines)]
    pub fn remove_dir_tree_nofollow(
        root_path: &Path,
        folder_name: &str,
        bucket_name: &str,
    ) -> Result<bool, StorageError> {
        let ext_root = to_extended_path(root_path);
        // Reject a symlink/junction replacing `root_path` BEFORE `fs::canonicalize` follows it.
        match fs::symlink_metadata(&ext_root) {
            Ok(m) if m.is_dir() && !is_symlink_or_junction(&ext_root, &m) => {}
            Ok(_) => return Ok(false),
            Err(err) if is_root_unavailable_error(&err) => return Ok(false),
            Err(err) => return Err(map_io_error(&err, root_path.display())),
        }
        let canonical_root = match fs::canonicalize(&ext_root) {
            Ok(p) => to_extended_path(&p),
            Err(err) if is_root_unavailable_error(&err) => return Ok(false),
            Err(err) => return Err(map_io_error(&err, root_path.display())),
        };
        let root_meta = match fs::symlink_metadata(&canonical_root) {
            Ok(m) if m.is_dir() && !is_symlink_or_junction(&canonical_root, &m) => m,
            Ok(_) => return Ok(false),
            Err(err) if is_root_unavailable_error(&err) => return Ok(false),
            Err(err) => return Err(map_io_error(&err, root_path.display())),
        };
        let _ = root_meta;

        let version_root = to_extended_path(&canonical_root.join(folder_name));
        match fs::symlink_metadata(&version_root) {
            Ok(m) if m.is_dir() && !is_symlink_or_junction(&version_root, &m) => {}
            Ok(_) => return Ok(false),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(map_io_error(&err, folder_name)),
        }
        let vr_handle = open_metadata_handle(&version_root, false)
            .map_err(|err| map_io_error(&err, folder_name))?;
        let vr_final =
            query_handle_final_path(vr_handle.0).map_err(|err| map_io_error(&err, folder_name))?;
        if vr_final.parent() != Some(canonical_root.as_path()) {
            return Ok(false);
        }

        let bucket_path = to_extended_path(&version_root.join(bucket_name));
        match fs::symlink_metadata(&bucket_path) {
            Ok(m) if m.is_dir() && !is_symlink_or_junction(&bucket_path, &m) => {}
            Ok(_) => return Ok(false),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(map_io_error(&err, bucket_name)),
        }

        let mut stack: Vec<(PathBuf, bool)> = vec![(bucket_path, false)];
        while let Some((dir, children_pushed)) = stack.last_mut() {
            let dir_path = dir.clone();
            if *children_pushed {
                let (done, _) = stack.pop().expect("stack non-empty");
                match fs::remove_dir(&done) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(map_io_error(&err, bucket_name)),
                }
            } else {
                let meta = match fs::symlink_metadata(&dir_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        stack.pop();
                        continue;
                    }
                    Err(err) => return Err(map_io_error(&err, bucket_name)),
                };
                if is_symlink_or_junction(&dir_path, &meta) || !meta.is_dir() {
                    stack.pop();
                    continue;
                }
                let handle = open_metadata_handle(&dir_path, false)
                    .map_err(|err| map_io_error(&err, bucket_name))?;
                let final_p = query_handle_final_path(handle.0)
                    .map_err(|err| map_io_error(&err, bucket_name))?;
                if !final_p.starts_with(&vr_final) {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to prune escaped path '{}'",
                        dir_path.display()
                    )));
                }
                drop(handle);

                let entries = match fs::read_dir(&dir_path) {
                    Ok(rd) => rd,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        stack.pop();
                        continue;
                    }
                    Err(err) => return Err(map_io_error(&err, bucket_name)),
                };
                let mut child_dirs = Vec::new();
                for item in entries {
                    let entry = item.map_err(|err| map_io_error(&err, bucket_name))?;
                    let child = to_extended_path(&entry.path());
                    let cmeta = match fs::symlink_metadata(&child) {
                        Ok(m) => m,
                        Err(err) if err.kind() == ErrorKind::NotFound => continue,
                        Err(err) => return Err(map_io_error(&err, bucket_name)),
                    };
                    let is_sym = is_symlink_or_junction(&child, &cmeta);
                    if !is_sym && cmeta.is_dir() {
                        child_dirs.push(child);
                    } else {
                        match remove_temp_entry(&child, &cmeta, is_sym) {
                            Ok(()) => {}
                            Err(err) if err.kind() == ErrorKind::NotFound => {}
                            Err(err) => return Err(map_io_error(&err, bucket_name)),
                        }
                    }
                }
                *children_pushed = true;
                for cd in child_dirs {
                    stack.push((cd, false));
                }
            }
        }
        Ok(true)
    }
}

#[cfg(all(windows, test))]
use imp::classify_reparse_point_tag;
#[cfg(all(unix, target_os = "macos"))]
pub use imp::exact_on_disk_basename_at;
#[cfg(all(unix, test))]
pub use imp::rename_noreplace;
#[cfg(windows)]
pub use imp::{
    DirContainment, atomic_rename_replace, create_platform_symlink, dir_stamp,
    exact_on_disk_basename, open_temp_file_exclusive_contained, remove_empty_dir,
    remove_entry_non_dir, remove_temp_entry, remove_temp_entry_contained, rename_noreplace,
    sync_dir, sync_parent_dir, verify_dir_contained,
};
#[cfg(unix)]
pub use imp::{
    RootAnchor, UnixEntryMeta, fstat_fd, fstatat_nofollow, mkdirat_dir, open_dir_nofollow_at,
    open_dir_nofollow_segments, open_regular_file_readonly_at, open_root_anchor,
    open_temp_file_exclusive_at, read_dir_fd, read_dir_fd_with, readlinkat_os, renameat_noreplace,
    renameat_replace, symlinkat_entry, sync_fd, unlinkat_entry,
};
pub use imp::{
    detect_root_platform_info, dir_identity, ensure_root_available_verified, entry_etag,
    entry_file_id, entry_unix_mode, is_root_unavailable_error, is_symlink_or_junction,
    open_regular_file_readonly, open_temp_file_exclusive, remove_dir_tree_nofollow,
    to_extended_path,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtime_ms_round_trips_positive_zero_and_negative_timestamps() {
        for ts in [0_i64, 1_700_000_001_234, -1, -500, -1_000, -1_234_567] {
            let st = mtime_ms_to_system_time(ts).expect("valid SystemTime");
            let round_tripped = system_time_to_mtime_ms(st);
            assert_eq!(round_tripped, ts, "round-trip failed for mtime_ms={ts}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_extended_path_handles_drive_unc_dots_and_idempotency() {
        use std::path::Path;
        assert_eq!(
            to_extended_path(Path::new(r"C:\a\b\c.txt")),
            PathBuf::from(r"\\?\C:\a\b\c.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"C:/a/b/../c/./d.txt")),
            PathBuf::from(r"\\?\C:\a\c\d.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\server\share\dir\file.txt")),
            PathBuf::from(r"\\?\UNC\server\share\dir\file.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\?\C:\already\extended.txt")),
            PathBuf::from(r"\\?\C:\already\extended.txt")
        );
        assert_eq!(
            to_extended_path(Path::new(r"\\?\UNC\server\share\x")),
            PathBuf::from(r"\\?\UNC\server\share\x")
        );
        assert_eq!(
            to_extended_path(Path::new(r"C:\")),
            PathBuf::from(r"\\?\C:\")
        );
        // Drive-relative paths (`C:subdir` without `\`) must NOT be corrupted into `\\?\C:\subdir`.
        assert_eq!(
            to_extended_path(Path::new(r"C:relative\subdir")),
            PathBuf::from(r"C:relative\subdir")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_exact_on_disk_basename_catches_case_alias_and_long_paths() {
        use std::ffi::OsStr;
        use std::fs;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_exact_name_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let upper = dir.join("README.txt");
        fs::write(&upper, b"hello").unwrap();

        // Querying with mismatched case MUST return the exact on-disk basename ("README.txt").
        let queried_lower = exact_on_disk_basename(&dir.join("readme.txt"))
            .expect("FindFirstFileW succeeds")
            .expect("file exists on case-insensitive NTFS");
        assert_eq!(queried_lower.as_os_str(), OsStr::new("README.txt"));
        assert_ne!(queried_lower.as_os_str(), OsStr::new("readme.txt"));

        // Non-existent entry returns Ok(None).
        assert_eq!(
            exact_on_disk_basename(&dir.join("does_not_exist.txt")).unwrap(),
            None
        );

        // Extended-length path > 260 chars also returns exact on-disk basename.
        let seg = "d".repeat(55);
        let deep = to_extended_path(&dir.join(&seg).join(&seg).join(&seg).join(&seg).join(&seg));
        fs::create_dir_all(&deep).unwrap();
        let deep_file = deep.join("MixedCase.Bin");
        fs::write(&deep_file, b"ok").unwrap();
        let deep_name = exact_on_disk_basename(&deep.join("mixedcase.bin"))
            .expect("FindFirstFileW on >260 char path")
            .expect("deep file exists");
        assert_eq!(deep_name.as_os_str(), OsStr::new("MixedCase.Bin"));

        let _ = fs::remove_dir_all(to_extended_path(&dir));
    }

    #[test]
    fn rename_noreplace_rejects_existing_destination_directly() {
        use std::fs;
        use sumsync_model::RelPath;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_noreplace_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let src = dir.join("src.txt");
        let dst = dir.join("dst.txt");
        fs::write(&src, b"source").unwrap();
        fs::write(&dst, b"existing").unwrap();

        let rel = RelPath::new("dst.txt").unwrap();
        let err =
            rename_noreplace(&src, &dst, &rel, LockRetryConfig::default(), || Ok(())).unwrap_err();
        assert!(
            matches!(err, StorageError::PreconditionFailed { .. }),
            "expected PreconditionFailed from kernel no-clobber rename, got {err:?}"
        );
        assert_eq!(fs::read(&src).unwrap(), b"source");
        assert_eq!(fs::read(&dst).unwrap(), b"existing");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_filesystem_classification_handles_ntfs_refs_and_fat_exfat() {
        use sumsync_model::CaseFoldingMode;

        for stable in [Some("NTFS"), Some("ntfs"), Some("ReFS"), None] {
            let (caps, emit_ids) = classify_windows_fs_name(stable);
            assert_eq!(caps, EndpointCapabilities::windows_ntfs());
            assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeSimple);
            assert_eq!(caps.mtime_granularity_ms, 1);
            assert!(caps.supports_symlinks);
            assert!(emit_ids, "expected emit_file_ids=true for {stable:?}");
        }

        for volatile in [
            Some("FAT"),
            Some("FAT32"),
            Some("fat32"),
            Some("exFAT"),
            Some("EXFAT"),
        ] {
            let (caps, emit_ids) = classify_windows_fs_name(volatile);
            assert_eq!(caps, EndpointCapabilities::fat32_usb());
            assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeSimple);
            assert_eq!(caps.mtime_granularity_ms, 2_000);
            assert!(!caps.supports_symlinks);
            assert!(!emit_ids, "expected emit_file_ids=false for {volatile:?}");
        }
    }

    #[test]
    fn linux_and_macos_filesystem_classification_handles_native_and_fat_exfat() {
        use super::LinuxFsCaseClass::{FatOrExFat, MountDependent, NativeCaseSensitive};
        use sumsync_model::CaseFoldingMode;

        // Definitively case-insensitive FAT/exFAT.
        assert_eq!(classify_linux_fs_magic(0x4d44), (Some("vfat"), FatOrExFat));
        assert_eq!(
            classify_linux_fs_magic(0x2011_bab0),
            (Some("exfat"), FatOrExFat)
        );

        // Known native POSIX case-sensitive filesystems keep the zero-probe fast path.
        assert_eq!(
            classify_linux_fs_magic(0xef53),
            (Some("ext4"), NativeCaseSensitive)
        );
        assert_eq!(
            classify_linux_fs_magic(0x9123_683e),
            (Some("btrfs"), NativeCaseSensitive)
        );
        assert_eq!(
            classify_linux_fs_magic(0x5846_5342),
            (Some("xfs"), NativeCaseSensitive)
        );
        assert_eq!(
            classify_linux_fs_magic(0x0102_1994),
            (Some("tmpfs"), NativeCaseSensitive)
        );
        assert_eq!(
            classify_linux_fs_magic(0x794c_7630),
            (Some("overlayfs"), NativeCaseSensitive)
        );
        assert_eq!(
            classify_linux_fs_magic(0x2fc1_2fc1),
            (Some("zfs"), NativeCaseSensitive)
        );

        // Mount-dependent network/virtualized filesystems (issue #89) must probe dynamically.
        // NOTE: `9p` magic `0x01021997` differs from `tmpfs` `0x01021994` only in the last
        // digit — exact matching is essential.
        assert_eq!(
            classify_linux_fs_magic(0x0102_1997),
            (Some("9p"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0xff53_4d42),
            (Some("cifs"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0xfe53_4d42),
            (Some("smb2"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0x517b),
            (Some("smb"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0x5346_544e),
            (Some("ntfs"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0x7366_746e),
            (Some("ntfs3"), MountDependent)
        );
        assert_eq!(
            classify_linux_fs_magic(0x6573_5546),
            (Some("fuse"), MountDependent)
        );

        // Unknown magics and 0 (many kernel drivers report 0) fail closed to probing.
        assert_eq!(classify_linux_fs_magic(0xdead_beef), (None, MountDependent));
        assert_eq!(classify_linux_fs_magic(0), (None, MountDependent));

        for apfs_like in [Some("apfs"), Some("APFS"), Some("hfs"), None] {
            let (caps, emit_ids, needs_probe) = classify_macos_fs_name(apfs_like);
            assert_eq!(caps, EndpointCapabilities::macos_apfs());
            assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
            assert!(!caps.supports_case_only_rename);
            assert!(emit_ids);
            assert!(needs_probe);
        }

        for fat_like in [
            Some("msdos"),
            Some("FAT"),
            Some("fat32"),
            Some("exfat"),
            Some("EXFAT"),
        ] {
            let (caps, emit_ids, needs_probe) = classify_macos_fs_name(fat_like);
            assert_eq!(caps, EndpointCapabilities::fat32_usb());
            assert_eq!(caps.mtime_granularity_ms, 2_000);
            assert!(!emit_ids);
            assert!(!needs_probe);
        }
    }

    #[test]
    fn linux_root_probe_policy_wires_mount_dependent_classes_to_dynamic_probing() {
        use super::LinuxFsCaseClass::{FatOrExFat, MountDependent, NativeCaseSensitive};
        use sumsync_model::CaseFoldingMode;

        // Mount-dependent / unknown -> conservative UnicodeFull capabilities + dynamic probe.
        let (caps, emit_ids, needs_probe) = linux_root_probe_policy(MountDependent);
        assert_eq!(caps, EndpointCapabilities::macos_apfs());
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
        assert!(!caps.supports_case_only_rename);
        assert!(emit_ids);
        assert!(
            needs_probe,
            "mount-dependent mounts MUST probe case sensitivity"
        );

        // Native case-sensitive -> zero-probe case-sensitive fast path.
        let (caps, emit_ids, needs_probe) = linux_root_probe_policy(NativeCaseSensitive);
        assert_eq!(caps, EndpointCapabilities::linux_ext4());
        assert_eq!(caps.case_folding, CaseFoldingMode::None);
        assert!(caps.supports_case_only_rename);
        assert!(emit_ids);
        assert!(!needs_probe);

        // FAT/exFAT -> static case-insensitive capabilities, no probe.
        let (caps, emit_ids, needs_probe) = linux_root_probe_policy(FatOrExFat);
        assert_eq!(caps, EndpointCapabilities::fat32_usb());
        assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeSimple);
        assert!(!caps.supports_case_only_rename);
        assert!(!emit_ids);
        assert!(!needs_probe);
    }

    #[test]
    fn probe_directory_case_sensitivity_cleans_up_and_falls_back_when_read_only() {
        struct ReadOnlyRestore(PathBuf);
        impl Drop for ReadOnlyRestore {
            fn drop(&mut self) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
                }
                #[cfg(windows)]
                {
                    use std::process::Command;
                    let _ = Command::new("icacls")
                        .arg(&self.0)
                        .args(["/remove:d", "*S-1-1-0"])
                        .status();
                }
                let _ = fs::remove_dir_all(to_extended_path(&self.0));
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_case_probe_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        let _restore = ReadOnlyRestore(dir.clone());

        let probed = probe_directory_case_sensitivity(&dir, "probe001");
        #[cfg(target_os = "linux")]
        assert_eq!(
            probed,
            Some(true),
            "Linux ext4/POSIX should probe case-sensitive"
        );
        #[cfg(windows)]
        assert_eq!(
            probed,
            Some(false),
            "Windows NTFS should probe case-insensitive"
        );
        #[cfg(target_os = "macos")]
        assert!(
            probed.is_some(),
            "writable macOS APFS volume should yield a definite probe result"
        );

        let leftover: Vec<_> = fs::read_dir(&dir)
            .expect("read dir after probe")
            .map(|e| e.expect("dir entry").file_name())
            .collect();
        assert!(
            leftover.is_empty(),
            "probe must leave zero temp files behind, found {leftover:?}"
        );

        // Missing directory returns None cleanly.
        assert_eq!(
            probe_directory_case_sensitivity(&dir.join("missing_sub"), "probe001"),
            None
        );

        // Read-only directory must return None (triggering conservative UnicodeFull fallback).
        if !is_running_as_root() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))
                    .expect("chmod 0555 dir");
            }
            #[cfg(windows)]
            {
                use std::process::Command;
                let status = Command::new("icacls")
                    .arg(&dir)
                    .args(["/deny", "*S-1-1-0:(WD,AD)"])
                    .status()
                    .expect("invoke icacls /deny WD,AD");
                assert!(status.success(), "icacls /deny WD,AD failed: {status}");
            }

            assert_eq!(
                probe_directory_case_sensitivity(&dir, "probe001"),
                None,
                "read-only directory must return None from case-sensitivity probe"
            );
            let leftover_ro: Vec<_> = fs::read_dir(&dir)
                .expect("read_dir still succeeds on read-only dir")
                .map(|e| e.expect("dir entry").file_name())
                .collect();
            assert!(
                leftover_ro.is_empty(),
                "read-only probe must leave zero temp files, found {leftover_ro:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn posix_are_probe_files_distinct_fails_closed_when_lower_probe_is_unlinked_or_replaced() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sumsync_os_probe_unlink_race_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        // 1. Unlinking `lower_path` while its fd remains open (nlink == 0) before `upper_path` is
        //    created MUST return `None` (conservative fallback), NEVER `Some(true)`.
        let lower_path = dir.join("probe_race_a");
        let upper_path = dir.join("probe_race_A");
        let lower_file = open_temp_file_exclusive(&lower_path).expect("create lower probe");
        fs::remove_file(&lower_path).expect("simulate external unlink of lower probe");
        let upper_file = open_temp_file_exclusive(&upper_path).expect("create upper probe");

        assert_eq!(
            imp::are_probe_files_distinct(
                &lower_path,
                &lower_file,
                "probe_race_a",
                &upper_path,
                &upper_file,
                "probe_race_A",
            ),
            None,
            "unlinked lower probe must fail closed with None rather than misclassifying case-sensitivity"
        );
        drop(upper_file);
        drop(lower_file);
        let _ = fs::remove_file(&upper_path);

        // 2. Even if `replaced_lower_fd` still has `nlink > 0` via another link, replacing
        //    `replaced_lower_path` with a different inode MUST fail closed with `None`.
        let replaced_lower_path = dir.join("probe_replace_a");
        let replaced_upper_path = dir.join("probe_replace_A");
        let saved_link = dir.join("probe_saved_hardlink");
        let replaced_lower_fd =
            open_temp_file_exclusive(&replaced_lower_path).expect("create replaced_lower_path");
        fs::hard_link(&replaced_lower_path, &saved_link).expect("keep nlink > 0 via hard link");
        fs::remove_file(&replaced_lower_path).expect("remove original path");
        let replaced_upper_fd =
            open_temp_file_exclusive(&replaced_upper_path).expect("create replaced_upper_path");
        // Put a different file at `replaced_lower_path` (or on case-insensitive FS it aliases
        // `replaced_upper_path`).
        let _ = open_temp_file_exclusive(&replaced_lower_path);

        assert_eq!(
            imp::are_probe_files_distinct(
                &replaced_lower_path,
                &replaced_lower_fd,
                "probe_replace_a",
                &replaced_upper_path,
                &replaced_upper_fd,
                "probe_replace_A",
            ),
            None,
            "replaced/aliased lower probe must fail closed with None"
        );
        drop(replaced_upper_fd);
        drop(replaced_lower_fd);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_reparse_point_tag_classification_fails_closed_on_error() {
        assert!(classify_reparse_point_tag(&Ok(Some(0xA000_000C)))); // IO_REPARSE_TAG_SYMLINK
        assert!(classify_reparse_point_tag(&Ok(Some(0xA000_0003)))); // IO_REPARSE_TAG_MOUNT_POINT
        assert!(!classify_reparse_point_tag(&Ok(Some(0x9000_101A)))); // non-symlink cloud placeholder
        assert!(!classify_reparse_point_tag(&Ok(None)));
        // Fail closed: any error querying the reparse tag MUST be treated as symlink/junction!
        let err = io::Error::from_raw_os_error(5);
        assert!(
            classify_reparse_point_tag(&Err(err)),
            "query_reparse_tag failure MUST fail closed and return true"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_sharing_and_lock_violations_map_to_transient_not_permanent() {
        for raw_code in [32_i32, 33_i32] {
            let err = io::Error::from_raw_os_error(raw_code);
            let mapped = map_io_error(&err, "locked.txt");
            assert!(
                matches!(mapped, StorageError::Transient(_)),
                "Windows error {raw_code} must map to Transient (not Permanent), got {mapped:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_handle_info_fallback_allows_invalid_function_for_non_ntfs() {
        for raw_code in [1_i32, 50_i32, 87_i32] {
            let err = io::Error::from_raw_os_error(raw_code);
            assert!(
                imp::is_handle_info_fallback_error(&err),
                "Windows error {raw_code} must allow FileDispositionInfo / FileId fallback on FAT32/exFAT/SMB"
            );
        }
        let denied = io::Error::from_raw_os_error(5);
        assert!(
            !imp::is_handle_info_fallback_error(&denied),
            "ERROR_ACCESS_DENIED must not silently trigger fallback"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_attribute_tag_fallback_handles_non_ntfs_and_fails_closed_on_reparse() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_REPARSE_POINT,
        };

        for raw_code in [1_i32, 50_i32, 87_i32] {
            let ok = imp::resolve_attribute_tag_fallback(
                io::Error::from_raw_os_error(raw_code),
                Ok(FILE_ATTRIBUTE_ARCHIVE),
            )
            .expect("regular file attrs must succeed on FAT32/exFAT fallback");
            assert_eq!(ok, (FILE_ATTRIBUTE_ARCHIVE, None));

            let reparse_err = imp::resolve_attribute_tag_fallback(
                io::Error::from_raw_os_error(raw_code),
                Ok(FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT),
            )
            .expect_err("reparse point must fail closed when FileAttributeTagInfo is unavailable");
            assert_eq!(reparse_err.raw_os_error(), Some(raw_code));
        }

        let denied_err = imp::resolve_attribute_tag_fallback(
            io::Error::from_raw_os_error(5),
            Ok(FILE_ATTRIBUTE_ARCHIVE),
        )
        .expect_err("ERROR_ACCESS_DENIED must not fall back");
        assert_eq!(denied_err.raw_os_error(), Some(5));

        let basic_err = imp::resolve_attribute_tag_fallback(
            io::Error::from_raw_os_error(87),
            Err(io::Error::from_raw_os_error(5)),
        )
        .expect_err("fallback GetFileInformationByHandle failure must propagate");
        assert_eq!(basic_err.raw_os_error(), Some(5));
    }
}
