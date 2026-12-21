//! Owner-only filesystem permission helpers for state database files, lock files, vaults, and
//! their parent directories (`docs/specs/security.md` ??9.2 & ??9.4).
//!
//! - On Unix, newly created directories receive `0700` and regular files receive `0600`.
//! - On Windows, newly created directories and regular files receive protected owner-only DACLs
//!   (`SE_DACL_PROTECTED`, stripping inherited ACEs and granting `FILE_ALL_ACCESS` exclusively to
//!   the current effective user SID and `NT AUTHORITY\SYSTEM`, with `OBJECT_INHERIT_ACE |
//!   CONTAINER_INHERIT_ACE` on directories).
//! - All Win32 FFI is isolated inside the private `#[cfg(windows)]` `crate::win_dacl` module.

#[cfg(not(windows))]
use std::fs;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::StateError;

/// Win32 `ACCESS_ALLOWED_ACE_TYPE` constant (`0`) for inspecting [`WindowsAceInfo::ace_type`].
#[cfg(windows)]
pub const WIN_ACE_TYPE_ACCESS_ALLOWED: u8 = 0;

/// Win32 `OBJECT_INHERIT_ACE` flag (`0x01`) for inspecting [`WindowsAceInfo::ace_flags`].
#[cfg(windows)]
pub const WIN_ACE_FLAG_OBJECT_INHERIT: u8 = 0x01;

/// Win32 `CONTAINER_INHERIT_ACE` flag (`0x02`) for inspecting [`WindowsAceInfo::ace_flags`].
#[cfg(windows)]
pub const WIN_ACE_FLAG_CONTAINER_INHERIT: u8 = 0x02;

/// Win32 `INHERITED_ACE` flag (`0x10`) for inspecting [`WindowsAceInfo::ace_flags`].
#[cfg(windows)]
pub const WIN_ACE_FLAG_INHERITED: u8 = 0x10;

/// Error returned by [`verify_owner_only_file_dacl`] on Windows.
#[cfg(windows)]
#[derive(Debug)]
pub enum WindowsDaclError {
    /// The file's Windows security descriptor or DACL permits unauthorized access.
    Insecure {
        /// Non-secret diagnostic explanation (e.g., unauthorized SID string or null DACL).
        reason: String,
    },
    /// Querying the file's Windows security descriptor failed due to an OS I/O error.
    Io(io::Error),
}

/// Summary of a single Windows DACL Access Control Entry returned by [`inspect_windows_dacl`].
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAceInfo {
    /// Win32 `ACE_HEADER.AceType` (e.g. `0` = `ACCESS_ALLOWED_ACE_TYPE`, `1` = `ACCESS_DENIED_ACE_TYPE`).
    pub ace_type: u8,
    /// Win32 `ACE_HEADER.AceFlags` (e.g. `OBJECT_INHERIT_ACE`, `CONTAINER_INHERIT_ACE`, `INHERITED_ACE`).
    pub ace_flags: u8,
    /// Win32 access mask on standard allow/deny ACEs (`0` for unsupported extended ACE types).
    pub access_mask: u32,
    /// Canonical string SID (`S-1-...`) of the ACE trustee.
    pub sid: String,
}

/// Read-only diagnostic snapshot of a Windows file or directory's DACL and owner SID.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDaclSnapshot {
    /// `true` when `SE_DACL_PRESENT` is set and the DACL pointer is non-null.
    pub dacl_present: bool,
    /// `true` when `SE_DACL_PROTECTED` is set (parent inheritance disabled).
    pub dacl_protected: bool,
    /// Canonical string SID (`S-1-...`) of the file/directory owner.
    pub owner_sid: String,
    /// Canonical string SID (`S-1-...`) of the current effective user.
    pub current_user_sid: String,
    /// Ordered list of ACEs present in the object's DACL.
    pub aces: Vec<WindowsAceInfo>,
}

/// Classification of an individual Windows ACE for pure DACL policy evaluation.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaclAceKind {
    /// Standard `ACCESS_ALLOWED_ACE` (`AceType == 0`).
    Allow {
        /// Whether the trustee SID is in `{CurrentUser, SYSTEM, BUILTIN\Administrators}`.
        trustee_allowed: bool,
        /// Canonical SID string for non-secret diagnostic messages.
        trustee_sid: String,
        /// Win32 access mask granted by this ACE.
        access_mask: u32,
    },
    /// Any `ACCESS_DENIED*` ACE (`1`, `6`, `10`, `12`), which only restricts access.
    Deny,
    /// Unrecognized or non-standard allow/callback/object ACE type (rejected fail-closed).
    Unsupported { ace_type: u8 },
}

/// Normalized ACE input evaluated by [`evaluate_windows_dacl_policy`].
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DaclPolicyAce {
    /// `true` when `INHERIT_ONLY_ACE` is set (ACE does not apply to the object itself).
    pub inherit_only: bool,
    /// Parsed ACE kind.
    pub kind: DaclAceKind,
}

/// Pure, deterministic Windows DACL verification policy (`docs/specs/security.md` ??9.2).
///
/// Fails closed if:
/// - the DACL is absent or `NULL` (which grants unrestricted access to `Everyone`),
/// - the file owner SID is missing/invalid or outside `{CurrentUser, SYSTEM, BUILTIN\Administrators}`,
/// - any effective (non-`INHERIT_ONLY_ACE`) `ACCESS_ALLOWED_ACE` grants access to a SID outside
///   `{CurrentUser, SYSTEM, BUILTIN\Administrators}`, or
/// - any effective ACE uses an unrecognized or non-deny extended ACE type.
#[cfg(any(windows, test))]
pub(crate) fn evaluate_windows_dacl_policy(
    dacl_present: bool,
    owner_sid: Option<(&str, bool)>,
    aces: &[DaclPolicyAce],
) -> Result<(), String> {
    if !dacl_present {
        return Err(
            "file has a NULL or absent DACL (grants unrestricted access to Everyone)".to_owned(),
        );
    }

    match owner_sid {
        None => return Err("file has a missing or invalid owner SID".to_owned()),
        Some((sid, false)) => {
            return Err(format!(
                "file owner SID {sid} is not the current user, SYSTEM, or BUILTIN\\Administrators"
            ));
        }
        Some((_, true)) => {}
    }

    for ace in aces {
        if ace.inherit_only {
            continue;
        }
        match &ace.kind {
            DaclAceKind::Deny
            | DaclAceKind::Allow {
                trustee_allowed: true,
                ..
            } => {}
            DaclAceKind::Allow {
                trustee_allowed: false,
                trustee_sid,
                access_mask,
            } => {
                return Err(format!(
                    "DACL grants access (mask 0x{access_mask:08x}) to unauthorized principal {trustee_sid}"
                ));
            }
            DaclAceKind::Unsupported { ace_type } => {
                return Err(format!("DACL contains unsupported ACE type {ace_type}"));
            }
        }
    }

    Ok(())
}

/// Ensures `dir` exists, creating any missing directories with owner-only permissions
/// (`0700` on Unix; protected `[CurrentUser, SYSTEM]` DACL with `OI|CI` on Windows).
///
/// Pre-existing directories are left untouched.
pub fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to use symlinked directory '{}'", dir.display()),
                    ));
                }
                if meta.is_dir() {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "target directory path exists and is not a directory",
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }

    #[cfg(windows)]
    {
        crate::win_dacl::ensure_owner_only_dir(dir)
    }

    #[cfg(not(any(unix, windows)))]
    {
        if dir.exists() {
            return Ok(());
        }
        fs::create_dir_all(dir)
    }
}

/// Exclusively creates a brand-new regular file (`create_new`, refusing symlinks/reparse points)
/// with owner-only permissions (`0600` on Unix; protected `[CurrentUser, SYSTEM]` DACL on
/// Windows) and returns the open writable [`File`].
pub fn create_new_owner_only_file_handle(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        crate::win_dacl::create_new_owner_only_file(path)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
    }
}

/// Opens or creates a lock file for read+write with owner-only permissions (`0600` on Unix;
/// protected `[CurrentUser, SYSTEM]` DACL and `WRITE_DAC` on Windows, refusing symlinks/reparse
/// points and directories).
///
/// Returns `(file, already_existed)`. Callers should call [`restrict_open_file_permissions`]
/// after acquiring the exclusive OS lock when hardening pre-existing lock files.
pub fn open_owner_only_lock_file(path: &Path) -> io::Result<(File, bool)> {
    #[cfg(windows)]
    {
        crate::win_dacl::open_owner_only_lock_file(path)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let existed = fs::symlink_metadata(path).is_ok();
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to follow symlink at '{}'", path.display()),
                    )
                } else {
                    err
                }
            })?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected regular file for lock, found directory or special file",
            ));
        }
        Ok((file, existed))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let existed = path.exists();
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        Ok((file, existed))
    }
}

/// Opens an existing regular file for reading without following symlinks or reparse points
/// (`O_NOFOLLOW` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` + handle verification on Windows).
pub fn open_no_follow_regular_file_read(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        crate::win_dacl::open_no_follow_regular_file_read(path)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to follow symlink at '{}'", path.display()),
                    )
                } else {
                    err
                }
            })?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected regular file, found directory or special file",
            ));
        }
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to follow symlink at '{}'", path.display()),
            ));
        }
        let file = File::open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected regular file, found directory or special file",
            ));
        }
        Ok(file)
    }
}

/// Checks whether `dir` exists as a symlink or Windows reparse point (returning
/// [`io::ErrorKind::PermissionDenied`] if so). Returns `Ok(true)` if `dir` is a real directory,
/// `Ok(false)` if `dir` does not exist, or an error otherwise.
pub fn check_not_symlink_or_reparse_dir(dir: &Path) -> io::Result<bool> {
    if dir.as_os_str().is_empty() {
        return Ok(true);
    }

    #[cfg(windows)]
    {
        crate::win_dacl::check_not_symlink_or_reparse_dir(dir)
    }

    #[cfg(not(windows))]
    {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to use symlinked directory '{}'", dir.display()),
                    ));
                }
                if meta.is_dir() {
                    Ok(true)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "target directory path exists and is not a directory",
                    ))
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Restricts permissions on an already-open regular [`File`] handle to owner-only (`0600` via
/// `fchmod` on Unix; protected `[CurrentUser, SYSTEM]` DACL via `SetSecurityInfo` on Windows).
#[cfg_attr(not(any(unix, windows)), allow(clippy::unnecessary_wraps))]
pub fn restrict_open_file_permissions(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
    }

    #[cfg(windows)]
    {
        crate::win_dacl::restrict_open_file_handle(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(())
    }
}

/// Restricts permissions on an existing regular file path to owner-only (`0600` on Unix;
/// protected `[CurrentUser, SYSTEM]` DACL via `FILE_FLAG_OPEN_REPARSE_POINT` + `SetSecurityInfo`
/// on Windows, refusing symlinks and reparse points).
#[cfg_attr(not(any(unix, windows)), allow(clippy::unnecessary_wraps))]
pub fn restrict_path_owner_only(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }

    #[cfg(windows)]
    {
        crate::win_dacl::restrict_file_path(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Verifies on an already-opened [`File`] handle (zero path-to-open TOCTOU window) that the file
/// carries a valid, non-null Windows DACL restricting access exclusively to `{CurrentUser,
/// NT AUTHORITY\SYSTEM, BUILTIN\Administrators}` (`docs/specs/security.md` ??9.2).
#[cfg(windows)]
pub fn verify_owner_only_file_dacl(file: &File) -> Result<(), WindowsDaclError> {
    crate::win_dacl::verify_owner_only_file_dacl(file)
}

/// Inspects a Windows file or directory's owner SID and DACL without following symlinks or
/// reparse points.
#[cfg(windows)]
pub fn inspect_windows_dacl(path: &Path) -> io::Result<WindowsDaclSnapshot> {
    crate::win_dacl::inspect_dacl(path)
}

/// Ensures the parent directory of `file_path` exists, creating any missing directories
/// with owner-only permissions (`0700` on Unix; protected owner-only DACL on Windows).
pub(crate) fn ensure_parent_dir(file_path: &Path) -> Result<(), StateError> {
    let Some(parent) = file_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    ensure_owner_only_dir(parent).map_err(|source| StateError::Io {
        path: parent.to_path_buf(),
        source,
    })
}

/// Pre-creates a regular file with owner-only permissions (`0600` on Unix; protected owner-only
/// DACL on Windows) if it does not yet exist, then restricts permissions on existing files so
/// there is no exposure window with overly permissive state files.
pub(crate) fn ensure_owner_only_file(path: &Path) -> Result<(), StateError> {
    ensure_parent_dir(path)?;

    match create_new_owner_only_file_handle(path) {
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(StateError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    restrict_file_permissions(path)
}

/// Creates a brand-new regular file exclusively (`create_new`) with owner-only permissions
/// (`0600` on Unix; protected owner-only DACL on Windows). Fails if the path already exists.
pub(crate) fn create_new_owner_only_file(path: &Path) -> Result<(), StateError> {
    ensure_parent_dir(path)?;
    create_new_owner_only_file_handle(path).map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Restricts an existing file's permissions to owner-only (`0600` on Unix; protected owner-only
/// DACL on Windows).
pub(crate) fn restrict_file_permissions(path: &Path) -> Result<(), StateError> {
    restrict_path_owner_only(path).map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Restricts permissions (`0600` on Unix; protected owner-only DACL on Windows) on `db_path` and
/// any SQLite WAL/SHM sidecar files (`-wal`, `-shm`) that currently exist on disk.
pub(crate) fn restrict_sqlite_sidecars(db_path: &Path) -> Result<(), StateError> {
    for candidate in [
        db_path.to_path_buf(),
        append_suffix(db_path, "-wal"),
        append_suffix(db_path, "-shm"),
    ] {
        match restrict_file_permissions(&candidate) {
            Ok(()) => {}
            Err(StateError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Appends a literal string suffix to a path without altering or stripping existing extensions.
pub(crate) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(sid: &str, allowed: bool, mask: u32) -> DaclPolicyAce {
        DaclPolicyAce {
            inherit_only: false,
            kind: DaclAceKind::Allow {
                trustee_allowed: allowed,
                trustee_sid: sid.to_owned(),
                access_mask: mask,
            },
        }
    }

    #[test]
    fn windows_dacl_policy_rejects_null_or_absent_dacl() {
        let err = evaluate_windows_dacl_policy(false, Some(("S-1-5-21-1-1001", true)), &[])
            .expect_err("null/absent DACL must be rejected");
        assert!(err.contains("NULL or absent DACL"), "got: {err}");
    }

    #[test]
    fn windows_dacl_policy_rejects_missing_or_unauthorized_owner() {
        let missing = evaluate_windows_dacl_policy(true, None, &[])
            .expect_err("missing owner SID must be rejected");
        assert!(
            missing.contains("missing or invalid owner"),
            "got: {missing}"
        );

        let wrong_owner = evaluate_windows_dacl_policy(
            true,
            Some(("S-1-5-21-1-1002", false)),
            &[allow("S-1-5-21-1-1001", true, 0x001F_01FF)],
        )
        .expect_err("unauthorized owner SID must be rejected");
        assert!(
            wrong_owner.contains("S-1-5-21-1-1002"),
            "got: {wrong_owner}"
        );
    }

    #[test]
    fn windows_dacl_policy_accepts_owner_system_and_admins_only() {
        let aces = vec![
            allow("S-1-5-21-1-1001", true, 0x001F_01FF),
            allow("S-1-5-18", true, 0x001F_01FF),
            allow("S-1-5-32-544", true, 0x001F_01FF),
            DaclPolicyAce {
                inherit_only: false,
                kind: DaclAceKind::Deny,
            },
        ];
        assert!(evaluate_windows_dacl_policy(true, Some(("S-1-5-21-1-1001", true)), &aces).is_ok());
        // Elevated admin creation sets owner to BUILTIN\Administrators (allowed).
        assert!(evaluate_windows_dacl_policy(true, Some(("S-1-5-32-544", true)), &aces).is_ok());
    }

    #[test]
    fn windows_dacl_policy_rejects_broad_or_unknown_aces() {
        for bad_sid in ["S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-21-1-1009"] {
            let aces = vec![
                allow("S-1-5-21-1-1001", true, 0x001F_01FF),
                allow(bad_sid, false, 0x0012_0089),
            ];
            let err = evaluate_windows_dacl_policy(true, Some(("S-1-5-21-1-1001", true)), &aces)
                .expect_err("unauthorized allow ACE must be rejected");
            assert!(err.contains(bad_sid), "expected {bad_sid} in {err}");
        }

        let unsupported = vec![
            allow("S-1-5-21-1-1001", true, 0x001F_01FF),
            DaclPolicyAce {
                inherit_only: false,
                kind: DaclAceKind::Unsupported { ace_type: 9 },
            },
        ];
        let err = evaluate_windows_dacl_policy(true, Some(("S-1-5-21-1-1001", true)), &unsupported)
            .expect_err("unsupported callback/object allow ACE must be rejected");
        assert!(err.contains("unsupported ACE type 9"), "got: {err}");
    }

    #[test]
    fn windows_dacl_policy_skips_inherit_only_aces() {
        let aces = vec![
            allow("S-1-5-21-1-1001", true, 0x001F_01FF),
            DaclPolicyAce {
                inherit_only: true,
                kind: DaclAceKind::Allow {
                    trustee_allowed: false,
                    trustee_sid: "S-1-3-0".to_owned(),
                    access_mask: 0x1000_0000,
                },
            },
        ];
        assert!(evaluate_windows_dacl_policy(true, Some(("S-1-5-21-1-1001", true)), &aces).is_ok());
    }
}
