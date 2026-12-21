//! Isolated Windows DACL enforcement and verification primitives (`docs/specs/security.md` ??9.2 & ??9.4).
//!
//! This module is the **only** place in `sumsync-state` (and `sumsync-runner`, which delegates to
//! `sumsync-state::permissions`) that performs Win32 security FFI. All Win32 handles and
//! `LocalAlloc` buffers are wrapped in RAII guards so no resource can leak on any exit path.

#![allow(unsafe_code)]

use std::ffi::{OsString, c_void};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
    ERROR_NO_TOKEN, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    AclSizeInformation, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CopySid, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetSecurityDescriptorControl, GetTokenInformation, INHERIT_ONLY_ACE, InitializeAcl,
    InitializeSecurityDescriptor, IsValidSid, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_ALWAYS,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE,
    SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::permissions::{
    DaclAceKind, DaclPolicyAce, WindowsAceInfo, WindowsDaclError, WindowsDaclSnapshot,
    evaluate_windows_dacl_policy,
};

const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

type ParsedDaclInfo = (
    bool,
    bool,
    Option<(String, bool)>,
    Vec<(DaclPolicyAce, WindowsAceInfo)>,
);

/// RAII wrapper for a Win32 `HANDLE` closed via `CloseHandle`.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper for memory allocated by Win32 (`GetSecurityInfo`, `ConvertSidToStringSidW`)
/// that must be released via `LocalFree`.
struct LocalAllocPtr(HLOCAL);

impl Drop for LocalAllocPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 API documenting `LocalFree` ownership.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

/// 8-byte aligned heap buffer suitable for Win32 `SID`, `TOKEN_USER`, and `ACL` structs.
struct AlignedBuf {
    words: Vec<u64>,
    byte_len: usize,
}

impl AlignedBuf {
    fn new_zeroed(byte_len: usize) -> Self {
        let word_len = byte_len.div_ceil(size_of::<u64>()).max(1);
        Self {
            words: vec![0u64; word_len],
            byte_len,
        }
    }

    fn as_ptr(&self) -> *const c_void {
        self.words.as_ptr().cast::<c_void>()
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr().cast::<c_void>()
    }

    fn byte_len_u32(&self) -> io::Result<u32> {
        u32::try_from(self.byte_len)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "Win32 buffer length exceeds u32"))
    }
}

/// Owned, properly aligned copy of a Win32 binary SID.
struct OwnedSid(AlignedBuf);

impl OwnedSid {
    fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut()
    }

    fn byte_len(&self) -> usize {
        self.0.byte_len
    }
}

/// Owned, properly aligned binary Win32 `ACL` (protected owner-only DACL).
struct OwnedAcl(AlignedBuf);

impl OwnedAcl {
    fn as_acl_ptr(&self) -> *const ACL {
        self.0.as_ptr().cast::<ACL>()
    }
}

fn win32_error_to_io(code: u32) -> io::Error {
    match i32::try_from(code) {
        Ok(raw) => io::Error::from_raw_os_error(raw),
        Err(_) => io::Error::other(format!("Win32 error 0x{code:08x}")),
    }
}

fn encode_wide_nul(path: &Path) -> io::Result<Vec<u16>> {
    let normalized = maybe_to_extended_path(path);
    let mut wide = Vec::new();
    for unit in normalized.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "path contains embedded NUL character",
            ));
        }
        wide.push(unit);
    }
    if wide.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path must not be empty",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Converts non-verbatim paths that approach `MAX_PATH` into extended-length `\\?\` paths so
/// `CreateFileW` / `CreateDirectoryW` work reliably for deeply nested state, lock, and vault dirs.
fn maybe_to_extended_path(path: &Path) -> PathBuf {
    let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let already_prefixed = raw_wide.len() >= 4
        && raw_wide[0] == u16::from(b'\\')
        && raw_wide[1] == u16::from(b'\\')
        && (raw_wide[2] == u16::from(b'?') || raw_wide[2] == u16::from(b'.'))
        && raw_wide[3] == u16::from(b'\\');
    if already_prefixed {
        return path.to_path_buf();
    }
    if path.is_absolute() && raw_wide.len() < 248 {
        return path.to_path_buf();
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => {
                let joined = cwd.join(path);
                if joined.as_os_str().encode_wide().count() < 248 {
                    return path.to_path_buf();
                }
                joined
            }
            Err(_) => return path.to_path_buf(),
        }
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
                | Prefix::VerbatimUNC(_, _)
                | Prefix::VerbatimDisk(_)
                | Prefix::DeviceNS(_) => return abs,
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
            Component::RootDir => has_root_dir = true,
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = normals.pop();
            }
            Component::Normal(seg) => normals.push(seg.to_os_string()),
        }
    }

    if !has_supported_prefix || (is_disk_prefix && !has_root_dir) {
        return abs;
    }

    let mut out = prefix_str;
    out.push(r"\");
    for (idx, seg) in normals.iter().enumerate() {
        if idx > 0 {
            out.push(r"\");
        }
        out.push(seg);
    }
    PathBuf::from(out)
}

/// Resolves the current effective user's binary SID (checking the thread impersonation token
/// first, then falling back to the process token).
fn current_user_sid() -> io::Result<OwnedSid> {
    let mut token_raw: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentThread` returns a valid pseudo-handle; `token_raw` is an initialized out-ptr.
    let thread_ok =
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token_raw) };
    let token = if thread_ok != 0 {
        OwnedHandle(token_raw)
    } else {
        let err = io::Error::last_os_error();
        let no_thread_token =
            err.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(ERROR_NO_TOKEN);
        if !no_thread_token {
            return Err(err);
        }
        // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `token_raw` is a valid out-ptr.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token_raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle(token_raw)
    };

    let mut needed: u32 = 0;
    // SAFETY: Size-query call with NULL buffer and length 0 per `GetTokenInformation` contract.
    let first_ok =
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut needed) };
    if first_ok == 0 {
        let err = io::Error::last_os_error();
        let insufficient = err.raw_os_error().and_then(|c| u32::try_from(c).ok())
            == Some(ERROR_INSUFFICIENT_BUFFER);
        if !insufficient || needed == 0 {
            return Err(err);
        }
    }

    let mut buf = AlignedBuf::new_zeroed(usize::try_from(needed).unwrap_or(0));
    let mut written: u32 = 0;
    // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes long; `token.0` is valid.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr(),
            buf.byte_len_u32()?,
            &raw mut written,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(written).unwrap_or(0) < size_of::<TOKEN_USER>() {
        return Err(io::Error::other(
            "GetTokenInformation(TokenUser) returned truncated buffer",
        ));
    }

    // SAFETY: `buf` is 8-byte aligned and populated by `GetTokenInformation(TokenUser)`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    copy_sid(token_user.User.Sid)
}

fn copy_sid(src: PSID) -> io::Result<OwnedSid> {
    if !is_valid_sid(src) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "encountered invalid Win32 SID",
        ));
    }
    // SAFETY: `src` was verified valid by `IsValidSid`.
    let sid_len = unsafe { GetLengthSid(src) };
    let sid_len_usize = usize::try_from(sid_len).unwrap_or(0);
    if sid_len_usize == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "Win32 SID has zero length",
        ));
    }
    let mut out = AlignedBuf::new_zeroed(sid_len_usize);
    // SAFETY: `out` is 8-byte aligned with capacity >= `sid_len`; `src` is a valid SID.
    if unsafe { CopySid(sid_len, out.as_mut_ptr(), src) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedSid(out))
}

fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<OwnedSid> {
    let max_len = usize::try_from(SECURITY_MAX_SID_SIZE).unwrap_or(68);
    let mut buf = AlignedBuf::new_zeroed(max_len);
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `buf` is 8-byte aligned and sized to `SECURITY_MAX_SID_SIZE`.
    if unsafe { CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr(), &raw mut size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let actual_len = usize::try_from(size).unwrap_or(0);
    if actual_len == 0 || actual_len > max_len || !is_valid_sid(buf.as_mut_ptr()) {
        return Err(io::Error::other(
            "CreateWellKnownSid returned invalid SID buffer",
        ));
    }
    buf.byte_len = actual_len;
    Ok(OwnedSid(buf))
}

fn is_valid_sid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: `sid` is non-null; `IsValidSid` validates SID header and sub-authority count.
    unsafe { IsValidSid(sid) != 0 }
}

fn sid_equals(a: PSID, b: PSID) -> bool {
    if !is_valid_sid(a) || !is_valid_sid(b) {
        return false;
    }
    // SAFETY: Both `a` and `b` were validated by `IsValidSid`.
    unsafe { EqualSid(a, b) != 0 }
}

fn sid_to_string(sid: PSID) -> String {
    if !is_valid_sid(sid) {
        return "<invalid-sid>".to_owned();
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` was validated by `IsValidSid`; `wide_ptr` is a valid out-ptr freed via `LocalFree`.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) } == 0 || wide_ptr.is_null() {
        return "<unformattable-sid>".to_owned();
    }
    let _guard = LocalAllocPtr(wide_ptr.cast::<c_void>());
    let mut len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    while unsafe { *wide_ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `wide_ptr` points to `len` initialized `u16` values alive until `_guard` drops.
    let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
    String::from_utf16_lossy(slice)
}

/// Builds a clean owner-only DACL granting `FILE_ALL_ACCESS` exclusively to the current effective
/// user SID and `NT AUTHORITY\SYSTEM` (`S-1-5-18`, deduplicated when running as `SYSTEM`).
///
/// Directories receive `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` so child files/dirs (such as
/// SQLite `-wal`/`-shm` sidecars) inherit only owner + `SYSTEM` immediately on creation; regular
/// files receive `0` inheritance flags.
fn build_owner_only_dacl(is_dir: bool) -> io::Result<OwnedAcl> {
    let user_sid = current_user_sid()?;
    let system_sid = well_known_sid(WinLocalSystemSid)?;

    let mut trustees: Vec<OwnedSid> = Vec::with_capacity(2);
    let user_is_system = sid_equals(user_sid.as_psid(), system_sid.as_psid());
    trustees.push(user_sid);
    if !user_is_system {
        trustees.push(system_sid);
    }

    let ace_fixed_overhead = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
    let mut acl_size = size_of::<ACL>();
    for sid in &trustees {
        acl_size = acl_size
            .checked_add(ace_fixed_overhead)
            .and_then(|n| n.checked_add(sid.byte_len()))
            .ok_or_else(|| io::Error::other("ACL size arithmetic overflow"))?;
    }
    // Win32 requires ACL sizes to be DWORD-aligned (4-byte multiple).
    acl_size = (acl_size + 3) & !3;

    let mut buf = AlignedBuf::new_zeroed(acl_size);
    let acl_ptr = buf.as_mut_ptr().cast::<ACL>();
    let acl_size_u32 = buf.byte_len_u32()?;

    // SAFETY: `buf` is 8-byte aligned and sized to `acl_size_u32` (a 4-byte multiple).
    if unsafe { InitializeAcl(acl_ptr, acl_size_u32, ACL_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let ace_flags = if is_dir {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };

    for sid in &trustees {
        // SAFETY: `acl_ptr` was initialized with exact capacity for all trustees; `sid` is valid.
        if unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                ace_flags,
                FILE_ALL_ACCESS,
                sid.as_psid(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(OwnedAcl(buf))
}

/// Runs `f` with a lifetime-bound `SECURITY_ATTRIBUTES` carrying a protected (`SE_DACL_PROTECTED`)
/// owner-only `SECURITY_DESCRIPTOR` so `CreateDirectoryW` / `CreateFileW` atomically apply the
/// protected DACL with zero exposure window.
fn with_owner_only_security_attributes<T>(
    is_dir: bool,
    f: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let dacl = build_owner_only_dacl(is_dir)?;
    // SAFETY: `SECURITY_DESCRIPTOR` is a plain C struct initialized by `InitializeSecurityDescriptor`.
    let mut sd: SECURITY_DESCRIPTOR = unsafe { zeroed() };
    let sd_ptr: PSECURITY_DESCRIPTOR = (&raw mut sd).cast::<c_void>();

    // SAFETY: `sd_ptr` points to a valid unaliased stack `SECURITY_DESCRIPTOR`.
    if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is initialized and `dacl` outlives `sd` and `sa` for the entire closure.
    if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, dacl.as_acl_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is initialized; `SE_DACL_PROTECTED` prevents inheriting parent ACEs.
    if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size overflow"))?,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };

    f(&sa)
}

/// Verifies via `GetFileInformationByHandle` that `handle` is not a reparse point/symlink and
/// matches the expected file/directory kind.
fn verify_handle_not_reparse(handle: HANDLE, expect_dir: bool) -> io::Result<()> {
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct written by `GetFileInformationByHandle`.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `handle` is an open Win32 file/directory handle and `info` is valid for writes.
    if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "refusing to operate on Windows symlink or reparse point",
        ));
    }
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if is_dir != expect_dir {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            if expect_dir {
                "expected directory handle, found regular file"
            } else {
                "expected regular file handle, found directory"
            },
        ));
    }
    Ok(())
}

/// Applies a protected (`PROTECTED_DACL_SECURITY_INFORMATION`) owner-only DACL directly to an open
/// handle via `SetSecurityInfo` (zero path TOCTOU).
fn set_protected_owner_only_dacl_on_handle(handle: HANDLE, is_dir: bool) -> io::Result<()> {
    verify_handle_not_reparse(handle, is_dir)?;
    let dacl = build_owner_only_dacl(is_dir)?;
    // SAFETY: `handle` is an open `SE_FILE_OBJECT` handle with `WRITE_DAC` and `dacl` is a valid ACL.
    let status = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl.as_acl_ptr(),
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_error_to_io(status));
    }
    Ok(())
}

/// Checks whether `dir` exists as a symlink/junction/reparse point (returning
/// [`ErrorKind::PermissionDenied`] if so). Returns `Ok(true)` if `dir` is a real directory,
/// `Ok(false)` if it does not exist, or an error otherwise.
pub(crate) fn check_not_symlink_or_reparse_dir(dir: &Path) -> io::Result<bool> {
    let normalized = maybe_to_extended_path(dir);
    let dir = normalized.as_path();
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing to use symlink or reparse-point directory '{}'",
                        dir.display()
                    ),
                ));
            }
            if meta.is_dir() {
                Ok(true)
            } else {
                Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    "target directory path exists and is not a directory",
                ))
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Ensures `dir` exists by creating any missing directories top-down with a protected owner-only
/// DACL (`SE_DACL_PROTECTED`, `[CurrentUser, SYSTEM]`, `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`).
///
/// Pre-existing real directories are left untouched (matching Unix `DirBuilder::recursive(true)`).
/// Refuses symlink, junction, and other reparse-point target directories.
pub(crate) fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    // Normalize paths approaching MAX_PATH to `\\?\` once up front so every
    // `fs::metadata`, `fs::symlink_metadata`, and `CreateDirectoryW` call sees
    // the exact same extended-length path on default Windows (`LongPathsEnabled = 0`).
    let normalized = maybe_to_extended_path(dir);
    let dir = normalized.as_path();

    if check_not_symlink_or_reparse_dir(dir)? {
        return Ok(());
    }

    let mut missing = Vec::new();
    let mut cur = dir;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if !meta.is_dir() && !fs::metadata(cur).is_ok_and(|m| m.is_dir()) {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        "ancestor path exists and is not a directory",
                    ));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != cur => {
                        cur = parent;
                    }
                    _ => break,
                }
            }
            Err(err) => return Err(err),
        }
    }

    missing.reverse();
    with_owner_only_security_attributes(true, |sa| {
        for subdir in &missing {
            let wide = encode_wide_nul(subdir)?;
            // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid security descriptor.
            if unsafe { CreateDirectoryW(wide.as_ptr(), sa) } == 0 {
                let err = io::Error::last_os_error();
                let already_exists = err.raw_os_error().and_then(|c| u32::try_from(c).ok())
                    == Some(ERROR_ALREADY_EXISTS);
                if already_exists && fs::metadata(subdir).is_ok_and(|m| m.is_dir()) {
                    continue;
                }
                return Err(err);
            }
        }
        Ok(())
    })
}

/// Opens an existing regular file for reading without following symlinks or reparse points
/// (`FILE_FLAG_OPEN_REPARSE_POINT` + handle verification via `GetFileInformationByHandle`).
pub(crate) fn open_no_follow_regular_file_read(path: &Path) -> io::Result<File> {
    let wide = encode_wide_nul(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following
    // symlinks or reparse points during open, and `verify_handle_not_reparse` inspects the opened
    // handle to eliminate any path-to-open TOCTOU window.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is an exclusively owned valid Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.cast::<c_void>()) };
    verify_handle_not_reparse(file.as_raw_handle().cast(), false)?;
    Ok(file)
}

/// Exclusively creates a brand-new regular file (`CREATE_NEW`, refusing symlinks/reparse points)
/// with an atomic protected owner-only DACL, returning the open writable [`File`].
pub(crate) fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    let wide = encode_wide_nul(path)?;
    with_owner_only_security_attributes(false, |sa| {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` is valid for the duration of the call.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_ALL,
                sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is a newly created, exclusively owned Win32 file handle.
        Ok(unsafe { File::from_raw_handle(handle.cast::<c_void>()) })
    })
}

/// Opens or creates a lock file for read+write (`OPEN_ALWAYS`, refusing symlinks/reparse points
/// and directories) with a protected owner-only `SECURITY_ATTRIBUTES` on creation and `WRITE_DAC`
/// requested so pre-existing lock files can be hardened once the exclusive lock is held.
///
/// Returns `(file, already_existed)`.
pub(crate) fn open_owner_only_lock_file(path: &Path) -> io::Result<(File, bool)> {
    let wide = encode_wide_nul(path)?;
    with_owner_only_security_attributes(false, |sa| {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` is valid for the duration of the call.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_DAC,
                FILE_SHARE_ALL,
                sa,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // Read `GetLastError()` immediately before any other Win32 call can overwrite it.
        let existed = io::Error::last_os_error()
            .raw_os_error()
            .and_then(|c| u32::try_from(c).ok())
            == Some(ERROR_ALREADY_EXISTS);

        // SAFETY: `handle` is an exclusively owned valid Win32 file handle.
        let file = unsafe { File::from_raw_handle(handle.cast::<c_void>()) };
        verify_handle_not_reparse(file.as_raw_handle().cast(), false)?;
        Ok((file, existed))
    })
}

/// Restricts an already-open regular [`File`] handle (opened with `WRITE_DAC`) to a protected
/// owner-only DACL via `SetSecurityInfo`.
pub(crate) fn restrict_open_file_handle(file: &File) -> io::Result<()> {
    set_protected_owner_only_dacl_on_handle(file.as_raw_handle().cast(), false)
}

/// Restricts an existing regular file at `path` to a protected owner-only DACL without following
/// symlinks or reparse points.
pub(crate) fn restrict_file_path(path: &Path) -> io::Result<()> {
    let wide = encode_wide_nul(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following
    // symlinks; `FILE_SHARE_ALL` allows hardening actively open SQLite WAL/SHM files.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let owned = OwnedHandle(handle);
    set_protected_owner_only_dacl_on_handle(owned.0, false)
}

/// Queries the security descriptor on an open handle via `GetSecurityInfo`.
#[allow(clippy::too_many_lines)]
fn query_handle_dacl(
    handle: HANDLE,
    user_sid: &OwnedSid,
    system_sid: &OwnedSid,
    admins_sid: &OwnedSid,
) -> Result<ParsedDaclInfo, WindowsDaclError> {
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl_ptr: *mut ACL = ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `handle` is an open handle with `READ_CONTROL`; `sd_ptr` is freed via `LocalAllocPtr`.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            &raw mut dacl_ptr,
            ptr::null_mut(),
            &raw mut sd_ptr,
        )
    };
    if status != ERROR_SUCCESS {
        if status == ERROR_INVALID_FUNCTION || status == ERROR_NOT_SUPPORTED {
            return Err(WindowsDaclError::Insecure {
                reason: "filesystem does not support Windows ACL security descriptors".to_owned(),
            });
        }
        return Err(WindowsDaclError::Io(win32_error_to_io(status)));
    }
    let _sd_guard = LocalAllocPtr(sd_ptr);

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    // SAFETY: `sd_ptr` is a valid security descriptor returned by `GetSecurityInfo`.
    if unsafe { GetSecurityDescriptorControl(sd_ptr, &raw mut control, &raw mut revision) } == 0 {
        return Err(WindowsDaclError::Io(io::Error::last_os_error()));
    }

    let dacl_present = (control & SE_DACL_PRESENT) != 0 && !dacl_ptr.is_null();
    let dacl_protected = (control & SE_DACL_PROTECTED) != 0;

    let is_allowed = |sid: PSID| -> bool {
        sid_equals(sid, user_sid.as_psid())
            || sid_equals(sid, system_sid.as_psid())
            || sid_equals(sid, admins_sid.as_psid())
    };

    let owner_info = if is_valid_sid(owner_sid) {
        Some((sid_to_string(owner_sid), is_allowed(owner_sid)))
    } else {
        None
    };

    let mut parsed_aces = Vec::new();
    if dacl_present {
        // SAFETY: `ACL_SIZE_INFORMATION` is a plain C struct populated by `GetAclInformation`.
        let mut size_info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        let info_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0);
        // SAFETY: `dacl_ptr` is a non-null ACL inside `sd_ptr` valid until `_sd_guard` drops.
        if unsafe {
            GetAclInformation(
                dacl_ptr,
                (&raw mut size_info).cast::<c_void>(),
                info_len,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(WindowsDaclError::Io(io::Error::last_os_error()));
        }

        for index in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `dacl_ptr` is valid and `index < size_info.AceCount`.
            if unsafe { GetAce(dacl_ptr, index, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(WindowsDaclError::Io(io::Error::last_os_error()));
            }
            // SAFETY: `GetAce` returns a pointer to an `ACE_HEADER` within `dacl_ptr`.
            let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
            let ace_size = usize::from(header.AceSize);
            let inherit_only = (u32::from(header.AceFlags) & INHERIT_ONLY_ACE) != 0;
            let ace_type_u32 = u32::from(header.AceType);

            let (policy_kind, mask, sid_str) = match ace_type_u32 {
                ACCESS_ALLOWED_ACE_TYPE => {
                    if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
                        return Err(WindowsDaclError::Insecure {
                            reason: "DACL contains truncated ACCESS_ALLOWED_ACE".to_owned(),
                        });
                    }
                    // SAFETY: `ace_size >= size_of::<ACCESS_ALLOWED_ACE>()` and `AceType == 0`.
                    let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                    let trustee_sid_ptr: PSID =
                        (&raw const ace.SidStart).cast::<c_void>().cast_mut();
                    let sid_offset = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
                    if !is_valid_sid(trustee_sid_ptr) {
                        return Err(WindowsDaclError::Insecure {
                            reason: "DACL contains ACCESS_ALLOWED_ACE with invalid SID".to_owned(),
                        });
                    }
                    // SAFETY: `trustee_sid_ptr` passed `IsValidSid`.
                    let sid_len =
                        usize::try_from(unsafe { GetLengthSid(trustee_sid_ptr) }).unwrap_or(0);
                    if sid_len == 0 || sid_offset.saturating_add(sid_len) > ace_size {
                        return Err(WindowsDaclError::Insecure {
                            reason: "DACL contains ACCESS_ALLOWED_ACE with out-of-bounds SID"
                                .to_owned(),
                        });
                    }
                    let sid_s = sid_to_string(trustee_sid_ptr);
                    let allowed = is_allowed(trustee_sid_ptr);
                    (
                        DaclAceKind::Allow {
                            trustee_allowed: allowed,
                            trustee_sid: sid_s.clone(),
                            access_mask: ace.Mask,
                        },
                        ace.Mask,
                        sid_s,
                    )
                }
                ACCESS_DENIED_ACE_TYPE => {
                    let (mask, sid_s) = if ace_size >= size_of::<ACCESS_DENIED_ACE>() {
                        // SAFETY: `ace_size >= size_of::<ACCESS_DENIED_ACE>()` and `AceType == 1`.
                        let ace = unsafe { &*(ace_ptr.cast::<ACCESS_DENIED_ACE>()) };
                        let trustee_sid_ptr: PSID =
                            (&raw const ace.SidStart).cast::<c_void>().cast_mut();
                        let sid_offset = size_of::<ACCESS_DENIED_ACE>() - size_of::<u32>();
                        let sid_s = if is_valid_sid(trustee_sid_ptr) {
                            // SAFETY: `trustee_sid_ptr` passed `IsValidSid`.
                            let sid_len = usize::try_from(unsafe { GetLengthSid(trustee_sid_ptr) })
                                .unwrap_or(0);
                            if sid_len > 0 && sid_offset.saturating_add(sid_len) <= ace_size {
                                sid_to_string(trustee_sid_ptr)
                            } else {
                                "<truncated-sid>".to_owned()
                            }
                        } else {
                            "<invalid-sid>".to_owned()
                        };
                        (ace.Mask, sid_s)
                    } else {
                        (0, "<truncated-deny-ace>".to_owned())
                    };
                    (DaclAceKind::Deny, mask, sid_s)
                }
                ACCESS_DENIED_OBJECT_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {
                    (DaclAceKind::Deny, 0, "<extended-deny-ace>".to_owned())
                }
                _ => (
                    DaclAceKind::Unsupported {
                        ace_type: header.AceType,
                    },
                    0,
                    format!("<unsupported-ace-type-{}>", header.AceType),
                ),
            };

            parsed_aces.push((
                DaclPolicyAce {
                    inherit_only,
                    kind: policy_kind,
                },
                WindowsAceInfo {
                    ace_type: header.AceType,
                    ace_flags: header.AceFlags,
                    access_mask: mask,
                    sid: sid_str,
                },
            ));
        }
    }

    Ok((dacl_present, dacl_protected, owner_info, parsed_aces))
}

/// Verifies on the already-opened [`File`] handle (zero path-to-open TOCTOU window) that the file
/// carries a valid, non-null Windows DACL restricting access strictly to `{CurrentUser, SYSTEM,
/// BUILTIN\Administrators}`.
pub(crate) fn verify_owner_only_file_dacl(file: &File) -> Result<(), WindowsDaclError> {
    let user_sid = current_user_sid().map_err(WindowsDaclError::Io)?;
    let system_sid = well_known_sid(WinLocalSystemSid).map_err(WindowsDaclError::Io)?;
    let admins_sid = well_known_sid(WinBuiltinAdministratorsSid).map_err(WindowsDaclError::Io)?;

    let (dacl_present, _dacl_protected, owner_info, parsed_aces) = query_handle_dacl(
        file.as_raw_handle().cast(),
        &user_sid,
        &system_sid,
        &admins_sid,
    )?;

    let policy_aces: Vec<DaclPolicyAce> = parsed_aces.into_iter().map(|(p, _)| p).collect();
    let owner_ref = owner_info.as_ref().map(|(s, ok)| (s.as_str(), *ok));

    evaluate_windows_dacl_policy(dacl_present, owner_ref, &policy_aces)
        .map_err(|reason| WindowsDaclError::Insecure { reason })
}

/// Reads a diagnostic [`WindowsDaclSnapshot`] for a file or directory at `path` without following
/// symlinks or reparse points (`FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`).
pub(crate) fn inspect_dacl(path: &Path) -> io::Result<WindowsDaclSnapshot> {
    let wide = encode_wide_nul(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_BACKUP_SEMANTICS` allows opening
    // directories as well as files, and `FILE_FLAG_OPEN_REPARSE_POINT` avoids following symlinks.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let owned = OwnedHandle(handle);

    let user_sid = current_user_sid()?;
    let system_sid = well_known_sid(WinLocalSystemSid)?;
    let admins_sid = well_known_sid(WinBuiltinAdministratorsSid)?;
    let current_user_str = sid_to_string(user_sid.as_psid());

    let (dacl_present, dacl_protected, owner_info, parsed_aces) =
        query_handle_dacl(owned.0, &user_sid, &system_sid, &admins_sid).map_err(
            |err| match err {
                WindowsDaclError::Io(io_err) => io_err,
                WindowsDaclError::Insecure { reason } => {
                    io::Error::new(ErrorKind::Unsupported, reason)
                }
            },
        )?;

    Ok(WindowsDaclSnapshot {
        dacl_present,
        dacl_protected,
        owner_sid: owner_info.map_or_else(|| "<invalid-sid>".to_owned(), |(s, _)| s),
        current_user_sid: current_user_str,
        aces: parsed_aces.into_iter().map(|(_, info)| info).collect(),
    })
}
