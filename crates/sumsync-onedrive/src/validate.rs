//! Complete OneDrive / SharePoint filename and decoded UTF-16 path validation
//! (`docs/specs/onedrive.md` §5.2).

use sumsync_model::{EndpointCapabilities, EntryKind, RelPath};
use sumsync_storage::StorageError;

/// Maximum full decoded drive-relative path length in UTF-16 code units on OneDrive/SharePoint.
pub const ONEDRIVE_MAX_PATH_UTF16: usize = 400;

/// Maximum individual path component length in UTF-16 code units on OneDrive/SharePoint.
pub const ONEDRIVE_MAX_COMPONENT_UTF16: usize = 255;

/// Characters forbidden in any OneDrive/SharePoint filename component.
pub const ONEDRIVE_FORBIDDEN_CHARS: &str = "\"*:<>?/\\|";

/// Structured validation errors for OneDrive / SharePoint filenames and paths.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OneDrivePathError {
    /// Path component is empty.
    #[error("path component must not be empty")]
    EmptyComponent,

    /// Full decoded drive-relative path exceeds 400 UTF-16 code units.
    #[error(
        "full decoded OneDrive path length ({full_utf16_len} UTF-16 code units) exceeds limit ({max_utf16_len})"
    )]
    PathTooLong {
        full_utf16_len: usize,
        max_utf16_len: usize,
    },

    /// Single path component exceeds 255 UTF-16 code units.
    #[error(
        "path component '{component}' length ({utf16_len} UTF-16 code units) exceeds limit ({max_utf16_len})"
    )]
    ComponentTooLong {
        component: String,
        utf16_len: usize,
        max_utf16_len: usize,
    },

    /// Component contains an ASCII control character in `0x00..=0x1F`.
    #[error("path component '{component}' contains forbidden control character U+{code_point:04X}")]
    ControlChar { component: String, code_point: u32 },

    /// Component contains one of the forbidden characters `" * : < > ? / \ |`.
    #[error("path component '{component}' contains forbidden OneDrive character '{ch}'")]
    ForbiddenChar { component: String, ch: char },

    /// Component starts with leading whitespace.
    #[error("path component '{component}' starts with forbidden leading whitespace")]
    LeadingWhitespace { component: String },

    /// Component ends with trailing whitespace or `.`.
    #[error("path component '{component}' ends with forbidden trailing whitespace or '.'")]
    TrailingWhitespaceOrDot { component: String },

    /// Component starts with the Microsoft Office temporary lock prefix `~$`.
    #[error("path component '{component}' starts with forbidden Office lock prefix '~$'")]
    OfficeTempPrefix { component: String },

    /// Component contains the forbidden SharePoint/OneDrive substring `_vti_`.
    #[error("path component '{component}' contains forbidden substring '{substring}'")]
    ForbiddenSubstring {
        component: String,
        substring: &'static str,
    },

    /// Component matches a reserved Windows/OneDrive name (exact or stem before first `.`).
    #[error("path component '{component}' is a reserved OneDrive filename")]
    ReservedName { component: String },

    /// Root-level `forms` folder is reserved on SharePoint/OneDrive document libraries.
    #[error("root-level 'forms' folder is reserved on OneDrive/SharePoint")]
    ReservedRootFormsFolder,
}

impl From<OneDrivePathError> for StorageError {
    fn from(err: OneDrivePathError) -> Self {
        Self::Permanent(err.to_string())
    }
}

/// Counts the number of UTF-16 code units in `s` (surrogate pairs count as 2).
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Computes the full decoded OneDrive drive-relative path length in UTF-16 code units,
/// avoiding an off-by-one separator when `root_prefix_len == 0` (`docs/specs/onedrive.md` §5.2).
pub fn full_onedrive_utf16_len(path: &RelPath, root_prefix_len: usize) -> usize {
    let rel_len = utf16_len(path.as_str());
    if root_prefix_len == 0 {
        rel_len
    } else {
        root_prefix_len + 1 + rel_len
    }
}

/// Validates a single OneDrive/SharePoint filename component (excluding root-position rules
/// such as the root-level `forms` folder).
pub fn validate_onedrive_component(component: &str) -> Result<(), OneDrivePathError> {
    if component.is_empty() {
        return Err(OneDrivePathError::EmptyComponent);
    }

    let comp_len = utf16_len(component);
    if comp_len > ONEDRIVE_MAX_COMPONENT_UTF16 {
        return Err(OneDrivePathError::ComponentTooLong {
            component: component.to_owned(),
            utf16_len: comp_len,
            max_utf16_len: ONEDRIVE_MAX_COMPONENT_UTF16,
        });
    }

    if let Some(ctrl) = component.chars().find(|&c| (c as u32) <= 0x1F) {
        return Err(OneDrivePathError::ControlChar {
            component: component.to_owned(),
            code_point: ctrl as u32,
        });
    }

    if let Some(bad) = component
        .chars()
        .find(|&c| ONEDRIVE_FORBIDDEN_CHARS.contains(c))
    {
        return Err(OneDrivePathError::ForbiddenChar {
            component: component.to_owned(),
            ch: bad,
        });
    }

    if component.starts_with(char::is_whitespace) {
        return Err(OneDrivePathError::LeadingWhitespace {
            component: component.to_owned(),
        });
    }

    if component.ends_with('.') || component.ends_with(char::is_whitespace) {
        return Err(OneDrivePathError::TrailingWhitespaceOrDot {
            component: component.to_owned(),
        });
    }

    if component.starts_with("~$") {
        return Err(OneDrivePathError::OfficeTempPrefix {
            component: component.to_owned(),
        });
    }

    let lower = component.to_ascii_lowercase();
    if lower.contains("_vti_") {
        return Err(OneDrivePathError::ForbiddenSubstring {
            component: component.to_owned(),
            substring: "_vti_",
        });
    }

    if lower == ".lock" || lower == "desktop.ini" || is_reserved_device_name(component) {
        return Err(OneDrivePathError::ReservedName {
            component: component.to_owned(),
        });
    }

    Ok(())
}

/// Validates a full [`RelPath`] against all OneDrive/SharePoint filename and UTF-16 path-length
/// rules (`docs/specs/onedrive.md` §5.2).
pub fn validate_onedrive_path(
    path: &RelPath,
    kind: EntryKind,
    root_prefix_len: usize,
) -> Result<(), OneDrivePathError> {
    let full_len = full_onedrive_utf16_len(path, root_prefix_len);
    if full_len > ONEDRIVE_MAX_PATH_UTF16 {
        return Err(OneDrivePathError::PathTooLong {
            full_utf16_len: full_len,
            max_utf16_len: ONEDRIVE_MAX_PATH_UTF16,
        });
    }

    let depth = path.depth();
    for (seg_idx, seg) in path.segments().enumerate() {
        validate_onedrive_component(seg)?;

        if root_prefix_len == 0
            && seg_idx == 0
            && seg.eq_ignore_ascii_case("forms")
            && (depth > 1 || kind == EntryKind::Directory)
        {
            return Err(OneDrivePathError::ReservedRootFormsFolder);
        }
    }

    Ok(())
}

/// Validates a [`RelPath`] using the `root_prefix_len` and `max_path_len` from `caps`.
pub fn validate_onedrive_path_with_caps(
    path: &RelPath,
    kind: EntryKind,
    caps: &EndpointCapabilities,
) -> Result<(), OneDrivePathError> {
    if let Some(max_path_len) = caps.max_path_len {
        let full_len = caps.full_remote_utf16_len(path);
        if full_len > max_path_len {
            return Err(OneDrivePathError::PathTooLong {
                full_utf16_len: full_len,
                max_utf16_len: max_path_len,
            });
        }
    }
    validate_onedrive_path(path, kind, caps.root_prefix_len)
}

fn is_reserved_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
