//! OneDrive / SharePoint filename and UTF-16 path validation tests (`docs/specs/onedrive.md` §5.2).

use sumsync_model::{EntryKind, RelPath};
use sumsync_onedrive::{
    ONEDRIVE_FORBIDDEN_CHARS, ONEDRIVE_MAX_COMPONENT_UTF16, ONEDRIVE_MAX_PATH_UTF16,
    OneDrivePathError, full_onedrive_utf16_len, onedrive_personal_capabilities, utf16_len,
    validate_onedrive_component, validate_onedrive_path, validate_onedrive_path_with_caps,
};
use sumsync_storage::StorageError;

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid test RelPath")
}

#[test]
fn rejects_all_forbidden_characters_and_control_characters() {
    for bad in ONEDRIVE_FORBIDDEN_CHARS.chars() {
        let name = format!("file{bad}name.txt");
        let err = validate_onedrive_component(&name).expect_err("must reject forbidden char");
        assert_eq!(
            err,
            OneDrivePathError::ForbiddenChar {
                component: name,
                ch: bad,
            }
        );
    }

    // All ASCII control characters 0x00..=0x1F must be rejected.
    for code in 0u8..=0x1F {
        let ch = char::from(code);
        let name = format!("bad{ch}name.txt");
        let err = validate_onedrive_component(&name).expect_err("must reject control char");
        assert_eq!(
            err,
            OneDrivePathError::ControlChar {
                component: name,
                code_point: u32::from(code),
            }
        );
    }

    // Backslash is valid in POSIX RelPath but MUST be rejected for OneDrive.
    let backslash_path = rel(r"folder\name.txt");
    assert!(matches!(
        validate_onedrive_path(&backslash_path, EntryKind::File, 0),
        Err(OneDrivePathError::ForbiddenChar { ch: '\\', .. })
    ));
}

#[test]
fn rejects_leading_whitespace_trailing_whitespace_and_trailing_dot() {
    for leading in [" report.txt", "\u{00A0}report.txt", "  dir"] {
        assert!(matches!(
            validate_onedrive_component(leading),
            Err(OneDrivePathError::LeadingWhitespace { .. })
        ));
    }

    for trailing in ["report.txt ", "report.txt\u{00A0}", "report.", "dir.."] {
        assert!(matches!(
            validate_onedrive_component(trailing),
            Err(OneDrivePathError::TrailingWhitespaceOrDot { .. })
        ));
    }

    // Nested component with trailing dot must be rejected even if leaf is clean.
    assert!(matches!(
        validate_onedrive_path(&rel("bad./clean.txt"), EntryKind::File, 0),
        Err(OneDrivePathError::TrailingWhitespaceOrDot { .. })
    ));

    // Leading dot (non-reserved dotfiles) and internal spaces are allowed.
    assert!(validate_onedrive_path(&rel(".gitignore"), EntryKind::File, 0).is_ok());
    assert!(validate_onedrive_path(&rel("My Folder/My File.txt"), EntryKind::File, 0).is_ok());
}

#[test]
fn rejects_office_temp_lock_prefix_and_vti_substring() {
    for lock in ["~$Document.docx", "~$Book1.xlsx", "~$"] {
        assert!(matches!(
            validate_onedrive_component(lock),
            Err(OneDrivePathError::OfficeTempPrefix { .. })
        ));
    }
    assert!(matches!(
        validate_onedrive_path(&rel("Docs/~$Notes.docx"), EntryKind::File, 0),
        Err(OneDrivePathError::OfficeTempPrefix { .. })
    ));

    // Lone tilde or tilde-without-dollar is permitted.
    assert!(validate_onedrive_component("~backup.txt").is_ok());

    for vti in ["_vti_", "_vti_cnf", "foo_vti_bar.txt", "prefix_VTI_suffix"] {
        assert!(matches!(
            validate_onedrive_component(vti),
            Err(OneDrivePathError::ForbiddenSubstring {
                substring: "_vti_",
                ..
            })
        ));
    }
    assert!(matches!(
        validate_onedrive_path(&rel("site/_VTI_bin/index.html"), EntryKind::File, 0),
        Err(OneDrivePathError::ForbiddenSubstring {
            substring: "_vti_",
            ..
        })
    ));
}

#[test]
fn rejects_reserved_names_exact_and_stem_and_root_forms_folder() {
    let mut device_names = vec![
        "CON".to_owned(),
        "PRN".to_owned(),
        "AUX".to_owned(),
        "NUL".to_owned(),
    ];
    for digit in 0..=9 {
        device_names.push(format!("COM{digit}"));
        device_names.push(format!("LPT{digit}"));
    }

    for name in &device_names {
        let lower = name.to_ascii_lowercase();
        for variant in [
            name.clone(),
            lower.clone(),
            format!("{name}.txt"),
            format!("{lower}.tar.gz"),
            format!("{name} .txt"),
        ] {
            assert!(
                matches!(
                    validate_onedrive_component(&variant),
                    Err(OneDrivePathError::ReservedName { .. })
                ),
                "expected reserved rejection for '{variant}'"
            );
        }
    }

    // Valid non-reserved lookalikes
    for ok in [
        "CON1.txt",
        "CONSOLE.log",
        "PRN1",
        "COM10.txt",
        "LPT10",
        "my_con.txt",
        "file.con",
        ".lockfile",
        "my_desktop.ini",
    ] {
        assert!(
            validate_onedrive_component(ok).is_ok(),
            "unexpected rejection for '{ok}'"
        );
    }

    // Exact OneDrive reserved names
    for reserved in [
        ".lock",
        ".LOCK",
        "desktop.ini",
        "DESKTOP.INI",
        "Desktop.Ini",
    ] {
        assert!(matches!(
            validate_onedrive_component(reserved),
            Err(OneDrivePathError::ReservedName { .. })
        ));
    }

    // Root-level `forms` folder rules (SharePoint/OneDrive)
    assert_eq!(
        validate_onedrive_path(&rel("forms"), EntryKind::Directory, 0),
        Err(OneDrivePathError::ReservedRootFormsFolder)
    );
    assert_eq!(
        validate_onedrive_path(&rel("FORMS/template.docx"), EntryKind::File, 0),
        Err(OneDrivePathError::ReservedRootFormsFolder)
    );
    // Top-level file named `forms` is allowed, nested `sub/forms` folder is allowed,
    // and `forms` under a non-root subfolder sync prefix is allowed.
    assert!(validate_onedrive_path(&rel("forms"), EntryKind::File, 0).is_ok());
    assert!(validate_onedrive_path(&rel("sub/forms"), EntryKind::Directory, 0).is_ok());
    assert!(validate_onedrive_path(&rel("forms"), EntryKind::Directory, 10).is_ok());
}

#[test]
fn enforces_400_utf16_full_path_limit_without_off_by_one_and_handles_surrogate_pairs() {
    // 1. root_prefix_len == 0: exact 400 UTF-16 code units MUST be allowed (no off-by-one!).
    let seg_200 = "a".repeat(200);
    let seg_199 = "b".repeat(199);
    let exact_400 = rel(&format!("{seg_200}/{seg_199}"));
    assert_eq!(full_onedrive_utf16_len(&exact_400, 0), 400);
    assert!(validate_onedrive_path(&exact_400, EntryKind::File, 0).is_ok());

    let seg_200_b = "b".repeat(200);
    let over_401 = rel(&format!("{seg_200}/{seg_200_b}"));
    assert_eq!(full_onedrive_utf16_len(&over_401, 0), 401);
    assert_eq!(
        validate_onedrive_path(&over_401, EntryKind::File, 0),
        Err(OneDrivePathError::PathTooLong {
            full_utf16_len: 401,
            max_utf16_len: ONEDRIVE_MAX_PATH_UTF16,
        })
    );

    // 2. root_prefix_len > 0: accounts for the single '/' separator (`root_prefix_len + 1 + rel_len`).
    let prefix_len = utf16_len("Documents/Sync"); // 14 UTF-16 code units
    assert_eq!(prefix_len, 14);
    // Remaining budget: 400 - 14 - 1 = 385 UTF-16 code units -> 200 + 1 + 184 = 385.
    let seg_184 = "c".repeat(184);
    let exact_with_prefix = rel(&format!("{seg_200}/{seg_184}"));
    assert_eq!(full_onedrive_utf16_len(&exact_with_prefix, prefix_len), 400);
    let caps = onedrive_personal_capabilities(prefix_len);
    assert_eq!(caps.full_remote_utf16_len(&exact_with_prefix), 400);
    assert!(validate_onedrive_path_with_caps(&exact_with_prefix, EntryKind::File, &caps).is_ok());

    let seg_185 = "c".repeat(185);
    let over_with_prefix = rel(&format!("{seg_200}/{seg_185}"));
    assert_eq!(full_onedrive_utf16_len(&over_with_prefix, prefix_len), 401);
    assert_eq!(
        validate_onedrive_path_with_caps(&over_with_prefix, EntryKind::File, &caps),
        Err(OneDrivePathError::PathTooLong {
            full_utf16_len: 401,
            max_utf16_len: ONEDRIVE_MAX_PATH_UTF16,
        })
    );

    // 3. Surrogate pairs (emoji = 2 UTF-16 code units each):
    // 100 emojis (200 UTF-16) + '/' (1) + 99 emojis (198 UTF-16) + 'x' (1) = 400 UTF-16!
    let emoji_100 = "😀".repeat(100);
    let emoji_99 = "😀".repeat(99);
    let emoji_exact_400 = rel(&format!("{emoji_100}/{emoji_99}x"));
    assert_eq!(full_onedrive_utf16_len(&emoji_exact_400, 0), 400);
    assert!(validate_onedrive_path(&emoji_exact_400, EntryKind::File, 0).is_ok());

    let emoji_over_401 = rel(&format!("{emoji_100}/{emoji_99}xy"));
    assert_eq!(full_onedrive_utf16_len(&emoji_over_401, 0), 401);
    assert_eq!(
        validate_onedrive_path(&emoji_over_401, EntryKind::File, 0),
        Err(OneDrivePathError::PathTooLong {
            full_utf16_len: 401,
            max_utf16_len: ONEDRIVE_MAX_PATH_UTF16,
        })
    );

    // 4. Per-component 255 UTF-16 code unit limit.
    let comp_255 = format!("{}a", "😀".repeat(127)); // 254 + 1 = 255 UTF-16
    assert_eq!(utf16_len(&comp_255), ONEDRIVE_MAX_COMPONENT_UTF16);
    assert!(validate_onedrive_component(&comp_255).is_ok());

    let comp_256 = "😀".repeat(128); // 256 UTF-16
    assert_eq!(utf16_len(&comp_256), 256);
    assert_eq!(
        validate_onedrive_component(&comp_256),
        Err(OneDrivePathError::ComponentTooLong {
            component: comp_256,
            utf16_len: 256,
            max_utf16_len: ONEDRIVE_MAX_COMPONENT_UTF16,
        })
    );
}

#[test]
fn path_error_converts_to_permanent_storage_error() {
    let err = validate_onedrive_component("CON.txt").expect_err("CON.txt invalid");
    let storage_err: StorageError = err.into();
    assert!(matches!(storage_err, StorageError::Permanent(_)));
}
