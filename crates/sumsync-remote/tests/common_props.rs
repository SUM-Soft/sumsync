//! Property-based tests for the shared remote safety helpers (`sumsync-remote::common`):
//! profile-name validation, zero-credential URI grammar, and NFC sibling collision detection
//! (Invariants **I6** / **I11** support, `docs/specs/remote.md` §8.2.1 / §8.3.3).

use std::collections::BTreeSet;

use proptest::{collection, prelude::*};
use sumsync_model::{RelPath, ScanIssue};
use sumsync_remote::common::{
    RemoteConfigError, RemoteProtocol, is_system_scan_entry, normalize_sibling_names,
    parse_remote_uri, validate_profile_name,
};

/// Generates raw sibling directory names for one scanned directory.
///
/// Names are printable ASCII without `/` or NUL. Listings mix plain names with guaranteed
/// NFC/NFD collision pairs (`Café` U+00E9 vs `Cafe` + combining acute U+0301) and degenerate
/// byte-identical pairs so collision bookkeeping is exercised exhaustively.
fn raw_sibling_names() -> impl Strategy<Value = Vec<String>> {
    let suffix = "[ -~]{0,8}".prop_filter("no '/' in suffix", |s| !s.contains('/'));

    // A group is one of: a single plain name, a single NFC name, an NFC+NFD collision pair
    // (either order), or a degenerate byte-identical pair.
    let group = prop_oneof![
        suffix.clone().prop_map(|s| vec![format!("Cafe{s}")]),
        suffix.clone().prop_map(|s| vec![format!("Caf\u{e9}{s}")]),
        suffix
            .clone()
            .prop_map(|s| { vec![format!("Caf\u{e9}{s}"), format!("Cafe\u{301}{s}")] }),
        suffix
            .clone()
            .prop_map(|s| { vec![format!("Cafe\u{301}{s}"), format!("Caf\u{e9}{s}")] }),
        suffix.prop_map(|s| {
            let name = format!("Cafe{s}");
            vec![name.clone(), name]
        }),
    ];

    // A directory listing is 0..=6 groups flattened into sibling names.
    collection::vec(group, 0..=6)
        .prop_map(|groups| groups.into_iter().flatten().collect::<Vec<String>>())
}

proptest! {
    /// **Profile-name grammar:** `validate_profile_name` accepts exactly the ASCII strings
    /// matching `[A-Za-z0-9._-]{1,64}` excluding the reserved names `.` and `..`.
    #[test]
    fn profile_name_matches_grammar(name in "[\\x20-\\x7E]{0,80}") {
        let grammar_ok = !name.is_empty()
            && name.chars().count() <= 64
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            && name != "."
            && name != "..";
        let result = validate_profile_name(&name);
        let label = format!("name={name:?}");
        prop_assert_eq!(result.is_ok(), grammar_ok, "{}", label);
    }

    /// **Zero-credential URI grammar:** every URI whose authority carries embedded
    /// credentials (`<user>:<password>@`) is rejected with `EmbeddedCredentials` (never any
    /// other variant, and never echoing the credentials). User/password use uppercase +
    /// digits only so they can never be substrings of the (lowercase) error template.
    #[test]
    fn embedded_credentials_always_rejected(
        proto in prop_oneof![Just("sftp"), Just("webdav"), Just("s3"), Just("smb")],
        user in "[QWXZ0-9]{3,10}",
        password in "[QWXZ0-9]{3,10}",
        host in "[a-z0-9.-]{1,20}",
        root in prop_oneof![Just(""), Just("/docs"), Just("/a/b")],
    ) {
        let uri = format!("{proto}://{user}:{password}@{host}{root}");
        let err = parse_remote_uri(&uri).expect_err("embedded credentials must be rejected");
        prop_assert!(matches!(err, RemoteConfigError::EmbeddedCredentials));
        let msg = err.to_string();
        prop_assert!(!msg.contains(&user), "leaked user in: {}", msg);
        prop_assert!(!msg.contains(&password), "leaked password in: {}", msg);
    }

    /// **URI round-trip:** well-formed zero-credential URIs parse into the expected
    /// protocol/profile/root.
    #[test]
    fn wellformed_uris_parse(
        proto in prop_oneof![
            Just(RemoteProtocol::Sftp),
            Just(RemoteProtocol::WebDav),
            Just(RemoteProtocol::S3),
            Just(RemoteProtocol::Smb)
        ],
        profile in "[A-Za-z0-9._-]{1,64}".prop_filter("not reserved", |p| p != "." && p != ".."),
        root_segments in prop_oneof![
            Just(Vec::<String>::new()),
            collection::vec("[A-Za-z0-9]{1,10}", 1..=3),
        ],
    ) {
        let uri = if root_segments.is_empty() {
            format!("{}://{profile}", proto.as_str())
        } else {
            format!("{}://{profile}/{}", proto.as_str(), root_segments.join("/"))
        };
        let parsed = parse_remote_uri(&uri).unwrap_or_else(|err| panic!("{uri}: {err}"));
        prop_assert_eq!(parsed.protocol, proto);
        prop_assert_eq!(parsed.profile, profile);
        if root_segments.is_empty() {
            prop_assert!(parsed.root_path.is_none());
        } else {
            let expected = RelPath::new(root_segments.join("/")).unwrap();
            prop_assert_eq!(parsed.root_path, Some(expected));
        }
    }

    /// **NFC collision detection (I6/I11):** for any sibling listing,
    /// 1. every member of a colliding NFC group is omitted from `unique`,
    /// 2. every emitted collision issue lists >= 2 raw names that all normalize to the
    ///    issue's `normalized_path`,
    /// 3. output is order-invariant (reversing the input never changes the result), and
    /// 4. every kept entry's NFC form equals its `unique` key (pairwise distinct).
    #[test]
    fn nfc_collisions_omit_all_members(names in raw_sibling_names()) {
        let result = normalize_sibling_names(names.iter().map(String::as_str));

        // (1) + (2): collision groups fully omitted and fully described.
        for issue in &result.issues {
            if let ScanIssue::NormalizationCollision {
                normalized_path,
                raw_names,
            } = issue
            {
                prop_assert!(raw_names.len() >= 2);
                for raw in raw_names {
                    let normalized = RelPath::new(raw.as_str()).unwrap();
                    prop_assert_eq!(normalized.as_str(), normalized_path.as_str());
                    // Colliding raw names are NEVER kept in `unique`.
                    prop_assert!(!result.unique.contains_key(&normalized));
                }
            }
        }

        // (3): order invariance.
        let mut reversed = names.clone();
        reversed.reverse();
        let reversed_result = normalize_sibling_names(reversed.iter().map(String::as_str));
        prop_assert_eq!(&result, &reversed_result);

        // (4): kept entries normalize exactly to their keys.
        for (key, raw) in &result.unique {
            let normalized = RelPath::new(raw.as_str()).unwrap();
            prop_assert_eq!(normalized.as_str(), key.as_str());
        }
    }

    /// **System scan skipping:** reserved temp prefixes and the configured version folder are
    /// always skipped; unrelated user names are never skipped.
    #[test]
    fn system_entries_are_skipped(
        version_folder in "[a-z]{1,10}",
        job8 in "[a-z0-9]{8}",
        op in "[a-z0-9]{1,10}",
    ) {
        let default_versions = ".sumsync-versions";
        prop_assert!(is_system_scan_entry(default_versions, default_versions));

        let tmp_entry = format!(".sumsync.tmp.{job8}.{op}");
        prop_assert!(is_system_scan_entry(&tmp_entry, default_versions));
        let case_entry = format!(".sumsync.case.{job8}.{op}");
        prop_assert!(is_system_scan_entry(&case_entry, default_versions));
        let swap_entry = format!(".sumsync.swap.{job8}.{op}");
        prop_assert!(is_system_scan_entry(&swap_entry, default_versions));

        let custom_folder_entry = version_folder.clone();
        prop_assert!(is_system_scan_entry(&custom_folder_entry, &version_folder));

        // A plain user file is never a system entry, even under a custom version folder.
        prop_assert!(!is_system_scan_entry("photos/cat.jpg", &version_folder));
    }

    /// **NFC normalization idempotence:** re-normalizing the kept unique names never
    /// re-collides, and kept keys are pairwise distinct.
    #[test]
    fn nfc_normalization_is_idempotent(names in raw_sibling_names()) {
        let first = normalize_sibling_names(names.iter().map(String::as_str));
        let unique_names: Vec<String> = first.unique.values().cloned().collect();
        let second = normalize_sibling_names(unique_names.iter().map(String::as_str));
        prop_assert!(
            second.issues.is_empty(),
            "kept entries re-collided: {:?}",
            second.issues
        );

        let mut kept_keys: BTreeSet<&RelPath> = BTreeSet::new();
        for key in first.unique.keys() {
            prop_assert!(kept_keys.insert(key), "duplicate kept key: {key}");
        }
    }
}
