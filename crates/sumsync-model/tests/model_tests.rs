use std::collections::{BTreeMap, BTreeSet, HashSet};

use proptest::prelude::*;
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CaseFoldingMode, CompareMethod, CompareOutcome,
    ConfigError, Conflict, ConflictKind, ConflictPolicy, ContentHash, DecisionReason, DeltaBatch,
    DeltaItem, DiffPlan, DirectoryPruneDecision, EndpointCapabilities, EndpointSnapshot, EntryKind,
    ExecutionEvent, ExpectedEntryState, FileEntry, FilterDecision, FilterError, FilterRules,
    HashAlgorithm, HashError, HashStrength, IssueScope, IssueSeverity, JobConfig, JournalStatus,
    OverrideRequirement, PathDecision, PathError, PlanIssue, PlanIssueKind, RelPath,
    RemoteItemMetadata, SafetyPolicy, SafetyViolation, ScanIssue, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};

#[test]
fn relpath_rejects_invalid_inputs() {
    assert_eq!(RelPath::new(""), Err(PathError::Empty));
    assert_eq!(RelPath::new("/"), Err(PathError::LeadingOrTrailingSlash));
    assert_eq!(
        RelPath::new("/leading/path"),
        Err(PathError::LeadingOrTrailingSlash)
    );
    assert_eq!(
        RelPath::new("trailing/slash/"),
        Err(PathError::LeadingOrTrailingSlash)
    );
    assert_eq!(RelPath::new("a//b"), Err(PathError::EmptySegment));
    assert_eq!(RelPath::new("a///b"), Err(PathError::EmptySegment));
    assert_eq!(RelPath::new("."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new(".."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("./a"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("../secret.txt"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/./b"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/../b"), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a/.."), Err(PathError::DotSegment));
    assert_eq!(RelPath::new("a\0b"), Err(PathError::NulByte));
    assert_eq!(RelPath::new("dir/file\0.txt"), Err(PathError::NulByte));
}

#[test]
fn relpath_accepts_valid_names_and_handles_backslashes_explicitly() {
    assert_eq!(RelPath::new(".gitignore").unwrap().as_str(), ".gitignore");
    assert_eq!(RelPath::new("..hidden").unwrap().as_str(), "..hidden");
    assert_eq!(
        RelPath::new("a.b/c..d.txt").unwrap().as_str(),
        "a.b/c..d.txt"
    );

    // Strict constructor preserves literal '\' (legal on Linux ext4; caught by remote validators).
    let posix_literal = RelPath::new(r"weird\name.txt").unwrap();
    assert_eq!(posix_literal.depth(), 1);
    assert_eq!(posix_literal.file_name(), r"weird\name.txt");

    // Explicit Windows/SMB separator converter splits '\' into '/'.
    let from_win = RelPath::from_slash_or_backslash(r"Docs\Work\Report.pdf").unwrap();
    assert_eq!(from_win.as_str(), "Docs/Work/Report.pdf");
    assert_eq!(from_win.depth(), 3);
}

#[test]
fn relpath_from_segments_validates_every_segment() {
    let p = RelPath::from_segments(["docs", "2026", "notes.md"]).unwrap();
    assert_eq!(p.as_str(), "docs/2026/notes.md");

    let empty: [&str; 0] = [];
    assert_eq!(RelPath::from_segments(empty), Err(PathError::Empty));
    assert_eq!(
        RelPath::from_segments(["a", "", "b"]),
        Err(PathError::EmptySegment)
    );
    assert_eq!(
        RelPath::from_segments(["a", "..", "b"]),
        Err(PathError::DotSegment)
    );
    assert_eq!(
        RelPath::from_segments(["a", "b\0c"]),
        Err(PathError::NulByte)
    );
    assert!(matches!(
        RelPath::from_segments(["a", "b/c"]),
        Err(PathError::InvalidSegment { .. })
    ));
}

#[test]
fn relpath_normalizes_unicode_to_nfc_consistently() {
    let nfd = RelPath::new("Cafe\u{0301}/Re\u{0301}sume\u{0301}.pdf").unwrap();
    let nfc = RelPath::new("Caf\u{00e9}/R\u{00e9}sum\u{00e9}.pdf").unwrap();

    assert_eq!(nfd, nfc);
    assert_eq!(nfd.as_str(), "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.pdf");

    let mut set = HashSet::new();
    set.insert(nfd);
    assert!(set.contains(&nfc));

    // Serde deserialization must validate and NFC-normalize untrusted input.
    let from_json: RelPath = serde_json::from_str("\"Cafe\\u0301/file.txt\"").unwrap();
    assert_eq!(from_json.as_str(), "Caf\u{00e9}/file.txt");

    assert!(serde_json::from_str::<RelPath>("\"../escape\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"/absolute\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"\"").is_err());
}

#[test]
fn relpath_full_unicode_case_folding_via_icu_casemap() {
    let upper = RelPath::new("Readme.md").unwrap();
    let lower = RelPath::new("readme.md").unwrap();
    assert_eq!(upper.case_folded_full(), lower.case_folded_full());

    // Accented Latin across NFC/NFD + case
    let cafe_upper = RelPath::new("CAF\u{00c9}/DOC.TXT").unwrap();
    let cafe_nfd = RelPath::new("Cafe\u{0301}/doc.txt").unwrap();
    assert_eq!(cafe_upper.case_folded_full(), cafe_nfd.case_folded_full());

    // German sharp S (ß / ẞ / SS)
    let strasse_eszett = RelPath::new("Stra\u{00df}e.txt").unwrap();
    let strasse_cap_eszett = RelPath::new("STRA\u{1e9e}E.txt").unwrap();
    let strasse_ss = RelPath::new("STRASSE.txt").unwrap();
    assert_eq!(strasse_eszett.case_folded_full(), "strasse.txt");
    assert_eq!(strasse_cap_eszett.case_folded_full(), "strasse.txt");
    assert_eq!(strasse_ss.case_folded_full(), "strasse.txt");

    // Greek final sigma (ς -> σ) vs capital sigma (Σ -> σ)
    let greek_upper = RelPath::new("\u{038c}\u{0394}\u{039f}\u{03a3}.txt").unwrap(); // ΌΔΟΣ
    let greek_lower = RelPath::new("\u{03cc}\u{03b4}\u{03bf}\u{03c2}.txt").unwrap(); // όδος
    assert_eq!(
        greek_upper.case_folded_full(),
        greek_lower.case_folded_full()
    );
    assert_eq!(
        greek_upper.case_folded_simple(),
        greek_lower.case_folded_simple()
    );

    // Turkish dotted/dotless I (İ / ı / I / i)
    let turkish_dotted_cap = RelPath::new("\u{0130}stanbul.txt").unwrap(); // İ
    let turkish_dotless_low = RelPath::new("\u{0131}stanbul.txt").unwrap(); // ı
    let ascii_cap_i = RelPath::new("Istanbul.txt").unwrap();
    let ascii_low_i = RelPath::new("istanbul.txt").unwrap();
    assert_eq!(
        turkish_dotted_cap.case_folded_full(),
        "i\u{0307}stanbul.txt"
    );
    assert_eq!(
        turkish_dotted_cap.case_folded_simple(),
        "\u{0130}stanbul.txt"
    );
    assert_eq!(
        turkish_dotless_low.case_folded_full(),
        turkish_dotless_low.case_folded_simple()
    );
    assert_eq!(
        ascii_cap_i.case_folded_full(),
        ascii_low_i.case_folded_full()
    );
    assert_eq!(
        ascii_cap_i.case_folded_simple(),
        ascii_low_i.case_folded_simple()
    );

    // Georgian Mtavruli (Unicode 11+: Ა U+1C90 -> ა U+10D0) — proves full modern Unicode table
    let georgian_upper = RelPath::new("\u{1c90}\u{1c91}.txt").unwrap();
    let georgian_lower = RelPath::new("\u{10d0}\u{10d1}.txt").unwrap();
    assert_eq!(
        georgian_upper.case_folded_full(),
        georgian_lower.case_folded_full()
    );
    assert_eq!(
        georgian_upper.case_folded_simple(),
        georgian_lower.case_folded_simple()
    );

    // Kelvin sign (U+212A -> k) and Angstrom sign (U+212B -> NFC U+00C5 Å -> å)
    let kelvin = RelPath::new("\u{212a}.txt").unwrap();
    let ascii_k = RelPath::new("k.txt").unwrap();
    assert_eq!(kelvin.case_folded_full(), ascii_k.case_folded_full());
    assert_eq!(kelvin.case_folded_simple(), ascii_k.case_folded_simple());

    let angstrom = RelPath::new("\u{212b}.txt").unwrap();
    let latin_a_ring_upper = RelPath::new("\u{00c5}.txt").unwrap();
    let latin_a_ring_lower = RelPath::new("\u{00e5}.txt").unwrap();
    // NFC normalizes ANGSTROM SIGN U+212B directly to LATIN CAPITAL LETTER A WITH RING ABOVE U+00C5
    assert_eq!(angstrom, latin_a_ring_upper);
    assert_eq!(angstrom.case_folded_full(), latin_a_ring_lower.as_str());
    assert_eq!(angstrom.case_folded_simple(), latin_a_ring_lower.as_str());

    // Ligatures, micro sign, long s, Cyrillic
    assert_eq!(
        RelPath::new("\u{fb01}le.txt").unwrap().case_folded_full(),
        "file.txt"
    );
    assert_eq!(
        RelPath::new("\u{00b5}m/\u{212a}/\u{017f}")
            .unwrap()
            .case_folded_full(),
        "\u{03bc}m/k/s"
    );
    let cyr_mixed = RelPath::new("Привет/Файл.txt").unwrap();
    let cyr_upper = RelPath::new("ПРИВЕТ/ФАЙЛ.TXT").unwrap();
    assert_eq!(cyr_mixed.case_folded_full(), cyr_upper.case_folded_full());

    // Separate idempotency checks for BOTH Full and Simple case folding
    for sample in [
        &upper,
        &cafe_upper,
        &strasse_eszett,
        &greek_upper,
        &turkish_dotted_cap,
        &turkish_dotless_low,
        &georgian_upper,
        &kelvin,
        &angstrom,
        &cyr_upper,
    ] {
        let once_full = sample.case_folded_full();
        let twice_full = RelPath::new(&once_full).unwrap().case_folded_full();
        assert_eq!(once_full, twice_full);

        let once_simple = sample.case_folded_simple();
        let twice_simple = RelPath::new(&once_simple).unwrap().case_folded_simple();
        assert_eq!(once_simple, twice_simple);
    }
}

#[test]
fn endpoint_capabilities_case_folding_avoids_false_eszett_collisions_and_is_monotonic() {
    let linux = EndpointCapabilities::linux_ext4();
    let macos = EndpointCapabilities::macos_apfs();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let onedrive = EndpointCapabilities::onedrive_business();
    let fat32 = EndpointCapabilities::fat32_usb();
    let smb = EndpointCapabilities::smb_nas();
    let webdav = EndpointCapabilities::non_atomic_webdav();

    // Single source of truth: is_case_sensitive() derives strictly from case_folding
    assert!(linux.is_case_sensitive());
    assert!(!macos.is_case_sensitive());
    assert!(!ntfs.is_case_sensitive());
    assert!(!onedrive.is_case_sensitive());
    assert!(!fat32.is_case_sensitive());
    assert!(!smb.is_case_sensitive());
    assert!(!webdav.is_case_sensitive());

    assert_eq!(linux.case_folding, CaseFoldingMode::None);
    assert_eq!(ntfs.case_folding, CaseFoldingMode::UnicodeSimple);
    assert_eq!(onedrive.case_folding, CaseFoldingMode::UnicodeSimple);
    assert_eq!(fat32.case_folding, CaseFoldingMode::UnicodeSimple);
    // Conservative safe default for macOS APFS and unknown remote server filesystems (SMB/SFTP/WebDAV)
    assert_eq!(macos.case_folding, CaseFoldingMode::UnicodeFull);
    assert_eq!(smb.case_folding, CaseFoldingMode::UnicodeFull);
    assert_eq!(webdav.case_folding, CaseFoldingMode::UnicodeFull);

    let readme_u = RelPath::new("Readme.md").unwrap();
    let readme_l = RelPath::new("readme.md").unwrap();
    let cafe_u = RelPath::new("CAF\u{00c9}.txt").unwrap();
    let cafe_l = RelPath::new("caf\u{00e9}.txt").unwrap();
    let strasse_eszett = RelPath::new("Stra\u{00df}e.txt").unwrap();
    let strasse_cap_eszett = RelPath::new("STRA\u{1e9e}E.txt").unwrap();
    let strasse_ss = RelPath::new("STRASSE.txt").unwrap();
    let masse_eszett = RelPath::new("Ma\u{00df}e.txt").unwrap();
    let masse_ss = RelPath::new("Masse.txt").unwrap();
    let greek_u = RelPath::new("\u{038c}\u{0394}\u{039f}\u{03a3}.txt").unwrap();
    let greek_l = RelPath::new("\u{03cc}\u{03b4}\u{03bf}\u{03c2}.txt").unwrap();
    let greek_mid = RelPath::new("\u{03cc}\u{03b4}\u{03bf}\u{03c3}.txt").unwrap();
    let turkish_cap = RelPath::new("\u{0130}.txt").unwrap();
    let turkish_dotless = RelPath::new("\u{0131}.txt").unwrap();
    let ascii_cap_i = RelPath::new("I.txt").unwrap();
    let ascii_low_i = RelPath::new("i.txt").unwrap();
    let kelvin = RelPath::new("\u{212a}.txt").unwrap();
    let ascii_k = RelPath::new("k.txt").unwrap();
    let ligature = RelPath::new("\u{fb01}le.txt").unwrap();
    let ascii_file = RelPath::new("file.txt").unwrap();

    // Case-sensitive Linux ext4 never reports case collisions or case-only renames
    assert!(!linux.paths_case_collide(&readme_u, &readme_l));
    assert!(!linux.is_case_only_rename(&readme_u, &readme_l));
    assert!(!linux.paths_case_collide(&strasse_eszett, &strasse_ss));

    // Known 1-to-1 endpoints (NTFS, OneDrive, FAT32) use UnicodeSimple:
    for caps in [&ntfs, &onedrive, &fat32] {
        // Real case collisions & case-only renames MUST be detected
        assert!(caps.paths_case_collide(&readme_u, &readme_l));
        assert!(caps.is_case_only_rename(&readme_u, &readme_l));
        assert!(caps.paths_case_collide(&cafe_u, &cafe_l));
        assert!(caps.paths_case_collide(&strasse_eszett, &strasse_cap_eszett));
        assert!(caps.paths_case_collide(&greek_u, &greek_l));
        assert!(caps.paths_case_collide(&greek_l, &greek_mid));
        assert!(caps.paths_case_collide(&ascii_cap_i, &ascii_low_i));
        assert!(!caps.paths_case_collide(&turkish_cap, &ascii_low_i));
        assert!(!caps.paths_case_collide(&turkish_dotless, &ascii_low_i));
        // Kelvin sign folds to 'k' in Unicode Simple (conservative/safe direction vs NTFS $UpCase)
        assert!(caps.paths_case_collide(&kelvin, &ascii_k));
        assert!(!caps.paths_case_collide(&readme_u, &readme_u));

        // Distinct ß vs ss and ligatures MUST NOT cause false CaseCollision or case_only rename
        assert!(!caps.paths_case_collide(&strasse_eszett, &strasse_ss));
        assert!(!caps.is_case_only_rename(&strasse_eszett, &strasse_ss));
        assert!(!caps.paths_case_collide(&masse_eszett, &masse_ss));
        assert!(!caps.paths_case_collide(&ligature, &ascii_file));
        assert_eq!(caps.case_fold(&strasse_eszett), "stra\u{00df}e.txt");
    }

    // Conservative Full presets (macOS APFS, SMB NAS, WebDAV/SFTP) catch multi-char expansions too
    for caps in [&macos, &smb, &webdav] {
        assert!(caps.paths_case_collide(&readme_u, &readme_l));
        assert!(caps.paths_case_collide(&strasse_eszett, &strasse_ss));
        assert!(caps.is_case_only_rename(&strasse_eszett, &strasse_ss));
        assert!(caps.paths_case_collide(&masse_eszett, &masse_ss));
        assert!(caps.paths_case_collide(&ligature, &ascii_file));
    }
}

#[test]
fn exhaustive_unicode_scalar_monotonicity_and_idempotency() {
    // Exhaustively check every single valid Unicode scalar value (excluding '/' and '.' and '\0').
    // Given Simple idempotency (`simple(simple(x)) == simple(x)`), global scalar monotonicity
    // (`simple(x) == simple(y) ==> full(x) == full(y)`) is mathematically equivalent to
    // `full(x) == full(simple(x))` for every scalar `x`.
    let mut buf = [0u8; 4];

    for ch in '\u{0001}'..=char::MAX {
        if ch == '/' || ch == '.' {
            continue;
        }
        let s = ch.encode_utf8(&mut buf);
        let p = RelPath::new(s).unwrap();
        let simple = p.case_folded_simple();
        let full = p.case_folded_full();

        if simple != p.as_str() {
            let simple_path = RelPath::new(&simple).unwrap();
            assert_eq!(
                simple_path.case_folded_simple(),
                simple,
                "simple_fold not idempotent for U+{:04X}",
                ch as u32
            );
            assert_eq!(
                simple_path.case_folded_full(),
                full,
                "Full folding softer than Simple for U+{:04X} (simple={simple:?}, full={full:?})",
                ch as u32
            );
        }

        if full != p.as_str() {
            assert_eq!(
                RelPath::new(&full).unwrap().case_folded_full(),
                full,
                "full_fold not idempotent for U+{:04X}",
                ch as u32
            );
        }
    }
}

fn arb_relpath_segment() -> impl Strategy<Value = String> {
    // Mix ASCII, accented Latin, German ß/ẞ, Greek Σ/σ/ς, Turkish İ/ı/I/i, Kelvin, ligatures,
    // combining accents, and arbitrary Unicode scalars so proptest exercises tricky compositions.
    let tricky = prop_oneof![
        Just('a'),
        Just('A'),
        Just('i'),
        Just('I'),
        Just('\u{0130}'), // İ
        Just('\u{0131}'), // ı
        Just('\u{00df}'), // ß
        Just('\u{1e9e}'), // ẞ
        Just('s'),
        Just('S'),
        Just('\u{017f}'), // ſ
        Just('\u{03a3}'), // Σ
        Just('\u{03c3}'), // σ
        Just('\u{03c2}'), // ς
        Just('\u{212a}'), // K
        Just('k'),
        Just('K'),
        Just('\u{212b}'), // Å
        Just('\u{00c5}'), // Å
        Just('\u{00e5}'), // å
        Just('\u{00e9}'), // é
        Just('\u{00c9}'), // É
        Just('\u{0301}'), // combining acute
        Just('\u{0307}'), // combining dot above
        Just('\u{fb01}'), // ﬁ
        Just('\u{1c90}'), // Ა
        Just('\u{10d0}'), // ა
        any::<char>().prop_filter("valid segment char", |&c| c != '/' && c != '\0'),
    ];
    prop::collection::vec(tricky, 1..=8)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .prop_filter("not dot segment", |s| s != "." && s != "..")
}

fn arb_relpath() -> impl Strategy<Value = RelPath> {
    prop::collection::vec(arb_relpath_segment(), 1..=3)
        .prop_map(|segs| RelPath::from_segments(segs).expect("generated valid RelPath"))
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_case_folding_idempotency_and_monotonicity(
        a in arb_relpath(),
        b in arb_relpath(),
    ) {
        let simple_caps = EndpointCapabilities::windows_ntfs();
        let full_caps = EndpointCapabilities::smb_nas();

        // Separate idempotency for Simple and Full across arbitrary multi-segment paths
        let a_simple = a.case_folded_simple();
        prop_assert_eq!(RelPath::new(&a_simple).unwrap().case_folded_simple(), a_simple);

        let a_full = a.case_folded_full();
        prop_assert_eq!(RelPath::new(&a_full).unwrap().case_folded_full(), a_full);

        // Monotonicity: Full is NEVER softer than Simple on arbitrary strings
        if simple_caps.paths_case_collide(&a, &b) {
            prop_assert!(
                full_caps.paths_case_collide(&a, &b),
                "UnicodeFull softer than UnicodeSimple for ({}, {})",
                a,
                b
            );
        }

        // Also test a path against its own simple-folded variant (forces high hit rate of Simple collisions!)
        let a_simple_path = RelPath::new(a.case_folded_simple()).unwrap();
        if simple_caps.paths_case_collide(&a, &a_simple_path) {
            prop_assert!(full_caps.paths_case_collide(&a, &a_simple_path));
        }
    }
}

#[test]
fn relpath_structural_helpers_enforce_segment_boundaries() {
    let p = RelPath::new("a/b/c.tar.gz").unwrap();
    assert_eq!(p.depth(), 3);
    assert_eq!(p.file_name(), "c.tar.gz");
    assert_eq!(p.stem_and_extension(), ("c.tar", Some("gz")));
    assert_eq!(p.parent(), Some(RelPath::new("a/b").unwrap()));
    assert_eq!(
        p.ancestors(),
        vec![RelPath::new("a").unwrap(), RelPath::new("a/b").unwrap()]
    );

    let root_file = RelPath::new("Makefile").unwrap();
    assert_eq!(root_file.depth(), 1);
    assert_eq!(root_file.parent(), None);
    assert_eq!(root_file.ancestors(), Vec::<RelPath>::new());
    assert_eq!(root_file.stem_and_extension(), ("Makefile", None));

    assert_eq!(
        RelPath::new(".gitignore").unwrap().stem_and_extension(),
        (".gitignore", None)
    );
    assert_eq!(
        RelPath::new(".env.local").unwrap().stem_and_extension(),
        (".env", Some("local"))
    );
    assert_eq!(
        RelPath::new("trailing.").unwrap().stem_and_extension(),
        ("trailing.", None)
    );

    let dir_a = RelPath::new("a").unwrap();
    let dir_ab = RelPath::new("a/b").unwrap();
    let sibling = RelPath::new("ab/c").unwrap();

    assert!(p.is_descendant_of(&dir_a));
    assert!(p.is_descendant_of(&dir_ab));
    assert!(!p.is_descendant_of(&p));
    assert!(!sibling.is_descendant_of(&dir_a));

    assert_eq!(
        p.strip_prefix(&dir_a),
        Some(RelPath::new("b/c.tar.gz").unwrap())
    );
    assert_eq!(p.strip_prefix(&p), None);
    assert_eq!(sibling.strip_prefix(&dir_a), None);

    let joined = dir_a.join("b/c.tar.gz").unwrap();
    assert_eq!(joined, p);
    assert_eq!(dir_a.join("../escape"), Err(PathError::DotSegment));
}

#[test]
fn content_hash_validates_encodings_and_classifies_strength() {
    assert_eq!(
        HashAlgorithm::Blake3.strength(),
        HashStrength::CryptographicIntegrity
    );
    assert_eq!(
        HashAlgorithm::Sha256.strength(),
        HashStrength::CryptographicIntegrity
    );
    assert_eq!(
        HashAlgorithm::QuickXor.strength(),
        HashStrength::ProviderChecksum
    );

    let valid_hex = "a".repeat(64);
    assert!(ContentHash::new(HashAlgorithm::Blake3, valid_hex.clone()).is_ok());
    assert!(ContentHash::new(HashAlgorithm::Sha256, valid_hex).is_ok());

    assert!(matches!(
        ContentHash::new(HashAlgorithm::Blake3, "A".repeat(64)),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::Blake3,
            ..
        })
    ));
    assert!(matches!(
        ContentHash::new(HashAlgorithm::Sha256, "deadbeef"),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::Sha256,
            ..
        })
    ));

    // Microsoft official QuickXorHash empty-input vector
    assert!(ContentHash::new(HashAlgorithm::QuickXor, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok());
    assert!(matches!(
        ContentHash::new(HashAlgorithm::QuickXor, "short="),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::QuickXor,
            ..
        })
    ));
    assert!(matches!(
        ContentHash::new(HashAlgorithm::QuickXor, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Err(HashError::InvalidFormat {
            alg: HashAlgorithm::QuickXor,
            ..
        })
    ));
}

#[test]
fn endpoint_capabilities_hash_selection_and_utf16_path_length() {
    let linux = EndpointCapabilities::linux_ext4();
    let win = EndpointCapabilities::windows_ntfs();
    let mut od = EndpointCapabilities::onedrive_business();
    let smb = EndpointCapabilities::smb_nas();
    let dav = EndpointCapabilities::non_atomic_webdav();

    assert!(od.forbids_leading_space);
    assert!(!win.forbids_leading_space);
    assert!(!linux.forbids_leading_space);

    assert_eq!(
        linux.common_hash_algorithm(&od),
        Some(HashAlgorithm::QuickXor)
    );
    assert_eq!(
        od.common_hash_algorithm(&win),
        Some(HashAlgorithm::QuickXor)
    );
    assert_eq!(
        linux.common_hash_algorithm(&win),
        Some(HashAlgorithm::Blake3)
    );
    assert_eq!(linux.common_hash_algorithm(&smb), None);
    assert_eq!(od.common_hash_algorithm(&dav), None);

    // UTF-16 length without off-by-one when root_prefix_len == 0
    // Note: "🚀" (U+1F680) is 2 UTF-16 code units.
    let emoji_path = RelPath::new("dir/\u{1f680}.txt").unwrap();
    assert_eq!(od.full_remote_utf16_len(&emoji_path), 4 + 2 + 4); // "dir/" (4) + emoji (2) + ".txt" (4) = 10

    od.root_prefix_len = 9; // e.g. "Documents"
    assert_eq!(od.full_remote_utf16_len(&emoji_path), 9 + 1 + 10);

    let json = serde_json::to_string(&od).unwrap();
    let decoded: EndpointCapabilities = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, od);
}

#[test]
fn expected_entry_state_omits_dir_size_and_mtime() {
    let absent = ExpectedEntryState::absent();
    assert!(!absent.exists);
    assert_eq!(absent.kind, None);

    let file = FileEntry {
        path: RelPath::new("notes.txt").unwrap(),
        kind: EntryKind::File,
        size: 42,
        mtime_ms: 1_700_000_000_000,
        file_id: Some("ino:7".to_owned()),
        etag: Some("e1".to_owned()),
        ctag: Some("c1".to_owned()),
        hash: None,
        symlink_target: None,
        unix_mode: Some(0o644),
    };
    let file_exp = ExpectedEntryState::from_entry(&file);
    assert!(file_exp.exists);
    assert_eq!(file_exp.kind, Some(EntryKind::File));
    assert_eq!(file_exp.size, Some(42));
    assert_eq!(file_exp.mtime_ms, Some(1_700_000_000_000));
    assert_eq!(file_exp.etag.as_deref(), Some("e1"));

    let dir = FileEntry {
        path: RelPath::new("folder").unwrap(),
        kind: EntryKind::Directory,
        size: 4096,
        mtime_ms: 1_700_000_000_000,
        file_id: Some("ino:8".to_owned()),
        etag: Some("e2".to_owned()),
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: Some(0o755),
    };
    let dir_exp = ExpectedEntryState::from_entry(&dir);
    assert!(dir_exp.exists);
    assert_eq!(dir_exp.kind, Some(EntryKind::Directory));
    assert_eq!(dir_exp.size, None);
    assert_eq!(dir_exp.mtime_ms, None);
    assert_eq!(dir_exp.file_id.as_deref(), Some("ino:8"));
}

#[test]
fn filter_rules_enforce_non_overridable_system_exclusions_and_split_size_eval() {
    let rules = FilterRules {
        include_globs: vec!["**/*.rs".to_owned(), "**/.sumsync-versions/**".to_owned()],
        exclude_globs: vec!["**/target/**".to_owned(), "**/*.log".to_owned()],
        min_size: Some(10),
        max_size: Some(1_000),
    };
    let compiled = rules.compile(Some(".custom-trash")).unwrap();

    // System exclusions ALWAYS win, including job-scoped temp names.
    for sys in [
        ".sumsync-versions/2026-12-02_10-00-00_r1/op1/lib.rs",
        "sub/.custom-trash/old.rs",
        "dir/.sumsync.tmp.1a2b3c4d.op-uuid",
        ".sumsync.case.1a2b3c4d.op-uuid",
        "a/b/.sumsync.swap.1a2b3c4d.op-uuid",
    ] {
        assert_eq!(
            compiled.evaluate(&RelPath::new(sys).unwrap(), EntryKind::File, Some(100)),
            FilterDecision::ExcludedBySystemRule
        );
    }

    // Separate path-only vs size checks support cross-side size boundary conflict detection.
    let rs_path = RelPath::new("src/main.rs").unwrap();
    assert_eq!(
        compiled.evaluate_path(&rs_path, EntryKind::File),
        FilterDecision::Included
    );
    assert!(compiled.matches_size(10));
    assert!(compiled.matches_size(1_000));
    assert!(!compiled.matches_size(9));
    assert!(!compiled.matches_size(1_001));

    // User excludes & directory preservation
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("crates/target/debug/out.rs").unwrap(),
            EntryKind::File,
            Some(100),
        ),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate(&RelPath::new("src").unwrap(), EntryKind::Directory, None),
        FilterDecision::Included
    );
    assert_eq!(
        compiled.evaluate(
            &RelPath::new("crates/target/debug").unwrap(),
            EntryKind::Directory,
            None,
        ),
        FilterDecision::ExcludedByUserFilter
    );
}

#[test]
fn filter_rules_slash_suffix_excludes_bare_directory_itself_but_not_files() {
    // Issue #88: `**/dir/**` must exclude the bare directory `dir` itself (so an empty
    // excluded directory never gets `CreateDir` on the target), while the file-level
    // semantics of the pattern stay unchanged (directory-only derived match).
    let rules = FilterRules {
        exclude_globs: vec![
            "**/node_modules/**".to_owned(),
            "**/*.tmp/**".to_owned(),
            "**/vendor".to_owned(),
        ],
        ..FilterRules::default()
    };
    let compiled = rules.compile(None).unwrap();

    // Bare directories matched via the derived set are excluded at any depth.
    for dir in ["node_modules", "packages/app/node_modules", "vendor"] {
        assert_eq!(
            compiled.evaluate_path(&RelPath::new(dir).unwrap(), EntryKind::Directory),
            FilterDecision::ExcludedByUserFilter,
            "directory {dir} must be excluded"
        );
    }

    // Descendant files remain excluded exactly as before.
    assert_eq!(
        compiled.evaluate_path(
            &RelPath::new("node_modules/pkg/index.js").unwrap(),
            EntryKind::File
        ),
        FilterDecision::ExcludedByUserFilter
    );

    // Directory-only semantics: `**/*.tmp/**` excludes a DIRECTORY named `build.tmp`
    // but must NOT exclude a plain FILE named `release.tmp`.
    assert_eq!(
        compiled.evaluate_path(&RelPath::new("build.tmp").unwrap(), EntryKind::Directory),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate_path(&RelPath::new("release.tmp").unwrap(), EntryKind::File),
        FilterDecision::Included
    );

    // Unrelated directories and look-alike names remain included.
    assert_eq!(
        compiled.evaluate_path(&RelPath::new("src").unwrap(), EntryKind::Directory),
        FilterDecision::Included
    );
    assert_eq!(
        compiled.evaluate_path(
            &RelPath::new("node_modulesx").unwrap(),
            EntryKind::Directory
        ),
        FilterDecision::Included
    );

    // The stored config keeps the user's original patterns verbatim.
    assert_eq!(
        rules.exclude_globs,
        vec![
            "**/node_modules/**".to_owned(),
            "**/*.tmp/**".to_owned(),
            "**/vendor".to_owned()
        ]
    );
}

#[test]
fn is_user_excluded_is_the_canonical_ancestor_aware_side_evaluator() {
    // Issue #103: the single canonical ancestor-aware per-side user-exclusion evaluator
    // shared by `sumsync-engine` Step 0 and `sumsync-runner` scan counting.
    let compiled = FilterRules {
        exclude_globs: vec![
            "**/*.exe".to_owned(),
            "**/node_modules/**".to_owned(),
            "**/vendor".to_owned(),
        ],
        min_size: Some(10),
        ..FilterRules::default()
    }
    .compile(None)
    .unwrap();
    let rp = |p: &str| RelPath::new(p).unwrap();

    // 1. File exclude globs (`*.exe`).
    assert!(compiled.is_user_excluded(&rp("tool.exe"), EntryKind::File, Some(100)));
    assert!(compiled.is_user_excluded(&rp("bin/tool.exe"), EntryKind::File, Some(100)));
    assert!(!compiled.is_user_excluded(&rp("keep.txt"), EntryKind::File, Some(100)));

    // 2. `/**` directory excludes (issue #88): the bare directory itself AND its descendants.
    assert!(compiled.is_user_excluded(&rp("node_modules"), EntryKind::Directory, Some(0)));
    assert!(compiled.is_user_excluded(
        &rp("node_modules/pkg/index.js"),
        EntryKind::File,
        Some(100)
    ));
    // A plain FILE named `node_modules` is never excluded by `**/node_modules/**`.
    assert!(!compiled.is_user_excluded(&rp("node_modules"), EntryKind::File, Some(100)));

    // 3. Bare directory excludes (`**/vendor` without trailing `/**`) exclude descendants.
    assert!(compiled.is_user_excluded(&rp("vendor"), EntryKind::Directory, Some(0)));
    assert!(compiled.is_user_excluded(&rp("vendor/child.txt"), EntryKind::File, Some(100)));
    assert!(!compiled.is_user_excluded(&rp("vendorx/child.txt"), EntryKind::File, Some(100)));

    // 4. Size bounds apply strictly to `File` (min_size = 10 here).
    assert!(compiled.is_user_excluded(&rp("tiny.txt"), EntryKind::File, Some(5)));
    assert!(!compiled.is_user_excluded(&rp("mid.txt"), EntryKind::File, Some(11)));
    // `Directory` and `Symlink` entries are never size-filtered.
    assert!(!compiled.is_user_excluded(&rp("dir_small"), EntryKind::Directory, Some(5)));
    assert!(!compiled.is_user_excluded(&rp("link"), EntryKind::Symlink, Some(5)));

    // 5. `SymlinkPolicy::Skip` boundary: a symlink is only user-excluded when it also
    //    fails path/glob rules — the symlink policy itself is NOT a user-filter exclusion.
    assert!(compiled.is_user_excluded(&rp("tool.exe"), EntryKind::Symlink, Some(100)));
    assert!(!compiled.is_user_excluded(&rp("link"), EntryKind::Symlink, Some(5)));

    // 6. `size: None` evaluates path/glob rules only (engine Step 0 cross-side usage).
    assert!(!compiled.is_user_excluded(&rp("tiny.txt"), EntryKind::File, None));

    // 7. Hard system exclusions are a separate non-overridable gate: they are never
    //    reported as "user-excluded" (callers drop them via `is_system_excluded` first,
    //    so they count in NEITHER `entries_scanned` nor `entries_excluded`, #94).
    for sys in [
        ".sumsync-versions/2026-12-02_op1/lib.rs",
        "dir/.sumsync.tmp.1a2b3c4d.op-uuid",
        ".sumsync.case.1a2b3c4d.op-uuid",
        "a/b/.sumsync.swap.1a2b3c4d.op-uuid",
    ] {
        assert!(compiled.is_system_excluded(&rp(sys)));
        assert!(!compiled.is_user_excluded(&rp(sys), EntryKind::File, Some(100)));
    }
}

#[test]
fn is_user_excluded_include_only_jobs_keep_directories_in_scope() {
    // `--include "*.rs"`-style jobs keep directories included so nested matching files
    // stay reachable; only non-matching non-directory entries are user-excluded.
    let compiled = FilterRules {
        include_globs: vec!["**/*.rs".to_owned()],
        ..FilterRules::default()
    }
    .compile(None)
    .unwrap();
    let rp = |p: &str| RelPath::new(p).unwrap();

    assert!(!compiled.is_user_excluded(&rp("src"), EntryKind::Directory, None));
    assert!(!compiled.is_user_excluded(&rp("src/nested"), EntryKind::Directory, None));
    assert!(!compiled.is_user_excluded(&rp("src/main.rs"), EntryKind::File, Some(100)));
    assert!(compiled.is_user_excluded(&rp("notes.txt"), EntryKind::File, Some(100)));
}

#[test]
fn is_user_excluded_never_reports_hard_system_excluded_paths() {
    // Issue #103 + #94: hard system exclusions are a separate non-overridable gate —
    // a system-excluded path is NEVER a user-filter exclusion, even with an out-of-bounds
    // `File` size or nested under a user-excluded ancestor.
    let compiled = FilterRules {
        exclude_globs: vec!["**/vendor".to_owned()],
        min_size: Some(10),
        ..FilterRules::default()
    }
    .compile(None)
    .unwrap();
    let rp = |p: &str| RelPath::new(p).unwrap();

    // System path with a size violating min_size: still never user-excluded.
    assert!(compiled.is_system_excluded(&rp(".sumsync-versions/tiny.txt")));
    assert!(!compiled.is_user_excluded(
        &rp(".sumsync-versions/tiny.txt"),
        EntryKind::File,
        Some(5),
    ));

    // System path nested under a user-excluded ancestor: still never user-excluded.
    let nested = "vendor/.sumsync.tmp.1a2b3c4d.op-uuid";
    assert!(compiled.is_system_excluded(&rp(nested)));
    assert!(!compiled.is_user_excluded(&rp(nested), EntryKind::File, Some(5),));

    // Sanity: a non-system descendant of the same excluded ancestor IS user-excluded.
    assert!(compiled.is_user_excluded(&rp("vendor/child.txt"), EntryKind::File, Some(100)));
}

#[test]
fn classify_directory_prune_only_prunes_wholly_excluded_directories() {
    // Issue #104: only directories whose whole subtree the planner excludes may be pruned.
    let compiled = FilterRules {
        include_globs: vec!["**/*.rs".to_owned()],
        exclude_globs: vec![
            "**/node_modules/**".to_owned(),
            "**/vendor".to_owned(),
            "*.exe".to_owned(),
        ],
        min_size: Some(10),
        max_size: Some(1_000),
    }
    .compile(Some(".trash"))
    .unwrap();
    let classify = |p: &str| compiled.classify_directory_prune(&RelPath::new(p).unwrap());

    // `/**`-derived and bare-directory excludes prune, at any depth.
    for dir in ["node_modules", "app/node_modules", "vendor", "a/b/vendor"] {
        assert_eq!(classify(dir), DirectoryPruneDecision::PruneUserExcluded);
    }
    // A directory literally matching a file-style exclude is excluded as a whole subtree.
    assert_eq!(
        classify("tool.exe"),
        DirectoryPruneDecision::PruneUserExcluded
    );

    // Include-only rules and size bounds never prune a directory; neither do near-misses.
    for dir in ["src", "docs/notes", "vendorx", "node_modules_backup"] {
        assert_eq!(classify(dir), DirectoryPruneDecision::Traverse);
    }

    // Hard system exclusions win over user excludes, including reserved temp artifacts.
    for dir in [
        ".sumsync-versions",
        ".trash",
        "vendor/.sumsync-versions",
        "src/.sumsync.tmp.1a2b3c4d.op-uuid",
    ] {
        assert_eq!(classify(dir), DirectoryPruneDecision::PruneSystemExcluded);
    }
}

#[test]
fn size_bounds_apply_to_files_only_including_evaluate_and_helper() {
    // `max_size` excludes oversized `File` entries only — `Directory` and `Symlink` are
    // never size-filtered (`docs/specs/engine.md` §6.1.3) — in BOTH the canonical
    // `is_user_excluded` helper and `CompiledFilterRules::evaluate`.
    let compiled = FilterRules {
        max_size: Some(1_000),
        ..FilterRules::default()
    }
    .compile(None)
    .unwrap();
    let rp = |p: &str| RelPath::new(p).unwrap();

    // Canonical helper: max_size applies to File only.
    assert!(compiled.is_user_excluded(&rp("huge.bin"), EntryKind::File, Some(5_000)));
    assert!(!compiled.is_user_excluded(&rp("ok.bin"), EntryKind::File, Some(1_000)));
    assert!(!compiled.is_user_excluded(&rp("huge_dir"), EntryKind::Directory, Some(5_000)));
    assert!(!compiled.is_user_excluded(&rp("huge_link"), EntryKind::Symlink, Some(5_000)));

    // `evaluate` mirrors the same File-only boundary: Symlink entries are never
    // size-filtered, and directories carry no size bound either.
    assert_eq!(
        compiled.evaluate(&rp("huge.bin"), EntryKind::File, Some(5_000)),
        FilterDecision::ExcludedByUserFilter
    );
    assert_eq!(
        compiled.evaluate(&rp("ok.bin"), EntryKind::File, Some(1_000)),
        FilterDecision::Included
    );
    assert_eq!(
        compiled.evaluate(&rp("huge_dir"), EntryKind::Directory, Some(5_000)),
        FilterDecision::Included
    );
    assert_eq!(
        compiled.evaluate(&rp("huge_link"), EntryKind::Symlink, Some(5_000)),
        FilterDecision::Included
    );
}

#[test]
fn scan_progress_serde_defaults_entries_excluded_for_legacy_payloads() {
    // Issue #103: `#[serde(default)]` keeps `ScanProgress` deserialization compatible
    // with event payloads written before `entries_excluded` existed.
    let legacy = r#"{"scan_progress": {"side": "left", "entries_scanned": 421141}}"#;
    let ev: ExecutionEvent = serde_json::from_str(legacy).unwrap();
    match ev {
        ExecutionEvent::ScanProgress {
            side,
            entries_scanned,
            entries_excluded,
            in_progress,
        } => {
            assert_eq!(side, Side::Left);
            assert_eq!(entries_scanned, 421_141);
            assert_eq!(entries_excluded, 0);
            assert!(!in_progress);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    let current = ExecutionEvent::ScanProgress {
        side: Side::Right,
        entries_scanned: 325,
        entries_excluded: 7,
        in_progress: false,
    };
    let json = serde_json::to_string(&current).unwrap();
    assert!(json.contains("\"entries_excluded\":7"), "got {json}");
    let decoded: ExecutionEvent = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, current);
}

#[test]
fn plan_ready_serde_defaults_total_bytes_for_legacy_payloads() {
    let legacy =
        r#"{"plan_ready": {"actions": 3, "conflicts": 0, "issues": 0, "safety_violations": 0}}"#;
    let ev: ExecutionEvent = serde_json::from_str(legacy).unwrap();
    assert_eq!(
        ev,
        ExecutionEvent::PlanReady {
            actions: 3,
            conflicts: 0,
            issues: 0,
            safety_violations: 0,
            total_bytes: 0,
        }
    );
}

#[test]
fn job_config_defaults_and_validation_match_spec_v0_3_2() {
    let default_cfg = JobConfig::default();
    assert!(default_cfg.validate().is_ok());
    assert_eq!(default_cfg.mode, SyncMode::TwoWay);
    assert_eq!(default_cfg.compare_method, CompareMethod::HashIfAvailable);
    assert_eq!(default_cfg.conflict_policy, ConflictPolicy::MarkForReview);
    assert_eq!(default_cfg.symlink_policy, SymlinkPolicy::Skip);
    assert_eq!(default_cfg.verify_policy, VerifyPolicy::StreamHash);
    assert!(!default_cfg.safety.allow_unattended_deletes);
    assert!(!default_cfg.safety.allow_non_atomic_overwrite);
    assert!(default_cfg.safety.block_if_root_empty);

    // 0.0 and 100.0 are valid inclusive boundaries in SPEC v0.3.2
    for ok_pct in [0.0, 25.0, 100.0] {
        let cfg = JobConfig {
            safety: SafetyPolicy {
                max_delete_percent: Some(ok_pct),
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };
        assert!(cfg.validate().is_ok());
    }

    for bad_pct in [-0.1, 100.1, f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let bad_safety = JobConfig {
            safety: SafetyPolicy {
                max_delete_percent: Some(bad_pct),
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };
        assert!(matches!(
            bad_safety.validate(),
            Err(ConfigError::InvalidDeletePercent(_))
        ));
    }

    let bad_trash = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: "../escape".to_owned(),
            retention_days: 30,
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_trash.validate(),
        Err(ConfigError::InvalidTrashFolderName(_))
    ));

    let zero_retention = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".versions".to_owned(),
            retention_days: 0,
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        zero_retention.validate(),
        Err(ConfigError::InvalidRetentionDays)
    ));

    let bad_sizes = JobConfig {
        filters: FilterRules {
            min_size: Some(100),
            max_size: Some(50),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_sizes.validate(),
        Err(ConfigError::Filter(FilterError::InvalidSizeRange { .. }))
    ));

    let bad_glob = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["[unclosed".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    assert!(matches!(
        bad_glob.validate(),
        Err(ConfigError::Filter(FilterError::InvalidGlob { .. }))
    ));
}

#[test]
fn planner_contracts_roundtrip_json() {
    assert_eq!(Side::Left.other(), Side::Right);
    assert_eq!(Side::Right.other(), Side::Left);

    let path = RelPath::new("Project").unwrap();
    let child = RelPath::new("Project/a.txt").unwrap();

    let issue = PlanIssue::overridable_by_policy(
        PlanIssueKind::NonAtomicOverwriteBlocked {
            target_side: Side::Right,
            path: child.clone(),
        },
        "safety.allow_non_atomic_overwrite",
    );
    assert_eq!(issue.severity, IssueSeverity::Error);
    assert_eq!(issue.scope, IssueScope::Path);
    assert!(issue.can_be_overridden);
    assert_eq!(
        issue.override_requirement,
        OverrideRequirement::ExplicitPolicyConfig {
            field: "safety.allow_non_atomic_overwrite".to_owned()
        }
    );

    let subtree_issue = PlanIssue::blocking_subtree(PlanIssueKind::SubtreeScanIncomplete {
        side: Side::Left,
        barrier_path: RelPath::new("Private").unwrap(),
        affected_path: RelPath::new("Private/secret.txt").unwrap(),
        message: "permission denied".to_owned(),
    });
    assert_eq!(subtree_issue.scope, IssueScope::Subtree);
    assert!(!subtree_issue.can_be_overridden);

    let replace_action = Action::ReplaceSubtree {
        target_side: Side::Right,
        path: path.clone(),
        descendants_deepest_first: vec![(child.clone(), EntryKind::File)],
        replacement_kind: EntryKind::File,
        action_group_id: "grp-1".to_owned(),
    };
    assert_eq!(replace_action.primary_path(), &path);
    assert_eq!(replace_action.action_group_id(), Some("grp-1"));

    let copy_action = Action::Copy {
        from: Side::Left,
        to: Side::Right,
        path: path.clone(),
        expected_target: ExpectedEntryState::absent(),
        action_group_id: Some("grp-1".to_owned()),
    };

    let move_action = Action::Move {
        side: Side::Right,
        from: RelPath::new("old.txt").unwrap(),
        to: RelPath::new("new.txt").unwrap(),
        kind: EntryKind::File,
        case_only: false,
        expected_source: ExpectedEntryState::absent(),
        expected_target: ExpectedEntryState::absent(),
        action_group_id: None,
    };
    assert_eq!(move_action.primary_path().as_str(), "new.txt");

    let plan = DiffPlan {
        actions: vec![replace_action, copy_action, move_action],
        hash_requests: vec![(Side::Left, child, HashAlgorithm::QuickXor)],
        conflicts: vec![Conflict {
            path: RelPath::new("conf.txt").unwrap(),
            kind: ConflictKind::BothModified,
            left: None,
            right: None,
        }],
        issues: vec![issue, subtree_issue],
        safety_violations: vec![SafetyViolation::PossibleUnmountedRoot {
            empty_side: Side::Right,
            baseline_count: 150,
        }],
        unchanged_count: 42_000,
        decisions: vec![PathDecision {
            path,
            reason: DecisionReason::ReplacedEntryKind,
            action_indices: vec![0, 1],
            conflict: None,
            issue_indices: Vec::new(),
        }],
    };
    let plan_rt: DiffPlan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
    assert_eq!(plan_rt, plan);
}

#[test]
fn delta_baseline_and_event_contracts_roundtrip_json() {
    let hash = ContentHash::new(HashAlgorithm::Blake3, "0".repeat(64)).unwrap();

    let baseline = BaselineEntry {
        path: RelPath::new("link").unwrap(),
        kind: EntryKind::Symlink,
        size: 0,
        left_file_id: Some("ino:1".to_owned()),
        right_file_id: Some("ino:2".to_owned()),
        left_mtime_ms: 100,
        right_mtime_ms: 100,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: Some("docs/readme.md".to_owned()),
        synced_at_ms: 200,
    };
    let baseline_rt: BaselineEntry =
        serde_json::from_str(&serde_json::to_string(&baseline).unwrap()).unwrap();
    assert_eq!(baseline_rt, baseline);

    let delta = DeltaBatch {
        items: vec![DeltaItem {
            item_id: "item-1".to_owned(),
            parent_id: Some("root".to_owned()),
            name: "spec.md".to_owned(),
            deleted: false,
            metadata: Some(RemoteItemMetadata {
                kind: EntryKind::File,
                size: 512,
                mtime_ms: 1_700_000_000_000,
                file_id: Some("item-1".to_owned()),
                etag: Some("etag-1".to_owned()),
                ctag: None,
                hash: Some(hash),
                symlink_target: None,
                unix_mode: None,
            }),
        }],
        issues: Vec::new(),
        new_cursor: "https://graph.microsoft.com/v1.0/delta?token=abc".to_owned(),
        is_full_reset: true,
    };
    let delta_rt: DeltaBatch =
        serde_json::from_str(&serde_json::to_string(&delta).unwrap()).unwrap();
    assert_eq!(delta_rt, delta);

    let snap = EndpointSnapshot {
        entries: BTreeMap::new(),
        issues: vec![ScanIssue::NormalizationCollision {
            normalized_path: RelPath::new("Caf\u{00e9}").unwrap(),
            raw_names: vec!["Caf\u{00e9}".to_owned(), "Cafe\u{0301}".to_owned()],
        }],
        pruned_excluded_dirs: BTreeSet::new(),
    };
    let snap_json = serde_json::to_string(&snap).unwrap();
    // Additive field (issue #104): omitted when empty, defaulted when absent.
    assert!(!snap_json.contains("pruned_excluded_dirs"));
    let snap_rt: EndpointSnapshot = serde_json::from_str(&snap_json).unwrap();
    assert_eq!(snap_rt, snap);

    let pruned_snap = EndpointSnapshot {
        pruned_excluded_dirs: BTreeSet::from([RelPath::new("app/node_modules").unwrap()]),
        ..EndpointSnapshot::default()
    };
    let pruned_rt: EndpointSnapshot =
        serde_json::from_str(&serde_json::to_string(&pruned_snap).unwrap()).unwrap();
    assert_eq!(pruned_rt, pruned_snap);

    let ev = ExecutionEvent::LockAcquired {
        job_id: "job-1".to_owned(),
        fencing_token: 7,
    };
    let ev_rt: ExecutionEvent = serde_json::from_str(&serde_json::to_string(&ev).unwrap()).unwrap();
    assert_eq!(ev_rt, ev);

    assert_eq!(
        serde_json::to_string(&CompareOutcome::UnknownHashUnavailable).unwrap(),
        "\"unknown_hash_unavailable\""
    );
    assert_eq!(
        serde_json::to_string(&JournalStatus::Superseded).unwrap(),
        "\"superseded\""
    );
    assert_eq!(
        serde_json::to_string(&AuditOutcome::Blocked).unwrap(),
        "\"blocked\""
    );
    assert_eq!(
        serde_json::to_string(&DecisionReason::ExcludedBySizeBoundaryMismatch).unwrap(),
        "\"excluded_by_size_boundary_mismatch\""
    );
}
