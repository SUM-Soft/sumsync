//! Pure-Rust empirical one-sided soundness suite against documented historical legacy-NTFS
//! (`NTFS 3.1`) `$UpCase` BMP case-folding tables (Windows XP, Windows Vista, and Windows 7).
//!
//! Safety property asserted across all platforms (Linux, Windows, macOS, MSRV 1.89.0):
//!   `legacy_ntfs_upcase_collision(a, b) ==> EndpointCapabilities::windows_ntfs().paths_case_collide(a, b)`
//!
//! Why pure Rust instead of binary `.vhd` fixtures:
//! `Format-Volume -FileSystem NTFS` on modern Windows Server (`windows-latest`) always writes a
//! modern `$UpCase` table rather than a legacy Windows XP / Windows 7 table. Representing the
//! documented historical 65,536-entry BMP `$UpCase` tables directly in auditable Rust avoids
//! checking opaque binary `.vhd` blobs into Git while verifying BOTH the shared cross-FS corpus
//! AND every single BMP equivalence class + randomized multi-segment `proptest` paths (Invariant
//! **I6**).
//!
//! Note: Lives strictly in `tests/` (never `src/`), and performs zero filesystem/network I/O.

mod case_soundness_common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use proptest::prelude::*;
use sumsync_model::{EndpointCapabilities, RelPath};

use case_soundness_common::{CASE_SOUNDNESS_PAIRS, verify_one_sided_soundness};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyNtfsEra {
    /// Windows XP / Server 2003 (`NTFS 3.1`, Unicode 3.0 era).
    WindowsXp,
    /// Windows Vista / Server 2008 (`NTFS 3.1`, Unicode 5.0 era, incl. inverted `$UpCase` quirks).
    WindowsVista,
    /// Windows 7 / Server 2008 R2 (`NTFS 3.1`, Unicode 5.1 era; removes `ς` `U+03C2`, fixes Vista quirks).
    Windows7,
}

impl LegacyNtfsEra {
    const ALL: [Self; 3] = [Self::WindowsXp, Self::WindowsVista, Self::Windows7];

    const fn label(self) -> &'static str {
        match self {
            Self::WindowsXp => "Legacy NTFS $UpCase (Windows XP / Unicode 3.x)",
            Self::WindowsVista => "Legacy NTFS $UpCase (Windows Vista / Unicode 5.0)",
            Self::Windows7 => "Legacy NTFS $UpCase (Windows 7 / Unicode 5.1)",
        }
    }
}

fn map_range(table: &mut [u16], first: u16, last: u16, target_first: u16) {
    assert!(first <= last, "invalid range {first:#06X}..={last:#06X}");
    let span = last - first;
    for offset in 0..=span {
        table[usize::from(first + offset)] = target_first + offset;
    }
}

fn map_alternating_lower_to_prev(table: &mut [u16], first_lower: u16, last_lower: u16) {
    assert!(
        first_lower <= last_lower && (last_lower - first_lower).is_multiple_of(2),
        "invalid alternating range {first_lower:#06X}..={last_lower:#06X}"
    );
    let mut cp = first_lower;
    while cp <= last_lower {
        table[usize::from(cp)] = cp - 1;
        match cp.checked_add(2) {
            Some(next) => cp = next,
            None => break,
        }
    }
}

fn map_pairs(table: &mut [u16], pairs: &[(u16, u16)]) {
    for &(src, dst) in pairs {
        table[usize::from(src)] = dst;
    }
}

/// Populates the baseline Windows XP (`NTFS 3.1`, Unicode 3.0 era) BMP `$UpCase` mappings.
fn apply_windows_xp_upcase(table: &mut [u16]) {
    // Basic Latin & Latin-1 Supplement (ß U+00DF and µ U+00B5 remain identity)
    map_range(table, 0x0061, 0x007A, 0x0041);
    map_range(table, 0x00E0, 0x00F6, 0x00C0);
    map_range(table, 0x00F8, 0x00FE, 0x00D8);
    map_pairs(table, &[(0x00FF, 0x0178)]); // ÿ -> Ÿ

    // Latin Extended-A (Turkish İ U+0130, ı U+0131, and long s ſ U+017F remain identity)
    map_alternating_lower_to_prev(table, 0x0101, 0x012F);
    map_alternating_lower_to_prev(table, 0x0133, 0x0137);
    map_alternating_lower_to_prev(table, 0x013A, 0x0148);
    map_alternating_lower_to_prev(table, 0x014B, 0x0177);
    map_alternating_lower_to_prev(table, 0x017A, 0x017E);

    // Latin Extended-B & IPA Extensions (Unicode 3.0)
    map_alternating_lower_to_prev(table, 0x01A1, 0x01A5);
    map_alternating_lower_to_prev(table, 0x01B4, 0x01B6);
    map_alternating_lower_to_prev(table, 0x01CE, 0x01DC);
    map_alternating_lower_to_prev(table, 0x01DF, 0x01EF);
    map_alternating_lower_to_prev(table, 0x01FB, 0x0217);
    map_range(table, 0x0256, 0x0257, 0x0189);
    map_range(table, 0x028A, 0x028B, 0x01B1);
    map_pairs(
        table,
        &[
            (0x0183, 0x0182),
            (0x0185, 0x0184),
            (0x0188, 0x0187),
            (0x018C, 0x018B),
            (0x0192, 0x0191),
            (0x0199, 0x0198),
            (0x01A8, 0x01A7),
            (0x01AD, 0x01AC),
            (0x01B0, 0x01AF),
            (0x01B9, 0x01B8),
            (0x01BD, 0x01BC),
            (0x01C6, 0x01C4), // ǆ -> Ǆ (titlecase ǅ stays identity in XP)
            (0x01C9, 0x01C7), // ǉ -> Ǉ
            (0x01CC, 0x01CA), // ǌ -> Ǌ
            (0x01DD, 0x018E), // ǝ -> Ǝ
            (0x01F3, 0x01F1), // ǳ -> Ǳ
            (0x01F5, 0x01F4), // ǵ -> Ǵ
            (0x0253, 0x0181),
            (0x0254, 0x0186),
            (0x0259, 0x018F),
            (0x025B, 0x0190),
            (0x0260, 0x0193),
            (0x0263, 0x0194),
            (0x0268, 0x0197),
            (0x0269, 0x0196),
            (0x026F, 0x019C),
            (0x0272, 0x019D),
            (0x0275, 0x019F),
            (0x0283, 0x01A9),
            (0x0288, 0x01AE),
            (0x0292, 0x01B7),
        ],
    );

    // Greek and Coptic (Windows XP maps final sigma ς U+03C2 -> Σ U+03A3)
    map_pairs(
        table,
        &[(0x03AC, 0x0386), (0x03C2, 0x03A3), (0x03CC, 0x038C)],
    );
    map_range(table, 0x03AD, 0x03AF, 0x0388);
    map_range(table, 0x03B1, 0x03C1, 0x0391);
    map_range(table, 0x03C3, 0x03CB, 0x03A3);
    map_range(table, 0x03CD, 0x03CE, 0x038E);
    map_alternating_lower_to_prev(table, 0x03E3, 0x03EF);

    // Cyrillic & Armenian
    map_range(table, 0x0430, 0x044F, 0x0410);
    map_range(table, 0x0451, 0x045C, 0x0401);
    map_range(table, 0x045E, 0x045F, 0x040E);
    map_alternating_lower_to_prev(table, 0x0461, 0x0481);
    map_alternating_lower_to_prev(table, 0x0491, 0x04BF);
    map_alternating_lower_to_prev(table, 0x04C2, 0x04C4);
    map_pairs(
        table,
        &[(0x04C8, 0x04C7), (0x04CC, 0x04CB), (0x04F9, 0x04F8)],
    );
    map_alternating_lower_to_prev(table, 0x04D1, 0x04EB);
    map_alternating_lower_to_prev(table, 0x04EF, 0x04F5);
    map_range(table, 0x0561, 0x0586, 0x0531);

    apply_windows_xp_extended_blocks(table);
}

/// Populates Latin Extended Additional, Greek Extended, Roman numerals, circled & fullwidth Latin.
fn apply_windows_xp_extended_blocks(table: &mut [u16]) {
    map_alternating_lower_to_prev(table, 0x1E01, 0x1E95);
    map_alternating_lower_to_prev(table, 0x1EA1, 0x1EF9);
    map_range(table, 0x1F00, 0x1F07, 0x1F08);
    map_range(table, 0x1F10, 0x1F15, 0x1F18);
    map_range(table, 0x1F20, 0x1F27, 0x1F28);
    map_range(table, 0x1F30, 0x1F37, 0x1F38);
    map_range(table, 0x1F40, 0x1F45, 0x1F48);
    map_pairs(
        table,
        &[
            (0x1F51, 0x1F59),
            (0x1F53, 0x1F5B),
            (0x1F55, 0x1F5D),
            (0x1F57, 0x1F5F),
            (0x1FE5, 0x1FEC),
        ],
    );
    map_range(table, 0x1F60, 0x1F67, 0x1F68);
    map_range(table, 0x1F70, 0x1F71, 0x1FBA);
    map_range(table, 0x1F72, 0x1F75, 0x1FC8);
    map_range(table, 0x1F76, 0x1F77, 0x1FDA);
    map_range(table, 0x1F78, 0x1F79, 0x1FF8);
    map_range(table, 0x1F7A, 0x1F7B, 0x1FEA);
    map_range(table, 0x1F7C, 0x1F7D, 0x1FFA);
    map_range(table, 0x1FB0, 0x1FB1, 0x1FB8);
    map_range(table, 0x1FD0, 0x1FD1, 0x1FD8);
    map_range(table, 0x1FE0, 0x1FE1, 0x1FE8);
    map_range(table, 0x2170, 0x217F, 0x2160); // ⅰ..ⅿ -> Ⅰ..Ⅿ
    map_range(table, 0x24D0, 0x24E9, 0x24B6); // ⓐ..ⓩ -> Ⓐ..Ⓩ
    map_range(table, 0xFF41, 0xFF5A, 0xFF21); // ａ..ｚ -> Ａ..Ｚ
}

/// Applies the Windows Vista (`NTFS 3.1`, Unicode 5.0 era) `$UpCase` delta on top of Windows XP.
fn apply_windows_vista_delta(table: &mut [u16]) {
    // Latin Extended-B & Phonetic additions
    map_alternating_lower_to_prev(table, 0x0219, 0x021F);
    map_alternating_lower_to_prev(table, 0x0223, 0x0233);
    map_alternating_lower_to_prev(table, 0x0247, 0x024F);
    map_pairs(
        table,
        &[
            (0x0180, 0x0243),
            (0x0195, 0x01F6),
            (0x019A, 0x023D),
            (0x019E, 0x0220),
            (0x01BF, 0x01F7),
            (0x01F9, 0x01F8),
            (0x023C, 0x023B),
            (0x0242, 0x0241),
            (0x026B, 0x2C62),
            (0x027D, 0x2C64),
            (0x0280, 0x01A6),
            (0x0289, 0x0244),
            (0x028C, 0x0245),
            (0x1D7D, 0x2C63),
            // Documented Vista `$UpCase` inverted-direction quirks (fixed in Windows 7)
            (0x023A, 0x2C65), // Ⱥ -> ⱥ
            (0x023E, 0x2C66), // Ⱦ -> ⱦ
        ],
    );

    // Greek, Cyrillic, Glagolitic, Latin Ext-C, Coptic, Georgian Nuskhuri -> Asomtavruli
    map_range(table, 0x037B, 0x037D, 0x03FD);
    map_alternating_lower_to_prev(table, 0x03D9, 0x03E1);
    map_pairs(
        table,
        &[(0x03F2, 0x03F9), (0x03F8, 0x03F7), (0x03FB, 0x03FA)],
    );
    map_alternating_lower_to_prev(table, 0x048B, 0x048F);
    map_alternating_lower_to_prev(table, 0x04FB, 0x0513);
    map_pairs(
        table,
        &[
            (0x0450, 0x0400),
            (0x045D, 0x040D),
            (0x04C6, 0x04C5),
            (0x04CA, 0x04C9),
            (0x04CE, 0x04CD),
            (0x04CF, 0x04C0),
            (0x04ED, 0x04EC),
            (0x04F7, 0x04F6),
        ],
    );
    map_range(table, 0x1F80, 0x1F87, 0x1F88);
    map_range(table, 0x1F90, 0x1F97, 0x1F98);
    map_range(table, 0x1FA0, 0x1FA7, 0x1FA8);
    map_pairs(
        table,
        &[
            (0x1FB3, 0x1FBC),
            // Documented Vista inverted-direction quirks (fixed in Windows 7)
            (0x1FCC, 0x1FC3), // ῌ -> ῃ
            (0x1FFC, 0x1FF3), // ῼ -> ῳ
            (0x214E, 0x2132),
            (0x2184, 0x2183),
            (0x2C61, 0x2C60),
            (0x2C76, 0x2C75),
        ],
    );
    map_range(table, 0x2C30, 0x2C5E, 0x2C00);
    map_alternating_lower_to_prev(table, 0x2C68, 0x2C6C);
    map_alternating_lower_to_prev(table, 0x2C81, 0x2CE3);
    map_range(table, 0x2D00, 0x2D25, 0x10A0);
}

/// Applies the Windows 7 (`NTFS 3.1`, Unicode 5.1 era) `$UpCase` delta on top of Windows Vista.
fn apply_windows_7_delta(table: &mut [u16]) {
    // Remove final sigma ς (U+03C2) mapping and fix the four inverted Vista entries
    map_pairs(
        table,
        &[
            (0x03C2, 0x03C2),
            (0x023A, 0x023A),
            (0x023E, 0x023E),
            (0x2C65, 0x023A), // ⱥ -> Ⱥ
            (0x2C66, 0x023E), // ⱦ -> Ⱦ
            (0x1FCC, 0x1FCC),
            (0x1FFC, 0x1FFC),
            (0x1FC3, 0x1FCC), // ῃ -> ῌ
            (0x1FF3, 0x1FFC), // ῳ -> ῼ
            // Unicode 5.1 single-character additions
            (0x0250, 0x2C6F),
            (0x0251, 0x2C6D),
            (0x0271, 0x2C6E),
            (0x0371, 0x0370),
            (0x0373, 0x0372),
            (0x0377, 0x0376),
            (0x03D7, 0x03CF),
            (0x1D79, 0xA77D), // ᵹ -> Ᵹ
            (0x2C73, 0x2C72),
            (0xA77A, 0xA779),
            (0xA77C, 0xA77B),
            (0xA78C, 0xA78B),
        ],
    );
    map_alternating_lower_to_prev(table, 0x0515, 0x0523);
    map_alternating_lower_to_prev(table, 0x1EFB, 0x1EFF);
    map_alternating_lower_to_prev(table, 0xA641, 0xA65F);
    map_alternating_lower_to_prev(table, 0xA663, 0xA66D);
    map_alternating_lower_to_prev(table, 0xA681, 0xA697);
    map_alternating_lower_to_prev(table, 0xA723, 0xA72F);
    map_alternating_lower_to_prev(table, 0xA733, 0xA76F);
    map_alternating_lower_to_prev(table, 0xA77F, 0xA787);
}

fn build_legacy_upcase_table(era: LegacyNtfsEra) -> Vec<u16> {
    let mut table: Vec<u16> = (0u16..=u16::MAX).collect();

    apply_windows_xp_upcase(&mut table);
    if matches!(era, LegacyNtfsEra::WindowsVista | LegacyNtfsEra::Windows7) {
        apply_windows_vista_delta(&mut table);
    }
    if matches!(era, LegacyNtfsEra::Windows7) {
        apply_windows_7_delta(&mut table);
    }

    table
}

/// Evaluates whether NTFS collides UTF-8 strings `a` and `b` under a 65,536-entry BMP `$UpCase`
/// table: identical UTF-16 code-unit length and identical `$UpCase[cu]` at every position.
fn legacy_ntfs_upcase_collision(table: &[u16], a: &str, b: &str) -> bool {
    let mut a_iter = a.encode_utf16();
    let mut b_iter = b.encode_utf16();

    loop {
        match (a_iter.next(), b_iter.next()) {
            (Some(ua), Some(ub)) => {
                if table[usize::from(ua)] != table[usize::from(ub)] {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Partitions all valid BMP scalar characters (excluding `\0`, `/`, `.`) into `$UpCase`
/// equivalence classes of size `>= 2`.
fn bmp_equivalence_classes(table: &[u16]) -> Vec<Vec<char>> {
    let mut classes: BTreeMap<u16, Vec<char>> = BTreeMap::new();
    for cp in 1u32..=0xFFFF {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        if ch == '/' || ch == '.' {
            continue;
        }
        let key = table[usize::try_from(cp).expect("BMP fits in usize")];
        classes.entry(key).or_default().push(ch);
    }
    classes.into_values().filter(|cls| cls.len() >= 2).collect()
}

#[test]
fn legacy_ntfs_upcase_tables_are_idempotent_and_match_documented_era_differences() {
    let xp = build_legacy_upcase_table(LegacyNtfsEra::WindowsXp);
    let vista = build_legacy_upcase_table(LegacyNtfsEra::WindowsVista);
    let win7 = build_legacy_upcase_table(LegacyNtfsEra::Windows7);

    for (era, table) in [
        (LegacyNtfsEra::WindowsXp, &xp),
        (LegacyNtfsEra::WindowsVista, &vista),
        (LegacyNtfsEra::Windows7, &win7),
    ] {
        let mut mapped_count = 0usize;
        for cu in 0u16..=u16::MAX {
            let mapped = table[usize::from(cu)];
            assert_eq!(
                table[usize::from(mapped)],
                mapped,
                "{}: $UpCase not idempotent at U+{cu:04X} -> U+{mapped:04X}",
                era.label()
            );
            if (0xD800..=0xDFFF).contains(&cu) {
                assert_eq!(
                    mapped,
                    cu,
                    "{}: UTF-16 surrogate U+{cu:04X} must remain identity",
                    era.label()
                );
            }
            if mapped != cu {
                mapped_count += 1;
            }
        }
        assert!(
            mapped_count >= 500,
            "{}: expected >= 500 non-identity BMP mappings, got {mapped_count}",
            era.label()
        );

        // Locale-independent NTFS $UpCase never maps German ß/ẞ or Turkish İ/ı
        for unchanged in [0x00DFu16, 0x1E9E, 0x0130, 0x0131] {
            assert_eq!(
                table[usize::from(unchanged)],
                unchanged,
                "{}: U+{unchanged:04X} must stay identity",
                era.label()
            );
        }
    }

    // Documented era-specific transitions
    assert_eq!(xp[0x03C2], 0x03A3); // XP: ς -> Σ
    assert_eq!(xp[0x03F2], 0x03F2); // XP: ϲ unmapped
    assert_eq!(vista[0x03C2], 0x03A3); // Vista: ς -> Σ
    assert_eq!(vista[0x03F2], 0x03F9); // Vista: ϲ -> Ϲ
    assert_eq!(vista[0x023A], 0x2C65); // Vista inverted quirk: Ⱥ -> ⱥ
    assert_eq!(vista[0x1FCC], 0x1FC3); // Vista inverted quirk: ῌ -> ῃ
    assert_eq!(win7[0x03C2], 0x03C2); // Win7: ς unmapped
    assert_eq!(win7[0x03F2], 0x03F9); // Win7: ϲ -> Ϲ
    assert_eq!(win7[0x2C65], 0x023A); // Win7 fixed: ⱥ -> Ⱥ
    assert_eq!(win7[0x1FC3], 0x1FCC); // Win7 fixed: ῃ -> ῌ
    assert_eq!(win7[0x1D79], 0xA77D); // Win7: ᵹ -> Ᵹ
}

#[test]
fn legacy_ntfs_upcase_shared_corpus_one_sided_soundness() {
    let ntfs = EndpointCapabilities::windows_ntfs();

    for era in LegacyNtfsEra::ALL {
        let table = build_legacy_upcase_table(era);
        let report = verify_one_sided_soundness(
            era.label(),
            &ntfs,
            CASE_SOUNDNESS_PAIRS,
            |_idx, a_raw, b_raw| legacy_ntfs_upcase_collision(&table, a_raw, b_raw),
        );

        assert!(report.real_collisions.contains(&("Readme.md", "readme.md")));
        assert!(
            report
                .real_collisions
                .contains(&("Caf\u{00e9}.txt", "CAF\u{00c9}.txt"))
        );
        assert!(
            report
                .real_collisions
                .contains(&("\u{01c4}.txt", "\u{01c6}.txt"))
        );

        // Verify era-specific final sigma and Vista/Win7 additions are exercised
        match era {
            LegacyNtfsEra::WindowsXp => {
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{03a3}.txt", "\u{03c2}.txt"))
                );
                assert!(
                    report
                        .safe_overdetections
                        .contains(&("\u{03f2}.txt", "\u{03f9}.txt"))
                );
            }
            LegacyNtfsEra::WindowsVista => {
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{03a3}.txt", "\u{03c2}.txt"))
                );
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{03f2}.txt", "\u{03f9}.txt"))
                );
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{023a}.txt", "\u{2c65}.txt"))
                );
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{1fc3}.txt", "\u{1fcc}.txt"))
                );
            }
            LegacyNtfsEra::Windows7 => {
                assert!(
                    report
                        .safe_overdetections
                        .contains(&("\u{03a3}.txt", "\u{03c2}.txt"))
                );
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{03f2}.txt", "\u{03f9}.txt"))
                );
                assert!(
                    report
                        .real_collisions
                        .contains(&("\u{1d79}.txt", "\u{a77d}.txt"))
                );
            }
        }

        // German 1-to-1 names stay distinct on every legacy NTFS era and never false-flag
        assert!(!legacy_ntfs_upcase_collision(
            &table,
            "Stra\u{00df}e.txt",
            "STRASSE.txt"
        ));
        assert!(!legacy_ntfs_upcase_collision(
            &table,
            "Ma\u{00df}e.txt",
            "Masse.txt"
        ));
        assert!(!ntfs.paths_case_collide(
            &RelPath::new("Stra\u{00df}e.txt").unwrap(),
            &RelPath::new("STRASSE.txt").unwrap()
        ));
        assert!(!ntfs.paths_case_collide(
            &RelPath::new("Ma\u{00df}e.txt").unwrap(),
            &RelPath::new("Masse.txt").unwrap()
        ));
    }
}

#[test]
fn legacy_ntfs_upcase_exhaustive_bmp_equivalence_classes_soundness() {
    let ntfs = EndpointCapabilities::windows_ntfs();
    let fat32 = EndpointCapabilities::fat32_usb();
    let onedrive = EndpointCapabilities::onedrive_business();
    let apfs = EndpointCapabilities::macos_apfs();

    for era in LegacyNtfsEra::ALL {
        let table = build_legacy_upcase_table(era);
        let classes = bmp_equivalence_classes(&table);
        assert!(
            classes.len() >= 500,
            "{}: expected >= 500 non-trivial BMP equivalence classes, got {}",
            era.label(),
            classes.len()
        );

        let mut checked_pairs = 0usize;
        for cls in &classes {
            for (i, &c1) in cls.iter().enumerate() {
                for &c2 in &cls[i + 1..] {
                    let a_raw = format!("{c1}.txt");
                    let b_raw = format!("{c2}.txt");
                    assert!(legacy_ntfs_upcase_collision(&table, &a_raw, &b_raw));

                    let a = RelPath::new(&a_raw).unwrap();
                    let b = RelPath::new(&b_raw).unwrap();
                    if a == b {
                        continue;
                    }

                    checked_pairs += 1;
                    for (preset_name, caps) in [
                        ("windows_ntfs", &ntfs),
                        ("fat32_usb", &fat32),
                        ("onedrive_business", &onedrive),
                        ("macos_apfs", &apfs),
                    ] {
                        assert!(
                            caps.paths_case_collide(&a, &b),
                            "UNSOUND MODEL ({} / {preset_name}): U+{:04X} ({c1:?}) and U+{:04X} ({c2:?}) \
                             collide in $UpCase (NFC '{a}' vs '{b}'), but paths_case_collide returned false",
                            era.label(),
                            c1 as u32,
                            c2 as u32,
                        );
                    }
                }
            }
        }

        eprintln!(
            "{}: exhaustive BMP soundness verified across {} equivalence classes ({checked_pairs} NFC-distinct pairs).",
            era.label(),
            classes.len(),
        );
    }
}

struct CachedEraData {
    table: Vec<u16>,
    class_lookup: BTreeMap<char, Vec<char>>,
    class_chars: Vec<char>,
}

fn cached_era_data(era: LegacyNtfsEra) -> &'static CachedEraData {
    static XP: OnceLock<CachedEraData> = OnceLock::new();
    static VISTA: OnceLock<CachedEraData> = OnceLock::new();
    static WIN7: OnceLock<CachedEraData> = OnceLock::new();

    let cell = match era {
        LegacyNtfsEra::WindowsXp => &XP,
        LegacyNtfsEra::WindowsVista => &VISTA,
        LegacyNtfsEra::Windows7 => &WIN7,
    };

    cell.get_or_init(|| {
        let table = build_legacy_upcase_table(era);
        let classes = bmp_equivalence_classes(&table);
        let mut class_lookup: BTreeMap<char, Vec<char>> = BTreeMap::new();
        let mut class_chars: Vec<char> = Vec::new();
        for cls in classes {
            for &ch in &cls {
                class_lookup.insert(ch, cls.clone());
                class_chars.push(ch);
            }
        }
        CachedEraData {
            table,
            class_lookup,
            class_chars,
        }
    })
}

fn arb_legacy_upcase_relpath_pair() -> impl Strategy<Value = (LegacyNtfsEra, RelPath, RelPath)> {
    const TRICKY_EXTRAS: &[char] = &[
        'a',
        'A',
        'i',
        'I',
        's',
        'S',
        'k',
        'K',
        '\u{00df}',
        '\u{1e9e}',
        '\u{0130}',
        '\u{0131}',
        '\u{03a3}',
        '\u{03c3}',
        '\u{03c2}',
        '\u{03f2}',
        '\u{03f9}',
        '\u{023a}',
        '\u{2c65}',
        '\u{1fc3}',
        '\u{1fcc}',
        '\u{1d79}',
        '\u{a77d}',
        '\u{0301}',
        '\u{0307}',
        '\u{10400}',
        '\u{10428}',
        '_',
        '-',
    ];

    let era_strat = prop_oneof![
        Just(LegacyNtfsEra::WindowsXp),
        Just(LegacyNtfsEra::WindowsVista),
        Just(LegacyNtfsEra::Windows7),
    ];

    era_strat.prop_flat_map(|era| {
        let data = cached_era_data(era);
        let char_strat = prop_oneof![
            3 => proptest::sample::select(data.class_chars.as_slice()),
            2 => proptest::sample::select(TRICKY_EXTRAS),
        ];

        let seg_strat = prop::collection::vec((char_strat, any::<usize>()), 1..=6);
        prop::collection::vec(seg_strat, 1..=3).prop_filter_map(
            "valid multi-segment RelPath pair",
            move |segs| {
                let mut a_segs = Vec::with_capacity(segs.len());
                let mut b_segs = Vec::with_capacity(segs.len());

                for seg in segs {
                    let mut sa = String::new();
                    let mut sb = String::new();
                    for (ch, pick) in seg {
                        sa.push(ch);
                        if let Some(eq_cls) = data.class_lookup.get(&ch) {
                            sb.push(eq_cls[pick % eq_cls.len()]);
                        } else {
                            sb.push(ch);
                        }
                    }
                    if sa == "." || sa == ".." || sb == "." || sb == ".." {
                        return None;
                    }
                    a_segs.push(sa);
                    b_segs.push(sb);
                }

                let a = RelPath::from_segments(a_segs).ok()?;
                let b = RelPath::from_segments(b_segs).ok()?;
                Some((era, a, b))
            },
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_legacy_ntfs_upcase_multi_segment_soundness(
        (era, a, b) in arb_legacy_upcase_relpath_pair(),
    ) {
        let table = &cached_era_data(era).table;
        if a != b && legacy_ntfs_upcase_collision(table, a.as_str(), b.as_str()) {
            let ntfs = EndpointCapabilities::windows_ntfs();
            let fat32 = EndpointCapabilities::fat32_usb();
            let apfs = EndpointCapabilities::macos_apfs();

            prop_assert!(
                ntfs.paths_case_collide(&a, &b),
                "{}: multi-segment NFC paths '{a}' and '{b}' collided in $UpCase but not in windows_ntfs()",
                era.label()
            );
            prop_assert!(
                fat32.paths_case_collide(&a, &b),
                "{}: multi-segment NFC paths '{a}' and '{b}' collided in $UpCase but not in fat32_usb()",
                era.label()
            );
            prop_assert!(
                apfs.paths_case_collide(&a, &b),
                "{}: multi-segment NFC paths '{a}' and '{b}' collided in $UpCase but not in macos_apfs()",
                era.label()
            );
        }
    }
}
