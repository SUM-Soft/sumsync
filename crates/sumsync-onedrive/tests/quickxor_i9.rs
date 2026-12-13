//! Invariant I9 — Pure-Rust 160-bit `QuickXorHash` conformance & chunking-independence proptests.

use proptest::prelude::*;
use sumsync_model::{HashAlgorithm, HashStrength};
use sumsync_onedrive::{EMPTY_QUICK_XOR_HASH, QuickXorHash};
use sumsync_storage::compute_bytes_hash;

/// Independent port of Microsoft's official C# `QuickXorHash` reference algorithm
/// (`ulong[3]` 160-bit vector with `BitsInLastCell = 32`, `Shift = 11`, little-endian length XOR).
fn microsoft_reference_quickxor_bytes(data: &[u8]) -> [u8; 20] {
    const WIDTH_BITS: usize = 160;
    const SHIFT: usize = 11;
    const BITS_IN_LAST_CELL: usize = 32;

    let mut cells = [0u64; 3];
    let mut current_shift = 0usize;

    for &byte in data {
        let cell_idx = current_shift / 64;
        let bit_offset = current_shift % 64;
        let is_last_cell = cell_idx == 2;
        let bits_in_cell = if is_last_cell { BITS_IN_LAST_CELL } else { 64 };

        if bit_offset <= bits_in_cell - 8 {
            cells[cell_idx] ^= u64::from(byte) << bit_offset;
        } else {
            let next_idx = if is_last_cell { 0 } else { cell_idx + 1 };
            let low = bits_in_cell - bit_offset;
            cells[cell_idx] ^= u64::from(byte) << bit_offset;
            cells[next_idx] ^= u64::from(byte) >> low;
        }

        if is_last_cell {
            // Keep only the low 32 bits in cell[2] (160 = 64 + 64 + 32).
            cells[2] &= 0xFFFF_FFFF;
        }

        current_shift = (current_shift + SHIFT) % WIDTH_BITS;
    }

    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&cells[0].to_le_bytes());
    out[8..16].copy_from_slice(&cells[1].to_le_bytes());
    out[16..20].copy_from_slice(&cells[2].to_le_bytes()[..4]);

    let len_bytes = (data.len() as u64).to_le_bytes();
    for (i, &lb) in len_bytes.iter().enumerate() {
        out[12 + i] ^= lb;
    }

    out
}

#[test]
fn quickxor_is_classified_as_non_cryptographic_provider_checksum() {
    assert_eq!(
        HashAlgorithm::QuickXor.strength(),
        HashStrength::ProviderChecksum
    );
    let digest = QuickXorHash::digest(b"sumsync");
    assert_eq!(digest.alg, HashAlgorithm::QuickXor);
    assert_eq!(digest.alg.strength(), HashStrength::ProviderChecksum);
    digest.validate().expect("valid QuickXorHash encoding");
}

#[test]
fn quickxor_matches_official_vectors_including_empty_short_exact20_period_and_large() {
    // 1. Empty input (0 bytes) — official Graph empty-file QuickXorHash
    assert_eq!(EMPTY_QUICK_XOR_HASH, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert_eq!(QuickXorHash::digest_base64(b""), EMPTY_QUICK_XOR_HASH);
    assert_eq!(
        QuickXorHash::new().finalize_bytes(),
        microsoft_reference_quickxor_bytes(b"")
    );

    // 2. < 20B vectors
    let vectors: &[(&[u8], &str)] = &[
        (b"", "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        (b"a", "YQAAAAAAAAAAAAAAAQAAAAAAAAA="),
        (b"01234567890123456789", "kI63tGdO8RrY4AY43AEMYiCDGdA="),
        (
            b"The quick brown fox jumps over the lazy dog",
            "bMSlbysmxJL6S75XwfMcQZOpcr4=",
        ),
    ];

    for &(input, expected_b64) in vectors {
        let single_shot = QuickXorHash::digest(input);
        assert_eq!(single_shot.value, expected_b64, "vector mismatch");
        single_shot.validate().expect("valid QuickXorHash base64");
        assert_eq!(
            QuickXorHash::digest_base64(input),
            expected_b64,
            "digest_base64 mismatch"
        );
        let mut hasher = QuickXorHash::new();
        hasher.update(input);
        assert_eq!(
            hasher.finalize_bytes(),
            microsoft_reference_quickxor_bytes(input)
        );
        assert_eq!(
            single_shot,
            compute_bytes_hash(input, HashAlgorithm::QuickXor)
        );
    }

    // 3. Exact 160B period boundary and 161B wrap-around boundary
    for len in [1usize, 19, 20, 21, 159, 160, 161, 320, 321] {
        let payload: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 17 + 3) & 0xff).expect("masked"))
            .collect();
        let mut hasher = QuickXorHash::new();
        hasher.update(&payload);
        assert_eq!(
            hasher.finalize_bytes(),
            microsoft_reference_quickxor_bytes(&payload),
            "mismatch at length {len}"
        );
    }

    // 4. > 1 MiB input (1 MiB + 1 byte) streamed in irregular chunks vs single-shot & reference
    let large_len: usize = 1024 * 1024 + 1;
    let large_payload: Vec<u8> = (0..large_len)
        .map(|i| u8::try_from((i.wrapping_mul(131) ^ (i >> 5)) & 0xff).expect("masked"))
        .collect();

    let single_shot_b64 = QuickXorHash::digest_base64(&large_payload);
    let mut single_bytes_hasher = QuickXorHash::new();
    single_bytes_hasher.update(&large_payload);
    let single_bytes = single_bytes_hasher.finalize_bytes();
    assert_eq!(
        single_bytes,
        microsoft_reference_quickxor_bytes(&large_payload)
    );

    let mut streamed = QuickXorHash::new();
    let chunk_sizes = [1usize, 7, 19, 20, 160, 320 * 1024, 65_537, 13];
    let mut offset = 0usize;
    let mut step = 0usize;
    while offset < large_payload.len() {
        let take = chunk_sizes[step % chunk_sizes.len()].min(large_payload.len() - offset);
        streamed.update(&large_payload[offset..offset + take]);
        offset += take;
        step += 1;
    }
    assert_eq!(streamed.finalize_base64(), single_shot_b64);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Invariant I9: Streaming `QuickXorHash::update` across arbitrary split points always
    /// produces the exact same digest as single-shot hashing.
    #[test]
    fn proptest_chunking_independence(
        data in prop::collection::vec(any::<u8>(), 0..=2048),
        splits in prop::collection::vec(0usize..=2048, 0..=32),
    ) {
        let expected_hash = QuickXorHash::digest(&data);
        let mut expected_bytes_hasher = QuickXorHash::new();
        expected_bytes_hasher.update(&data);
        let expected_bytes = expected_bytes_hasher.finalize_bytes();

        let mut points: Vec<usize> = splits
            .into_iter()
            .map(|idx| if data.is_empty() { 0 } else { idx % (data.len() + 1) })
            .collect();
        points.sort_unstable();
        points.dedup();

        let mut streamed = QuickXorHash::new();
        let mut cursor = 0usize;
        for pt in points {
            streamed.update(&data[cursor..pt]);
            cursor = pt;
        }
        streamed.update(&data[cursor..]);

        // Also test empty intermediate chunk updates.
        streamed.update(b"");

        let streamed_clone = streamed.clone();
        prop_assert_eq!(streamed.finalize_bytes(), expected_bytes);
        prop_assert_eq!(streamed_clone.finalize(), expected_hash.clone());
        prop_assert_eq!(expected_hash, compute_bytes_hash(&data, HashAlgorithm::QuickXor));
    }

    /// Invariant I9: `QuickXorHash` matches Microsoft's independent `u64[3]` reference
    /// algorithm for arbitrary byte payloads.
    #[test]
    fn proptest_matches_microsoft_u64x3_reference(
        data in prop::collection::vec(any::<u8>(), 0..=1024),
    ) {
        let mut hasher = QuickXorHash::new();
        hasher.update(&data);
        let actual_bytes = hasher.clone().finalize_bytes();
        prop_assert_eq!(actual_bytes, microsoft_reference_quickxor_bytes(&data));

        let digest = hasher.finalize();
        prop_assert_eq!(digest.alg, HashAlgorithm::QuickXor);
        prop_assert_eq!(digest.value.len(), 28);
        prop_assert!(digest.value.ends_with('='));
        prop_assert!(digest.validate().is_ok());
    }
}
