use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use proptest::prelude::*;
use secrecy::{ExposeSecret, SecretString};
use sumsync_model::{
    CaseFoldingMode, EndpointCapabilities, EntryKind, ExpectedEntryState, FilterRules,
    HashAlgorithm, RelPath, ScanIssue, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, MemoryEndpoint, MemorySecretStore,
    PreCommitHook, ResumeContext, ScanOptions, ScanResult, SecretStore, StorageEndpoint,
    StorageError, WriteReceipt, case_file_name, compute_bytes_hash, job_prefix, swap_file_name,
    temp_file_name,
};
use tokio::io::AsyncReadExt;

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn stream_of(bytes: &'static [u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

fn stream_vec(bytes: Vec<u8>) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

// ============================================================================
// 1. Secret Hygiene, ResumeContext Redaction, & SecretStore Contract
// ============================================================================

#[test]
fn resume_context_debug_redacts_upload_session_url() {
    let secret_url = "https://graph.microsoft.com/v1.0/uploadSession?sig=SUPER_SECRET_TOKEN_12345";
    let ctx = ResumeContext {
        upload_session_url: SecretString::from(secret_url),
        bytes_transferred: 327_680,
        session_expires_ms: 1_700_000_999_000,
    };

    let debug_str = format!("{ctx:?}");
    assert!(debug_str.contains("ResumeContext"));
    assert!(debug_str.contains("<redacted>"));
    assert!(debug_str.contains("327680"));
    assert!(debug_str.contains("1700000999000"));
    assert!(
        !debug_str.contains("SUPER_SECRET_TOKEN_12345"),
        "ResumeContext Debug must never leak upload_session_url"
    );
    assert!(
        !debug_str.contains("graph.microsoft.com"),
        "ResumeContext Debug must never leak URL host"
    );
    assert_eq!(ctx.upload_session_url.expose_secret(), secret_url);
}

#[tokio::test]
async fn memory_secret_store_crud_and_redacted_debug() {
    let store = MemorySecretStore::new();
    assert!(store.get_secret("onedrive:acct1").await.unwrap().is_none());

    store
        .set_secret(
            "onedrive:acct1",
            SecretString::from("refresh_token_secret_value"),
        )
        .await
        .unwrap();

    let debug_str = format!("{store:?}");
    assert!(!debug_str.contains("refresh_token_secret_value"));
    assert!(debug_str.contains("entry_count: 1"));

    let fetched = store
        .get_secret("onedrive:acct1")
        .await
        .unwrap()
        .expect("secret present");
    assert_eq!(fetched.expose_secret(), "refresh_token_secret_value");

    store.delete_secret("onedrive:acct1").await.unwrap();
    assert!(store.get_secret("onedrive:acct1").await.unwrap().is_none());
    // Idempotent delete on absent key
    store.delete_secret("onedrive:acct1").await.unwrap();
}

// ============================================================================
// 2. Hash Algorithm Conformance (BLAKE3, SHA-256, QuickXorHash)
// ============================================================================

#[test]
fn hash_algorithms_match_reference_vectors_and_validate() {
    // BLAKE3
    let b3 = compute_bytes_hash(b"hello sumsync", HashAlgorithm::Blake3);
    assert_eq!(b3.value, blake3::hash(b"hello sumsync").to_hex().as_str());
    b3.validate().expect("valid blake3");

    // SHA-256 NIST FIPS 180-4 vectors
    let sha_empty = compute_bytes_hash(b"", HashAlgorithm::Sha256);
    assert_eq!(
        sha_empty.value,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    sha_empty.validate().expect("valid sha256");

    let sha_abc = compute_bytes_hash(b"abc", HashAlgorithm::Sha256);
    assert_eq!(
        sha_abc.value,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let sha_multi = compute_bytes_hash(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        HashAlgorithm::Sha256,
    );
    assert_eq!(
        sha_multi.value,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // QuickXorHash reference vectors (empty, 1B, multi-chunk)
    let qx_empty = compute_bytes_hash(b"", HashAlgorithm::QuickXor);
    assert_eq!(qx_empty.value, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    qx_empty.validate().expect("valid quickxor");

    let qx_a = compute_bytes_hash(b"a", HashAlgorithm::QuickXor);
    assert_eq!(qx_a.value, "YQAAAAAAAAAAAAAAAQAAAAAAAAA=");
    qx_a.validate().expect("valid quickxor");

    let qx_20 = compute_bytes_hash(b"01234567890123456789", HashAlgorithm::QuickXor);
    assert_eq!(qx_20.value, "kI63tGdO8RrY4AY43AEMYiCDGdA=");
    qx_20.validate().expect("valid quickxor");

    let fox = b"The quick brown fox jumps over the lazy dog";
    let qx_fox = compute_bytes_hash(fox, HashAlgorithm::QuickXor);
    assert_eq!(qx_fox.value, "bMSlbysmxJL6S75XwfMcQZOpcr4=");
    qx_fox.validate().expect("valid quickxor");

    // Streaming chunked QuickXorHash and SHA-256 must match single-shot across multi-period (>160B) input
    let multi_period: Vec<u8> = (0..4096usize)
        .map(|i| u8::try_from((i * 31 + 7) & 0xff).expect("masked to u8"))
        .collect();
    for alg in [
        HashAlgorithm::Blake3,
        HashAlgorithm::Sha256,
        HashAlgorithm::QuickXor,
    ] {
        for sample in [fox.as_slice(), multi_period.as_slice()] {
            let mut streamed = ContentHasher::new(alg);
            for chunk in sample.chunks(13) {
                streamed.update(chunk);
            }
            let expected = compute_bytes_hash(sample, alg);
            expected.validate().expect("valid digest");
            assert_eq!(streamed.finalize(), expected);
        }
    }
}

// ============================================================================
// 3. All 7 Capability Presets & Endpoint-Specific Semantics
// ============================================================================

#[tokio::test]
async fn all_seven_capability_presets_match_spec_and_behavior() {
    let ext4 = MemoryEndpoint::linux_ext4("ext4");
    assert_eq!(ext4.capabilities(), EndpointCapabilities::linux_ext4());
    assert!(ext4.capabilities().is_case_sensitive());

    let ntfs = MemoryEndpoint::windows_ntfs("ntfs");
    assert_eq!(ntfs.capabilities(), EndpointCapabilities::windows_ntfs());
    assert_eq!(
        ntfs.capabilities().case_folding,
        CaseFoldingMode::UnicodeSimple
    );

    let apfs = MemoryEndpoint::macos_apfs("apfs");
    assert_eq!(apfs.capabilities(), EndpointCapabilities::macos_apfs());
    assert_eq!(
        apfs.capabilities().case_folding,
        CaseFoldingMode::UnicodeFull
    );

    let fat32 = MemoryEndpoint::fat32_usb("usb");
    assert_eq!(fat32.capabilities(), EndpointCapabilities::fat32_usb());
    let receipt = fat32
        .write_stream(
            "op-fat",
            &rel("photo.jpg"),
            5,
            1_700_000_003_500,
            stream_of(b"12345"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert!(
        receipt.entry.file_id.is_none(),
        "FAT32 must emit file_id: None"
    );
    assert_eq!(
        receipt.entry.mtime_ms, 1_700_000_002_000,
        "FAT32 mtime_ms must quantize to 2000ms"
    );
    let sym_err = fat32
        .create_symlink(&rel("lnk"), "photo.jpg", &ExpectedEntryState::absent())
        .await
        .unwrap_err();
    assert!(matches!(sym_err, StorageError::Unsupported { .. }));

    let od = MemoryEndpoint::onedrive_business("od");
    assert_eq!(od.capabilities(), EndpointCapabilities::onedrive_business());
    let od_root = od.probe_root().await.unwrap();
    assert!(od_root.root_id.is_some());

    let smb = MemoryEndpoint::smb_nas("nas");
    assert_eq!(smb.capabilities(), EndpointCapabilities::smb_nas());
    smb.seed_file(&rel("doc.txt"), Bytes::from_static(b"abc"), 10_000)
        .unwrap();
    let hash_err = smb
        .compute_hash(&rel("doc.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(matches!(hash_err, StorageError::Unsupported { .. }));

    let webdav = MemoryEndpoint::non_atomic_webdav("dav");
    assert_eq!(
        webdav.capabilities(),
        EndpointCapabilities::non_atomic_webdav()
    );
    assert!(!webdav.capabilities().supports_atomic_rename);
    assert!(!webdav.capabilities().preserves_mtime);
}

// ============================================================================
// 4. Delta Scan, Cursor Expiration (HTTP 410), & enumerate_subtree_by_id
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn onedrive_delta_scan_deduplicates_and_handles_cursor_expiry_and_subtree_enum() {
    let od = MemoryEndpoint::onedrive_business("od");
    od.create_dir_all(&rel("Docs")).await.unwrap();
    od.write_stream(
        "op1",
        &rel("Docs/a.txt"),
        3,
        10_000,
        stream_of(b"v1!"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .unwrap();

    // Initial full reset delta scan
    let initial = od.scan(None).await.unwrap();
    let cursor1 = match initial {
        ScanResult::Delta(batch) => {
            assert!(batch.is_full_reset);
            assert_eq!(batch.items.len(), 2); // Docs + Docs/a.txt
            batch.new_cursor
        }
        ScanResult::Full { .. } => panic!("expected ScanResult::Delta"),
    };

    // Mutate Docs/a.txt twice, then delete it: delta feed must deduplicate keeping LAST state.
    let e1 = od.stat(&rel("Docs/a.txt")).await.unwrap().unwrap();
    let expected1 = ExpectedEntryState::from_entry(&e1);
    let r2 = od
        .write_stream(
            "op2",
            &rel("Docs/a.txt"),
            4,
            20_000,
            stream_of(b"v2!!"),
            Some(&expected1),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    // Overwriting file content on OneDrive preserves item_id (no orphaned duplicate in remote_item_index)
    assert_eq!(r2.entry.file_id, e1.file_id);
    let expected2 = ExpectedEntryState::from_entry(&r2.entry);
    od.delete_entry_if_unchanged(&rel("Docs/a.txt"), &expected2)
        .await
        .unwrap();

    // Add Docs/b.txt
    od.write_stream(
        "op3",
        &rel("Docs/b.txt"),
        2,
        30_000,
        stream_of(b"ok"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .unwrap();

    let inc = od.scan(Some(&cursor1)).await.unwrap();
    let cursor2 = match inc {
        ScanResult::Delta(batch) => {
            assert!(!batch.is_full_reset);
            // The deleted item id of r2 must appear ONCE with deleted=true
            let del_id = r2.entry.file_id.as_deref().unwrap();
            let matching: Vec<_> = batch
                .items
                .iter()
                .filter(|item| item.item_id == del_id)
                .collect();
            assert_eq!(matching.len(), 1);
            assert!(matching[0].deleted);
            assert!(matching[0].metadata.is_none());
            batch.new_cursor
        }
        ScanResult::Full { .. } => panic!("expected ScanResult::Delta"),
    };

    // Subtree enumeration by folder item_id
    let docs_entry = od.stat(&rel("Docs")).await.unwrap().unwrap();
    let docs_id = docs_entry.file_id.as_deref().unwrap();
    let subtree = od.enumerate_subtree_by_id(docs_id).await.unwrap();
    assert_eq!(subtree.len(), 1);
    assert_eq!(subtree[0].name, "b.txt");
    assert_eq!(subtree[0].parent_id.as_deref(), Some(docs_id));

    // Expired cursor returns StorageError::CursorExpired (HTTP 410)
    od.simulate_expired_cursor();
    let err = od.scan(Some(&cursor2)).await.unwrap_err();
    assert!(matches!(err, StorageError::CursorExpired));

    // Full reset scan(None) succeeds after cursor expiration
    let reset = od.scan(None).await.unwrap();
    assert!(matches!(
        reset,
        ScanResult::Delta(batch) if batch.is_full_reset && batch.items.len() == 2
    ));

    // QuickXor supported, Blake3 unsupported on OneDrive preset
    let qx = od
        .compute_hash(&rel("Docs/b.txt"), HashAlgorithm::QuickXor)
        .await
        .unwrap();
    assert_eq!(qx, compute_bytes_hash(b"ok", HashAlgorithm::QuickXor));
    let b3_err = od
        .compute_hash(&rel("Docs/b.txt"), HashAlgorithm::Blake3)
        .await
        .unwrap_err();
    assert!(matches!(b3_err, StorageError::Unsupported { .. }));
}

// ============================================================================
// 5. Conditional Preconditions, Directory Rules, VerifyPolicy, & Temp Cleanup
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conditional_preconditions_for_write_move_delete_and_symlink() {
    let ep = MemoryEndpoint::linux_ext4("local").with_job_id("job-1234-5678");
    ep.create_dir_all(&rel("sub")).await.unwrap();

    // 1. Write with absent() succeeds, second absent() fails with PreconditionFailed
    let r1 = ep
        .write_stream(
            "op-1",
            &rel("sub/a.txt"),
            5,
            1_000,
            stream_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(b"hello", HashAlgorithm::Blake3)),
        )
        .await
        .unwrap();
    assert_eq!(r1.bytes_written, 5);
    assert_eq!(
        r1.verified_hash,
        Some(compute_bytes_hash(b"hello", HashAlgorithm::Blake3))
    );

    let err = ep
        .write_stream(
            "op-2",
            &rel("sub/a.txt"),
            3,
            2_000,
            stream_of(b"new"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 2. Move enforces BOTH expected_source and expected_target, and preserves file_id (I5)
    let r_other = ep
        .write_stream(
            "op-3",
            &rel("sub/occupied.txt"),
            3,
            1_000,
            stream_of(b"occ"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert!(r_other.verified_hash.is_none());

    let src_state = ExpectedEntryState::from_entry(&r1.entry);
    // Moving onto occupied target with expected_target = absent() must fail
    let no_clobber_err = ep
        .move_entry_if_unchanged(
            &rel("sub/a.txt"),
            &rel("sub/occupied.txt"),
            &src_state,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        no_clobber_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Moving with stale expected_source must fail
    let mut stale_src = src_state.clone();
    stale_src.size = Some(999);
    let stale_err = ep
        .move_entry_if_unchanged(
            &rel("sub/a.txt"),
            &rel("sub/b.txt"),
            &stale_src,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StorageError::PreconditionFailed { .. }));

    // Valid move preserves file_id
    let moved = ep
        .move_entry_if_unchanged(
            &rel("sub/a.txt"),
            &rel("sub/b.txt"),
            &src_state,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    assert_eq!(moved.file_id, r1.entry.file_id);
    assert!(ep.stat(&rel("sub/a.txt")).await.unwrap().is_none());

    // 3. Delete directory refuses when non-empty (I10), succeeds when empty even if mtime/size differ
    let dir_entry = ep.stat(&rel("sub")).await.unwrap().unwrap();
    let mut dir_expected = ExpectedEntryState::from_entry(&dir_entry);
    // Deliberately populate bogus size & mtime_ms to confirm they MUST NOT be compared for Directory
    dir_expected.size = Some(123_456);
    dir_expected.mtime_ms = Some(-999);

    let non_empty_err = ep
        .delete_entry_if_unchanged(&rel("sub"), &dir_expected)
        .await
        .unwrap_err();
    assert!(matches!(
        non_empty_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Delete children, then directory deletion succeeds despite bogus size/mtime_ms
    ep.delete_entry_if_unchanged(&rel("sub/b.txt"), &ExpectedEntryState::from_entry(&moved))
        .await
        .unwrap();
    ep.delete_entry_if_unchanged(
        &rel("sub/occupied.txt"),
        &ExpectedEntryState::from_entry(&r_other.entry),
    )
    .await
    .unwrap();
    ep.delete_entry_if_unchanged(&rel("sub"), &dir_expected)
        .await
        .unwrap();
    assert!(ep.stat(&rel("sub")).await.unwrap().is_none());

    // 4. Symlink creation and conditional replacement
    let sym = ep
        .create_symlink(&rel("link"), "target.txt", &ExpectedEntryState::absent())
        .await
        .unwrap();
    assert_eq!(sym.kind, EntryKind::Symlink);
    assert_eq!(sym.symlink_target.as_deref(), Some("target.txt"));

    let sym_conflict = ep
        .create_symlink(&rel("link"), "other.txt", &ExpectedEntryState::absent())
        .await
        .unwrap_err();
    assert!(matches!(
        sym_conflict,
        StorageError::PreconditionFailed { .. }
    ));

    let sym_replaced = ep
        .create_symlink(
            &rel("link"),
            "other.txt",
            &ExpectedEntryState::from_entry(&sym),
        )
        .await
        .unwrap();
    assert_eq!(sym_replaced.symlink_target.as_deref(), Some("other.txt"));
}

#[tokio::test]
async fn verify_readback_and_pre_commit_hook_abort_without_touching_target() {
    let ep = MemoryEndpoint::linux_ext4("local").with_job_id("abcd1234");
    ep.seed_file(&rel("data.bin"), Bytes::from_static(b"original"), 1_000)
        .unwrap();
    let orig = ep.stat(&rel("data.bin")).await.unwrap().unwrap();
    let exp = ExpectedEntryState::from_entry(&orig);

    // 1. PreCommitHook runs BEFORE atomic rename and sees the staged temp file
    let ep_clone = ep.clone();
    let hook_saw_temp = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_saw_temp);

    let err = ep
        .write_stream(
            "op-abort",
            &rel("data.bin"),
            7,
            2_000,
            stream_of(b"updated"),
            Some(&exp),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                // Temp file must exist before rename, while target still has original bytes
                let tmp_hash = ep_clone
                    .compute_temp_hash("op-abort", &rel("data.bin"), HashAlgorithm::Blake3)
                    .await
                    .expect("temp file exists during before_commit");
                assert_eq!(
                    tmp_hash,
                    compute_bytes_hash(b"updated", HashAlgorithm::Blake3)
                );
                let live_target = ep_clone.read_raw_bytes(&["data.bin"]).unwrap().unwrap();
                assert_eq!(live_target.as_ref(), b"original");
                hook_flag.store(true, Ordering::SeqCst);

                Err(StorageError::PreconditionFailed {
                    path: rel("data.bin"),
                    reason: "source changed mid-read".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();

    assert!(hook_saw_temp.load(Ordering::SeqCst));
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    // Target untouched and temp file cleaned up
    assert_eq!(
        ep.read_raw_bytes(&["data.bin"]).unwrap().unwrap().as_ref(),
        b"original"
    );
    assert!(
        ep.compute_temp_hash("op-abort", &rel("data.bin"), HashAlgorithm::Blake3)
            .await
            .is_err()
    );

    // 2. VerifyReadBack hash mismatch aborts without overwriting target
    let wrong_hash = compute_bytes_hash(b"different-bytes", HashAlgorithm::Blake3);
    let mismatch_err = ep
        .write_stream(
            "op-mismatch",
            &rel("data.bin"),
            7,
            2_000,
            stream_of(b"updated"),
            Some(&exp),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(wrong_hash),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch_err,
        StorageError::VerificationMismatch { .. }
    ));
    assert_eq!(
        ep.read_raw_bytes(&["data.bin"]).unwrap().unwrap().as_ref(),
        b"original"
    );
}

#[tokio::test]
async fn cleanup_temp_files_only_removes_matching_job_tmp_never_swap_or_case() {
    let job8 = job_prefix("AlphaJob-9999");
    let other_job8 = job_prefix("OtherJob-1111");
    let ep = MemoryEndpoint::linux_ext4("local").with_job_id("AlphaJob-9999");

    let tmp_a = temp_file_name(&job8, "op1");
    let tmp_b = temp_file_name(&job8, "op2");
    let tmp_other_job = temp_file_name(&other_job8, "op1");
    let swap_f = swap_file_name(&job8, "op1");
    let case_f = case_file_name(&job8, "op1");

    ep.seed_raw_file(&[&tmp_a], Bytes::from_static(b"1"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &tmp_b], Bytes::from_static(b"2"), 100)
        .unwrap();
    ep.seed_raw_file(&[&tmp_other_job], Bytes::from_static(b"3"), 100)
        .unwrap();
    ep.seed_raw_file(&[&swap_f], Bytes::from_static(b"4"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &case_f], Bytes::from_static(b"5"), 100)
        .unwrap();

    // Filtered cleanup removes ONLY op1 of this job
    let removed_one = ep.cleanup_temp_files(Some("op1")).await.unwrap();
    assert_eq!(removed_one, 1);
    assert!(ep.read_raw_bytes(&[&tmp_a]).unwrap().is_none());
    assert!(ep.read_raw_bytes(&["nested", &tmp_b]).unwrap().is_some());

    // Unfiltered cleanup removes remaining tmp of this job ONLY
    let removed_rest = ep.cleanup_temp_files(None).await.unwrap();
    assert_eq!(removed_rest, 1);
    assert!(ep.read_raw_bytes(&["nested", &tmp_b]).unwrap().is_none());

    // Other job's tmp, swap, and case files MUST remain untouched
    assert!(ep.read_raw_bytes(&[&tmp_other_job]).unwrap().is_some());
    assert!(ep.read_raw_bytes(&[&swap_f]).unwrap().is_some());
    assert!(ep.read_raw_bytes(&["nested", &case_f]).unwrap().is_some());
}

#[tokio::test]
async fn cleanup_temp_file_targeted_safety_and_idempotence() {
    let job8 = job_prefix("AlphaJob-9999");
    let other_job8 = job_prefix("OtherJob-1111");
    let ep = MemoryEndpoint::linux_ext4("local").with_job_id("AlphaJob-9999");

    let tmp_a = temp_file_name(&job8, "op1");
    let tmp_b = temp_file_name(&job8, "op2");
    let tmp_other_job = temp_file_name(&other_job8, "op1");
    let swap_f = swap_file_name(&job8, "op1");
    let case_f = case_file_name(&job8, "op1");
    let dir_tmp = temp_file_name(&job8, "dir-op");
    let sym_tmp = temp_file_name(&job8, "sym-op");

    ep.seed_raw_file(&["nested", &tmp_a], Bytes::from_static(b"1"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &tmp_b], Bytes::from_static(b"2"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &tmp_other_job], Bytes::from_static(b"3"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &swap_f], Bytes::from_static(b"4"), 100)
        .unwrap();
    ep.seed_raw_file(&["nested", &case_f], Bytes::from_static(b"5"), 100)
        .unwrap();
    ep.create_dir_all(&rel(&format!("nested/{dir_tmp}")))
        .await
        .unwrap();
    ep.create_symlink(
        &rel(&format!("nested/{sym_tmp}")),
        "../outside",
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    ep.create_symlink(&rel("sym_parent"), "nested", &ExpectedEntryState::absent())
        .await
        .unwrap();

    ep.reset_cleanup_call_counters();

    // Deletes exact nested temp file once, then idempotent Ok(false).
    assert!(
        ep.cleanup_temp_file(&rel("nested/target.txt"), "op1")
            .await
            .unwrap()
    );
    assert!(
        !ep.cleanup_temp_file(&rel("nested/target.txt"), "op1")
            .await
            .unwrap()
    );
    assert!(ep.read_raw_bytes(&["nested", &tmp_a]).unwrap().is_none());

    // Sibling op temp, other job temp, swap, and case files are untouched.
    assert!(ep.read_raw_bytes(&["nested", &tmp_b]).unwrap().is_some());
    assert!(
        ep.read_raw_bytes(&["nested", &tmp_other_job])
            .unwrap()
            .is_some()
    );
    assert!(ep.read_raw_bytes(&["nested", &swap_f]).unwrap().is_some());
    assert!(ep.read_raw_bytes(&["nested", &case_f]).unwrap().is_some());

    // Missing parent is idempotent Ok(false).
    assert!(
        !ep.cleanup_temp_file(&rel("no_such_dir/file.txt"), "op1")
            .await
            .unwrap()
    );

    // Refuses directory temp, symlink temp, and symlink parent.
    assert!(matches!(
        ep.cleanup_temp_file(&rel("nested/target.txt"), "dir-op")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(matches!(
        ep.cleanup_temp_file(&rel("nested/target.txt"), "sym-op")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(matches!(
        ep.cleanup_temp_file(&rel("sym_parent/target.txt"), "op2")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Rejects invalid/traversal op_id segments.
    for bad in ["", ".", "..", "../escape", "a/b", "a\\b"] {
        assert!(
            matches!(
                ep.cleanup_temp_file(&rel("nested/target.txt"), bad).await,
                Err(StorageError::Permanent(_))
            ),
            "expected Permanent for bad op_id {bad:?}"
        );
    }

    assert_eq!(ep.cleanup_temp_files_calls(), 0);
    assert_eq!(ep.cleanup_temp_file_calls(), 6);
}

// ============================================================================
// 6. Raw-Name NFC Resolution, Sparse Exception Map, Collisions, & Case Aliasing
// ============================================================================

#[tokio::test]
async fn raw_name_nfd_lifecycle_sparse_cache_and_no_duplicate_sibling_overwrite() {
    let ep = MemoryEndpoint::linux_ext4("local");

    // Seed raw NFD directory "Cafe\u{0301}", raw NFD file "re\u{0301}sume\u{0301}.txt",
    // plus a normal NFC file "plain.txt".
    let nfd_dir = "Cafe\u{0301}";
    let nfd_file = "re\u{0301}sume\u{0301}.txt";
    ep.seed_raw_file(&[nfd_dir, nfd_file], Bytes::from_static(b"v1-nfd"), 5_000)
        .unwrap();
    ep.seed_raw_file(&["plain.txt"], Bytes::from_static(b"plain"), 5_000)
        .unwrap();

    // Cold cache (before scan): exception map starts completely empty
    assert!(ep.raw_name_exceptions_snapshot().unwrap().is_empty());

    let nfc_path = rel("Café/résumé.txt");
    let stat_cold = ep
        .stat(&nfc_path)
        .await
        .unwrap()
        .expect("cold NFC lookup resolves NFD path");
    assert_eq!(stat_cold.size, 6);

    // Exception map is sparse: populated ONLY for raw != NFC segments
    let exc = ep.raw_name_exceptions_snapshot().unwrap();
    assert_eq!(exc.get(&rel("Café")).map(String::as_str), Some(nfd_dir));
    assert_eq!(exc.get(&nfc_path).map(String::as_str), Some(nfd_file));
    assert!(!exc.contains_key(&rel("plain.txt")));

    // Cold read_stream & compute_hash resolve NFD file cleanly
    let mut reader = ep.read_stream(&nfc_path, 0).await.unwrap();
    let mut read_buf = Vec::new();
    reader.read_to_end(&mut read_buf).await.unwrap();
    assert_eq!(read_buf, b"v1-nfd");
    assert_eq!(
        ep.compute_hash(&nfc_path, HashAlgorithm::Blake3)
            .await
            .unwrap(),
        compute_bytes_hash(b"v1-nfd", HashAlgorithm::Blake3)
    );

    // expected_target.exists == false MUST fail closed with PreconditionFailed when NFD sibling exists
    let absent_err = ep
        .write_stream(
            "op-absent",
            &nfc_path,
            3,
            6_000,
            stream_of(b"dup"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        absent_err,
        StorageError::PreconditionFailed { .. }
    ));

    // In-place overwrite replaces existing NFD raw entry WITHOUT leaving duplicate NFC+NFD siblings
    let overwritten = ep
        .write_stream(
            "op-overwrite",
            &nfc_path,
            6,
            7_000,
            stream_of(b"v2-nfd"),
            Some(&ExpectedEntryState::from_entry(&stat_cold)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(b"v2-nfd", HashAlgorithm::Blake3)),
        )
        .await
        .unwrap();
    let raw_children = ep.raw_children_names(&[nfd_dir]).unwrap();
    assert_eq!(
        raw_children,
        vec![nfd_file.to_owned()],
        "overwrite must not leave duplicate NFC+NFD siblings"
    );

    // Scan warms sparse exception map and excludes plain NFC file
    let scan_res = ep.scan(None).await.unwrap();
    match scan_res {
        ScanResult::Full { snapshot, .. } => {
            assert_eq!(snapshot.issues.len(), 0);
            assert!(snapshot.entries.contains_key(&rel("Café")));
            assert!(snapshot.entries.contains_key(&nfc_path));
            assert!(snapshot.entries.contains_key(&rel("plain.txt")));
        }
        ScanResult::Delta(_) => panic!("expected Full scan"),
    }
    let exc_after_scan = ep.raw_name_exceptions_snapshot().unwrap();
    assert_eq!(exc_after_scan.len(), 2);
    assert!(!exc_after_scan.contains_key(&rel("plain.txt")));

    // Move and delete work cleanly on NFD entries
    let moved = ep
        .move_entry_if_unchanged(
            &nfc_path,
            &rel("Café/final.txt"),
            &ExpectedEntryState::from_entry(&overwritten.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    assert!(ep.stat(&nfc_path).await.unwrap().is_none());
    ep.delete_entry_if_unchanged(
        &rel("Café/final.txt"),
        &ExpectedEntryState::from_entry(&moved),
    )
    .await
    .unwrap();
    assert!(ep.stat(&rel("Café/final.txt")).await.unwrap().is_none());
}

#[tokio::test]
async fn normalization_collision_omits_both_siblings_and_fails_closed_on_direct_ops() {
    let ep = MemoryEndpoint::linux_ext4("local");
    ep.seed_file(&rel("ok.txt"), Bytes::from_static(b"healthy"), 1_000)
        .unwrap();

    let composed_name = "Café.txt";
    let decomposed_name = "Cafe\u{0301}.txt";
    ep.simulate_normalization_collision(Some(&rel("dir")), composed_name, decomposed_name)
        .unwrap();

    // Scan emits NormalizationCollision and omits BOTH colliding siblings while keeping healthy files
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("ok.txt")));
    assert!(!snapshot.entries.contains_key(&rel("dir/Café.txt")));
    assert_eq!(snapshot.issues.len(), 1);
    match &snapshot.issues[0] {
        ScanIssue::NormalizationCollision {
            normalized_path,
            raw_names,
        } => {
            assert_eq!(normalized_path, &rel("dir/Café.txt"));
            assert_eq!(raw_names.len(), 2);
            assert!(raw_names.contains(&composed_name.to_owned()));
            assert!(raw_names.contains(&decomposed_name.to_owned()));
        }
        other => panic!("expected NormalizationCollision, got {other:?}"),
    }

    // Direct operations MUST fail closed (never guess between colliding siblings)
    let colliding = rel("dir/Café.txt");
    assert!(matches!(
        ep.stat(&colliding).await,
        Err(StorageError::Permanent(_))
    ));
    assert!(matches!(
        ep.read_stream(&colliding, 0).await,
        Err(StorageError::Permanent(_))
    ));
    assert!(matches!(
        ep.compute_hash(&colliding, HashAlgorithm::Blake3).await,
        Err(StorageError::Permanent(_))
    ));
    assert!(matches!(
        ep.write_stream(
            "op-col",
            &colliding,
            1,
            2_000,
            stream_of(b"x"),
            None,
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await,
        Err(StorageError::Permanent(_))
    ));
    assert!(matches!(
        ep.move_entry_if_unchanged(
            &colliding,
            &rel("dir/moved.txt"),
            &ExpectedEntryState::absent(),
            &ExpectedEntryState::absent(),
        )
        .await,
        Err(StorageError::Permanent(_))
    ));
    assert!(matches!(
        ep.delete_entry_if_unchanged(&colliding, &ExpectedEntryState::absent())
            .await,
        Err(StorageError::Permanent(_))
    ));
}

#[tokio::test]
async fn case_alias_anti_aliasing_and_endpoint_accurate_case_folding() {
    // 1. Windows NTFS (UnicodeSimple)
    let ntfs = MemoryEndpoint::windows_ntfs("ntfs");
    ntfs.seed_file(&rel("CAFÉ.txt"), Bytes::from_static(b"upper"), 1_000)
        .unwrap();

    // Case-only alias "CAFÉ.txt" must NOT satisfy stat, read_stream, or delete for "Café.txt"
    assert!(ntfs.stat(&rel("Café.txt")).await.unwrap().is_none());
    assert!(ntfs.read_stream(&rel("Café.txt"), 0).await.is_err());
    let upper = ntfs.stat(&rel("CAFÉ.txt")).await.unwrap().unwrap();
    let del_err = ntfs
        .delete_entry_if_unchanged(&rel("Café.txt"), &ExpectedEntryState::from_entry(&upper))
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::PreconditionFailed { .. }));
    assert!(ntfs.stat(&rel("CAFÉ.txt")).await.unwrap().is_some());

    // Creating "Café.txt" with absent() fails closed because case-colliding sibling "CAFÉ.txt" exists
    let create_err = ntfs
        .write_stream(
            "op-case",
            &rel("Café.txt"),
            3,
            2_000,
            stream_of(b"low"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        create_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Direct case-only rename on NTFS (!supports_case_only_rename) returns Unsupported
    let case_move_err = ntfs
        .move_entry_if_unchanged(
            &rel("CAFÉ.txt"),
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&upper),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(case_move_err, StorageError::Unsupported { .. }));

    // I6: German ß vs SS do NOT collide under NTFS UnicodeSimple
    ntfs.seed_file(&rel("Straße.txt"), Bytes::from_static(b"de"), 1_000)
        .unwrap();
    ntfs.write_stream(
        "op-ss",
        &rel("STRASSE.txt"),
        2,
        2_000,
        stream_of(b"ss"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::SizeOnly,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .unwrap();

    // Under macOS APFS (UnicodeFull), Straße.txt and STRASSE.txt DO case-collide
    let apfs = MemoryEndpoint::macos_apfs("apfs");
    apfs.seed_file(&rel("Straße.txt"), Bytes::from_static(b"de"), 1_000)
        .unwrap();
    let apfs_err = apfs
        .write_stream(
            "op-apfs-ss",
            &rel("STRASSE.txt"),
            2,
            2_000,
            stream_of(b"ss"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(apfs_err, StorageError::PreconditionFailed { .. }));
}

#[tokio::test]
async fn external_rename_and_replace_race_caught_by_file_id_precondition() {
    let ep = MemoryEndpoint::linux_ext4("local");
    let nfd = "Cafe\u{0301}.txt";
    ep.seed_raw_file(&[nfd], Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    let _ = ep.scan(None).await.unwrap(); // warm sparse cache
    let scanned = ep.stat(&rel("Café.txt")).await.unwrap().unwrap();
    let expected = ExpectedEntryState::from_entry(&scanned);

    // Simulate external atomic replace (same size & mtime, NEW file_id) behind cache's back
    ep.replace_raw_external(&[nfd], Bytes::from_static(b"v2"), 1_000)
        .unwrap();
    let err = ep
        .delete_entry_if_unchanged(&rel("Café.txt"), &expected)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(ep.read_raw_bytes(&[nfd]).unwrap().unwrap().as_ref(), b"v2");

    // Simulate external rename away behind cache's back: stale cache entry is evicted cleanly
    ep.rename_raw_external(&[nfd], &["elsewhere.txt"]).unwrap();
    assert!(ep.stat(&rel("Café.txt")).await.unwrap().is_none());
    assert!(
        !ep.raw_name_exceptions_snapshot()
            .unwrap()
            .contains_key(&rel("Café.txt"))
    );
}

// ============================================================================
// 7. Fault Hooks Verification (I3, I4, I8, I10, I12)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn fault_fail_after_bytes_atomic_vs_non_atomic_and_resumable_checkpoint() {
    // 1. Atomic endpoint (ext4): target untouched, partial temp file hashable & cleanable (I4b)
    let ext4 = MemoryEndpoint::linux_ext4("ext4").with_job_id("job42424");
    ext4.seed_file(&rel("file.bin"), Bytes::from_static(b"ORIG"), 1_000)
        .unwrap();
    let orig = ext4.stat(&rel("file.bin")).await.unwrap().unwrap();
    let exp = ExpectedEntryState::from_entry(&orig);

    ext4.fail_after_bytes(4);
    let checkpoints = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let cp_clone = Arc::clone(&checkpoints);
    let resume_ctx = ResumeContext {
        upload_session_url: SecretString::from("https://upload.example/session-1"),
        bytes_transferred: 0,
        session_expires_ms: 100_000,
    };

    let err = ext4
        .write_stream(
            "op-drop",
            &rel("file.bin"),
            10,
            2_000,
            stream_of(b"0123456789"),
            Some(&exp),
            VerifyPolicy::StreamHash,
            Some(resume_ctx),
            CheckpointCallback::new(move |ctx| {
                let cp = Arc::clone(&cp_clone);
                async move {
                    cp.lock().unwrap().push(ctx.bytes_transferred);
                    Ok(())
                }
            }),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Transient(_)));
    assert_eq!(*checkpoints.lock().unwrap(), vec![4]);
    // Target remains untouched
    assert_eq!(
        ext4.read_raw_bytes(&["file.bin"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"ORIG"
    );
    // Partial temp file has exact 4 bytes
    let partial_hash = ext4
        .compute_temp_hash("op-drop", &rel("file.bin"), HashAlgorithm::Blake3)
        .await
        .unwrap();
    assert_eq!(
        partial_hash,
        compute_bytes_hash(b"0123", HashAlgorithm::Blake3)
    );

    // Resume from 4 bytes cleanly
    let resume_ctx2 = ResumeContext {
        upload_session_url: SecretString::from("https://upload.example/session-1"),
        bytes_transferred: 4,
        session_expires_ms: 160_000,
    };
    let receipt = ext4
        .write_stream(
            "op-drop",
            &rel("file.bin"),
            10,
            2_000,
            stream_of(b"456789"),
            Some(&exp),
            VerifyPolicy::VerifyReadBack,
            Some(resume_ctx2),
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(b"0123456789", HashAlgorithm::Blake3)),
        )
        .await
        .unwrap();
    assert_eq!(receipt.bytes_written, 10);
    assert_eq!(
        ext4.read_raw_bytes(&["file.bin"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"0123456789"
    );

    // 2. Non-atomic endpoint (WebDAV): mid-stream drop leaves partial bytes directly on target (I4c)
    let dav = MemoryEndpoint::non_atomic_webdav("dav");
    dav.seed_file(&rel("file.bin"), Bytes::from_static(b"ORIG"), 1_000)
        .unwrap();
    let dav_orig = dav.stat(&rel("file.bin")).await.unwrap().unwrap();
    dav.fail_after_bytes(3);
    let dav_err = dav
        .write_stream(
            "op-dav",
            &rel("file.bin"),
            10,
            2_000,
            stream_of(b"ABCDEFGHIJ"),
            Some(&ExpectedEntryState::from_entry(&dav_orig)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dav_err, StorageError::Transient(_)));
    assert_eq!(
        dav.read_raw_bytes(&["file.bin"]).unwrap().unwrap().as_ref(),
        b"ABC"
    );
}

#[tokio::test]
async fn fault_op_index_crash_and_dual_write_crash_after_ack() {
    let ep = MemoryEndpoint::linux_ext4("local");
    ep.fail_on_op_index(0);
    ep.crash_after_write_before_ack(1);

    // Op 0 fails BEFORE mutating state
    let err0 = ep.create_dir_all(&rel("a")).await.unwrap_err();
    assert!(matches!(err0, StorageError::Transient(_)));
    assert!(ep.stat(&rel("a")).await.unwrap().is_none());

    // Op 1 commits to state THEN returns error (simulating dual-write crash window, I3)
    let err1 = ep.create_dir_all(&rel("a")).await.unwrap_err();
    assert!(matches!(err1, StorageError::Transient(_)));
    assert!(
        ep.stat(&rel("a")).await.unwrap().is_some(),
        "crash_after_write_before_ack must have committed state before failing"
    );

    // Op 2 succeeds normally
    ep.create_dir_all(&rel("b")).await.unwrap();
    assert!(ep.stat(&rel("b")).await.unwrap().is_some());
    assert_eq!(ep.op_count(), 3);
}

#[tokio::test]
async fn fault_clock_skew_affects_non_preserving_writes_and_clock() {
    let dav = MemoryEndpoint::non_atomic_webdav("dav");
    let before = dav.current_time_ms().unwrap();
    dav.inject_clock_skew_ms(300_000); // +5 minutes
    let after = dav.current_time_ms().unwrap();
    assert!(after - before >= 300_000);

    let receipt = dav
        .write_stream(
            "op-skew",
            &rel("skew.txt"),
            3,
            1_000, // ignored because !preserves_mtime
            stream_of(b"abc"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert!(receipt.entry.mtime_ms >= before + 299_000);
}

#[tokio::test]
async fn fault_mutate_target_during_execution_caught_by_precondition() {
    let ep = MemoryEndpoint::linux_ext4("local");
    ep.seed_file(&rel("race.txt"), Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    let v1 = ep.stat(&rel("race.txt")).await.unwrap().unwrap();

    ep.mutate_target_during_execution(rel("race.txt"), Bytes::from_static(b"concurrent-edit"));

    let err = ep
        .write_stream(
            "op-race",
            &rel("race.txt"),
            6,
            2_000,
            stream_of(b"sync-v"),
            Some(&ExpectedEntryState::from_entry(&v1)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    // Concurrent writer's bytes MUST be preserved
    assert_eq!(
        ep.read_raw_bytes(&["race.txt"]).unwrap().unwrap().as_ref(),
        b"concurrent-edit"
    );
}

#[tokio::test]
async fn fault_mutate_source_during_read_caught_by_pre_commit_hook() {
    let src = MemoryEndpoint::linux_ext4("src");
    let dst = MemoryEndpoint::linux_ext4("dst");

    src.seed_file(&rel("report.txt"), Bytes::from_static(b"0123456789"), 1_000)
        .unwrap();
    dst.seed_file(&rel("report.txt"), Bytes::from_static(b"old-dst"), 500)
        .unwrap();

    let src_before = src.stat(&rel("report.txt")).await.unwrap().unwrap();
    let dst_before = dst.stat(&rel("report.txt")).await.unwrap().unwrap();

    src.mutate_source_during_read(rel("report.txt"), 4, Bytes::from_static(b"MUTATED!!"));

    let mut reader = src.read_stream(&rel("report.txt"), 0).await.unwrap();
    let mut streamed = Vec::new();
    reader.read_to_end(&mut streamed).await.unwrap();

    let src_clone = src.clone();
    let src_expected = ExpectedEntryState::from_entry(&src_before);
    let write_err = dst
        .write_stream(
            "op-i12",
            &rel("report.txt"),
            streamed.len() as u64,
            src_before.mtime_ms,
            stream_vec(streamed),
            Some(&ExpectedEntryState::from_entry(&dst_before)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                let current = src_clone.stat(&rel("report.txt")).await?.unwrap();
                if current.size != src_expected.size.unwrap()
                    || current.mtime_ms != src_expected.mtime_ms.unwrap()
                    || current.etag != src_expected.etag
                {
                    return Err(StorageError::PreconditionFailed {
                        path: rel("report.txt"),
                        reason: "source mutated mid-read".to_owned(),
                    });
                }
                Ok(None)
            }),
        )
        .await
        .unwrap_err();

    assert!(matches!(write_err, StorageError::PreconditionFailed { .. }));
    // Destination MUST remain intact with its previous bytes (I12a)
    assert_eq!(
        dst.read_raw_bytes(&["report.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"old-dst"
    );
}

#[tokio::test]
async fn fault_unmounted_root_and_permission_denied_dir_barriers() {
    let ep = MemoryEndpoint::linux_ext4("nas");
    ep.seed_file(&rel("Public/readme.txt"), Bytes::from_static(b"hi"), 1_000)
        .unwrap();
    ep.seed_file(
        &rel("Private/secret.txt"),
        Bytes::from_static(b"shh"),
        1_000,
    )
    .unwrap();

    // 1. Permission-denied directory barrier (I10)
    ep.simulate_permission_denied_dir(rel("Private"));
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("Public/readme.txt")));
    assert!(!snapshot.entries.contains_key(&rel("Private/secret.txt")));
    assert!(snapshot.issues.iter().any(|issue| matches!(
        issue,
        ScanIssue::PermissionDenied { path, is_directory: true, .. } if path == &rel("Private")
    )));
    assert!(matches!(
        ep.stat(&rel("Private/secret.txt")).await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert!(matches!(
        ep.read_stream(&rel("Private/secret.txt"), 0).await,
        Err(StorageError::PermissionDenied(_))
    ));
    ep.clear_permission_denied_dir(&rel("Private"));

    // 2. Unmounted root returns 0 files on scan (I8) without destroying underlying data
    ep.simulate_unmounted_root();
    let root_info = ep.probe_root().await.unwrap();
    assert!(root_info.fingerprint.ends_with(":unmounted"));
    let ScanResult::Full {
        snapshot: empty_snap,
        ..
    } = ep.scan(None).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert!(empty_snap.entries.is_empty());
    assert!(ep.stat(&rel("Public/readme.txt")).await.unwrap().is_none());
    assert!(matches!(
        ep.create_dir_all(&rel("nope")).await,
        Err(StorageError::RootUnavailable(_))
    ));

    // Restoring mount restores all files intact
    ep.restore_mounted_root();
    assert!(ep.stat(&rel("Public/readme.txt")).await.unwrap().is_some());

    // 3. Completely unavailable root returns RootUnavailable on probe_root & scan
    ep.simulate_root_unavailable();
    assert!(matches!(
        ep.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::RootUnavailable(_))
    ));
}

// ============================================================================
// 8. Regression & Contract Tests (Cycle 1 Audit Fixes)
// ============================================================================

#[tokio::test]
async fn cross_run_resumable_upload_adoption_with_new_op_id_i4d() {
    let src = MemoryEndpoint::linux_ext4("src");
    let dst = MemoryEndpoint::onedrive_business("od");

    let payload = b"0123456789ABCDEF";
    src.seed_file(&rel("big.bin"), Bytes::from_static(payload), 5_000)
        .unwrap();

    // Run 1: resume_ctx is None, op_id = "run1-op-1", fails mid-stream after 6 bytes
    dst.fail_after_bytes(6);
    let saved_ctx: Arc<std::sync::Mutex<Option<ResumeContext>>> =
        Arc::new(std::sync::Mutex::new(None));
    let saved_clone = Arc::clone(&saved_ctx);

    let err = dst
        .write_stream(
            "run1-op-1",
            &rel("big.bin"),
            payload.len() as u64,
            5_000,
            src.read_stream(&rel("big.bin"), 0).await.unwrap(),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::new(move |ctx| {
                let slot = Arc::clone(&saved_clone);
                async move {
                    *slot.lock().unwrap() = Some(ctx);
                    Ok(())
                }
            }),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Transient(_)));
    assert!(dst.stat(&rel("big.bin")).await.unwrap().is_none());

    let captured = saved_ctx
        .lock()
        .unwrap()
        .clone()
        .expect("Run 1 must invoke on_checkpoint with auto-minted ResumeContext");
    assert_eq!(captured.bytes_transferred, 6);

    // Run 2: adopt session with a brand-new op_id ("run2-op-2") and stream starting at offset 6
    let resumed_stream = src
        .read_stream(&rel("big.bin"), captured.bytes_transferred)
        .await
        .unwrap();
    let expected_qx = compute_bytes_hash(payload, HashAlgorithm::QuickXor);
    let receipt = dst
        .write_stream(
            "run2-op-2",
            &rel("big.bin"),
            payload.len() as u64,
            5_000,
            resumed_stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(captured),
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(expected_qx.clone()),
        )
        .await
        .unwrap();

    assert_eq!(receipt.bytes_written, payload.len() as u64);
    assert_eq!(receipt.verified_hash, Some(expected_qx));
    assert_eq!(
        dst.read_raw_bytes(&["big.bin"]).unwrap().unwrap().as_ref(),
        payload
    );
    // Zero orphaned temp remnants from Run 1's op_id (I3 / I4d)
    assert_eq!(
        dst.raw_children_names(&[]).unwrap(),
        vec!["big.bin".to_owned()]
    );

    // Passing a stale/unknown ResumeContext with non-zero bytes_transferred must fail fast
    let bogus_ctx = ResumeContext {
        upload_session_url: SecretString::from(
            "https://memory.sumsync.local/od/upload-session/999",
        ),
        bytes_transferred: 6,
        session_expires_ms: 9_999_999,
    };
    let bogus_err = dst
        .write_stream(
            "run3-bogus",
            &rel("other.bin"),
            payload.len() as u64,
            5_000,
            src.read_stream(&rel("big.bin"), 6).await.unwrap(),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(bogus_ctx),
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(bogus_err, StorageError::PreconditionFailed { .. }));
}

#[tokio::test]
async fn incremental_delta_consistency_on_overwrite_move_and_nested_seed() {
    let od = MemoryEndpoint::onedrive_business("od");
    let root_id = od.probe_root().await.unwrap().root_id.unwrap();

    let ScanResult::Delta(init) = od.scan(None).await.unwrap() else {
        panic!("expected Delta");
    };
    let cursor0 = init.new_cursor;

    // 1. Nested seed_file emits intermediate directories so parent chains trace back to root_id
    let seeded = od
        .seed_file(&rel("A/B/doc.txt"), Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    let ScanResult::Delta(b1) = od.scan(Some(&cursor0)).await.unwrap() else {
        panic!("expected Delta");
    };
    let by_id: std::collections::HashMap<_, _> = b1
        .items
        .iter()
        .map(|it| (it.item_id.as_str(), it))
        .collect();
    let doc_item = by_id
        .get(seeded.file_id.as_deref().unwrap())
        .expect("doc.txt in delta");
    let dir_b = by_id
        .get(doc_item.parent_id.as_deref().unwrap())
        .expect("parent dir B must be in delta");
    assert_eq!(dir_b.name, "B");
    let dir_a = by_id
        .get(dir_b.parent_id.as_deref().unwrap())
        .expect("parent dir A must be in delta");
    assert_eq!(dir_a.name, "A");
    assert_eq!(dir_a.parent_id.as_deref(), Some(root_id.as_str()));

    // 2. Move overwriting an existing destination emits deleted:true for the overwritten item_id
    let dst_entry = od
        .seed_file(&rel("A/B/target.txt"), Bytes::from_static(b"old"), 2_000)
        .unwrap();
    let ScanResult::Delta(b2) = od.scan(Some(&b1.new_cursor)).await.unwrap() else {
        panic!("expected Delta");
    };
    let moved = od
        .move_entry_if_unchanged(
            &rel("A/B/doc.txt"),
            &rel("A/B/target.txt"),
            &ExpectedEntryState::from_entry(&seeded),
            &ExpectedEntryState::from_entry(&dst_entry),
        )
        .await
        .unwrap();
    assert_eq!(moved.file_id, seeded.file_id);

    let ScanResult::Delta(b3) = od.scan(Some(&b2.new_cursor)).await.unwrap() else {
        panic!("expected Delta");
    };
    let overwritten_id = dst_entry.file_id.as_deref().unwrap();
    let moved_id = moved.file_id.as_deref().unwrap();
    assert!(
        b3.items
            .iter()
            .any(|it| it.item_id == overwritten_id && it.deleted && it.metadata.is_none()),
        "overwritten destination item_id must emit deleted: true in delta"
    );
    assert!(
        b3.items
            .iter()
            .any(|it| it.item_id == moved_id && !it.deleted && it.name == "target.txt"),
        "moved item_id must emit updated name in delta"
    );

    // 3. enumerate_subtree_by_id on a permission_denied directory fails with PermissionDenied
    od.simulate_permission_denied_dir(rel("A"));
    let dir_a_entry = od.stat(&rel("A")).await.unwrap().unwrap();
    let denied_err = od
        .enumerate_subtree_by_id(dir_a_entry.file_id.as_deref().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(denied_err, StorageError::PermissionDenied(_)));
}

#[tokio::test]
async fn non_atomic_write_stream_enforces_dir_nfd_and_case_guards_without_expected_target() {
    let dav = MemoryEndpoint::non_atomic_webdav("dav");

    // 1. Cannot overwrite a Directory even when expected_target is None
    dav.create_dir_all(&rel("folder")).await.unwrap();
    let dir_err = dav
        .write_stream(
            "op-dir",
            &rel("folder"),
            3,
            1_000,
            stream_of(b"abc"),
            None,
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dir_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        dav.stat(&rel("folder")).await.unwrap().unwrap().kind,
        EntryKind::Directory
    );

    // 2. Overwriting an existing NFD file with expected_target = None preserves raw name (no duplicates)
    let nfd = "Cafe\u{0301}.txt";
    dav.seed_raw_file(&[nfd], Bytes::from_static(b"old"), 1_000)
        .unwrap();
    dav.write_stream(
        "op-nfd",
        &rel("Café.txt"),
        3,
        2_000,
        stream_of(b"new"),
        None,
        VerifyPolicy::VerifyReadBack,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .unwrap();
    assert_eq!(dav.raw_children_names(&[]).unwrap(), vec![nfd, "folder"]);
    assert_eq!(
        dav.read_raw_bytes(&[nfd]).unwrap().unwrap().as_ref(),
        b"new"
    );

    // 3. Cannot create case-colliding sibling with expected_target = None on case-insensitive WebDAV
    let case_err = dav
        .write_stream(
            "op-case",
            &rel("CAFÉ.txt"),
            3,
            3_000,
            stream_of(b"bad"),
            None,
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(case_err, StorageError::PreconditionFailed { .. }));
}

#[tokio::test]
async fn seed_file_replaces_existing_nfd_sibling_and_directory_move_and_offsets_work() {
    let ep = MemoryEndpoint::linux_ext4("local");

    // 1. seed_file over an existing NFD sibling must NOT create a duplicate NFC+NFD collision
    let nfd_dir = "Cafe\u{0301}";
    let nfd_file = "re\u{0301}sume\u{0301}.txt";
    ep.seed_raw_file(&[nfd_dir, nfd_file], Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    ep.seed_file(&rel("Café/résumé.txt"), Bytes::from_static(b"v2"), 2_000)
        .unwrap();
    assert_eq!(
        ep.raw_children_names(&[nfd_dir]).unwrap(),
        vec![nfd_file.to_owned()]
    );
    assert_eq!(
        ep.read_raw_bytes(&[nfd_dir, nfd_file])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"v2"
    );

    // 2. Directory move preserves NFD children and rejects moving a directory into its own descendant
    let dir_entry = ep.stat(&rel("Café")).await.unwrap().unwrap();
    let self_desc_err = ep
        .move_entry_if_unchanged(
            &rel("Café"),
            &rel("Café/sub"),
            &ExpectedEntryState::from_entry(&dir_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(self_desc_err, StorageError::Permanent(_)));

    let moved_dir = ep
        .move_entry_if_unchanged(
            &rel("Café"),
            &rel("Archive"),
            &ExpectedEntryState::from_entry(&dir_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    assert_eq!(moved_dir.file_id, dir_entry.file_id);
    assert_eq!(
        ep.stat(&rel("Archive/résumé.txt"))
            .await
            .unwrap()
            .unwrap()
            .size,
        2
    );

    // 3. read_stream with non-zero offsets (mid-file, exact EOF, and out-of-bounds)
    ep.seed_file(&rel("slice.txt"), Bytes::from_static(b"abcdef"), 1_000)
        .unwrap();
    let mut mid = ep.read_stream(&rel("slice.txt"), 2).await.unwrap();
    let mut out = Vec::new();
    mid.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"cdef");

    let mut at_eof = ep.read_stream(&rel("slice.txt"), 6).await.unwrap();
    let mut eof_out = Vec::new();
    at_eof.read_to_end(&mut eof_out).await.unwrap();
    assert_eq!(eof_out, b"");

    let past_eof = ep.read_stream(&rel("slice.txt"), 7).await;
    assert!(matches!(past_eof, Err(StorageError::Permanent(_))));

    // 4. Trait object safety for StorageEndpoint and SecretStore
    let dyn_ep: Arc<dyn StorageEndpoint> = Arc::new(ep);
    let dyn_store: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    assert_eq!(dyn_ep.id(), "local");
    assert!(dyn_store.get_secret("missing").await.unwrap().is_none());
}

// ============================================================================
// 9. Regression & Contract Tests (Cycle 2 Audit Fixes)
// ============================================================================

#[tokio::test]
async fn delta_cleanup_temp_files_emits_deleted_and_incremental_scan_honors_permission_denied() {
    let od = MemoryEndpoint::onedrive_business("od").with_job_id("delta-job");

    // 1. Leave a partial temp file via fail_after_bytes, scan(None), cleanup_temp_files,
    //    then confirm incremental scan(Some(cursor)) emits deleted: true for that temp item_id.
    od.fail_after_bytes(3);
    let _ = od
        .write_stream(
            "op-tmp",
            &rel("partial.bin"),
            10,
            1_000,
            stream_of(b"0123456789"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();

    let tmp_name = temp_file_name(od.job8(), "op-tmp");
    let ScanResult::Delta(full) = od.scan(None).await.unwrap() else {
        panic!("expected Delta");
    };
    let tmp_item = full
        .items
        .iter()
        .find(|it| it.name == tmp_name && !it.deleted)
        .expect("partial temp file visible in full delta scan");
    let tmp_item_id = tmp_item.item_id.clone();

    let removed = od.cleanup_temp_files(Some("op-tmp")).await.unwrap();
    assert_eq!(removed, 1);

    let ScanResult::Delta(inc_after_cleanup) = od.scan(Some(&full.new_cursor)).await.unwrap()
    else {
        panic!("expected Delta");
    };
    assert!(
        inc_after_cleanup
            .items
            .iter()
            .any(|it| it.item_id == tmp_item_id && it.deleted && it.metadata.is_none()),
        "cleanup_temp_files must emit deleted: true delta item on delta-capable endpoints"
    );

    // 2. Incremental scan(Some(cursor)) honors simulate_permission_denied_dir (I10)
    od.seed_file(&rel("Public/ok.txt"), Bytes::from_static(b"ok"), 2_000)
        .unwrap();
    od.seed_file(&rel("Private/hidden.txt"), Bytes::from_static(b"no"), 2_000)
        .unwrap();
    let ScanResult::Delta(base) = od.scan(None).await.unwrap() else {
        panic!("expected Delta");
    };

    od.simulate_permission_denied_dir(rel("Private"));
    od.seed_file(&rel("Public/new.txt"), Bytes::from_static(b"pub"), 3_000)
        .unwrap();
    od.seed_file(
        &rel("Private/new_secret.txt"),
        Bytes::from_static(b"sec"),
        3_000,
    )
    .unwrap();

    let ScanResult::Delta(inc_denied) = od.scan(Some(&base.new_cursor)).await.unwrap() else {
        panic!("expected Delta");
    };
    assert!(
        inc_denied.issues.iter().any(|issue| matches!(
            issue,
            ScanIssue::PermissionDenied { path, is_directory: true, .. } if path == &rel("Private")
        )),
        "incremental delta scan must emit ScanIssue::PermissionDenied for active barriers"
    );
    assert!(
        inc_denied.items.iter().any(|it| it.name == "new.txt"),
        "sibling public changes must still be returned"
    );
    assert!(
        !inc_denied
            .items
            .iter()
            .any(|it| it.name == "new_secret.txt" || it.name == "hidden.txt"),
        "descendants under permission-denied directory must be suppressed in incremental delta"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn byte_count_mismatch_two_step_case_rename_dir_case_collision_and_target_mutation_races() {
    // 1. Byte-count mismatch returns VerificationMismatch and leaves target untouched
    let ext4 = MemoryEndpoint::linux_ext4("ext4");
    ext4.seed_file(&rel("keep.txt"), Bytes::from_static(b"safe"), 1_000)
        .unwrap();
    let orig = ext4.stat(&rel("keep.txt")).await.unwrap().unwrap();
    let mismatch = ext4
        .write_stream(
            "op-short",
            &rel("keep.txt"),
            100, // declared 100 bytes, stream delivers only 5
            2_000,
            stream_of(b"short"),
            Some(&ExpectedEntryState::from_entry(&orig)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch,
        StorageError::VerificationMismatch { .. }
    ));
    assert_eq!(
        ext4.read_raw_bytes(&["keep.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"safe"
    );

    // 2. Two-step case-only rename via .sumsync.case.* and create_dir_all case collision on NTFS
    let ntfs = MemoryEndpoint::windows_ntfs("ntfs").with_job_id("case-job");
    let upper = ntfs
        .seed_file(&rel("CAFÉ.txt"), Bytes::from_static(b"data"), 1_000)
        .unwrap();
    let stage_path = rel(&case_file_name(ntfs.job8(), "op-case-1"));
    let staged = ntfs
        .move_entry_if_unchanged(
            &rel("CAFÉ.txt"),
            &stage_path,
            &ExpectedEntryState::from_entry(&upper),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    let renamed = ntfs
        .move_entry_if_unchanged(
            &stage_path,
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&staged),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    assert_eq!(renamed.file_id, upper.file_id);
    assert!(ntfs.stat(&rel("CAFÉ.txt")).await.unwrap().is_none());
    assert!(ntfs.stat(&rel("Café.txt")).await.unwrap().is_some());

    ntfs.create_dir_all(&rel("Docs")).await.unwrap();
    let dir_case_err = ntfs.create_dir_all(&rel("DOCS")).await.unwrap_err();
    assert!(matches!(
        dir_case_err,
        StorageError::PreconditionFailed { .. }
    ));

    // 3. mutate_target_during_execution caught on delete, move, and non-atomic write_stream
    let del_target = ext4
        .seed_file(&rel("del_race.txt"), Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    ext4.mutate_target_during_execution(rel("del_race.txt"), Bytes::from_static(b"edited"));
    let del_err = ext4
        .delete_entry_if_unchanged(
            &rel("del_race.txt"),
            &ExpectedEntryState::from_entry(&del_target),
        )
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        ext4.read_raw_bytes(&["del_race.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"edited"
    );

    let mv_src = ext4
        .seed_file(&rel("mv_src.txt"), Bytes::from_static(b"src"), 1_000)
        .unwrap();
    ext4.mutate_target_during_execution(rel("mv_dst.txt"), Bytes::from_static(b"appeared"));
    let mv_err = ext4
        .move_entry_if_unchanged(
            &rel("mv_src.txt"),
            &rel("mv_dst.txt"),
            &ExpectedEntryState::from_entry(&mv_src),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(mv_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        ext4.read_raw_bytes(&["mv_dst.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"appeared"
    );

    let dav = MemoryEndpoint::non_atomic_webdav("dav");
    let dav_v1 = dav
        .seed_file(&rel("webdav_race.txt"), Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    dav.mutate_target_during_execution(
        rel("webdav_race.txt"),
        Bytes::from_static(b"concurrent-dav"),
    );
    let dav_err = dav
        .write_stream(
            "op-dav-race",
            &rel("webdav_race.txt"),
            4,
            2_000,
            stream_of(b"sync"),
            Some(&ExpectedEntryState::from_entry(&dav_v1)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(dav_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        dav.read_raw_bytes(&["webdav_race.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"concurrent-dav"
    );
}

// ============================================================================
// 10. Regression & Property Tests (Cycle 3 Audit Fixes)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn non_atomic_pre_commit_abort_verify_mismatch_and_concurrent_hook_race() {
    let dav = MemoryEndpoint::non_atomic_webdav("dav");
    let existing = dav
        .seed_file(&rel("report.txt"), Bytes::from_static(b"original"), 1_000)
        .unwrap();

    // 1. PreCommitHook abort on non-atomic overwrite leaves existing target untouched (I12a)
    let err_existing = dav
        .write_stream(
            "op-dav-abort-1",
            &rel("report.txt"),
            7,
            2_000,
            stream_of(b"mutated"),
            Some(&ExpectedEntryState::from_entry(&existing)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("report.txt"),
                    reason: "source mutated mid-read".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_existing,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        dav.read_raw_bytes(&["report.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"original"
    );

    // 2. PreCommitHook abort on non-atomic create leaves absent target absent
    let err_absent = dav
        .write_stream(
            "op-dav-abort-2",
            &rel("new_file.txt"),
            4,
            2_000,
            stream_of(b"data"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("new_file.txt"),
                    reason: "source mutated mid-read".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_absent,
        StorageError::PreconditionFailed { .. }
    ));
    assert!(dav.stat(&rel("new_file.txt")).await.unwrap().is_none());

    // 3. StreamHash and VerifyReadBack mismatches leave non-atomic target untouched
    let wrong_hash = compute_bytes_hash(b"wrong-content", HashAlgorithm::Blake3);
    for (op_id, policy) in [
        ("op-dav-sh", VerifyPolicy::StreamHash),
        ("op-dav-rb", VerifyPolicy::VerifyReadBack),
    ] {
        let mismatch = dav
            .write_stream(
                op_id,
                &rel("report.txt"),
                7,
                2_000,
                stream_of(b"mutated"),
                Some(&ExpectedEntryState::from_entry(&existing)),
                policy,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::with_hash(wrong_hash.clone()),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            mismatch,
            StorageError::VerificationMismatch { .. }
        ));
        assert_eq!(
            dav.read_raw_bytes(&["report.txt"])
                .unwrap()
                .unwrap()
                .as_ref(),
            b"original"
        );
    }

    // 4. Concurrent target mutation occurring during before_commit.run().await is caught in Phase 6
    let dav_clone = dav.clone();
    let hook_race_err = dav
        .write_stream(
            "op-dav-hook-race",
            &rel("report.txt"),
            7,
            2_000,
            stream_of(b"sync-v2"),
            Some(&ExpectedEntryState::from_entry(&existing)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || async move {
                dav_clone
                    .seed_file(
                        &rel("report.txt"),
                        Bytes::from_static(b"concurrent-during-hook"),
                        3_000,
                    )
                    .unwrap();
                Ok(None)
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        hook_race_err,
        StorageError::PreconditionFailed { .. }
    ));
    assert_eq!(
        dav.read_raw_bytes(&["report.txt"])
            .unwrap()
            .unwrap()
            .as_ref(),
        b"concurrent-during-hook"
    );
}

#[tokio::test]
async fn fail_after_zero_bytes_custom_case_rename_aliasing_and_write_receipt_serde() {
    // 1. fail_after_bytes(0) on atomic (target untouched) and non-atomic (target truncated)
    let ext4 = MemoryEndpoint::linux_ext4("ext4").with_job_id("zero-job");
    let orig = ext4
        .seed_file(&rel("z.bin"), Bytes::from_static(b"ORIG"), 1_000)
        .unwrap();
    ext4.fail_after_bytes(0);
    let err_atomic = ext4
        .write_stream(
            "op-z0",
            &rel("z.bin"),
            4,
            2_000,
            stream_of(b"NEW!"),
            Some(&ExpectedEntryState::from_entry(&orig)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_atomic, StorageError::Transient(_)));
    assert_eq!(
        ext4.read_raw_bytes(&["z.bin"]).unwrap().unwrap().as_ref(),
        b"ORIG"
    );

    let dav = MemoryEndpoint::non_atomic_webdav("dav");
    let dav_orig = dav
        .seed_file(&rel("z.bin"), Bytes::from_static(b"ORIG"), 1_000)
        .unwrap();
    dav.fail_after_bytes(0);
    let err_non_atomic = dav
        .write_stream(
            "op-z0-dav",
            &rel("z.bin"),
            4,
            2_000,
            stream_of(b"NEW!"),
            Some(&ExpectedEntryState::from_entry(&dav_orig)),
            VerifyPolicy::SizeOnly,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_non_atomic, StorageError::Transient(_)));
    assert_eq!(
        dav.read_raw_bytes(&["z.bin"]).unwrap().unwrap().as_ref(),
        b""
    );

    // 2. Direct case-only rename allowed on custom case-insensitive endpoint with supports_case_only_rename = true
    let mut caps = EndpointCapabilities::windows_ntfs();
    caps.supports_case_only_rename = true;
    let custom = MemoryEndpoint::new("custom-ci", caps);
    let upper = custom
        .seed_file(&rel("CAFÉ.txt"), Bytes::from_static(b"v1"), 1_000)
        .unwrap();
    let other = custom
        .seed_file(&rel("other.txt"), Bytes::from_static(b"v2"), 1_000)
        .unwrap();

    // Moving unrelated file onto case-colliding target fails closed with PreconditionFailed
    let alias_mv_err = custom
        .move_entry_if_unchanged(
            &rel("other.txt"),
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&other),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        alias_mv_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Creating symlink at case-colliding target fails closed with PreconditionFailed
    let alias_sym_err = custom
        .create_symlink(&rel("Café.txt"), "other.txt", &ExpectedEntryState::absent())
        .await
        .unwrap_err();
    assert!(matches!(
        alias_sym_err,
        StorageError::PreconditionFailed { .. }
    ));

    // Direct case-only rename of CAFÉ.txt -> Café.txt succeeds when supported
    let renamed = custom
        .move_entry_if_unchanged(
            &rel("CAFÉ.txt"),
            &rel("Café.txt"),
            &ExpectedEntryState::from_entry(&upper),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    assert_eq!(renamed.file_id, upper.file_id);
    assert!(custom.stat(&rel("CAFÉ.txt")).await.unwrap().is_none());
    assert!(custom.stat(&rel("Café.txt")).await.unwrap().is_some());

    // 3. WriteReceipt JSON serde round-trip
    let receipt = WriteReceipt {
        entry: renamed,
        bytes_written: 2,
        verified_hash: Some(compute_bytes_hash(b"v1", HashAlgorithm::Blake3)),
    };
    let json = serde_json::to_string(&receipt).expect("serialize WriteReceipt");
    let decoded: WriteReceipt = serde_json::from_str(&json).expect("deserialize WriteReceipt");
    assert_eq!(decoded, receipt);
}

proptest! {
    #[test]
    fn proptest_streaming_hashers_match_single_shot_across_arbitrary_splits(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        chunk_size in 1usize..64,
    ) {
        for alg in [HashAlgorithm::Blake3, HashAlgorithm::Sha256, HashAlgorithm::QuickXor] {
            let expected = compute_bytes_hash(&data, alg);
            prop_assert!(expected.validate().is_ok());

            let mut streamed = ContentHasher::new(alg);
            for chunk in data.chunks(chunk_size) {
                streamed.update(chunk);
            }
            prop_assert_eq!(streamed.finalize(), expected);
        }
    }
}

// ============================================================================
// Scan Pruning of Excluded Directory Subtrees (issue #104, `docs/specs/storage.md` §4.3)
// ============================================================================

fn prune_options(exclude_globs: &[&str]) -> ScanOptions {
    let rules = FilterRules {
        exclude_globs: exclude_globs.iter().map(|g| (*g).to_owned()).collect(),
        ..FilterRules::default()
    }
    .compile(None)
    .expect("valid filter rules");
    ScanOptions::pruned_by(Arc::new(rules))
}

#[tokio::test]
async fn pruned_scan_emits_bare_excluded_dirs_without_entering_them() {
    let ep = MemoryEndpoint::linux_ext4("local");
    for path in [
        "src/main.rs",
        "app/keep.txt",
        "app/node_modules/pkg/index.js",
        "app/node_modules/pkg/private/secret.js",
        "vendor/lib.rs",
        ".sumsync-versions/2026/old.txt",
    ] {
        ep.seed_file(&rel(path), Bytes::from_static(b"x"), 1_000)
            .unwrap();
    }
    // An unreadable directory nested inside an excluded subtree.
    ep.simulate_permission_denied_dir(rel("app/node_modules/pkg/private"));

    // Unpruned scans (plain `scan` and default options) still enter everything.
    let ScanResult::Full { snapshot: full, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected Full scan");
    };
    assert!(
        full.entries
            .contains_key(&rel("app/node_modules/pkg/index.js"))
    );
    assert!(full.pruned_excluded_dirs.is_empty());
    assert_eq!(full.issues.len(), 1);
    // Root + 7 readable directories; the unreadable `private` is never listed.
    assert_eq!(ep.scanned_dir_count(), 8);
    let ScanResult::Full {
        snapshot: default_opts,
        ..
    } = ep
        .scan_with_options(None, &ScanOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Full scan");
    };
    assert_eq!(default_opts, full);

    let options = prune_options(&["**/node_modules/**", "**/vendor"]);
    let ScanResult::Full { snapshot, .. } = ep.scan_with_options(None, &options).await.unwrap()
    else {
        panic!("expected Full scan");
    };

    // Only the root, `app`, and `src` are listed; pruned roots stay as bare entries.
    assert_eq!(ep.scanned_dir_count(), 3);
    let paths: Vec<&str> = snapshot.entries.keys().map(RelPath::as_str).collect();
    assert_eq!(
        paths,
        vec![
            ".sumsync-versions",
            "app",
            "app/keep.txt",
            "app/node_modules",
            "src",
            "src/main.rs",
            "vendor",
        ]
    );
    for dir in [".sumsync-versions", "app/node_modules", "vendor"] {
        assert_eq!(snapshot.entries[&rel(dir)].kind, EntryKind::Directory);
    }
    // Only user-excluded directories are recorded; hard system exclusions are not.
    assert_eq!(
        snapshot.pruned_excluded_dirs,
        [rel("app/node_modules"), rel("vendor")]
            .into_iter()
            .collect()
    );
    // The unreadable directory inside the pruned subtree is never opened.
    assert!(snapshot.issues.is_empty(), "{:?}", snapshot.issues);

    // An unreadable excluded directory itself is not opened either, while an unreadable
    // in-scope directory keeps its barrier.
    ep.simulate_permission_denied_dir(rel("vendor"));
    ep.simulate_permission_denied_dir(rel("src"));
    let ScanResult::Full { snapshot, .. } = ep.scan_with_options(None, &options).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.pruned_excluded_dirs.contains(&rel("vendor")));
    assert_eq!(snapshot.issues.len(), 1);
    assert!(matches!(
        &snapshot.issues[0],
        ScanIssue::PermissionDenied { path, is_directory: true, .. } if path == &rel("src")
    ));

    // A scan of an unmounted root lists no directory at all.
    assert!(ep.scanned_dir_count() > 0);
    ep.simulate_unmounted_root();
    let ScanResult::Full { snapshot, .. } = ep.scan_with_options(None, &options).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.is_empty());
    assert_eq!(ep.scanned_dir_count(), 0);
}

#[tokio::test]
async fn pruned_scan_still_reports_nfc_collision_on_excluded_dir_itself() {
    // Siblings are grouped by NFC before the prune check, so two raw directories that
    // normalize to the same excluded name collide instead of being silently pruned.
    let ep = MemoryEndpoint::linux_ext4("local");
    ep.seed_raw_dir(&["Café"], 1_000).unwrap();
    ep.seed_raw_dir(&["Cafe\u{0301}"], 1_000).unwrap();

    let options = prune_options(&["**/Café/**"]);
    let ScanResult::Full { snapshot, .. } = ep.scan_with_options(None, &options).await.unwrap()
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.is_empty());
    assert!(snapshot.pruned_excluded_dirs.is_empty());
    assert!(matches!(
        snapshot.issues.as_slice(),
        [ScanIssue::NormalizationCollision { normalized_path, .. }]
            if normalized_path == &rel("Café")
    ));
}
