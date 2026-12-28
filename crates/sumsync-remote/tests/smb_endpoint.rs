//! Endpoint-level integration tests for [`SmbEndpoint`] against the in-process pure-Rust
//! [`MockSmbBackend`] (`docs/specs/remote.md` §8.3, §8.4.4, §8.5).

use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use secrecy::SecretString;
use sumsync_model::{
    CaseFoldingMode, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy,
};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::smb::{DEFAULT_SMB_PORT, SmbEndpoint, SmbEndpointConfig};
use sumsync_remote::smb_mock::{MockSmbBackend, MockSmbConfig};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, ScanResult, SecretStore,
    StorageEndpoint, StorageError, compute_bytes_hash, job_prefix,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

const PROFILE: &str = "smb-test";
const JOB_ID: &str = "smbjob1234";
const PASSWORD: &str = "s3cr3t-smb-pw!";

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn reader_of(bytes: &[u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes.to_vec()))
}

async fn make_store(profile: &str, password: &str) -> Arc<dyn SecretStore> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(RemoteProtocol::Smb, RemoteSecretField::Password, profile)
        .expect("secret key");
    store
        .set_secret(&key, SecretString::from(password.to_owned()))
        .await
        .expect("store password");
    store
}

async fn make_endpoint(
    backend: &MockSmbBackend,
    profile: &str,
    password: &str,
    base_path: Option<&str>,
) -> SmbEndpoint {
    let store = make_store(profile, password).await;
    backend
        .build_endpoint(
            profile,
            SmbEndpointConfig {
                profile_name: profile.to_owned(),
                host: "nas.test".to_owned(),
                port: DEFAULT_SMB_PORT,
                share: "sync".to_owned(),
                domain: Some("WORKGROUP".to_owned()),
                username: "backup".to_owned(),
                base_path: base_path.map(str::to_owned),
                root_path: None,
                require_encryption: false,
                require_signing: true,
                secret_store: store,
            },
        )
        .expect("build SmbEndpoint")
        .with_job_id(JOB_ID)
}

#[tokio::test]
async fn probe_root_detects_case_sensitive_share_and_atomic_replace() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        expected_password: Some(PASSWORD.to_owned()),
        ..Default::default()
    });
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;

    // Conservative defaults before probe_root().
    let before = ep.capabilities();
    assert_eq!(before.case_folding, CaseFoldingMode::UnicodeFull);
    assert!(!before.supports_case_only_rename);
    assert!(before.supports_atomic_rename);
    assert!(before.preserves_mtime);
    assert_eq!(before.mtime_granularity_ms, 1_000);
    assert!(!before.supports_symlinks);
    assert_eq!(before.preferred_hash, None);
    assert_eq!(before.supported_hashes, [] as [HashAlgorithm; 0]);

    let info = ep.probe_root().await.expect("probe_root succeeds");
    assert!(info.fingerprint.contains("smb://nas.test:445/sync"));

    let after = ep.capabilities();
    assert_eq!(after.case_folding, CaseFoldingMode::None);
    assert!(after.is_case_sensitive());
    assert!(after.supports_case_only_rename);
    assert!(after.supports_atomic_rename);

    // Probe files must always be cleaned up.
    assert!(
        backend.all_paths().is_empty(),
        "leftover probe files: {:?}",
        backend.all_paths()
    );
}

#[tokio::test]
async fn probe_root_retains_unicode_full_on_case_insensitive_and_downgrades_non_atomic() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: false,
        ..Default::default()
    });
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.expect("probe_root succeeds");

    let caps = ep.capabilities();
    assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
    assert!(!caps.supports_case_only_rename);
    assert!(!caps.supports_atomic_rename);
    assert!(
        backend.all_paths().is_empty(),
        "leftover probe files: {:?}",
        backend.all_paths()
    );
}

#[tokio::test]
async fn probe_root_fails_closed_on_missing_share_missing_base_and_bad_password() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        share_available: false,
        ..Default::default()
    });
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    assert!(matches!(
        ep.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));

    // Reachable share, missing base_path -> RootUnavailable.
    backend.set_share_available(true);
    let ep_missing_base = make_endpoint(&backend, PROFILE, PASSWORD, Some("/does/not/exist")).await;
    assert!(matches!(
        ep_missing_base.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));

    // Bad password -> PermissionDenied (never echoing password).
    let auth_backend = MockSmbBackend::new(MockSmbConfig {
        expected_password: Some(PASSWORD.to_owned()),
        ..Default::default()
    });
    let bad_ep = make_endpoint(&auth_backend, "smb-bad", "wrong-secret-xyz", None).await;
    let err = bad_ep.probe_root().await.unwrap_err();
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert!(!err.to_string().contains("wrong-secret-xyz"));
    assert!(!err.to_string().contains(PASSWORD));
}

#[tokio::test]
async fn write_stream_atomic_replace_verify_read_back_and_mtime() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        ..Default::default()
    });
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();

    let path = rel("docs/report.txt");
    ep.create_dir_all(&rel("docs")).await.unwrap();

    // Initial write (no-clobber).
    let payload_v1 = b"version one content".to_vec();
    let expected_v1 = compute_bytes_hash(&payload_v1, HashAlgorithm::Blake3);
    let receipt1 = ep
        .write_stream(
            "op1",
            &path,
            payload_v1.len() as u64,
            1_700_000_500,
            reader_of(&payload_v1),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let h = expected_v1.clone();
                async move { Ok(Some(h)) }
            }),
        )
        .await
        .expect("initial write succeeds");
    assert_eq!(receipt1.bytes_written, payload_v1.len() as u64);
    assert_eq!(receipt1.entry.mtime_ms, 1_700_000_000);
    assert!(receipt1.verified_hash.is_some());

    // Overwrite atomically with expected_target precondition.
    let payload_v2 = b"version two updated content".to_vec();
    let expected_v2 = compute_bytes_hash(&payload_v2, HashAlgorithm::Blake3);
    let expected_state = ExpectedEntryState::from_entry(&receipt1.entry);
    let receipt2 = ep
        .write_stream(
            "op2",
            &path,
            payload_v2.len() as u64,
            1_700_010_000,
            reader_of(&payload_v2),
            Some(&expected_state),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let h = expected_v2.clone();
                async move { Ok(Some(h)) }
            }),
        )
        .await
        .expect("overwrite succeeds");
    assert_eq!(receipt2.bytes_written, payload_v2.len() as u64);
    assert_eq!(
        backend.get_file("docs/report.txt").as_deref(),
        Some(payload_v2.as_slice())
    );

    // Read back via read_stream with offset.
    let mut reader = ep.read_stream(&path, 8).await.unwrap();
    let mut tail = Vec::new();
    reader.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, &payload_v2[8..]);

    // Stale expected_target fails closed with PreconditionFailed.
    let stale_err = ep
        .write_stream(
            "op3",
            &path,
            3,
            1_700_020_000,
            reader_of(b"bad"),
            Some(&expected_state),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        backend.get_file("docs/report.txt").as_deref(),
        Some(payload_v2.as_slice())
    );
}

#[tokio::test]
async fn before_commit_rejection_cleans_temp_and_preserves_target_i12() {
    let backend = MockSmbBackend::new(MockSmbConfig::default());
    backend.seed_file("note.txt", b"original".to_vec(), 1_700_000_000);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();

    let hook_called = Arc::new(AtomicBool::new(false));
    let seen_at_hook = Arc::clone(&hook_called);
    let b_clone = backend.clone();

    let err = ep
        .write_stream(
            "op-abort",
            &rel("note.txt"),
            7,
            1_700_005_000,
            reader_of(b"updated"),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let seen = Arc::clone(&seen_at_hook);
                let b = b_clone.clone();
                async move {
                    seen.store(true, Ordering::SeqCst);
                    // Target must still hold original bytes when before_commit runs.
                    assert_eq!(b.get_file("note.txt").as_deref(), Some(&b"original"[..]));
                    Err(StorageError::PreconditionFailed {
                        path: rel("note.txt"),
                        reason: "source changed mid-read".to_owned(),
                    })
                }
            }),
        )
        .await
        .unwrap_err();

    assert!(hook_called.load(Ordering::SeqCst));
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        backend.get_file("note.txt").as_deref(),
        Some(&b"original"[..])
    );
    assert_eq!(backend.all_paths(), vec!["note.txt".to_owned()]);
}

#[tokio::test]
async fn verify_read_back_mismatch_aborts_without_corrupting_target() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        corrupt_hash_reads: true,
        ..Default::default()
    });
    backend.seed_file("doc.bin", b"good-old".to_vec(), 1_700_000_000);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();

    let expected_hash = compute_bytes_hash(b"new-data", HashAlgorithm::Blake3);
    let err = ep
        .write_stream(
            "op-corrupt",
            &rel("doc.bin"),
            8,
            1_700_005_000,
            reader_of(b"new-data"),
            None,
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let h = expected_hash.clone();
                async move { Ok(Some(h)) }
            }),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, StorageError::VerificationMismatch { .. }));
    assert_eq!(
        backend.get_file("doc.bin").as_deref(),
        Some(&b"good-old"[..])
    );
    assert_eq!(backend.all_paths(), vec!["doc.bin".to_owned()]);
}

#[tokio::test]
async fn sharing_violation_retries_and_persistent_lock_maps_to_target_locked() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("busy.txt", b"old".to_vec(), 1_700_000_000);
    // Transient sharing violation: fails twice, then succeeds on retry #2.
    backend.set_transient_sharing_violations("busy.txt", 2);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();

    let receipt = ep
        .write_stream(
            "op-retry",
            &rel("busy.txt"),
            3,
            1_700_001_000,
            reader_of(b"new"),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("transient sharing violation should succeed after retry");
    assert_eq!(receipt.bytes_written, 3);
    assert_eq!(backend.sharing_violation_hits(), 2);
    assert_eq!(backend.get_file("busy.txt").as_deref(), Some(&b"new"[..]));

    // Persistent lock conflict exhausts retries and returns TargetLocked.
    backend.set_locked("busy.txt", true);
    let err = ep
        .delete_entry_if_unchanged(
            &rel("busy.txt"),
            &ExpectedEntryState::from_entry(&receipt.entry),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::TargetLocked(ref p) if p == &rel("busy.txt")));
    assert_eq!(backend.get_file("busy.txt").as_deref(), Some(&b"new"[..]));
}

#[tokio::test]
async fn scan_handles_nfc_collisions_unreadable_dirs_and_system_skips() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("keep.txt", b"ok".to_vec(), 1_700_000_000);
    // NFC vs NFD siblings in the same directory -> NormalizationCollision, omit BOTH.
    backend.seed_file("Caf\u{00E9}.txt", b"nfc".to_vec(), 1_700_000_000);
    backend.seed_file("Cafe\u{0301}.txt", b"nfd".to_vec(), 1_700_000_000);
    // Unreadable subdirectory barrier (**I10**).
    backend.seed_file("private/secret.txt", b"hidden".to_vec(), 1_700_000_000);
    backend.deny_dir("private");
    // System artifacts must be skipped.
    let job8 = job_prefix(JOB_ID);
    backend.seed_file(
        ".sumsync-versions/old/a.txt",
        b"ver".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(
        &format!(".sumsync.tmp.{job8}.partial"),
        b"tmp".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(
        &format!(".sumsync.swap.{job8}.op1"),
        b"swap".to_vec(),
        1_700_000_000,
    );

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.unwrap() else {
        panic!("expected full scan");
    };

    assert!(snapshot.entries.contains_key(&rel("keep.txt")));
    assert!(!snapshot.entries.contains_key(&rel("Caf\u{00E9}.txt")));
    assert!(!snapshot.entries.contains_key(&rel("private/secret.txt")));
    assert!(!snapshot.entries.contains_key(&rel(".sumsync-versions")));
    assert!(
        snapshot
            .entries
            .keys()
            .all(|k| !k.as_str().starts_with(".sumsync."))
    );

    assert!(snapshot.issues.iter().any(|i| matches!(
        i,
        sumsync_model::ScanIssue::NormalizationCollision { normalized_path, raw_names }
            if normalized_path == &rel("Caf\u{00E9}.txt") && raw_names.len() == 2
    )));
    assert!(snapshot.issues.iter().any(|i| matches!(
        i,
        sumsync_model::ScanIssue::PermissionDenied { path, is_directory: true, .. }
            if path == &rel("private")
    )));
}

struct FailingStream;
impl AsyncRead for FailingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("boom")))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn move_no_clobber_delete_non_empty_dir_and_cleanup_scope() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        ..Default::default()
    });
    backend.seed_file("a.txt", b"alpha".to_vec(), 1_700_000_000);
    backend.seed_file("b.txt", b"beta".to_vec(), 1_700_000_000);
    backend.seed_file("folder/child.txt", b"child".to_vec(), 1_700_000_000);

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();

    let a_entry = ep.stat(&rel("a.txt")).await.unwrap().unwrap();
    // Moving onto occupied target with expected_target = absent fails closed (no-clobber).
    let err = ep
        .move_entry_if_unchanged(
            &rel("a.txt"),
            &rel("b.txt"),
            &ExpectedEntryState::from_entry(&a_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(backend.get_file("a.txt").as_deref(), Some(&b"alpha"[..]));
    assert_eq!(backend.get_file("b.txt").as_deref(), Some(&b"beta"[..]));

    // Moving to vacant slot succeeds.
    ep.move_entry_if_unchanged(
        &rel("a.txt"),
        &rel("moved.txt"),
        &ExpectedEntryState::from_entry(&a_entry),
        &ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    assert_eq!(
        backend.get_file("moved.txt").as_deref(),
        Some(&b"alpha"[..])
    );
    assert!(backend.get_file("a.txt").is_none());

    // Deleting a non-empty directory fails closed.
    let dir_entry = ep.stat(&rel("folder")).await.unwrap().unwrap();
    let dir_err = ep
        .delete_entry_if_unchanged(&rel("folder"), &ExpectedEntryState::from_entry(&dir_entry))
        .await
        .unwrap_err();
    assert!(matches!(dir_err, StorageError::PreconditionFailed { .. }));

    // cleanup_temp_files removes ONLY `.sumsync.tmp.<job8>.*` (never swap/case or other job).
    let job8 = job_prefix(JOB_ID);
    let own_tmp = format!(".sumsync.tmp.{job8}.op1");
    let other_tmp = ".sumsync.tmp.otherjob.op1".to_owned();
    let swap = format!(".sumsync.swap.{job8}.op1");
    let case_f = format!(".sumsync.case.{job8}.op1");
    backend.seed_file(&own_tmp, b"x".to_vec(), 0);
    backend.seed_file(&other_tmp, b"x".to_vec(), 0);
    backend.seed_file(&swap, b"x".to_vec(), 0);
    backend.seed_file(&case_f, b"x".to_vec(), 0);

    let removed = ep.cleanup_temp_files(None).await.unwrap();
    assert_eq!(removed, 1);
    assert!(backend.get_file(&own_tmp).is_none());
    assert!(backend.get_file(&other_tmp).is_some());
    assert!(backend.get_file(&swap).is_some());
    assert!(backend.get_file(&case_f).is_some());

    // create_symlink is explicitly unsupported on SMB2/3.
    assert!(matches!(
        ep.create_symlink(&rel("lnk"), "moved.txt", &ExpectedEntryState::absent())
            .await,
        Err(StorageError::Unsupported { .. })
    ));

    // Non-atomic fallback write works when server rejects ReplaceIfExists.
    let na_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: false,
        ..Default::default()
    });
    na_backend.seed_file("na.txt", b"old".to_vec(), 1_700_000_000);
    let na_ep = make_endpoint(&na_backend, "smb-na", PASSWORD, None).await;
    na_ep.probe_root().await.unwrap();
    assert!(!na_ep.capabilities().supports_atomic_rename);
    na_ep
        .write_stream(
            "op-na",
            &rel("na.txt"),
            3,
            1_700_001_000,
            reader_of(b"new"),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert_eq!(na_backend.get_file("na.txt").as_deref(), Some(&b"new"[..]));

    // Ensure failing source stream cleans up temp file cleanly.
    let fail_err = ep
        .write_stream(
            "op-fail",
            &rel("failed.txt"),
            10,
            1_700_000_000,
            Box::pin(FailingStream),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(fail_err, StorageError::Transient(_)));
    assert!(backend.get_file("failed.txt").is_none());
    assert!(
        backend
            .get_file(&format!(".sumsync.tmp.{job8}.op-fail"))
            .is_none()
    );
    assert_eq!(
        EntryKind::File,
        ep.stat(&rel("moved.txt")).await.unwrap().unwrap().kind
    );
}

#[tokio::test]
async fn scan_propagates_mid_scan_disconnect_on_subdirectory() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("keep.txt", b"ok".to_vec(), 1_700_000_000);
    backend.seed_file("sub/item.txt", b"nested".to_vec(), 1_700_000_000);
    backend.disconnect_on_list_dir("sub");

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::RootUnavailable(_)),
        "expected RootUnavailable on mid-scan subdirectory disconnect, got: {err:?}"
    );
}

#[tokio::test]
async fn write_stream_preserves_preexisting_temp_on_collision() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    let job8 = job_prefix(JOB_ID);
    let preexisting_tmp = format!(".sumsync.tmp.{job8}.op-collide");
    backend.seed_file(
        &preexisting_tmp,
        b"other-owner-data".to_vec(),
        1_700_000_000,
    );

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    let err = ep
        .write_stream(
            "op-collide",
            &rel("target.txt"),
            3,
            1_700_001_000,
            reader_of(b"new"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed on temp collision, got: {err:?}"
    );
    assert_eq!(
        backend.get_file(&preexisting_tmp).as_deref(),
        Some(&b"other-owner-data"[..]),
        "pre-existing temp file must NOT be deleted on OBJECT_NAME_COLLISION"
    );
}

#[tokio::test]
async fn create_dir_all_and_cleanup_refuse_directory_symlinks() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    let job8 = job_prefix(JOB_ID);
    let linked_tmp = format!("linkdir/.sumsync.tmp.{job8}.op1");
    backend.seed_dir_link("linkdir");
    backend.seed_file(&linked_tmp, b"outside".to_vec(), 1_700_000_000);

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    let err = ep.create_dir_all(&rel("linkdir/sub")).await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "create_dir_all must refuse directory symlink/junction, got: {err:?}"
    );

    let removed = ep.cleanup_temp_files(None).await.unwrap();
    assert_eq!(removed, 0);
    assert_eq!(
        backend.get_file(&linked_tmp).as_deref(),
        Some(&b"outside"[..]),
        "cleanup_temp_files must NOT traverse directory symlinks/junctions"
    );
}

#[tokio::test]
async fn cleanup_temp_files_fails_closed_on_root_errors_and_reconnects_after_disconnect() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("file.txt", b"ok".to_vec(), 1_700_000_000);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.unwrap();
    assert_eq!(backend.connect_calls(), 1);

    // Root-level PermissionDenied must fail closed (never silently return Ok(0)).
    backend.deny_dir("");
    assert!(matches!(
        ep.cleanup_temp_files(None).await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Mid-run disconnect during `stat` AND `cleanup_temp_files` must fail closed and evict the
    // dead session so the next operation reconnects through `factory.connect()`.
    backend.set_share_available(false);
    assert!(matches!(
        ep.stat(&rel("file.txt")).await,
        Err(StorageError::RootUnavailable(_))
    ));
    assert!(matches!(
        ep.cleanup_temp_files(None).await,
        Err(StorageError::RootUnavailable(_))
    ));
    let connects_while_down = backend.connect_calls();
    assert!(
        connects_while_down >= 2,
        "expected evicted session to attempt reconnect"
    );

    // Once the share recovers, the next call establishes a fresh session and succeeds.
    backend.set_share_available(true);
    let entry = ep
        .stat(&rel("file.txt"))
        .await
        .unwrap()
        .expect("file exists");
    assert_eq!(entry.size, 2);
    assert!(backend.connect_calls() > connects_while_down);
}

#[tokio::test]
async fn scan_rejects_malicious_traversal_names_and_cleanup_skips_them() {
    use sumsync_model::ScanIssue;
    use sumsync_remote::smb_mock::SmbDirEntry;

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    let job8 = job_prefix(JOB_ID);
    backend.seed_dir("root");
    backend.seed_file("root/ok.txt", b"ok".to_vec(), 1_700_000_000);
    // An outside temp file that MUST NOT be deleted by traversal names.
    let outside_tmp = format!(".sumsync.tmp.{job8}.escape");
    backend.seed_file(&outside_tmp, b"outside".to_vec(), 1_700_000_000);

    backend.inject_raw_dir_entry(
        "root",
        SmbDirEntry {
            name: r"..\escape".to_owned(),
            is_directory: true,
            is_link: false,
            size: 0,
            mtime_ms: 0,
        },
    );
    backend.inject_raw_dir_entry(
        "root",
        SmbDirEntry {
            name: "../escape".to_owned(),
            is_directory: true,
            is_link: false,
            size: 0,
            mtime_ms: 0,
        },
    );
    backend.inject_raw_dir_entry(
        "root",
        SmbDirEntry {
            name: format!(r"..\{outside_tmp}"),
            is_directory: false,
            is_link: false,
            size: 7,
            mtime_ms: 0,
        },
    );

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, Some("root")).await;
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan result");
    };

    assert!(snapshot.entries.contains_key(&rel("ok.txt")));
    assert_eq!(snapshot.entries.len(), 1);
    let invalid_paths: Vec<&str> = snapshot
        .issues
        .iter()
        .filter_map(|issue| match issue {
            ScanIssue::InvalidLocalPath { raw_path, .. } => Some(raw_path.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        invalid_paths.contains(&r"..\escape"),
        "expected InvalidLocalPath for ..\\escape, got: {invalid_paths:?}"
    );
    assert!(
        invalid_paths.contains(&"../escape"),
        "expected InvalidLocalPath for ../escape, got: {invalid_paths:?}"
    );

    let removed = ep.cleanup_temp_files(None).await.expect("cleanup succeeds");
    assert_eq!(removed, 0);
    assert_eq!(
        backend.get_file(&outside_tmp).as_deref(),
        Some(&b"outside"[..]),
        "cleanup_temp_files must NOT escape base_path via malicious entry names"
    );
}

#[tokio::test]
async fn scan_fails_closed_on_vanished_subdirectory_mid_scan() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("sub/keep.txt", b"data".to_vec(), 1_700_000_000);
    backend.vanish_on_list_dir("sub");

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "vanished subdir mid-scan must abort with Transient (I10), got: {err:?}"
    );
}

#[tokio::test]
async fn smb_retries_transient_connect_and_idempotent_ops_after_session_eviction() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("alpha.txt", b"hello-smb".to_vec(), 1_700_000_000);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;

    // 1. Transient connect failures recover transparently within RetryPolicy bounds.
    backend.set_transient_connect_failures(2);
    ep.probe_root()
        .await
        .expect("probe recovers after transient connect drops");
    assert!(backend.connect_calls() >= 3);

    // 2. Transient disconnect during idempotent stat / scan evicts session and retries.
    let before = backend.connect_calls();
    backend.set_transient_disconnect_ops(1);
    let entry = ep
        .stat(&rel("alpha.txt"))
        .await
        .expect("stat recovers after transient disconnect")
        .expect("alpha.txt exists");
    assert_eq!(entry.size, 9);
    assert!(
        backend.connect_calls() > before,
        "evicted session must trigger reconnect on retry"
    );

    let before_scan = backend.connect_calls();
    // Fail both `stat("")` AND the Samba `list_dir("")` fallback on attempt 1 so `scan` must
    // evict the dead session, reconnect, and succeed on attempt 2.
    backend.set_transient_disconnect_ops(2);
    let ScanResult::Full { snapshot, .. } = ep
        .scan(None)
        .await
        .expect("scan recovers after transient disconnect")
    else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("alpha.txt")));
    assert!(backend.connect_calls() > before_scan);
}

#[tokio::test]
async fn case_insensitive_upload_120_files_is_o_n_without_per_file_list_dir_scans() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: true,
        ..Default::default()
    });
    // Pre-seed a realistic node_modules-style directory including ASCII `'s'` / `'k'` names.
    backend.seed_file("pkg/se-FI.d.ts", b"seed".to_vec(), 1_700_000_000);
    backend.seed_file("pkg/st.js", b"seed".to_vec(), 1_700_000_000);
    backend.seed_file("pkg/sv.js.map", b"seed".to_vec(), 1_700_000_000);
    backend.seed_file("pkg/th.d.ts", b"seed".to_vec(), 1_700_000_000);

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.expect("probe_root succeeds");
    assert_eq!(ep.capabilities().case_folding, CaseFoldingMode::UnicodeFull);

    // 1. Cold directory (no prior scan): uploading 120 new files must list `pkg/` at most ONCE.
    backend.reset_rpc_counters();
    for i in 0..120 {
        let name = format!("pkg/locale_{i:03}_sk.js");
        let payload = format!("export const id = {i};");
        ep.write_stream(
            &format!("op-cold-{i}"),
            &rel(&name),
            payload.len() as u64,
            1_700_001_000,
            reader_of(payload.as_bytes()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("cold upload succeeds");
    }
    assert_eq!(
        backend.list_dir_calls(),
        1,
        "cold upload of 120 files into one case-insensitive SMB dir must perform exactly 1 list_dir, not O(N)"
    );
    assert_eq!(backend.rename_calls(), 120);

    // 2. Warm directory (after scan): uploading 120 more files must perform ZERO extra list_dir calls.
    let _ = ep.scan(None).await.expect("scan succeeds");
    backend.reset_rpc_counters();
    for i in 120..240 {
        let name = format!("pkg/locale_{i:03}_sk.js.map");
        let payload = format!("{{\"i\":{i}}}");
        ep.write_stream(
            &format!("op-warm-{i}"),
            &rel(&name),
            payload.len() as u64,
            1_700_002_000,
            reader_of(payload.as_bytes()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("warm upload succeeds");
    }
    assert_eq!(
        backend.list_dir_calls(),
        0,
        "warm upload of 120 files after scan() must perform 0 extra list_dir calls"
    );
    assert_eq!(backend.rename_calls(), 120);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn case_insensitive_smb_rejects_ascii_non_ascii_and_unicode_full_folding_collisions() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: true,
        ..Default::default()
    });
    backend.seed_file("docs/Readme.md", b"orig-readme".to_vec(), 1_700_000_000);
    backend.seed_file("docs/Caf\u{00E9}.txt", b"orig-cafe".to_vec(), 1_700_000_000);
    backend.seed_file(
        "docs/Stra\u{00DF}e.txt",
        b"orig-strasse".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(
        "docs/\u{0130}.txt",
        b"orig-dotted-i".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(
        "docs/\u{017F}treet.txt",
        b"orig-long-s".to_vec(),
        1_700_000_000,
    );
    backend.seed_file("docs/\u{FB01}.txt", b"orig-fi".to_vec(), 1_700_000_000);

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;
    ep.probe_root().await.expect("probe succeeds");
    let _ = ep.scan(None).await.expect("scan warms cache");
    backend.reset_rpc_counters();

    let colliding_targets = [
        "docs/readme.md",
        "docs/CAF\u{00C9}.txt",
        "docs/STRASSE.txt",
        "docs/i\u{0307}.txt",
        "docs/street.txt",
        "docs/fi.txt",
    ];
    for (idx, target) in colliding_targets.iter().enumerate() {
        let err = ep
            .write_stream(
                &format!("op-col-{idx}"),
                &rel(target),
                3,
                1_700_001_000,
                reader_of(b"bad"),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect_err("case-colliding write must fail closed");
        assert!(
            matches!(err, StorageError::PreconditionFailed { .. }),
            "expected PreconditionFailed for '{target}', got: {err:?}"
        );
    }

    // All collision rejections above succeeded with zero extra list_dir scans.
    assert_eq!(backend.list_dir_calls(), 0);

    // Originals remain untouched.
    assert_eq!(
        backend.get_file("docs/Readme.md").as_deref(),
        Some(&b"orig-readme"[..])
    );
    assert_eq!(
        backend.get_file("docs/Stra\u{00DF}e.txt").as_deref(),
        Some(&b"orig-strasse"[..])
    );
    assert_eq!(
        backend.get_file("docs/\u{0130}.txt").as_deref(),
        Some(&b"orig-dotted-i"[..])
    );

    // Explicit overwrite with `expected_target.exists == true` still succeeds cleanly.
    let existing = ep.stat(&rel("docs/Readme.md")).await.unwrap().unwrap();
    ep.write_stream(
        "op-overwrite",
        &rel("docs/Readme.md"),
        10,
        1_700_005_000,
        reader_of(b"new-readme"),
        Some(&ExpectedEntryState::from_entry(&existing)),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("explicit overwrite succeeds");
    assert_eq!(
        backend.get_file("docs/Readme.md").as_deref(),
        Some(&b"new-readme"[..])
    );

    // Moving another file onto a UnicodeFull case-colliding target fails closed with PreconditionFailed.
    backend.seed_file("docs/other.txt", b"other".to_vec(), 1_700_000_000);
    let _ = ep.scan(None).await.expect("rescan");
    let other_entry = ep.stat(&rel("docs/other.txt")).await.unwrap().unwrap();
    let move_err = ep
        .move_entry_if_unchanged(
            &rel("docs/other.txt"),
            &rel("docs/STRASSE.txt"),
            &ExpectedEntryState::from_entry(&other_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("move onto UnicodeFull colliding sibling must fail closed");
    assert!(matches!(move_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        backend.get_file("docs/other.txt").as_deref(),
        Some(&b"other"[..])
    );
}

#[tokio::test]
async fn concurrent_smb_workers_upload_flat_dir_and_reject_non_native_case_collision() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: true,
        ..Default::default()
    });
    let ep = Arc::new(make_endpoint(&backend, PROFILE, PASSWORD, None).await);
    ep.probe_root().await.expect("probe succeeds");
    ep.create_dir_all(&rel("flat")).await.expect("mkdir flat");
    backend.reset_rpc_counters();

    // 16 concurrent workers uploading 64 files into `flat/` (newly created dir is already cached).
    let mut handles = Vec::new();
    for i in 0..64 {
        let ep = Arc::clone(&ep);
        handles.push(tokio::spawn(async move {
            let name = format!("flat/w_{i:02}_st.js");
            let data = format!("worker-{i}");
            ep.write_stream(
                &format!("op-w-{i}"),
                &rel(&name),
                data.len() as u64,
                1_700_000_000,
                reader_of(data.as_bytes()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .expect("concurrent worker upload succeeds");
        }));
    }
    for h in handles {
        h.await.expect("worker task finished cleanly");
    }
    assert_eq!(
        backend.list_dir_calls(),
        0,
        "concurrent uploads into newly created SMB dir must perform 0 list_dir calls"
    );

    // Concurrent non-native UnicodeFull race: exactly one of `Straße.txt` / `STRASSE.txt` wins.
    let ep1 = Arc::clone(&ep);
    let ep2 = Arc::clone(&ep);
    let p1 = rel("flat/Stra\u{00DF}e.txt");
    let p2 = rel("flat/STRASSE.txt");
    let absent = ExpectedEntryState::absent();
    let (r1, r2) = tokio::join!(
        ep1.write_stream(
            "op-race-1",
            &p1,
            3,
            1_700_001_000,
            reader_of(b"one"),
            Some(&absent),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        ),
        ep2.write_stream(
            "op-race-2",
            &p2,
            3,
            1_700_001_000,
            reader_of(b"two"),
            Some(&absent),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        ),
    );
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let precondition_count =
        usize::from(matches!(r1, Err(StorageError::PreconditionFailed { .. })))
            + usize::from(matches!(r2, Err(StorageError::PreconditionFailed { .. })));
    assert_eq!(
        ok_count, 1,
        "exactly one colliding writer may succeed: r1={r1:?} r2={r2:?}"
    );
    assert_eq!(
        precondition_count, 1,
        "the losing colliding writer must fail with PreconditionFailed: r1={r1:?} r2={r2:?}"
    );
}

#[tokio::test]
async fn case_insensitive_smb_cache_regression_guards_case_rename_parent_folding_and_concurrent_move()
 {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: true,
        ..Default::default()
    });
    backend.seed_file("Docs/Stra\u{00DF}e.txt", b"strasse".to_vec(), 1_700_000_000);
    backend.seed_file("Docs/src.txt", b"src".to_vec(), 1_700_000_000);
    let ep = Arc::new(make_endpoint(&backend, PROFILE, PASSWORD, None).await);
    ep.probe_root().await.expect("probe succeeds");
    let _ = ep.scan(None).await.expect("scan warms cache");

    // 1. Finding 3: case-differing parent spelling (`docs/` vs `Docs/`) shares the folded bucket.
    let parent_err = ep
        .write_stream(
            "op-parent-case",
            &rel("docs/STRASSE.txt"),
            3,
            1_700_001_000,
            reader_of(b"bad"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("case-differing parent must still catch UnicodeFull collision");
    assert!(matches!(
        parent_err,
        StorageError::PreconditionFailed { .. }
    ));

    // 2. Finding 1: same-parent case-only rename (`stat(to)` returns `Some`) invalidates `Docs/`
    //    rather than caching it as empty, so a subsequent `STRASSE.txt` write still fails closed.
    let orig = ep
        .stat(&rel("Docs/Stra\u{00DF}e.txt"))
        .await
        .unwrap()
        .unwrap();
    ep.move_entry_if_unchanged(
        &rel("Docs/Stra\u{00DF}e.txt"),
        &rel("Docs/stra\u{00DF}e.txt"),
        &ExpectedEntryState::from_entry(&orig),
        &ExpectedEntryState::from_entry(&orig),
    )
    .await
    .expect("case-only rename succeeds");
    let after_rename_err = ep
        .write_stream(
            "op-after-case-rename",
            &rel("Docs/STRASSE.txt"),
            3,
            1_700_002_000,
            reader_of(b"bad"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("STRASSE.txt must still fail closed after case-only rename of Straße.txt");
    assert!(matches!(
        after_rename_err,
        StorageError::PreconditionFailed { .. }
    ));

    // 3. Finding 4: concurrent `write_stream` vs `move_entry_if_unchanged` on non-native pair
    //    across case-differing parent spellings (`Flat/` vs `flat/`): at most one succeeds.
    backend.seed_file("Flat/move_src.txt", b"mv".to_vec(), 1_700_000_000);
    let src_entry = ep.stat(&rel("Flat/move_src.txt")).await.unwrap().unwrap();
    let src_exp = ExpectedEntryState::from_entry(&src_entry);
    let absent = ExpectedEntryState::absent();
    let p_write = rel("Flat/Stra\u{00DF}e.txt");
    let p_from = rel("Flat/move_src.txt");
    let p_to = rel("flat/STRASSE.txt");
    let ep_w = Arc::clone(&ep);
    let ep_m = Arc::clone(&ep);
    let (rw, rm) = tokio::join!(
        ep_w.write_stream(
            "op-race-w",
            &p_write,
            2,
            1_700_003_000,
            reader_of(b"wr"),
            Some(&absent),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        ),
        ep_m.move_entry_if_unchanged(&p_from, &p_to, &src_exp, &absent),
    );
    let ok_count = usize::from(rw.is_ok()) + usize::from(rm.is_ok());
    let precondition_count =
        usize::from(matches!(rw, Err(StorageError::PreconditionFailed { .. })))
            + usize::from(matches!(rm, Err(StorageError::PreconditionFailed { .. })));
    assert_eq!(
        ok_count, 1,
        "exactly one colliding op may win: rw={rw:?} rm={rm:?}"
    );
    assert_eq!(
        precondition_count, 1,
        "losing colliding op must fail with PreconditionFailed: rw={rw:?} rm={rm:?}"
    );
}

#[tokio::test]
async fn distinct_non_native_colliding_parent_dirs_and_concurrent_multi_dir_mkdirs() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: false,
        supports_atomic_replace: true,
        ..Default::default()
    });
    // Distinct parent dirs colliding under UnicodeFull (`STRASSE/` vs `Straße/`).
    backend.seed_file("STRASSE/other.txt", b"other".to_vec(), 1_700_000_000);
    backend.seed_file(
        "Stra\u{00DF}e/Ma\u{00DF}e.txt",
        b"orig-masse".to_vec(),
        1_700_000_000,
    );

    let ep = Arc::new(make_endpoint(&backend, PROFILE, PASSWORD, None).await);
    ep.probe_root().await.expect("probe succeeds");

    // Warm ONLY `STRASSE/` via a cold write into `STRASSE/`.
    ep.write_stream(
        "op-warm-upper",
        &rel("STRASSE/new.txt"),
        3,
        1_700_001_000,
        reader_of(b"new"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("write into STRASSE succeeds");

    // Writing `Straße/MASSE.txt` MUST NOT trust `STRASSE/`'s listing — it must fall back to
    // live `list_dir("Straße")`, see `Maße.txt`, and fail closed with `PreconditionFailed`.
    let err = ep
        .write_stream(
            "op-masse-collide",
            &rel("Stra\u{00DF}e/MASSE.txt"),
            3,
            1_700_001_000,
            reader_of(b"bad"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("Straße/MASSE.txt must fail closed against Straße/Maße.txt");
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        backend.get_file("Stra\u{00DF}e/Ma\u{00DF}e.txt").as_deref(),
        Some(&b"orig-masse"[..])
    );

    // Concurrent multi-dir `create_dir_all` + uploads: mutations in `dir_0` must NOT prevent
    // `dir_1..dir_7` from staying cached (0 `list_dir` calls across all 8 dirs).
    backend.reset_rpc_counters();
    let mut mkdir_handles = Vec::new();
    for d in 0..8 {
        let ep = Arc::clone(&ep);
        mkdir_handles.push(tokio::spawn(async move {
            let dir = format!("multi_{d}");
            ep.create_dir_all(&rel(&dir))
                .await
                .expect("create_dir_all succeeds");
        }));
    }
    for h in mkdir_handles {
        h.await.expect("mkdir task completes");
    }
    let mut upload_handles = Vec::new();
    for d in 0..8 {
        for f in 0..15 {
            let ep = Arc::clone(&ep);
            upload_handles.push(tokio::spawn(async move {
                let path = format!("multi_{d}/file_{f:02}_st.js");
                let data = format!("{d}:{f}");
                ep.write_stream(
                    &format!("op-m-{d}-{f}"),
                    &rel(&path),
                    data.len() as u64,
                    1_700_002_000,
                    reader_of(data.as_bytes()),
                    Some(&ExpectedEntryState::absent()),
                    VerifyPolicy::StreamHash,
                    None,
                    CheckpointCallback::noop(),
                    PreCommitHook::noop(),
                )
                .await
                .expect("multi-dir upload succeeds");
            }));
        }
    }
    for h in upload_handles {
        h.await.expect("upload task completes");
    }
    assert_eq!(
        backend.list_dir_calls(),
        0,
        "concurrent multi-dir create_dir_all + 120 uploads must stay cached with 0 list_dir calls"
    );
}

#[tokio::test]
async fn cleanup_temp_file_is_o1_without_list_dir_and_preserves_swap_case() {
    use sumsync_storage::{case_file_name, job_prefix, swap_file_name, temp_file_name};

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        supports_atomic_replace: true,
        ..Default::default()
    });
    let job_id = "smb-o1-cleanup-job";
    let job8 = job_prefix(job_id);
    let tmp_name = temp_file_name(&job8, "op-target");
    let other_tmp = temp_file_name(&job8, "op-other");
    let swap_name = swap_file_name(&job8, "op-target");
    let case_name = case_file_name(&job8, "op-target");

    backend.seed_file(
        &format!("a/b/{tmp_name}"),
        b"partial".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(
        &format!("a/b/{other_tmp}"),
        b"other".to_vec(),
        1_700_000_000,
    );
    backend.seed_file(&format!("a/b/{swap_name}"), b"swap".to_vec(), 1_700_000_000);
    backend.seed_file(&format!("a/b/{case_name}"), b"case".to_vec(), 1_700_000_000);
    backend.seed_file("unrelated/keep.txt", b"keep".to_vec(), 1_700_000_000);

    let ep = make_endpoint(&backend, "smb-o1-clean", "pw", None)
        .await
        .with_job_id(job_id);
    ep.probe_root().await.expect("probe succeeds");
    backend.reset_rpc_counters();

    assert!(
        ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-target")
            .await
            .expect("targeted cleanup succeeds")
    );
    assert!(
        !ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-target")
            .await
            .expect("repeat targeted cleanup is idempotent")
    );
    assert_eq!(
        backend.list_dir_calls(),
        0,
        "cleanup_temp_file must NOT invoke list_dir"
    );
    assert!(backend.get_file(&format!("a/b/{tmp_name}")).is_none());
    assert!(backend.get_file(&format!("a/b/{other_tmp}")).is_some());
    assert!(backend.get_file(&format!("a/b/{swap_name}")).is_some());
    assert!(backend.get_file(&format!("a/b/{case_name}")).is_some());
    assert!(backend.get_file("unrelated/keep.txt").is_some());

    // Missing parent returns Ok(false) with 0 list_dir calls.
    assert!(
        !ep.cleanup_temp_file(&rel("missing/file.txt"), "op-target")
            .await
            .expect("missing parent is Ok(false)")
    );

    // Refuse symlink/reparse-point ancestor and non-regular directory at temp path (0 list_dir calls).
    backend.seed_dir_link("link_parent");
    assert!(matches!(
        ep.cleanup_temp_file(&rel("link_parent/file.txt"), "op-target")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));
    let dir_tmp = temp_file_name(&job8, "op-dir");
    backend.seed_dir(&format!("a/b/{dir_tmp}"));
    assert!(matches!(
        ep.cleanup_temp_file(&rel("a/b/file.txt"), "op-dir").await,
        Err(StorageError::PermissionDenied(_))
    ));
    assert_eq!(backend.list_dir_calls(), 0);
}

#[tokio::test]
async fn scan_fans_out_concurrently_bounded_by_max_concurrency() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use sumsync_storage::ScanOptions;

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    for i in 0..6 {
        backend.seed_file(&format!("d{i}/f{i}.txt"), b"ok".to_vec(), 1_700_000_000);
    }
    // Barrier of 3 proves `max_concurrency = 3` genuinely dispatches >= 3 `list_dir` calls
    // concurrently (a serial scan would deadlock and time out).
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    backend.set_list_dir_barrier(["d0", "d1", "d2"], barrier);
    backend.reset_rpc_counters();

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(3);
    let discovered = Arc::new(AtomicUsize::new(0));
    let options = ScanOptions {
        prune_rules: None,
        discovered: Some(Arc::clone(&discovered)),
    };

    let ScanResult::Full { snapshot, .. } =
        tokio::time::timeout(Duration::from_secs(5), ep.scan_with_options(None, &options))
            .await
            .expect("concurrent SMB scan must not deadlock on 3-way barrier")
            .expect("scan succeeds")
    else {
        panic!("expected Full scan");
    };

    let peak = backend.peak_in_flight_list_dir();
    assert_eq!(
        peak, 3,
        "expected peak_in_flight == 3 with 3-way barrier and max_concurrency = 3, got {peak}"
    );
    assert_eq!(snapshot.entries.len(), 12, "6 dirs + 6 files");
    assert!(discovered.load(Ordering::Relaxed) >= 12);
}

#[tokio::test]
async fn scan_concurrent_deterministic_ordering_issues_pruning_and_barriers() {
    use std::time::Duration;
    use sumsync_model::policy::FilterRules;
    use sumsync_storage::ScanOptions;

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("alpha/a.txt", b"a".to_vec(), 1_700_000_000);
    backend.seed_file("beta/b.txt", b"b".to_vec(), 1_700_000_000);
    backend.seed_file("gamma/g.txt", b"g".to_vec(), 1_700_000_000);
    backend.seed_file("denied/secret.txt", b"s".to_vec(), 1_700_000_000);
    backend.seed_file("excluded/skip.txt", b"x".to_vec(), 1_700_000_000);
    backend.deny_dir("denied");
    // Seed NFC/NFD collisions in two separate sibling directories (**I6**).
    backend.inject_raw_dir_entry(
        "alpha",
        sumsync_remote::smb_mock::SmbDirEntry {
            name: "caf\u{00E9}.txt".to_owned(),
            is_directory: false,
            is_link: false,
            size: 1,
            mtime_ms: 1_700_000_000,
        },
    );
    backend.inject_raw_dir_entry(
        "alpha",
        sumsync_remote::smb_mock::SmbDirEntry {
            name: "cafe\u{0301}.txt".to_owned(),
            is_directory: false,
            is_link: false,
            size: 2,
            mtime_ms: 1_700_000_000,
        },
    );
    backend.inject_raw_dir_entry(
        "gamma",
        sumsync_remote::smb_mock::SmbDirEntry {
            name: "re\u{0301}sume.txt".to_owned(),
            is_directory: false,
            is_link: false,
            size: 1,
            mtime_ms: 1_700_000_000,
        },
    );
    backend.inject_raw_dir_entry(
        "gamma",
        sumsync_remote::smb_mock::SmbDirEntry {
            name: "r\u{00E9}sume.txt".to_owned(),
            is_directory: false,
            is_link: false,
            size: 2,
            mtime_ms: 1_700_000_000,
        },
    );

    let rules = Arc::new(
        FilterRules {
            include_globs: Vec::new(),
            exclude_globs: vec!["excluded/**".to_owned()],
            min_size: None,
            max_size: None,
        }
        .compile(None)
        .expect("compile filter rules"),
    );
    let options = ScanOptions::pruned_by(rules);

    // Serial baseline (`max_concurrency = 1`).
    let serial_ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(1);
    let ScanResult::Full {
        snapshot: serial_snap,
        ..
    } = serial_ep
        .scan_with_options(None, &options)
        .await
        .expect("serial scan")
    else {
        panic!("expected Full scan");
    };

    // Concurrent scan with staggered delays reversing completion order.
    backend.set_list_dir_delay("alpha", Duration::from_millis(60));
    backend.set_list_dir_delay("beta", Duration::from_millis(20));
    backend.set_list_dir_delay("gamma", Duration::from_millis(5));
    let concurrent_ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(4);
    let ScanResult::Full {
        snapshot: conc_snap,
        ..
    } = concurrent_ep
        .scan_with_options(None, &options)
        .await
        .expect("concurrent scan")
    else {
        panic!("expected Full scan");
    };

    assert_eq!(conc_snap.entries, serial_snap.entries);
    assert_eq!(
        conc_snap.pruned_excluded_dirs,
        serial_snap.pruned_excluded_dirs
    );
    assert_eq!(conc_snap.issues, serial_snap.issues);
    assert!(
        conc_snap.pruned_excluded_dirs.contains(&rel("excluded")),
        "excluded dir must be recorded in pruned_excluded_dirs"
    );
    assert!(!conc_snap.entries.contains_key(&rel("excluded/skip.txt")));
    assert!(!conc_snap.entries.contains_key(&rel("denied/secret.txt")));
    assert!(
        !conc_snap
            .entries
            .contains_key(&rel("alpha/caf\u{00E9}.txt")),
        "colliding NFC sibling must be omitted (I6)"
    );
    assert!(
        !conc_snap
            .entries
            .contains_key(&rel("gamma/r\u{00E9}sume.txt")),
        "colliding NFC sibling must be omitted (I6)"
    );
    assert!(conc_snap.entries.contains_key(&rel("beta/b.txt")));
}

#[tokio::test]
async fn scan_concurrent_vanished_subdir_fails_closed() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    for i in 0..4 {
        backend.seed_file(&format!("s{i}/f.txt"), b"ok".to_vec(), 1_700_000_000);
    }
    backend.vanish_on_list_dir("s2");

    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(4);
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "vanished subdir under concurrent scan must fail closed with Transient (I10), got: {err:?}"
    );
}

#[tokio::test]
async fn scan_concurrent_cancellation_stops_promptly() {
    use std::time::Duration;

    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    for i in 0..6 {
        backend.seed_file(&format!("c{i}/f.txt"), b"ok".to_vec(), 1_700_000_000);
        backend.set_list_dir_delay(&format!("c{i}"), Duration::from_secs(30));
    }

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(2)
        .with_cancel_signal(cancel_rx);
    backend.reset_rpc_counters();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = cancel_tx.send(true);
    });

    let err = tokio::time::timeout(Duration::from_secs(3), ep.scan(None))
        .await
        .expect("cancelled SMB scan must abort promptly")
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(ref msg) if msg.contains("cancelled")),
        "expected cancellation error, got: {err:?}"
    );
    assert!(
        backend.list_dir_calls() <= 3,
        "cancellation must stop dispatching remaining queued dirs (root + <= 2 in flight), got {}",
        backend.list_dir_calls()
    );
}

#[tokio::test]
async fn scan_concurrent_respects_uncancellable_cleanup_scope() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    for i in 0..4 {
        backend.seed_file(&format!("u{i}/f.txt"), b"ok".to_vec(), 1_700_000_000);
    }

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let _ = cancel_tx.send(true);
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None)
        .await
        .with_max_concurrency(4)
        .with_cancel_signal(cancel_rx);

    let ScanResult::Full { snapshot, .. } =
        sumsync_storage::with_uncancellable_cleanup(ep.scan(None))
            .await
            .expect("concurrent SMB scan inside cleanup scope must ignore cancel signal")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries.len(), 8, "4 dirs + 4 files");
}

#[tokio::test]
async fn smb_list_dir_and_list_root_dir_contract() {
    let backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    backend.seed_file("top.txt", b"top".to_vec(), 1_700_000_000);
    backend.seed_file("sub/a.txt", b"alpha".to_vec(), 1_700_000_000);
    backend.seed_file("sub/nested/deep.txt", b"deep".to_vec(), 1_700_000_000);
    backend.seed_dir_link("sub/lnk");
    let ep = make_endpoint(&backend, PROFILE, PASSWORD, None).await;

    // 1. Missing dir, regular file, and symlink return Ok(None).
    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("sub/lnk")).await.unwrap().is_none());
    assert!(matches!(
        ep.list_dir(&rel("sub/lnk/child")).await.unwrap_err(),
        StorageError::PermissionDenied(_)
    ));

    // 2. Non-recursive regular entries in `sub` (includes symlink child without following).
    let sub = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
    let mut sub_summary: Vec<(String, EntryKind)> = sub
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_summary.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_summary,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File),
            ("sub/lnk".to_owned(), EntryKind::Symlink),
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    // 3. list_root_dir lists immediate root entries non-recursively.
    let root = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<String> = root.iter().map(|e| e.path.as_str().to_owned()).collect();
    root_names.sort();
    assert_eq!(root_names, vec!["sub".to_owned(), "top.txt".to_owned()]);

    // 4. Denied directory fails closed with PermissionDenied.
    backend.deny_dir("sub");
    assert!(matches!(
        ep.list_dir(&rel("sub")).await.unwrap_err(),
        StorageError::PermissionDenied(_)
    ));

    // 5. NFC collision fails closed with StorageError::Permanent.
    let nfc_backend = MockSmbBackend::new(MockSmbConfig {
        case_sensitive: true,
        ..Default::default()
    });
    nfc_backend.seed_file("box/Caf\u{00E9}.txt", b"nfc".to_vec(), 1_700_000_000);
    nfc_backend.seed_file("box/Cafe\u{0301}.txt", b"nfd".to_vec(), 1_700_000_000);
    let nfc_ep = make_endpoint(&nfc_backend, PROFILE, PASSWORD, None).await;
    assert!(matches!(
        nfc_ep.list_dir(&rel("box")).await.unwrap_err(),
        StorageError::Permanent(_)
    ));
}
