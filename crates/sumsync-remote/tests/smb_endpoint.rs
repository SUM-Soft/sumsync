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
