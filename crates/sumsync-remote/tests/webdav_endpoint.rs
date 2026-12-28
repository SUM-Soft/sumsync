//! Endpoint-level integration tests for [`WebDavEndpoint`] against the in-process pure-Rust
//! [`TestWebDavServer`] (`docs/specs/remote.md` §8.3, §8.4.2, §8.5).

use std::io::Cursor;
use std::sync::Arc;

use secrecy::SecretString;
use sumsync_model::{
    CaseFoldingMode, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, ScanIssue, VerifyPolicy,
};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::webdav::{WebDavEndpoint, WebDavEndpointConfig};
use sumsync_remote::webdav_mock::{MockEtagMode, MockWebDavConfig, TestWebDavServer};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, ScanResult, SecretStore,
    StorageEndpoint, StorageError, compute_bytes_hash, job_prefix,
};

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn reader_of(bytes: &[u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes.to_vec()))
}

fn make_endpoint(
    server: &TestWebDavServer,
    profile: &str,
    username: Option<&str>,
    store: Arc<dyn SecretStore>,
) -> WebDavEndpoint {
    WebDavEndpoint::new(
        profile,
        WebDavEndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: server.endpoint_url(),
            username: username.map(str::to_owned),
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .expect("construct WebDavEndpoint")
    .with_job_id("job-webdav-test")
}

#[tokio::test]
async fn probe_root_detects_atomic_case_sensitive_server() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;

    let ep = make_endpoint(&srv, "dav-atomic", None, Arc::new(MemorySecretStore::new()));
    // Conservative defaults before probe_root().
    let before = ep.capabilities();
    assert_eq!(before.case_folding, CaseFoldingMode::UnicodeFull);
    assert!(!before.supports_atomic_rename);
    assert!(!before.preserves_mtime);

    ep.probe_root().await.expect("probe_root succeeds");
    let after = ep.capabilities();
    assert_eq!(after.case_folding, CaseFoldingMode::None);
    assert!(after.supports_case_only_rename);
    assert!(after.supports_atomic_rename);
    assert!(!after.preserves_mtime);

    // Probe files must always be cleaned up.
    let paths = srv.list_all_paths().await;
    assert_eq!(paths, vec!["/".to_owned()]);
}

#[tokio::test]
async fn probe_root_retains_non_atomic_and_case_insensitive_fallbacks() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: false,
        etag_mode: MockEtagMode::Weak,
        ..Default::default()
    })
    .await;

    let ep = make_endpoint(&srv, "dav-ci", None, Arc::new(MemorySecretStore::new()));
    ep.probe_root().await.expect("probe_root succeeds");
    let caps = ep.capabilities();
    assert_eq!(caps.case_folding, CaseFoldingMode::UnicodeFull);
    assert!(!caps.supports_case_only_rename);
    assert!(!caps.supports_atomic_rename);

    // Probe files must always be cleaned up even on non-atomic / case-insensitive roots.
    assert_eq!(srv.list_all_paths().await, vec!["/".to_owned()]);
}

#[tokio::test]
async fn auth_uses_secret_store_and_401_maps_to_permission_denied() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        basic_auth: Some(("alice".to_owned(), "s3cr3t!".to_owned())),
        ..Default::default()
    })
    .await;

    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::WebDav,
        RemoteSecretField::Password,
        "dav-auth",
    )
    .unwrap();
    store
        .set_secret(&key, SecretString::from("wrong-pass"))
        .await
        .unwrap();

    let bad_ep = make_endpoint(&srv, "dav-auth", Some("alice"), store.clone());
    let err = bad_ep.probe_root().await.unwrap_err();
    assert!(
        matches!(err, StorageError::PermissionDenied(_)),
        "expected PermissionDenied on 401, got {err:?}"
    );

    store
        .set_secret(&key, SecretString::from("s3cr3t!"))
        .await
        .unwrap();
    let ok_ep = make_endpoint(&srv, "dav-auth", Some("alice"), store);
    ok_ep.probe_root().await.expect("valid credentials succeed");
}

#[tokio::test]
async fn strong_vs_weak_etag_and_412_precondition() {
    // 1. Strong ETag server: If-Match MUST be sent on DELETE/PUT.
    let strong_srv = TestWebDavServer::start(MockWebDavConfig {
        etag_mode: MockEtagMode::Strong,
        enforce_if_match: true,
        ..Default::default()
    })
    .await;
    let strong_etag = strong_srv.seed_file("doc.txt", b"hello").await.unwrap();
    assert!(!strong_etag.starts_with("W/"));

    let ep = make_endpoint(
        &strong_srv,
        "dav-strong",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.unwrap();

    let entry = ep.stat(&rel("doc.txt")).await.unwrap().unwrap();
    assert_eq!(entry.etag.as_deref(), Some(strong_etag.as_str()));
    assert!(entry.hash.is_none(), "ETag must never become ContentHash");

    // Stale ETag must fail with PreconditionFailed.
    let stale = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(5),
        mtime_ms: None,
        file_id: None,
        etag: Some("\"stale-etag\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    let err = ep
        .delete_entry_if_unchanged(&rel("doc.txt"), &stale)
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // Matching strong ETag deletes cleanly and sends If-Match header.
    let matching = ExpectedEntryState {
        etag: Some(strong_etag.clone()),
        ..stale
    };
    ep.delete_entry_if_unchanged(&rel("doc.txt"), &matching)
        .await
        .expect("matching strong ETag deletes");
    let seen = strong_srv.seen_if_match().await;
    assert!(
        seen.iter().any(|(m, v)| m == "DELETE" && v == &strong_etag),
        "expected DELETE with strong If-Match, got {seen:?}"
    );

    // 2. Weak ETag server: If-Match MUST NOT be sent.
    let weak_srv = TestWebDavServer::start(MockWebDavConfig {
        etag_mode: MockEtagMode::Weak,
        enforce_if_match: true,
        ..Default::default()
    })
    .await;
    let weak_etag = weak_srv.seed_file("weak.txt", b"world").await.unwrap();
    assert!(weak_etag.starts_with("W/"));

    let weak_ep = make_endpoint(
        &weak_srv,
        "dav-weak",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    weak_ep.probe_root().await.unwrap();
    let weak_expected = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(5),
        mtime_ms: None,
        file_id: None,
        etag: Some(weak_etag),
        ctag: None,
        expected_hash: None,
    };
    weak_ep
        .delete_entry_if_unchanged(&rel("weak.txt"), &weak_expected)
        .await
        .expect("weak ETag delete falls back to stat()");
    assert!(
        weak_srv.seen_if_match().await.is_empty(),
        "weak ETag must never be sent in If-Match"
    );
}

#[tokio::test]
async fn error_mapping_423_locked_and_429_503_retry_after() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_file("locked.txt", b"data").await;
    srv.lock_path("locked.txt").await;

    let ep = make_endpoint(&srv, "dav-err", None, Arc::new(MemorySecretStore::new()));
    ep.probe_root().await.unwrap();

    // 423 Locked -> TargetLocked.
    let err = ep
        .write_stream(
            "op-lock",
            &rel("locked.txt"),
            3,
            0,
            reader_of(b"new"),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::TargetLocked(ref p) if p == &rel("locked.txt")),
        "expected TargetLocked, got {err:?}"
    );

    // Use max_retries = 0 so this test verifies exact 429/503 Retry-After mapping without sleeping.
    let ep_no_retry = make_endpoint(
        &srv,
        "dav-err-no-retry",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(sumsync_remote::common::RetryPolicy {
        max_retries: 0,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        ..sumsync_remote::common::RetryPolicy::bounded_defaults()
    });

    // 429 Too Many Requests with Retry-After -> Throttled { retry_after_secs: 42 }.
    srv.queue_throttle(429, Some(42)).await;
    let err = ep_no_retry.stat(&rel("locked.txt")).await.unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Throttled {
                retry_after_secs: 42
            }
        ),
        "expected Throttled(42), got {err:?}"
    );

    // 503 Service Unavailable with Retry-After -> Throttled { retry_after_secs: 15 }.
    srv.queue_throttle(503, Some(15)).await;
    let err = ep_no_retry.stat(&rel("locked.txt")).await.unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Throttled {
                retry_after_secs: 15
            }
        ),
        "expected Throttled(15), got {err:?}"
    );
}

#[tokio::test]
async fn scan_skips_system_entries_and_records_403_dir_barrier() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_dir("private").await;
    srv.seed_file("private/secret.txt", b"hidden").await;
    srv.forbid_path("private").await;
    srv.seed_dir(".sumsync-versions").await;
    srv.seed_file(".sumsync-versions/old.txt", b"old").await;
    srv.seed_file(".sumsync.tmp.deadbeef.123", b"tmp").await;
    srv.seed_file("ok.txt", b"visible").await;

    let ep = make_endpoint(&srv, "dav-scan", None, Arc::new(MemorySecretStore::new()));
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan result");
    };

    assert!(snapshot.entries.contains_key(&rel("ok.txt")));
    assert!(!snapshot.entries.contains_key(&rel(".sumsync-versions")));
    assert!(
        !snapshot
            .entries
            .contains_key(&rel(".sumsync.tmp.deadbeef.123"))
    );
    assert!(
        snapshot.issues.iter().any(|i| matches!(
            i,
            ScanIssue::PermissionDenied { path, is_directory: true, .. } if path == &rel("private")
        )),
        "expected PermissionDenied dir barrier issue, got {:?}",
        snapshot.issues
    );
}

#[tokio::test]
async fn pre_commit_hook_rejection_leaves_target_untouched_and_cleanup_is_job_scoped() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_file("keep.txt", b"original").await;

    let ep = make_endpoint(&srv, "dav-hook", None, Arc::new(MemorySecretStore::new()));
    ep.probe_root().await.unwrap();

    let hook = PreCommitHook::new(|| async {
        Err(StorageError::PreconditionFailed {
            path: rel("keep.txt"),
            reason: "source mutated mid-read".to_owned(),
        })
    });
    let err = ep
        .write_stream(
            "op-abort",
            &rel("keep.txt"),
            7,
            0,
            reader_of(b"mutated"),
            None,
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            hook,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        srv.read_file("keep.txt").await.as_deref(),
        Some(&b"original"[..])
    );

    // VerifyReadBack happy path succeeds and populates fresh server metadata.
    let data = b"verified-bytes";
    let expected_hash = compute_bytes_hash(data, HashAlgorithm::Blake3);
    let receipt = ep
        .write_stream(
            "op-ok",
            &rel("verified.txt"),
            data.len() as u64,
            0,
            reader_of(data),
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
        .expect("VerifyReadBack write succeeds");
    assert_eq!(receipt.bytes_written, data.len() as u64);
    assert!(receipt.entry.etag.is_some());
    assert!(receipt.entry.mtime_ms > 0);

    // Job-scoped temp cleanup removes ONLY `.sumsync.tmp.<job8>.*`.
    let job8 = job_prefix("job-webdav-test");
    srv.seed_file(&format!(".sumsync.tmp.{job8}.leftover"), b"x")
        .await;
    srv.seed_file(".sumsync.tmp.otherjob.keep", b"x").await;
    srv.seed_file(&format!(".sumsync.swap.{job8}.keep"), b"x")
        .await;
    srv.seed_file(&format!(".sumsync.case.{job8}.keep"), b"x")
        .await;

    let removed = ep.cleanup_temp_files(None).await.unwrap();
    assert_eq!(removed, 1);
    let remaining = srv.list_all_paths().await;
    assert!(remaining.iter().any(|p| p.contains("otherjob")));
    assert!(remaining.iter().any(|p| p.contains(".sumsync.swap.")));
    assert!(remaining.iter().any(|p| p.contains(".sumsync.case.")));
}

#[tokio::test]
async fn missing_root_404_returns_root_unavailable_on_probe_and_scan() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    // Point at a subpath outside the server's `/dav` root so server returns HTTP 404.
    let ep = WebDavEndpoint::new(
        "dav-missing",
        WebDavEndpointConfig {
            profile_name: "dav-missing".to_owned(),
            endpoint_url: format!("{}/does-not-exist", srv.origin_url()),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .unwrap()
    .with_job_id("job-404");

    let probe_err = ep.probe_root().await.unwrap_err();
    assert!(
        matches!(probe_err, StorageError::RootUnavailable(_)),
        "expected RootUnavailable on 404 probe_root, got {probe_err:?}"
    );

    let scan_err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(scan_err, StorageError::RootUnavailable(_)),
        "expected RootUnavailable on 404 scan, got {scan_err:?}"
    );
}

#[tokio::test]
async fn directory_move_and_non_empty_dir_delete_rejection() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_dir("src_dir").await;
    srv.seed_file("src_dir/child.txt", b"nested-data").await;

    let ep = make_endpoint(&srv, "dav-dir", None, Arc::new(MemorySecretStore::new()));
    ep.probe_root().await.unwrap();
    // Ignore `If-Match` headers sent by `probe_root()`'s identity-checked regular-file probe
    // cleanup; the assertions below strictly verify directory MOVE/DELETE omit `If-Match`.
    let after_probe = srv.seen_if_match().await.len();

    // 1. Directory MOVE must succeed despite supports_dir_move = true, AND must NOT send
    //    `If-Match` even when expected_source carries a stale directory ETag.
    let moved = ep
        .move_entry_if_unchanged(
            &rel("src_dir"),
            &rel("dst_dir"),
            &ExpectedEntryState {
                exists: true,
                kind: Some(EntryKind::Directory),
                size: None,
                mtime_ms: None,
                file_id: None,
                etag: Some("\"dir-etag-v1\"".to_owned()),
                ctag: None,
                expected_hash: None,
            },
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("directory MOVE succeeds");
    assert_eq!(moved.kind, EntryKind::Directory);
    assert_eq!(moved.path, rel("dst_dir"));
    assert!(
        !srv.seen_if_match().await[after_probe..]
            .iter()
            .any(|(m, _)| m == "MOVE"),
        "directory MOVE must not send If-Match"
    );
    assert_eq!(
        srv.read_file("dst_dir/child.txt").await.as_deref(),
        Some(&b"nested-data"[..])
    );

    // 2. Deleting a non-empty directory must fail closed with PreconditionFailed.
    let del_err = ep
        .delete_entry_if_unchanged(
            &rel("dst_dir"),
            &ExpectedEntryState {
                exists: true,
                kind: Some(EntryKind::Directory),
                size: None,
                mtime_ms: None,
                file_id: None,
                etag: Some("\"dir-etag-v2\"".to_owned()),
                ctag: None,
                expected_hash: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(del_err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed on non-empty dir DELETE, got {del_err:?}"
    );
    assert_eq!(
        srv.read_file("dst_dir/child.txt").await.as_deref(),
        Some(&b"nested-data"[..])
    );

    // 3. Deleting an empty directory with a stale directory ETag succeeds without `If-Match`.
    srv.seed_dir("empty_dir").await;
    ep.delete_entry_if_unchanged(
        &rel("empty_dir"),
        &ExpectedEntryState {
            exists: true,
            kind: Some(EntryKind::Directory),
            size: None,
            mtime_ms: None,
            file_id: None,
            etag: Some("\"stale-dir-etag\"".to_owned()),
            ctag: None,
            expected_hash: None,
        },
    )
    .await
    .expect("empty directory DELETE succeeds without If-Match");
    assert!(
        !srv.seen_if_match().await[after_probe..]
            .iter()
            .any(|(m, _)| m == "DELETE"),
        "directory DELETE must not send If-Match"
    );
}

#[tokio::test]
async fn nested_nfc_collision_prefixes_parent_path() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_dir("sub").await;
    // NFC ("café.txt") and NFD ("cafe\u{0301}.txt") siblings inside `sub/`.
    srv.seed_file("sub/caf\u{00E9}.txt", b"nfc").await;
    srv.seed_file("sub/cafe\u{0301}.txt", b"nfd").await;

    let ep = make_endpoint(&srv, "dav-nfc", None, Arc::new(MemorySecretStore::new()));
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan succeeds") else {
        panic!("expected Full scan result");
    };

    assert!(
        snapshot.issues.iter().any(|i| matches!(
            i,
            ScanIssue::NormalizationCollision { normalized_path, raw_names }
                if normalized_path == &rel("sub/caf\u{00E9}.txt") && raw_names.len() == 2
        )),
        "expected nested NormalizationCollision prefixed with 'sub/', got {:?}",
        snapshot.issues
    );
    assert!(!snapshot.entries.contains_key(&rel("sub/caf\u{00E9}.txt")));
}

#[tokio::test]
async fn mid_stream_put_drop_returns_error_without_corrupting_target() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_file("safe.txt", b"intact-v1").await;

    let ep = make_endpoint(&srv, "dav-drop", None, Arc::new(MemorySecretStore::new()))
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 0,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..sumsync_remote::common::RetryPolicy::bounded_defaults()
        });
    ep.probe_root().await.unwrap();
    // Arm the mid-stream drop AFTER probe_root() so probe temp files don't consume it.
    srv.drop_put_matching(Some(".sumsync.tmp.".to_owned()))
        .await;

    let err = ep
        .write_stream(
            "op-drop",
            &rel("safe.txt"),
            10,
            0,
            reader_of(b"partial-v2"),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on dropped PUT stream, got {err:?}"
    );
    assert_eq!(
        srv.read_file("safe.txt").await.as_deref(),
        Some(&b"intact-v1"[..])
    );
}

/// Optional real Apache/Nextcloud WebDAV integration test.
/// Run with:
/// `SUMSYNC_WEBDAV_URL=http://127.0.0.1:8088/dav cargo test -p sumsync-remote --test webdav_endpoint -- --ignored`
#[tokio::test]
#[ignore = "requires live WebDAV server via SUMSYNC_WEBDAV_* env vars"]
#[allow(clippy::too_many_lines)]
async fn real_webdav_probe_atomic_auth_and_barrier() {
    let Ok(base_url) = std::env::var("SUMSYNC_WEBDAV_URL") else {
        eprintln!("skipping real_webdav_probe_atomic_auth_and_barrier: SUMSYNC_WEBDAV_URL unset");
        return;
    };
    if base_url.trim().is_empty() {
        return;
    }

    let prefix = format!("sumsync-dav-it-{}", std::process::id());
    let ep = WebDavEndpoint::new(
        "live-dav",
        WebDavEndpointConfig {
            profile_name: "live-dav".to_owned(),
            endpoint_url: base_url.clone(),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .expect("build live WebDavEndpoint")
    .with_job_id("dav-live-it");

    let info = ep.probe_root().await.expect("live WebDAV probe_root");
    assert_ne!(info.fingerprint, "");
    let caps = ep.capabilities();
    assert!(!caps.preserves_mtime);
    assert!(caps.supports_atomic_rename);

    let dir = rel(&prefix);
    let file = rel(&format!("{prefix}/sample.txt"));
    let moved = rel(&format!("{prefix}/moved.txt"));
    ep.create_dir_all(&dir).await.expect("create_dir_all");

    let v1 = b"webdav live v1";
    let r1 = ep
        .write_stream(
            "dav-op1",
            &file,
            v1.len() as u64,
            1_700_000_000_000,
            reader_of(v1),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(v1, HashAlgorithm::Blake3)),
        )
        .await
        .expect("write v1");

    // PreCommitHook abort must leave v1 untouched.
    let err = ep
        .write_stream(
            "dav-op-abort",
            &file,
            4,
            1_700_000_000_000,
            reader_of(b"nope"),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("sample.txt"),
                    reason: "simulated source mutation".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // Atomic overwrite v2 succeeds.
    let v2 = b"webdav live v2 overwritten";
    let r2 = ep
        .write_stream(
            "dav-op2",
            &file,
            v2.len() as u64,
            1_700_000_001_000,
            reader_of(v2),
            Some(&ExpectedEntryState::from_entry(&r1.entry)),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(v2, HashAlgorithm::Blake3)),
        )
        .await
        .expect("atomic overwrite v2");

    let mut rd = ep.read_stream(&file, 0).await.expect("read_stream");
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut rd, &mut got)
        .await
        .expect("read_to_end");
    assert_eq!(got, v2);

    // Server-side MOVE + cleanup.
    let moved_entry = ep
        .move_entry_if_unchanged(
            &file,
            &moved,
            &ExpectedEntryState::from_entry(&r2.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("move_entry_if_unchanged");
    ep.delete_entry_if_unchanged(&moved, &ExpectedEntryState::from_entry(&moved_entry))
        .await
        .expect("delete moved");
    let dir_entry = ep.stat(&dir).await.expect("stat dir").expect("dir exists");
    ep.delete_entry_if_unchanged(&dir, &ExpectedEntryState::from_entry(&dir_entry))
        .await
        .expect("delete dir");

    // Optional Basic Auth check.
    if let (Ok(auth_url), Ok(user), Ok(pass)) = (
        std::env::var("SUMSYNC_WEBDAV_AUTH_URL"),
        std::env::var("SUMSYNC_WEBDAV_USER"),
        std::env::var("SUMSYNC_WEBDAV_PASSWORD"),
    ) {
        let store = Arc::new(MemorySecretStore::new());
        let key = remote_secret_key(
            RemoteProtocol::WebDav,
            RemoteSecretField::Password,
            "live-dav-auth",
        )
        .unwrap();
        store
            .set_secret(&key, SecretString::from(pass))
            .await
            .unwrap();
        let auth_ep = WebDavEndpoint::new(
            "live-dav-auth",
            WebDavEndpointConfig {
                profile_name: "live-dav-auth".to_owned(),
                endpoint_url: auth_url.clone(),
                username: Some(user.clone()),
                base_path: None,
                root_path: None,
                allow_insecure_http: true,
                secret_store: store,
            },
        )
        .expect("build auth WebDavEndpoint");
        auth_ep
            .probe_root()
            .await
            .expect("valid Basic Auth probe_root");

        let bad_store = Arc::new(MemorySecretStore::new());
        let bad_key = remote_secret_key(
            RemoteProtocol::WebDav,
            RemoteSecretField::Password,
            "live-dav-bad",
        )
        .unwrap();
        bad_store
            .set_secret(&bad_key, SecretString::from("wrong-password"))
            .await
            .unwrap();
        let bad_ep = WebDavEndpoint::new(
            "live-dav-bad",
            WebDavEndpointConfig {
                profile_name: "live-dav-bad".to_owned(),
                endpoint_url: auth_url,
                username: Some(user),
                base_path: None,
                root_path: None,
                allow_insecure_http: true,
                secret_store: bad_store,
            },
        )
        .expect("build bad WebDavEndpoint");
        assert!(matches!(
            bad_ep.probe_root().await,
            Err(StorageError::PermissionDenied(_))
        ));
    }

    // Optional HTTP 403 directory barrier check (I10).
    if let Ok(barrier_url) = std::env::var("SUMSYNC_WEBDAV_BARRIER_URL") {
        let barrier_ep = WebDavEndpoint::new(
            "live-dav-barrier",
            WebDavEndpointConfig {
                profile_name: "live-dav-barrier".to_owned(),
                endpoint_url: barrier_url,
                username: None,
                base_path: None,
                root_path: None,
                allow_insecure_http: true,
                secret_store: Arc::new(MemorySecretStore::new()),
            },
        )
        .expect("build barrier WebDavEndpoint");
        let ScanResult::Full { snapshot, .. } = barrier_ep.scan(None).await.expect("barrier scan")
        else {
            panic!("expected Full scan");
        };
        assert!(
            snapshot.issues.iter().any(|i| matches!(
                i,
                ScanIssue::PermissionDenied { path, is_directory: true, .. }
                    if path == &rel("forbidden")
            )),
            "expected PermissionDenied barrier on 'forbidden', got {:?}",
            snapshot.issues
        );
    }
}

// ============================================================================
// Issue #135 Hardening Regression Tests
// ============================================================================

#[tokio::test]
async fn subdir_propfind_404_fails_closed_with_transient() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_dir("vanished").await;
    srv.set_propfind_status("vanished", 404).await;

    let ep = make_endpoint(
        &srv,
        "dav-404-sub",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "subdir PROPFIND 404 must fail closed with Transient, got {err:?}"
    );
}

#[tokio::test]
async fn propfind_handles_multi_propstat_optional_fields_abs_href_and_rejects_bad_xml() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let origin = srv.origin_url();
    let ep = make_endpoint(&srv, "dav-xml", None, Arc::new(MemorySecretStore::new()));

    // 1. Valid multi-propstat (200 + 404), empty getcontentlength, missing getlastmodified,
    //    and RFC 4918 §8.3 absolute <D:href>.
    let ok_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>{origin}/dav/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop><D:getlastmodified/><D:getcontentlength/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>{origin}/dav/empty.txt</D:href>
    <D:propstat>
      <D:prop><D:resourcetype/><D:getcontentlength/><D:getetag>"e1"</D:getetag></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#
    );
    srv.set_raw_propfind_body("/", ok_xml).await;
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("valid multi-propstat")
    else {
        panic!("expected Full scan");
    };
    let empty_entry = snapshot
        .entries
        .get(&rel("empty.txt"))
        .expect("empty.txt present");
    assert_eq!(empty_entry.size, 0);
    assert_eq!(empty_entry.mtime_ms, 0);
    assert_eq!(empty_entry.etag.as_deref(), Some("\"e1\""));

    // 2. Truncated XML fails closed.
    srv.set_raw_propfind_body("/", b"<D:multistatus><D:response>")
        .await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));

    // 3. Malformed <D:status> (< 3 tokens, no code) fails closed without panicking.
    srv.set_raw_propfind_body(
        "/",
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/</D:href><D:propstat><D:status>HTTP/1.1</D:status></D:propstat></D:response></D:multistatus>"#,
    )
    .await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));

    // 4. Out-of-root <D:href> fails closed instead of silently dropping entries.
    srv.set_raw_propfind_body(
        "/",
        r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/other/evil.txt</D:href><D:propstat><D:prop><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
    )
    .await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conditional_preconditions_non_atomic_put_and_atomic_move_overwrite() {
    // 1. Non-atomic PUT sends If-None-Match: * on create -> 412 when concurrently created.
    let na_srv = Arc::new(
        TestWebDavServer::start(MockWebDavConfig {
            atomic_move_overwrite: false,
            case_sensitive: true,
            etag_mode: MockEtagMode::Strong,
            ..Default::default()
        })
        .await,
    );
    let na_ep = make_endpoint(
        &na_srv,
        "dav-na-cond",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    na_ep.probe_root().await.unwrap();
    assert!(!na_ep.capabilities().supports_atomic_rename);

    // Simulate concurrent creation after initial stat() by seeding inside PreCommitHook.
    let na_target = rel("race.txt");
    let na_srv_hook = Arc::clone(&na_srv);
    let err = na_ep
        .write_stream(
            "op-na-race",
            &na_target,
            3,
            0,
            reader_of(b"new"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let srv = Arc::clone(&na_srv_hook);
                async move {
                    srv.seed_file("race.txt", b"winner").await;
                    Ok(None)
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected 412 PreconditionFailed on non-atomic PUT If-None-Match: *, got {err:?}"
    );
    assert_eq!(
        na_srv.read_file("race.txt").await.as_deref(),
        Some(&b"winner"[..])
    );
    assert!(
        na_srv
            .seen_if_none_match()
            .await
            .iter()
            .any(|(m, v)| m == "PUT" && v == "*"),
        "expected PUT with If-None-Match: *"
    );

    // 2. Atomic MOVE Overwrite: T attaches RFC 4918 §10.4 tagged-list `If:` -> 412 on target edit.
    let at_srv = Arc::new(TestWebDavServer::start(MockWebDavConfig::default()).await);
    let initial_etag = at_srv.seed_file("atomic.txt", b"v1").await.unwrap();
    let at_ep = make_endpoint(
        &at_srv,
        "dav-at-cond",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    at_ep.probe_root().await.unwrap();
    assert!(at_ep.capabilities().supports_atomic_rename);

    let expected_v1 = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(2),
        mtime_ms: None,
        file_id: None,
        etag: Some(initial_etag),
        ctag: None,
        expected_hash: None,
    };
    let at_srv_hook = Arc::clone(&at_srv);
    let err = at_ep
        .write_stream(
            "op-at-race",
            &rel("atomic.txt"),
            2,
            0,
            reader_of(b"v2"),
            Some(&expected_v1),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let srv = Arc::clone(&at_srv_hook);
                async move {
                    srv.seed_file("atomic.txt", b"concurrent").await;
                    Ok(None)
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected 412 PreconditionFailed on atomic MOVE Overwrite: T If: mismatch, got {err:?}"
    );
    assert_eq!(
        at_srv.read_file("atomic.txt").await.as_deref(),
        Some(&b"concurrent"[..])
    );
    assert!(
        at_srv
            .seen_if_headers()
            .await
            .iter()
            .any(|(m, _)| m == "MOVE"),
        "expected MOVE with RFC 4918 tagged-list If header"
    );
}

#[tokio::test]
async fn mid_stream_416_truncation_returns_error_and_sends_get_if_match() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let etag = srv
        .seed_file("stream.bin", &vec![0x42u8; 200 * 1024])
        .await
        .unwrap();

    let ep = make_endpoint(&srv, "dav-416", None, Arc::new(MemorySecretStore::new()));
    ep.probe_root().await.unwrap();
    srv.force_next_range_416().await;

    let Err(err) = ep.read_stream(&rel("stream.bin"), 1024).await else {
        panic!("expected HTTP 416 error from ranged read_stream");
    };
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }) && err.to_string().contains("416"),
        "expected PreconditionFailed with HTTP 416, got {err:?}"
    );
    assert!(
        srv.seen_if_match()
            .await
            .iter()
            .any(|(m, v)| m == "GET" && v == &etag),
        "expected ranged GET to attach If-Match strong ETag"
    );
}

#[tokio::test]
async fn probe_root_downgrades_when_move_ignores_rfc4918_if_header() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        enforce_if_match: true,
        ..Default::default()
    })
    .await;
    srv.set_ignore_move_if_header(true).await;

    let ep = make_endpoint(
        &srv,
        "dav-ignore-if",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.expect("probe_root succeeds");
    assert!(
        !ep.capabilities().supports_atomic_rename,
        "probe_root must downgrade supports_atomic_rename when server ignores RFC 4918 If: on MOVE Overwrite: T"
    );
    assert_eq!(
        srv.list_all_paths().await,
        vec!["/".to_owned()],
        "atomic probe files must be cleaned up"
    );
}

#[tokio::test]
async fn probe_read_uses_bounded_range_and_enforces_max_bytes() {
    use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps};

    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let ep = make_endpoint(
        &srv,
        "dav-probe-read",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    let ok_path = rel(".sumsync.tmp.probejob.read-ok");
    ep.probe_write(&ok_path, b"hello-probe")
        .await
        .expect("probe_write");
    let got = ep.probe_read(&ok_path).await.expect("probe_read");
    assert_eq!(got, b"hello-probe");
    assert!(
        srv.seen_range_headers().await.iter().any(
            |(p, r)| p.ends_with(".read-ok") && r == &format!("bytes=0-{CASE_PROBE_MAX_BYTES}")
        ),
        "expected probe_read to send bounded Range header"
    );

    let oversize_path = rel(".sumsync.tmp.probejob.read-big");
    let big = vec![b'x'; usize::try_from(CASE_PROBE_MAX_BYTES).unwrap() + 1];
    srv.seed_file(oversize_path.as_str(), &big).await;
    let err = ep.probe_read(&oversize_path).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Permanent(_)),
        "oversized probe file must fail closed with Permanent, got {err:?}"
    );
}

#[tokio::test]
async fn atomic_temp_put_rejects_preexisting_temp_with_412() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: true,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        enforce_if_match: true,
        ..Default::default()
    })
    .await;
    let ep = make_endpoint(
        &srv,
        "dav-temp-inm",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.expect("probe_root succeeds");
    assert!(ep.capabilities().supports_atomic_rename);

    let job8 = job_prefix("job-webdav-test");
    let existing_temp = format!(".sumsync.tmp.{job8}.op-collide");
    srv.seed_file(&existing_temp, b"existing-temp-payload")
        .await;

    let err = ep
        .write_stream(
            "op-collide",
            &rel("target.txt"),
            7,
            1_700_000_000_000,
            reader_of(b"payload"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("pre-existing temp file must be rejected by If-None-Match: *");
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed (412) on existing temp file, got {err:?}"
    );
    assert_eq!(
        srv.read_file(&existing_temp).await.as_deref(),
        Some(&b"existing-temp-payload"[..]),
        "pre-existing temp file must not be overwritten or deleted"
    );
    assert!(
        srv.read_file("target.txt").await.is_none(),
        "target must remain absent when temp PUT fails"
    );
}

// ============================================================================
// Issue #148 Performance & Safety Regression Tests
// ============================================================================

#[tokio::test]
async fn concurrent_scan_bounds_propfind_and_preserves_determinism_and_barriers() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    for i in 0..8 {
        let dir = format!("d{i}");
        srv.seed_dir(&dir).await;
        srv.seed_dir(&format!("{dir}/nested")).await;
        srv.seed_file(
            &format!("{dir}/nested/file-{i}.txt"),
            format!("v{i}").as_bytes(),
        )
        .await;
    }
    // Add a 403 barrier subtree (**I10**) and an NFC/NFD collision inside a sibling dir.
    srv.seed_dir("restricted").await;
    srv.seed_file("restricted/secret.txt", b"no").await;
    srv.forbid_path("restricted").await;
    srv.seed_dir("coll").await;
    srv.seed_file("coll/caf\u{00E9}.txt", b"nfc").await;
    srv.seed_file("coll/cafe\u{0301}.txt", b"nfd").await;
    // Add a user-excluded directory that must be pruned.
    srv.seed_dir("ignored_dir").await;
    srv.seed_file("ignored_dir/skip.txt", b"skip").await;

    srv.set_propfind_delay_ms(40).await;
    srv.reset_method_counts().await;

    let ep = make_endpoint(
        &srv,
        "dav-conc-scan",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_max_concurrency(4);

    let rules = sumsync_model::FilterRules {
        exclude_globs: vec!["ignored_dir/**".to_owned()],
        ..Default::default()
    }
    .compile(None)
    .unwrap();
    let options = sumsync_storage::ScanOptions {
        prune_rules: Some(Arc::new(rules)),
        ..Default::default()
    };
    let ScanResult::Full { snapshot, .. } = ep
        .scan_with_options(None, &options)
        .await
        .expect("concurrent scan succeeds")
    else {
        panic!("expected Full scan result");
    };

    let peak = srv.max_concurrent_propfind().await;
    assert!(
        (2..=4).contains(&peak),
        "expected bounded concurrent PROPFIND peak in 2..=4, got {peak}"
    );
    for i in 0..8 {
        assert!(
            snapshot
                .entries
                .contains_key(&rel(&format!("d{i}/nested/file-{i}.txt")))
        );
    }
    assert!(snapshot.pruned_excluded_dirs.contains(&rel("ignored_dir")));
    assert!(!snapshot.entries.contains_key(&rel("ignored_dir/skip.txt")));
    assert!(snapshot.issues.iter().any(|i| matches!(
        i,
        ScanIssue::PermissionDenied { path, is_directory: true, .. } if path == &rel("restricted")
    )));
    assert!(snapshot.issues.iter().any(|i| matches!(
        i,
        ScanIssue::NormalizationCollision { normalized_path, raw_names }
            if normalized_path == &rel("coll/caf\u{00E9}.txt") && raw_names.len() == 2
    )));

    // Verify deterministic issue ordering on a second run.
    let ScanResult::Full {
        snapshot: snapshot2,
        ..
    } = ep
        .scan_with_options(None, &options)
        .await
        .expect("second scan succeeds")
    else {
        panic!("expected Full scan result");
    };
    assert_eq!(snapshot.entries, snapshot2.entries);
    assert_eq!(snapshot.issues, snapshot2.issues);
    assert_eq!(
        snapshot.pruned_excluded_dirs,
        snapshot2.pruned_excluded_dirs
    );

    // Mid-scan vanished (404) subdirectory must still fail closed with Transient.
    srv.set_propfind_delay_ms(0).await;
    srv.set_propfind_status("d3/nested", 404).await;
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on mid-scan 404 subdir, got {err:?}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ensured_dir_cache_skips_mkcol_invalidates_and_recovers_on_409_404() {
    // 1. Non-atomic server requiring parent dirs on PUT (409 when missing).
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    srv.set_missing_parent_status(Some(409)).await;

    let ep = make_endpoint(
        &srv,
        "dav-dircache",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.unwrap();
    srv.reset_method_counts().await;

    // First upload creates `a/` and `a/b/` (2 MKCOL).
    ep.write_stream(
        "op-1",
        &rel("a/b/f1.txt"),
        3,
        0,
        reader_of(b"one"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("first upload succeeds");
    assert_eq!(srv.method_count("MKCOL").await, 2);

    // Second upload into the same dir skips MKCOL completely (0 MKCOL).
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-2",
        &rel("a/b/f2.txt"),
        3,
        0,
        reader_of(b"two"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("second upload skips MKCOL");
    assert_eq!(srv.method_count("MKCOL").await, 0);

    // Sibling subdir `a/c/` reuses cached `a/` (only 1 MKCOL for `a/c/`).
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-3",
        &rel("a/c/f3.txt"),
        5,
        0,
        reader_of(b"three"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("sibling subdir upload reuses ancestor cache");
    assert_eq!(srv.method_count("MKCOL").await, 1);

    // Externally remove `a/b` -> stale cache entry hits 409, invalidates, recreates, retries once
    // without re-running `before_commit`.
    srv.remove_node("a/b").await;
    srv.reset_method_counts().await;
    let hook_runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook_runs_clone = Arc::clone(&hook_runs);
    ep.write_stream(
        "op-4",
        &rel("a/b/f4.txt"),
        4,
        0,
        reader_of(b"four"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::new(move || {
            hook_runs_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { Ok(None) }
        }),
    )
    .await
    .expect("409 missing-parent recovery succeeds");
    assert_eq!(hook_runs.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        srv.read_file("a/b/f4.txt").await.as_deref(),
        Some(&b"four"[..])
    );
    assert!(srv.method_count("MKCOL").await >= 1);

    // Test 404 missing-parent recovery as well.
    srv.set_missing_parent_status(Some(404)).await;
    srv.remove_node("a/b").await;
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-5",
        &rel("a/b/f5.txt"),
        4,
        0,
        reader_of(b"five"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("404 missing-parent recovery succeeds");
    assert_eq!(
        srv.read_file("a/b/f5.txt").await.as_deref(),
        Some(&b"five"[..])
    );
    assert!(srv.method_count("MKCOL").await >= 1);

    // Move & delete invalidate affected directory cache entries.
    srv.set_missing_parent_status(Some(409)).await;
    let ac_entry = ep.stat(&rel("a/c")).await.unwrap().unwrap();
    ep.move_entry_if_unchanged(
        &rel("a/c"),
        &rel("a/d"),
        &ExpectedEntryState::from_entry(&ac_entry),
        &ExpectedEntryState::absent(),
    )
    .await
    .expect("move dir succeeds");
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-6",
        &rel("a/c/after-move.txt"),
        2,
        0,
        reader_of(b"ok"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("upload to old dir name recreates it after move invalidation");
    assert_eq!(srv.method_count("MKCOL").await, 1);

    // Delete empty dir and verify cache invalidated.
    ep.create_dir_all(&rel("tempdir")).await.unwrap();
    let td_entry = ep.stat(&rel("tempdir")).await.unwrap().unwrap();
    ep.delete_entry_if_unchanged(&rel("tempdir"), &ExpectedEntryState::from_entry(&td_entry))
        .await
        .expect("delete dir succeeds");
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-7",
        &rel("tempdir/recreated.txt"),
        2,
        0,
        reader_of(b"hi"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("upload recreates deleted dir");
    assert_eq!(srv.method_count("MKCOL").await, 1);

    // Pre-populating cache via scan_with_options skips MKCOL on subsequent upload.
    srv.seed_dir("scanned_dir").await;
    ep.scan(None).await.unwrap();
    srv.reset_method_counts().await;
    ep.write_stream(
        "op-8",
        &rel("scanned_dir/item.txt"),
        3,
        0,
        reader_of(b"yes"),
        Some(&ExpectedEntryState::absent()),
        VerifyPolicy::StreamHash,
        None,
        CheckpointCallback::noop(),
        PreCommitHook::noop(),
    )
    .await
    .expect("scan-populated cache skips MKCOL");
    assert_eq!(srv.method_count("MKCOL").await, 0);

    // 2. Atomic server: missing parent on MOVE returns 409 -> invalidates, recreates, retries once.
    let at_srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    at_srv.set_missing_parent_status(Some(409)).await;
    let at_ep = make_endpoint(
        &at_srv,
        "dav-dircache-atomic",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    at_ep.probe_root().await.unwrap();
    at_ep.create_dir_all(&rel("atomic_dir")).await.unwrap();
    at_srv.remove_node("atomic_dir").await;
    at_srv.reset_method_counts().await;
    at_ep
        .write_stream(
            "op-at-409",
            &rel("atomic_dir/recovered.txt"),
            7,
            0,
            reader_of(b"wrapped"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("atomic MOVE 409 missing-parent recovery succeeds");
    assert_eq!(
        at_srv
            .read_file("atomic_dir/recovered.txt")
            .await
            .as_deref(),
        Some(&b"wrapped"[..])
    );
    assert!(at_srv.method_count("MKCOL").await >= 1);
    assert_eq!(at_srv.method_count("MOVE").await, 2);

    // 3. Regression: external directory deletion followed by a full re-scan on the reused endpoint
    //    must replace `ensured_dirs` so `create_dir_all` issues `MKCOL` instead of silently no-oping.
    srv.seed_dir("ext_deleted").await;
    ep.scan(None).await.unwrap();
    srv.remove_node("ext_deleted").await;
    ep.scan(None).await.unwrap();
    srv.reset_method_counts().await;
    ep.create_dir_all(&rel("ext_deleted"))
        .await
        .expect("create_dir_all recreates externally deleted dir after re-scan");
    assert_eq!(srv.method_count("MKCOL").await, 1);
    assert!(ep.stat(&rel("ext_deleted")).await.unwrap().is_some());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn probe_gated_stat_elision_and_put_header_reuse_vs_fallbacks() {
    // 1. Non-atomic server enforcing If-None-Match: * and returning ETag + Last-Modified on PUT:
    //    expect_absent write into a cached directory takes EXACTLY 1 HTTP request (1 PUT, 0 PROPFIND, 0 MKCOL).
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    let ep = make_endpoint(
        &srv,
        "dav-fast-put",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.unwrap();
    assert!(!ep.capabilities().supports_atomic_rename);
    ep.create_dir_all(&rel("fast")).await.unwrap();
    srv.reset_method_counts().await;

    let receipt = ep
        .write_stream(
            "op-fast",
            &rel("fast/one-req.txt"),
            5,
            0,
            reader_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("1-request upload succeeds");
    assert_eq!(srv.method_count("PROPFIND").await, 0);
    assert_eq!(srv.method_count("MKCOL").await, 0);
    assert_eq!(srv.method_count("PUT").await, 1);
    assert!(receipt.entry.etag.is_some());
    assert!(receipt.entry.mtime_ms > 0);

    // 2. When PUT omits ETag, MUST fall back to post-write PROPFIND.
    srv.set_omit_put_etag(true).await;
    srv.reset_method_counts().await;
    let r_no_etag = ep
        .write_stream(
            "op-no-etag",
            &rel("fast/no-etag.txt"),
            5,
            0,
            reader_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert_eq!(srv.method_count("PROPFIND").await, 1);
    assert!(r_no_etag.entry.etag.is_some());
    srv.set_omit_put_etag(false).await;

    // 3. When PUT omits Last-Modified, MUST fall back to post-write PROPFIND.
    srv.set_omit_put_last_modified(true).await;
    srv.reset_method_counts().await;
    let r_no_lm = ep
        .write_stream(
            "op-no-lm",
            &rel("fast/no-lm.txt"),
            5,
            0,
            reader_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert_eq!(srv.method_count("PROPFIND").await, 1);
    assert!(r_no_lm.entry.mtime_ms > 0);
    srv.set_omit_put_last_modified(false).await;

    // 4. Server ignoring PUT If-None-Match: * MUST retain pre-PUT PROPFIND stat_wire.
    let no_inm_srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    no_inm_srv.set_ignore_put_if_none_match(true).await;
    let no_inm_ep = make_endpoint(
        &no_inm_srv,
        "dav-no-inm",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    no_inm_ep.probe_root().await.unwrap();
    no_inm_ep.create_dir_all(&rel("sub")).await.unwrap();
    no_inm_srv.reset_method_counts().await;
    no_inm_ep
        .write_stream(
            "op-fallback",
            &rel("sub/file.txt"),
            5,
            0,
            reader_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    assert_eq!(
        no_inm_srv.method_count("PROPFIND").await,
        2,
        "server ignoring If-None-Match: * must keep pre-PUT PROPFIND (plus trailing-slash 404 retry)"
    );
    assert_eq!(no_inm_srv.method_count("PUT").await, 1);

    // 5. Atomic server: expect_absent skips pre-PUT PROPFIND (probe verified MOVE Overwrite: F).
    let atomic_srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let atomic_ep = make_endpoint(
        &atomic_srv,
        "dav-atomic-fast",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    atomic_ep.probe_root().await.unwrap();
    assert!(atomic_ep.capabilities().supports_atomic_rename);
    atomic_ep.create_dir_all(&rel("at")).await.unwrap();
    atomic_srv.reset_method_counts().await;
    atomic_ep
        .write_stream(
            "op-atomic-fast",
            &rel("at/item.txt"),
            5,
            0,
            reader_of(b"hello"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap();
    // Only 1 post-MOVE PROPFIND (since mock MOVE omits ETag/Last-Modified), 0 pre-PUT PROPFIND, 0 MKCOL.
    assert_eq!(atomic_srv.method_count("PROPFIND").await, 1);
    assert_eq!(atomic_srv.method_count("MKCOL").await, 0);
}

#[tokio::test]
async fn read_stream_and_compute_hash_use_single_get_and_fail_closed_on_anomalies() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let size = 2 * 1024 * 1024 + 13; // > 2 MiB (would have been 33 x 64 KiB ranged GETs!)
    let payload: Vec<u8> = (0..size)
        .map(|i| u8::try_from((i * 17 + 3) & 0xff).unwrap())
        .collect();
    let expected_hash = compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let etag = srv.seed_file("multi-mb.bin", &payload).await.unwrap();

    let ep = make_endpoint(
        &srv,
        "dav-stream-get",
        None,
        Arc::new(MemorySecretStore::new()),
    );
    ep.probe_root().await.unwrap();

    // 1. Full streaming GET executes exactly 1 GET with no Range header and valid If-Match.
    srv.reset_method_counts().await;
    let mut rd = ep.read_stream(&rel("multi-mb.bin"), 0).await.unwrap();
    let mut got = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut rd, &mut got)
        .await
        .unwrap();
    assert_eq!(got, payload);
    assert_eq!(srv.method_count("GET").await, 1);
    assert!(
        !srv.seen_range_headers()
            .await
            .iter()
            .any(|(p, _)| p == "/multi-mb.bin"),
        "full download at offset 0 must not send a Range header"
    );
    assert!(
        srv.seen_if_match()
            .await
            .iter()
            .any(|(m, v)| m == "GET" && v == &etag)
    );

    // 2. compute_hash also executes exactly 1 GET.
    srv.reset_method_counts().await;
    let hash = ep
        .compute_hash(&rel("multi-mb.bin"), HashAlgorithm::Blake3)
        .await
        .unwrap();
    assert_eq!(hash, expected_hash);
    assert_eq!(srv.method_count("GET").await, 1);

    // 3. Offset > 0 sends a single `Range: bytes=<offset>-` GET and returns exact tail bytes.
    let offset = 123_456usize;
    srv.reset_method_counts().await;
    let mut tail_rd = ep
        .read_stream(&rel("multi-mb.bin"), offset as u64)
        .await
        .unwrap();
    let mut tail = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut tail_rd, &mut tail)
        .await
        .unwrap();
    assert_eq!(tail, &payload[offset..]);
    assert_eq!(srv.method_count("GET").await, 1);
    assert!(
        srv.seen_range_headers()
            .await
            .iter()
            .any(|(p, r)| p == "/multi-mb.bin" && r == &format!("bytes={offset}-"))
    );

    // 4. Response ETag mismatch fails closed with PreconditionFailed.
    srv.set_override_get_etag(Some("\"wrong-etag\"".to_owned()))
        .await;
    let Err(err) = ep.read_stream(&rel("multi-mb.bin"), 0).await else {
        panic!("expected ETag mismatch error");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    srv.set_override_get_etag(None).await;

    // 5. Unexpected 200 OK when offset > 0 fails closed with Transient.
    srv.set_ignore_get_range(true).await;
    let Err(err) = ep.read_stream(&rel("multi-mb.bin"), 1024).await else {
        panic!("expected error when server ignores Range on offset > 0");
    };
    assert!(matches!(err, StorageError::Transient(_)));
    srv.set_ignore_get_range(false).await;

    // 6. Invalid Content-Range when offset > 0 fails closed.
    srv.set_override_next_get_content_range(Some("bytes 0-10/999999".to_owned()))
        .await;
    let Err(err) = ep.read_stream(&rel("multi-mb.bin"), 1024).await else {
        panic!("expected error on invalid Content-Range");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 7. HTTP 412 Precondition Failed on GET fails closed with PreconditionFailed.
    srv.force_next_get_status(412).await;
    let Err(err) = ep.read_stream(&rel("multi-mb.bin"), 0).await else {
        panic!("expected HTTP 412 error on GET");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 8. Premature EOF fails closed instead of returning truncated data.
    srv.truncate_next_get_bytes(1000).await;
    let mut trunc_rd = ep.read_stream(&rel("multi-mb.bin"), 0).await.unwrap();
    let mut trunc_out = Vec::new();
    let err = tokio::io::AsyncReadExt::read_to_end(&mut trunc_rd, &mut trunc_out)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("premature EOF")
            || err.to_string().contains("EOF")
            || err.to_string().contains("error decoding response body"),
        "expected premature EOF / truncated body error, got {err}"
    );
}

#[tokio::test]
async fn webdav_retries_transient_502_and_429_across_ops_and_preserves_headers() {
    use sumsync_remote::common::RetryPolicy;
    use tokio::io::AsyncReadExt;

    let zero_retry = RetryPolicy {
        max_retries: 3,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    };

    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let ep = make_endpoint(&srv, "dav-retry", None, Arc::new(MemorySecretStore::new()))
        .with_retry_policy(zero_retry.clone());
    ep.probe_root().await.expect("probe succeeds");

    // 1. PROPFIND: transient 502 then 429 (Retry-After: 0) -> 207 succeeds.
    srv.queue_method_status("PROPFIND", 502, None).await;
    srv.queue_method_status("PROPFIND", 429, Some(0)).await;
    let ScanResult::Full { .. } = ep.scan(None).await.expect("scan retries past 502/429") else {
        panic!("expected Full scan");
    };

    // 2. MKCOL: transient 503 (Retry-After: 0) -> succeeds.
    srv.queue_method_status("MKCOL", 503, Some(0)).await;
    ep.create_dir_all(&rel("nested/dir"))
        .await
        .expect("MKCOL retries past 503");

    // 3. Buffered PUT (<= 8 MiB on atomic server, temp staging with If-None-Match: *): 502 -> 201!
    srv.queue_method_status("PUT", 502, None).await;
    let payload = b"retry-put-payload";
    let receipt = ep
        .write_stream(
            "op-put-retry",
            &rel("nested/dir/leaflet.js"),
            payload.len() as u64,
            1_700_000_000_000,
            reader_of(payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("buffered PUT retries past 502");
    assert_eq!(receipt.bytes_written, payload.len() as u64);
    assert_eq!(
        srv.read_file("nested/dir/leaflet.js").await.as_deref(),
        Some(&payload[..])
    );

    // 4. GET: transient 502 -> 200 succeeds.
    srv.queue_method_status("GET", 502, None).await;
    let mut rd = ep
        .read_stream(&rel("nested/dir/leaflet.js"), 0)
        .await
        .expect("GET retries past 502");
    let mut got = Vec::new();
    rd.read_to_end(&mut got).await.expect("read body");
    assert_eq!(got, payload);

    // 5. Conditional MOVE: transient 502 + 504 -> 201/204 succeeds and preserves headers.
    let src_entry = ep
        .stat(&rel("nested/dir/leaflet.js"))
        .await
        .unwrap()
        .expect("src exists");
    srv.queue_method_status("MOVE", 502, None).await;
    srv.queue_method_status("MOVE", 504, None).await;
    let moved = ep
        .move_entry_if_unchanged(
            &rel("nested/dir/leaflet.js"),
            &rel("nested/dir/leaflet-moved.js"),
            &ExpectedEntryState::from_entry(&src_entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("MOVE retries past 502/504");
    assert_eq!(moved.path, rel("nested/dir/leaflet-moved.js"));

    // 6. Conditional DELETE: transient 429 + 500 -> 204 succeeds and preserves If-Match.
    srv.queue_method_status("DELETE", 429, Some(0)).await;
    srv.queue_method_status("DELETE", 500, None).await;
    ep.delete_entry_if_unchanged(
        &rel("nested/dir/leaflet-moved.js"),
        &ExpectedEntryState::from_entry(&moved),
    )
    .await
    .expect("DELETE retries past 429/500");
    assert!(srv.read_file("nested/dir/leaflet-moved.js").await.is_none());

    // 7. Fail-fast on non-retryable 412 / 401 / 403 (exactly 1 request each, zero retries).
    srv.seed_file("auth.txt", b"secret").await;
    srv.reset_method_counts().await;
    srv.queue_method_status("GET", 412, None).await;
    let Err(err) = ep.read_stream(&rel("auth.txt"), 0).await else {
        panic!("expected 412 error on GET");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(srv.method_count("GET").await, 1);

    srv.reset_method_counts().await;
    srv.queue_method_status("GET", 401, None).await;
    let Err(err) = ep.read_stream(&rel("auth.txt"), 0).await else {
        panic!("expected 401 error on GET");
    };
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert_eq!(srv.method_count("GET").await, 1);

    srv.reset_method_counts().await;
    srv.queue_method_status("GET", 403, None).await;
    let Err(err) = ep.read_stream(&rel("auth.txt"), 0).await else {
        panic!("expected 403 error on GET");
    };
    assert!(matches!(err, StorageError::PermissionDenied(_)));
    assert_eq!(srv.method_count("GET").await, 1);
}

#[tokio::test]
async fn webdav_uncertain_commit_502_on_if_none_match_fails_closed_without_clobbering() {
    use sumsync_remote::common::RetryPolicy;

    // 1. Server enforces If-None-Match: * (verified by probe_root): retry gets 412 -> fails closed.
    let srv_enforced = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        ..Default::default()
    })
    .await;
    let ep_enforced = make_endpoint(
        &srv_enforced,
        "dav-uc-enforced",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    });
    ep_enforced.probe_root().await.unwrap();

    srv_enforced.arm_commit_then_fail_put(502).await;
    let err = ep_enforced
        .write_stream(
            "op-uc-1",
            &rel("once.txt"),
            b"first".len() as u64,
            0,
            reader_of(b"first"),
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
        "expected fail-closed PreconditionFailed on uncertain-commit 502 with If-None-Match: *, got {err:?}"
    );
    assert_eq!(
        srv_enforced.read_file("once.txt").await.as_deref(),
        Some(&b"first"[..])
    );

    // 2. Server ignores If-None-Match: * (unverified): stat_wire detects existing resource and
    //    refuses to send a second PUT!
    let srv_unverified = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        ..Default::default()
    })
    .await;
    srv_unverified.set_ignore_put_if_none_match(true).await;
    let ep_unverified = make_endpoint(
        &srv_unverified,
        "dav-uc-unverified",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: std::time::Duration::ZERO,
        max_delay: std::time::Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    });
    ep_unverified.probe_root().await.unwrap();
    let puts_before = srv_unverified.put_count().await;

    srv_unverified.arm_commit_then_fail_put(504).await;
    let err = ep_unverified
        .write_stream(
            "op-uc-2",
            &rel("once2.txt"),
            b"first2".len() as u64,
            0,
            reader_of(b"first2"),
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
        "expected fail-closed PreconditionFailed on unverified uncertain-commit 504, got {err:?}"
    );
    assert_eq!(
        srv_unverified.put_count().await,
        puts_before + 1,
        "must NOT send a second PUT when uncertain-commit stat_wire sees resource exists"
    );
}

#[tokio::test]
async fn webdav_non_atomic_put_backoff_aborts_promptly_on_cancel() {
    use std::time::Duration;
    use sumsync_remote::common::RetryPolicy;

    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        ..Default::default()
    })
    .await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let ep = make_endpoint(
        &srv,
        "dav-put-cancel",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(60),
        ..RetryPolicy::bounded_defaults()
    })
    .with_cancel_signal(rx);
    ep.probe_root().await.unwrap();

    srv.queue_method_status("PUT", 429, Some(300)).await;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = tx.send(true);
    });

    let started = std::time::Instant::now();
    let err = ep
        .write_stream(
            "op-put-cancel",
            &rel("slow-retry.txt"),
            b"payload".len() as u64,
            0,
            reader_of(b"payload"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    assert!(matches!(err, StorageError::Transient(_)), "got {err:?}");
    assert!(err.to_string().contains("cancelled"), "got {err}");
    assert!(
        elapsed < Duration::from_secs(2),
        "non-atomic buffered PUT retry backoff ignored cancel signal: {elapsed:?}"
    );
}

#[tokio::test]
async fn webdav_dir_delete_retry_rechecks_emptiness_before_retrying() {
    use std::time::Duration;
    use sumsync_remote::common::RetryPolicy;

    let srv = Arc::new(TestWebDavServer::start(MockWebDavConfig::default()).await);
    srv.seed_dir("victim").await;
    let ep = make_endpoint(
        &srv,
        "dav-dir-del",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(RetryPolicy {
        max_retries: 2,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    });
    let dir_entry = ep.stat(&rel("victim")).await.unwrap().expect("dir exists");

    srv.queue_method_status("DELETE", 503, Some(1)).await;
    let srv_bg = Arc::clone(&srv);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        srv_bg.seed_file("victim/concurrent.txt", b"keep-me").await;
    });

    let err = ep
        .delete_entry_if_unchanged(&rel("victim"), &ExpectedEntryState::from_entry(&dir_entry))
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "directory DELETE retry must re-verify emptiness and fail closed (I2/I10), got {err:?}"
    );
    assert_eq!(
        srv.read_file("victim/concurrent.txt").await.as_deref(),
        Some(&b"keep-me"[..]),
        "concurrently created child inside directory MUST be preserved (I2/I10)"
    );
}

#[tokio::test]
async fn webdav_unverified_inm_429_retry_rechecks_absence_after_backoff() {
    use std::time::Duration;
    use sumsync_remote::common::RetryPolicy;

    let srv = Arc::new(
        TestWebDavServer::start(MockWebDavConfig {
            atomic_move_overwrite: false,
            ..Default::default()
        })
        .await,
    );
    srv.set_ignore_put_if_none_match(true).await;

    let ep = make_endpoint(
        &srv,
        "dav-inm-429-race",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_retry_policy(RetryPolicy {
        max_retries: 2,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
        ..RetryPolicy::bounded_defaults()
    });
    ep.probe_root().await.unwrap();
    let puts_before = srv.put_count().await;
    srv.reset_method_counts().await;

    srv.queue_method_status("PUT", 429, Some(1)).await;
    let srv_bg = Arc::clone(&srv);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        srv_bg.seed_file("race.txt", b"concurrent-winner").await;
    });

    let err = ep
        .write_stream(
            "op-inm-429-race",
            &rel("race.txt"),
            b"loser".len() as u64,
            0,
            reader_of(b"loser"),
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
        "unverified If-None-Match: * PUT must re-stat after 429 backoff and fail closed (I2), got {err:?}"
    );
    assert_eq!(
        srv.read_file("race.txt").await.as_deref(),
        Some(&b"concurrent-winner"[..]),
        "concurrently created file MUST NOT be clobbered during 429 retry backoff (I2)"
    );
    assert_eq!(
        srv.method_count("PUT").await,
        1,
        "must NOT send a second PUT after stat_wire sees resource exists"
    );
    assert_eq!(
        srv.put_count().await,
        puts_before,
        "no PUT may reach commit handler after concurrent file appears during 429 backoff"
    );
}

#[tokio::test]
async fn cleanup_temp_file_is_o1_without_depth1_propfind_and_preserves_swap_case() {
    use sumsync_storage::{case_file_name, job_prefix, swap_file_name, temp_file_name};

    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    let job_id = "dav-o1-cleanup-job";
    let job8 = job_prefix(job_id);
    let tmp_name = temp_file_name(&job8, "op-target");
    let other_tmp = temp_file_name(&job8, "op-other");
    let swap_name = swap_file_name(&job8, "op-target");
    let case_name = case_file_name(&job8, "op-target");

    srv.seed_file(&tmp_name, b"partial").await;
    srv.seed_file(&other_tmp, b"other").await;
    srv.seed_file(&swap_name, b"swap").await;
    srv.seed_file(&case_name, b"case").await;
    srv.seed_file("nested/keep.txt", b"keep").await;

    let ep = make_endpoint(
        &srv,
        "dav-o1-clean",
        None,
        Arc::new(MemorySecretStore::new()),
    )
    .with_job_id(job_id);
    ep.probe_root().await.expect("probe succeeds");
    srv.reset_method_counts().await;
    // Any root `Depth: 1` PROPFIND fallback (e.g., `cleanup_temp_files`) fails immediately.
    srv.set_propfind_status("/", 500).await;

    assert!(
        ep.cleanup_temp_file(&rel("nested/target.txt"), "op-target")
            .await
            .expect("targeted WebDAV cleanup succeeds without root PROPFIND")
    );
    assert!(
        !ep.cleanup_temp_file(&rel("nested/target.txt"), "op-target")
            .await
            .expect("repeat targeted WebDAV cleanup is idempotent")
    );
    // At most 1 DELETE (the first call); second call sees 404 from Depth: 0 stat_wire.
    assert_eq!(srv.method_count("DELETE").await, 1);
    assert!(srv.read_file(&tmp_name).await.is_none());
    assert!(srv.read_file(&other_tmp).await.is_some());
    assert!(srv.read_file(&swap_name).await.is_some());
    assert!(srv.read_file(&case_name).await.is_some());
    assert!(srv.read_file("nested/keep.txt").await.is_some());

    // Refuse removing a directory/collection sitting at the temp path.
    let dir_tmp = temp_file_name(&job8, "op-dir");
    srv.seed_dir(&dir_tmp).await;
    assert!(matches!(
        ep.cleanup_temp_file(&rel("nested/target.txt"), "op-dir")
            .await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Reject invalid/traversal op_id segments before issuing any HTTP request.
    srv.reset_method_counts().await;
    for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad\0id"] {
        assert!(
            matches!(
                ep.cleanup_temp_file(&rel("nested/target.txt"), bad).await,
                Err(StorageError::Permanent(_))
            ),
            "expected Permanent for invalid WebDAV op_id {bad:?}"
        );
    }
    assert_eq!(srv.method_count("PROPFIND").await, 0);
    assert_eq!(srv.method_count("DELETE").await, 0);
}

#[tokio::test]
async fn verify_read_back_returns_source_hash_algorithm_quickxor_atomic_and_non_atomic() {
    let payload = b"issue-174 webdav quickxor readback payload".to_vec();
    let expected_qx = compute_bytes_hash(&payload, HashAlgorithm::QuickXor);

    for atomic in [true, false] {
        let srv = TestWebDavServer::start(MockWebDavConfig {
            atomic_move_overwrite: atomic,
            case_sensitive: true,
            etag_mode: MockEtagMode::Strong,
            ..Default::default()
        })
        .await;
        let ep = make_endpoint(
            &srv,
            if atomic {
                "dav-vrb-qx-atomic"
            } else {
                "dav-vrb-qx-non-atomic"
            },
            None,
            Arc::new(MemorySecretStore::new()),
        );
        ep.probe_root().await.expect("probe succeeds");
        assert_eq!(ep.capabilities().supports_atomic_rename, atomic);

        let receipt = ep
            .write_stream(
                "op-vrb-qx",
                &rel("from_onedrive.txt"),
                payload.len() as u64,
                1_700_000_000_000,
                reader_of(&payload),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::with_hash(expected_qx.clone()),
            )
            .await
            .expect("VerifyReadBack with QuickXor succeeds");

        assert_eq!(
            receipt.verified_hash,
            Some(expected_qx.clone()),
            "WebDAV VerifyReadBack (atomic={atomic}) must return verified read-back hash in source_hash.alg (QuickXor), not streaming Blake3"
        );
        assert!(receipt.entry.hash.is_none());
    }
}

#[tokio::test]
async fn webdav_list_dir_and_list_root_dir_contract() {
    let srv = TestWebDavServer::start(MockWebDavConfig::default()).await;
    srv.seed_file("top.txt", b"top").await;
    srv.seed_dir("sub").await;
    srv.seed_dir("sub/nested").await;
    srv.seed_file("sub/a.txt", b"alpha").await;
    srv.seed_file("sub/nested/deep.txt", b"deep").await;
    srv.seed_dir("empty").await;
    let ep = make_endpoint(
        &srv,
        "dav-list-dir",
        None,
        Arc::new(MemorySecretStore::new()),
    );

    // 1. Missing directory and regular file return Ok(None).
    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());

    // 2. Empty directory returns Ok(Some([])).
    let empty = ep
        .list_dir(&rel("empty"))
        .await
        .unwrap()
        .expect("empty exists");
    assert_eq!(empty.len(), 0);

    // 3. Non-recursive listing of `sub`.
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
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    // 4. list_root_dir lists immediate root entries non-recursively.
    let root = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<String> = root.iter().map(|e| e.path.as_str().to_owned()).collect();
    root_names.sort();
    assert_eq!(
        root_names,
        vec!["empty".to_owned(), "sub".to_owned(), "top.txt".to_owned()]
    );

    // 5. Permission denied (HTTP 403) fails closed with StorageError::PermissionDenied.
    srv.seed_dir("private").await;
    srv.set_propfind_status("/private/", 403).await;
    assert!(matches!(
        ep.list_dir(&rel("private")).await.unwrap_err(),
        StorageError::PermissionDenied(_)
    ));

    // 6. NFC collision fails closed with StorageError::Permanent.
    srv.seed_dir("nfc").await;
    srv.seed_file("nfc/Caf\u{00E9}.txt", b"nfc").await;
    srv.seed_file("nfc/Cafe\u{0301}.txt", b"nfd").await;
    assert!(matches!(
        ep.list_dir(&rel("nfc")).await.unwrap_err(),
        StorageError::Permanent(_)
    ));
}

#[tokio::test]
#[ignore = "requires live WebDAV server via SUMSYNC_WEBDAV_* env vars"]
async fn real_webdav_list_dir_and_list_root_dir() {
    let Ok(base_url) = std::env::var("SUMSYNC_WEBDAV_URL") else {
        eprintln!("skipping real_webdav_list_dir_and_list_root_dir: SUMSYNC_WEBDAV_URL unset");
        return;
    };
    if base_url.trim().is_empty() {
        return;
    }

    let prefix = format!("sumsync-dav-listdir-{}", std::process::id());
    let ep = WebDavEndpoint::new(
        "live-dav-listdir",
        WebDavEndpointConfig {
            profile_name: "live-dav-listdir".to_owned(),
            endpoint_url: base_url,
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: true,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .expect("build live WebDavEndpoint")
    .with_job_id("dav-listdir-it");

    ep.probe_root().await.expect("live WebDAV probe_root");

    let box_dir = rel(&prefix);
    let sub_dir = rel(&format!("{prefix}/sub"));
    let nested_dir = rel(&format!("{prefix}/sub/nested"));
    let sub_file = rel(&format!("{prefix}/sub/a.txt"));
    let deep_file = rel(&format!("{prefix}/sub/nested/deep.txt"));
    ep.create_dir_all(&nested_dir).await.unwrap();

    for (p, body) in [
        (&sub_file, b"alpha".as_slice()),
        (&deep_file, b"deep".as_slice()),
    ] {
        ep.write_stream(
            "dav-listdir",
            p,
            body.len() as u64,
            1_700_000_000_000,
            reader_of(body),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(body, HashAlgorithm::Blake3)),
        )
        .await
        .expect("seed WebDAV file");
    }

    assert!(
        ep.list_dir(&rel(&format!("{prefix}/missing")))
            .await
            .unwrap()
            .is_none()
    );
    assert!(ep.list_dir(&sub_file).await.unwrap().is_none());

    let sub_entries = ep.list_dir(&sub_dir).await.unwrap().expect("sub exists");
    let mut sub_names: Vec<(String, EntryKind)> = sub_entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_names,
        vec![
            (format!("{prefix}/sub/a.txt"), EntryKind::File),
            (format!("{prefix}/sub/nested"), EntryKind::Directory),
        ]
    );

    let root_entries = ep.list_root_dir().await.unwrap();
    assert!(
        root_entries
            .iter()
            .any(|e| e.path == box_dir && e.kind == EntryKind::Directory)
    );

    // Cleanup.
    for p in [&deep_file, &nested_dir, &sub_file, &sub_dir, &box_dir] {
        if let Some(entry) = ep.stat(p).await.unwrap() {
            let _ = ep
                .delete_entry_if_unchanged(p, &ExpectedEntryState::from_entry(&entry))
                .await;
        }
    }
}
