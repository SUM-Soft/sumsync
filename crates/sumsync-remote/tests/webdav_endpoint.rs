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

    // 429 Too Many Requests with Retry-After -> Throttled { retry_after_secs: 42 }.
    srv.queue_throttle(429, Some(42)).await;
    let err = ep.stat(&rel("locked.txt")).await.unwrap_err();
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
    let err = ep.stat(&rel("locked.txt")).await.unwrap_err();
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

    let ep = make_endpoint(&srv, "dav-drop", None, Arc::new(MemorySecretStore::new()));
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

    let mut rd = ep.read_stream(&rel("stream.bin"), 0).await.unwrap();
    let mut out = Vec::new();
    let err = tokio::io::AsyncReadExt::read_to_end(&mut rd, &mut out)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("416") || err.to_string().contains("shrank"),
        "expected HTTP 416 error instead of clean EOF, got {err}"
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
