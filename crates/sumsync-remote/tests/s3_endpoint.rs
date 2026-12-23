//! Endpoint-level integration tests for [`S3Endpoint`] against the in-process pure-Rust
//! [`TestS3Server`] (`docs/specs/remote.md` §8.3, §8.4.3, §8.5).
//!
//! Includes an optional env-gated test against a real MinIO/Garage/S3-compatible server when
//! `SUMSYNC_TEST_S3_ENDPOINT`, `SUMSYNC_TEST_S3_BUCKET`, `SUMSYNC_TEST_S3_REGION`,
//! `SUMSYNC_TEST_S3_ACCESS_KEY_ID`, and `SUMSYNC_TEST_S3_SECRET_ACCESS_KEY` are set.

use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use secrecy::SecretString;
use sumsync_model::{
    CaseFoldingMode, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, ScanIssue, VerifyPolicy,
};
use sumsync_remote::common::{RemoteProtocol, RemoteSecretField, remote_secret_key};
use sumsync_remote::s3::{S3_MULTIPART_PART_SIZE, S3Endpoint, S3EndpointConfig};
use sumsync_remote::s3_mock::{MockS3Config, TestS3Server};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, ScanResult, SecretStore,
    StorageEndpoint, StorageError, compute_bytes_hash, job_prefix,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

fn existing_dir() -> ExpectedEntryState {
    ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::Directory),
        size: None,
        mtime_ms: None,
        file_id: None,
        etag: None,
        ctag: None,
        expected_hash: None,
    }
}

fn rel(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn reader_of(bytes: &[u8]) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes.to_vec()))
}

async fn make_store(profile: &str, secret: &str) -> Arc<dyn SecretStore> {
    let store = Arc::new(MemorySecretStore::new());
    let key = remote_secret_key(
        RemoteProtocol::S3,
        RemoteSecretField::SecretAccessKey,
        profile,
    )
    .expect("secret key");
    store
        .set_secret(&key, SecretString::from(secret.to_owned()))
        .await
        .expect("store secret");
    store
}

async fn make_endpoint(
    server: &TestS3Server,
    profile: &str,
    access_key_id: &str,
    secret_key: &str,
    base_prefix: Option<&str>,
) -> S3Endpoint {
    let store = make_store(profile, secret_key).await;
    S3Endpoint::new(
        profile,
        S3EndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: Some(server.endpoint_url()),
            region: "us-east-1".to_owned(),
            bucket: server.bucket().to_owned(),
            base_prefix: base_prefix.map(str::to_owned),
            root_path: None,
            access_key_id: access_key_id.to_owned(),
            path_style: true,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .expect("construct S3Endpoint")
    .with_job_id("job-s3-test")
}

#[tokio::test]
async fn probe_root_capabilities_missing_bucket_and_auth() {
    let srv = TestS3Server::start(MockS3Config {
        bucket: "sync-bucket".to_owned(),
        expected_access_key_id: Some("AKIAVALID".to_owned()),
        ..Default::default()
    })
    .await;

    let ep = make_endpoint(&srv, "s3-ok", "AKIAVALID", "super-secret", None).await;
    let caps = ep.capabilities();
    assert_eq!(caps.case_folding, CaseFoldingMode::None);
    assert!(caps.is_case_sensitive());
    assert!(caps.supports_case_only_rename);
    assert!(caps.supports_atomic_rename);
    assert!(caps.supports_server_side_move);
    assert!(!caps.supports_dir_move);
    assert!(!caps.preserves_mtime);
    assert!(!caps.supports_symlinks);
    assert_eq!(caps.preferred_hash, None);
    assert_eq!(caps.supported_hashes, [] as [HashAlgorithm; 0]);
    assert_eq!(caps.max_path_len, Some(1_024));

    let info = ep.probe_root().await.expect("probe_root succeeds");
    assert!(info.fingerprint.contains("sync-bucket"));

    // Wrong access key fails closed with PermissionDenied (403).
    let bad_ep = make_endpoint(&srv, "s3-bad", "AKIAWRONG", "super-secret", None).await;
    assert!(matches!(
        bad_ep.probe_root().await,
        Err(StorageError::PermissionDenied(_))
    ));

    // Missing bucket fails closed with RootUnavailable (404 NoSuchBucket).
    let missing_srv = TestS3Server::start(MockS3Config {
        bucket: "missing".to_owned(),
        missing_bucket: true,
        ..Default::default()
    })
    .await;
    let missing_ep = make_endpoint(&missing_srv, "s3-miss", "AKIA", "secret", None).await;
    assert!(matches!(
        missing_ep.probe_root().await,
        Err(StorageError::RootUnavailable(_))
    ));
}

#[tokio::test]
async fn virtual_dirs_system_skipping_dir_markers_and_non_empty_delete_safety() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-scan", "AKIA", "secret", Some("prefix")).await;
    let job8 = job_prefix("job-s3-test");

    // Seed nested object without explicit intermediate directory markers.
    srv.seed_object("prefix/a/b/c.txt", b"nested").await;
    // Seed system artifacts that MUST be skipped by scan().
    srv.seed_object("prefix/.sumsync-versions/2026-01-01/op/old.txt", b"ver")
        .await;
    srv.seed_object(&format!("prefix/.sumsync.tmp.{job8}.partial"), b"tmp")
        .await;
    srv.seed_object("prefix/a/.sumsync.tmp.other.abc", b"nested-tmp")
        .await;

    // Create explicit 0-byte dir marker for empty directory.
    ep.create_dir_all(&rel("empty/sub"))
        .await
        .expect("create_dir_all");
    assert!(
        srv.list_keys()
            .await
            .contains(&"prefix/empty/sub/".to_owned()),
        "expected explicit trailing-/ marker object: {:?}",
        srv.list_keys().await
    );

    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan") else {
        panic!("expected full scan");
    };
    assert_eq!(snapshot.entries[&rel("a")].kind, EntryKind::Directory);
    assert_eq!(snapshot.entries[&rel("a/b")].kind, EntryKind::Directory);
    assert_eq!(snapshot.entries[&rel("a/b/c.txt")].kind, EntryKind::File);
    assert!(snapshot.entries[&rel("a/b/c.txt")].etag.is_some());
    assert!(
        snapshot.entries[&rel("a/b/c.txt")].hash.is_none(),
        "S3 ETag must NEVER populate ContentHash"
    );
    assert_eq!(
        snapshot.entries[&rel("empty/sub")].kind,
        EntryKind::Directory
    );
    assert!(!snapshot.entries.contains_key(&rel(".sumsync-versions")));
    assert!(
        !snapshot
            .entries
            .keys()
            .any(|p| p.as_str().contains(".sumsync.tmp."))
    );

    // Virtual dir stat works even without explicit marker.
    let st_a = ep.stat(&rel("a")).await.expect("stat").expect("exists");
    assert_eq!(st_a.kind, EntryKind::Directory);

    // Deleting non-empty directory fails closed with PreconditionFailed.
    let del_err = ep
        .delete_entry_if_unchanged(&rel("a/b"), &existing_dir())
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::PreconditionFailed { .. }));

    // Deleting empty dir marker removes the 0-byte `empty/sub/` object cleanly.
    ep.delete_entry_if_unchanged(&rel("empty/sub"), &existing_dir())
        .await
        .expect("delete empty dir marker");
    assert!(
        !srv.list_keys()
            .await
            .contains(&"prefix/empty/sub/".to_owned())
    );

    // Deleting a markerless virtual directory whose last child was already removed succeeds
    // idempotently (§8.4.3 — e.g., Stage 5 dir deletes and `!supports_dir_move` cleanup).
    ep.delete_entry_if_unchanged(&rel("ghost/virtual"), &existing_dir())
        .await
        .expect("delete absent markerless virtual dir succeeds");

    // Expecting a directory at a path occupied by a regular file still fails closed.
    let file_as_dir_err = ep
        .delete_entry_if_unchanged(&rel("a/b/c.txt"), &existing_dir())
        .await
        .unwrap_err();
    assert!(matches!(
        file_as_dir_err,
        StorageError::PreconditionFailed { .. }
    ));
}

#[tokio::test]
async fn single_part_put_before_commit_ordering_and_conditional_headers() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-put", "AKIA", "secret", None).await;

    let hook_called = Arc::new(AtomicBool::new(false));
    let puts_at_hook = Arc::new(AtomicUsize::new(999));
    let srv_ref_check = Arc::clone(&puts_at_hook);
    let hook_flag = Arc::clone(&hook_called);

    let data = b"hello single-part s3";
    let receipt = ep
        .write_stream(
            "op-1",
            &rel("doc.txt"),
            data.len() as u64,
            1_700_000_000_000,
            reader_of(data),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let flag = Arc::clone(&hook_flag);
                let puts = Arc::clone(&srv_ref_check);
                Box::pin(async move {
                    flag.store(true, Ordering::SeqCst);
                    puts.store(0, Ordering::SeqCst);
                    Ok(None)
                })
            }),
        )
        .await
        .expect("write_stream single-part");

    assert!(hook_called.load(Ordering::SeqCst));
    assert_eq!(puts_at_hook.load(Ordering::SeqCst), 0);
    assert_eq!(receipt.bytes_written, data.len() as u64);
    assert!(receipt.entry.etag.is_some());
    assert!(receipt.entry.hash.is_none());
    assert!(receipt.entry.mtime_ms > 0);
    assert_eq!(
        receipt.verified_hash,
        Some(compute_bytes_hash(data, HashAlgorithm::Blake3))
    );

    let reqs = srv.take_requests().await;
    let put_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.key == "doc.txt")
        .expect("PutObject recorded");
    assert_eq!(put_req.if_none_match.as_deref(), Some("*"));

    // Overwrite with stale ETag fails closed with PreconditionFailed (412).
    let stale_etag = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(data.len() as u64),
        mtime_ms: Some(receipt.entry.mtime_ms),
        file_id: None,
        etag: Some("\"stale-etag\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    let err = ep
        .write_stream(
            "op-2",
            &rel("doc.txt"),
            5,
            1_700_000_000_000,
            reader_of(b"12345"),
            Some(&stale_etag),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // before_commit failure MUST NOT send PutObject at all.
    let err = ep
        .write_stream(
            "op-3",
            &rel("never.txt"),
            5,
            1_700_000_000_000,
            reader_of(b"12345"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| {
                Box::pin(async {
                    Err(StorageError::PreconditionFailed {
                        path: rel("never.txt"),
                        reason: "source changed".to_owned(),
                    })
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert!(srv.read_object("never.txt").await.is_none());
}

struct FailingReader {
    remaining: usize,
}

impl AsyncRead for FailingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated mid-stream failure",
            )));
        }
        let n = self.remaining.min(buf.remaining()).min(64 * 1024);
        let chunk = vec![0x55u8; n];
        buf.put_slice(&chunk);
        self.remaining -= n;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn multipart_upload_exceeds_8mib_and_aborts_on_error_and_before_commit_failure() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-mp", "AKIA", "secret", None).await;

    // 17 MiB + 123 bytes -> 3 multipart parts (8 MiB + 8 MiB + ~1 MiB), ensuring
    // CreateMultipartUpload and UploadPart execute on the server strictly BEFORE before_commit.
    let size = S3_MULTIPART_PART_SIZE * 2 + 1024 * 1024 + 123;
    let mut payload = vec![0xABu8; size];
    payload[0] = 0x11;
    payload[size - 1] = 0x99;
    let expected_hash = compute_bytes_hash(&payload, HashAlgorithm::Blake3);

    let receipt = ep
        .write_stream(
            "mp-ok",
            &rel("big.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&payload),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("multipart upload succeeds");

    assert_eq!(srv.complete_count().await, 1);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert_eq!(receipt.bytes_written, size as u64);
    assert_eq!(receipt.verified_hash, Some(expected_hash));
    assert!(
        receipt
            .entry
            .etag
            .as_deref()
            .is_some_and(|e| e.ends_with("-3\"")),
        "expected multipart ETag with -3 suffix, got {:?}",
        receipt.entry.etag
    );
    assert!(
        receipt.entry.hash.is_none(),
        "multipart ETag must NEVER be treated as ContentHash"
    );

    let mut down = ep
        .read_stream(&rel("big.bin"), 0)
        .await
        .expect("read_stream");
    let mut got = Vec::with_capacity(size);
    down.read_to_end(&mut got).await.expect("read_to_end");
    assert_eq!(got.len(), size);
    assert_eq!(got[0], 0x11);
    assert_eq!(got[size - 1], 0x99);

    // --- before_commit rejection strictly BEFORE CompleteMultipartUpload aborts cleanly ---
    let existing = srv.read_object("big.bin").await.unwrap();
    let err = ep
        .write_stream(
            "mp-reject",
            &rel("big.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&vec![0xCDu8; size]),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| {
                Box::pin(async {
                    Err(StorageError::PreconditionFailed {
                        path: rel("big.bin"),
                        reason: "source mutated mid-read".to_owned(),
                    })
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        srv.complete_count().await,
        1,
        "CompleteMultipartUpload must NOT run"
    );
    assert_eq!(srv.abort_count().await, 1, "AbortMultipartUpload MUST run");
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert_eq!(srv.read_object("big.bin").await.unwrap(), existing);

    // --- Mid-stream read error aborts multipart upload with 0 leaked uploads ---
    let err = ep
        .write_stream(
            "mp-drop",
            &rel("dropped.bin"),
            (S3_MULTIPART_PART_SIZE * 4) as u64,
            1_700_000_000_000,
            Box::pin(FailingReader {
                remaining: S3_MULTIPART_PART_SIZE * 3 + 512,
            }),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Transient(_)));
    assert_eq!(srv.abort_count().await, 2);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert!(srv.read_object("dropped.bin").await.is_none());

    // --- CompleteMultipartUpload failure (500) aborts cleanly ---
    srv.fail_next_complete(500).await;
    let err = ep
        .write_stream(
            "mp-complete-fail",
            &rel("fail-complete.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Transient(_)));
    assert_eq!(srv.abort_count().await, 3);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert!(srv.read_object("fail-complete.bin").await.is_none());
}

#[tokio::test]
async fn single_file_move_copy_delete_and_dir_move_unsupported() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-mv", "AKIA", "secret", None).await;

    let etag = srv.seed_object("src.txt", b"move-me").await;
    let src_state = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(7),
        mtime_ms: None,
        file_id: None,
        etag: Some(etag.clone()),
        ctag: None,
        expected_hash: None,
    };

    let moved = ep
        .move_entry_if_unchanged(
            &rel("src.txt"),
            &rel(".sumsync-versions/run1/op1/src.txt"),
            &src_state,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("single-file move succeeds");
    assert_eq!(moved.size, 7);
    assert!(srv.read_object("src.txt").await.is_none());
    assert_eq!(
        srv.read_object(".sumsync-versions/run1/op1/src.txt")
            .await
            .as_deref(),
        Some(&b"move-me"[..])
    );

    let reqs = srv.take_requests().await;
    let copy_req = reqs
        .iter()
        .find(|r| r.method == "PUT" && r.key == ".sumsync-versions/run1/op1/src.txt")
        .expect("CopyObject recorded");
    // Signed `x-amz-copy-source-if-match` AND destination `If-None-Match: *` MUST both be set
    // on CopyObject (and included in SigV4 SignedHeaders).
    assert_eq!(
        copy_req.copy_source_if_match.as_deref(),
        Some(etag.as_str())
    );
    assert_eq!(copy_req.if_none_match.as_deref(), Some("*"));

    // Directory move is explicitly Unsupported (supports_dir_move = false).
    srv.seed_object("folder/item.txt", b"x").await;
    let err = ep
        .move_entry_if_unchanged(
            &rel("folder"),
            &rel("folder-renamed"),
            &existing_dir(),
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Unsupported { .. }));
}

#[tokio::test]
async fn scan_detects_nfc_collisions_and_cleanup_temp_files_is_job_scoped() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-nfc", "AKIA", "secret", None).await;
    let job8 = job_prefix("job-s3-test");

    // Seed NFC and NFD forms of `café.txt`.
    srv.seed_object("caf\u{00E9}.txt", b"nfc").await;
    srv.seed_object("cafe\u{0301}.txt", b"nfd").await;
    srv.seed_object("ok.txt", b"ok").await;

    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan") else {
        panic!("expected full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("ok.txt")));
    assert!(!snapshot.entries.contains_key(&rel("caf\u{00E9}.txt")));
    assert!(snapshot.issues.iter().any(|i| matches!(
        i,
        ScanIssue::NormalizationCollision { normalized_path, raw_names }
            if normalized_path == &rel("caf\u{00E9}.txt") && raw_names.len() == 2
    )));

    // cleanup_temp_files removes ONLY matching `.sumsync.tmp.<job8>.*` keys.
    let mine = format!(".sumsync.tmp.{job8}.op1");
    let other = ".sumsync.tmp.deadbeef.op1";
    let swap = format!(".sumsync.swap.{job8}.op1");
    srv.seed_object(&mine, b"1").await;
    srv.seed_object(other, b"2").await;
    srv.seed_object(&swap, b"3").await;

    let removed = ep.cleanup_temp_files(None).await.expect("cleanup");
    assert_eq!(removed, 1);
    let keys = srv.list_keys().await;
    assert!(!keys.contains(&mine));
    assert!(keys.contains(&other.to_owned()));
    assert!(keys.contains(&swap));
}

#[tokio::test]
async fn throttled_429_preserves_retry_after() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-429", "AKIA", "secret", None).await;
    srv.enqueue_throttle(429, Some(19)).await;

    let err = ep.probe_root().await.unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Throttled {
                retry_after_secs: 19
            }
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn probe_root_stat_and_non_empty_delete_issue_single_list_request() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-single-page", "AKIA", "secret", None).await;

    // Seed many root objects and many nested objects inside a markerless virtual directory.
    for i in 0..10 {
        srv.seed_object(&format!("root-{i}.txt"), b"x").await;
        srv.seed_object(&format!("vdir/child-{i}.txt"), b"y").await;
    }

    // 1. `probe_root()` MUST issue exactly 1 ListObjectsV2 GET request.
    let _ = srv.take_requests().await;
    ep.probe_root().await.expect("probe_root succeeds");
    let probe_gets: Vec<_> = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET")
        .collect();
    assert_eq!(
        probe_gets.len(),
        1,
        "probe_root must issue exactly 1 GET ListObjectsV2 request, got {probe_gets:?}"
    );

    // 2. `stat()` on a markerless virtual dir MUST issue exactly 1 GET ListObjectsV2 request.
    let entry = ep
        .stat(&rel("vdir"))
        .await
        .expect("stat")
        .expect("virtual dir exists");
    assert_eq!(entry.kind, EntryKind::Directory);
    let stat_gets: Vec<_> = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET")
        .collect();
    assert_eq!(
        stat_gets.len(),
        1,
        "markerless virtual-dir stat must issue exactly 1 GET ListObjectsV2 request, got {stat_gets:?}"
    );

    // 3. `delete_entry_if_unchanged()` on a non-empty virtual dir (even with an explicit marker)
    //    MUST issue exactly 1 GET ListObjectsV2 request before failing with PreconditionFailed.
    srv.seed_object("vdir/", b"").await;
    let _ = srv.take_requests().await;
    let del_err = ep
        .delete_entry_if_unchanged(&rel("vdir"), &existing_dir())
        .await
        .unwrap_err();
    assert!(matches!(del_err, StorageError::PreconditionFailed { .. }));
    let del_gets: Vec<_> = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET")
        .collect();
    assert_eq!(
        del_gets.len(),
        1,
        "non-empty dir delete check must issue exactly 1 GET ListObjectsV2 request, got {del_gets:?}"
    );
}

/// Optional real `MinIO` / Garage / S3-compatible integration test.
/// Run with:
/// `SUMSYNC_TEST_S3_ENDPOINT=http://127.0.0.1:9000 SUMSYNC_TEST_S3_BUCKET=test ... cargo test -p sumsync-remote --test s3_endpoint -- --ignored`
#[tokio::test]
#[ignore = "requires live S3-compatible server env vars"]
#[allow(clippy::too_many_lines)]
async fn live_s3_compatible_roundtrip() {
    let endpoint = std::env::var("SUMSYNC_TEST_S3_ENDPOINT").expect("SUMSYNC_TEST_S3_ENDPOINT");
    let bucket = std::env::var("SUMSYNC_TEST_S3_BUCKET").expect("SUMSYNC_TEST_S3_BUCKET");
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());
    let access_key =
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID").expect("SUMSYNC_TEST_S3_ACCESS_KEY_ID");
    let secret_key = std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY")
        .expect("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY");
    let path_style = std::env::var("SUMSYNC_TEST_S3_PATH_STYLE")
        .map_or(true, |v| !matches!(v.as_str(), "0" | "false" | "FALSE"));

    let profile = "live-s3-test";
    let store = make_store(profile, &secret_key).await;
    let ep = S3Endpoint::new(
        profile,
        S3EndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: Some(endpoint),
            region,
            bucket,
            base_prefix: Some(format!("sumsync-it-{}", std::process::id())),
            root_path: None,
            access_key_id: access_key,
            path_style,
            allow_insecure_http: true,
            secret_store: store,
        },
    )
    .expect("construct live S3Endpoint")
    .with_job_id("s3-live-it");

    ep.probe_root().await.expect("live probe_root");
    assert!(!ep.capabilities().supports_dir_move);
    assert!(!ep.capabilities().preserves_mtime);

    // 1. Single-part PUT with VerifyReadBack + If-None-Match/If-Match checks.
    let target = rel("hello.txt");
    let data = b"live s3 test payload";
    let receipt = ep
        .write_stream(
            "live-op-1",
            &target,
            data.len() as u64,
            1_700_000_000_000,
            reader_of(data),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(compute_bytes_hash(data, HashAlgorithm::Blake3)),
        )
        .await
        .expect("live write_stream");
    assert_eq!(receipt.bytes_written, data.len() as u64);
    assert!(receipt.entry.etag.is_some());
    assert!(receipt.entry.hash.is_none());

    // Duplicate create with ExpectedEntryState::absent() must fail with PreconditionFailed.
    let dup_err = ep
        .write_stream(
            "live-op-dup",
            &target,
            5,
            1_700_000_000_000,
            reader_of(b"12345"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(dup_err, StorageError::PreconditionFailed { .. }),
        "expected PreconditionFailed on If-None-Match conflict, got {dup_err:?}"
    );

    // 2. Virtual dir synthesis + !supports_dir_move Unsupported.
    let nested = rel("vdir/sub/file.txt");
    let nested_receipt = ep
        .write_stream(
            "live-op-nested",
            &nested,
            4,
            1_700_000_000_000,
            reader_of(b"nest"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("nested write");
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("live scan") else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries[&rel("vdir")].kind, EntryKind::Directory);
    assert_eq!(
        snapshot.entries[&rel("vdir/sub")].kind,
        EntryKind::Directory
    );
    assert!(matches!(
        ep.move_entry_if_unchanged(
            &rel("vdir"),
            &rel("vdir-moved"),
            &existing_dir(),
            &ExpectedEntryState::absent(),
        )
        .await,
        Err(StorageError::Unsupported { .. })
    ));

    // 3. Multipart upload (> 8 MiB) + before_commit abort leaves existing object untouched.
    let mp_path = rel("big.bin");
    let mp_size = S3_MULTIPART_PART_SIZE + 256 * 1024;
    let mut mp_bytes = vec![0x42u8; mp_size];
    mp_bytes[0] = 0xAA;
    mp_bytes[mp_size - 1] = 0x55;
    let mp_receipt = ep
        .write_stream(
            "live-mp-ok",
            &mp_path,
            mp_size as u64,
            1_700_000_000_000,
            reader_of(&mp_bytes),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("live multipart upload succeeds");
    assert_eq!(mp_receipt.bytes_written, mp_size as u64);

    let abort_err = ep
        .write_stream(
            "live-mp-abort",
            &mp_path,
            mp_size as u64,
            1_700_000_000_000,
            reader_of(&vec![0x99u8; mp_size]),
            Some(&ExpectedEntryState::from_entry(&mp_receipt.entry)),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::PreconditionFailed {
                    path: rel("big.bin"),
                    reason: "simulated mid-read mutation".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(abort_err, StorageError::PreconditionFailed { .. }));
    let mut rd = ep.read_stream(&mp_path, 0).await.expect("read big.bin");
    let mut got_mp = Vec::new();
    rd.read_to_end(&mut got_mp).await.expect("read_to_end");
    assert_eq!(got_mp.len(), mp_size);
    assert_eq!(got_mp[0], 0xAA);
    assert_eq!(got_mp[mp_size - 1], 0x55);

    // Cleanup all test objects.
    ep.delete_entry_if_unchanged(&mp_path, &ExpectedEntryState::from_entry(&mp_receipt.entry))
        .await
        .ok();
    ep.delete_entry_if_unchanged(
        &nested,
        &ExpectedEntryState::from_entry(&nested_receipt.entry),
    )
    .await
    .ok();
    ep.delete_entry_if_unchanged(&target, &ExpectedEntryState::from_entry(&receipt.entry))
        .await
        .ok();
}

// ============================================================================
// Issue #135 Hardening Regression Tests
// ============================================================================

#[tokio::test]
async fn probe_root_downgrades_supports_atomic_rename_when_conditionals_not_enforced() {
    let srv_enforced = TestS3Server::start(MockS3Config {
        enforce_conditionals: true,
        ..Default::default()
    })
    .await;
    let ep_ok = make_endpoint(&srv_enforced, "s3-cond-ok", "AKIA", "secret", None).await;
    ep_ok.probe_root().await.expect("probe_root ok");
    assert!(ep_ok.capabilities().supports_atomic_rename);
    assert!(
        srv_enforced.list_keys().await.is_empty(),
        "conditional probe key must be cleaned up"
    );

    let srv_ignored = TestS3Server::start(MockS3Config {
        enforce_conditionals: false,
        ..Default::default()
    })
    .await;
    let ep_no = make_endpoint(&srv_ignored, "s3-cond-no", "AKIA", "secret", None).await;
    ep_no.probe_root().await.expect("probe_root ok");
    assert!(
        !ep_no.capabilities().supports_atomic_rename,
        "supports_atomic_rename must downgrade to false when server ignores conditional headers"
    );
    assert!(
        srv_ignored.list_keys().await.is_empty(),
        "conditional probe key must be cleaned up even when conditionals are not enforced"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_commit_hook_concurrent_write_returns_412_on_put_and_multipart_complete() {
    let srv = Arc::new(TestS3Server::start(MockS3Config::default()).await);
    let ep = make_endpoint(&srv, "s3-race", "AKIA", "secret", None).await;

    // 1. Single-part PutObject concurrent create -> 412 PreconditionFailed.
    let srv_hook1 = Arc::clone(&srv);
    let err = ep
        .write_stream(
            "op-sp-race",
            &rel("sp-race.txt"),
            3,
            0,
            reader_of(b"new"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let s = Arc::clone(&srv_hook1);
                async move {
                    s.seed_object("sp-race.txt", b"winner").await;
                    Ok(None)
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        srv.read_object("sp-race.txt").await.as_deref(),
        Some(&b"winner"[..])
    );

    // 2. Multipart CompleteMultipartUpload concurrent create -> 412 PreconditionFailed + Abort.
    let size = S3_MULTIPART_PART_SIZE + 1024;
    let srv_hook2 = Arc::clone(&srv);
    let err = ep
        .write_stream(
            "op-mp-race",
            &rel("mp-race.bin"),
            size as u64,
            0,
            reader_of(&vec![0xAAu8; size]),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let s = Arc::clone(&srv_hook2);
                async move {
                    s.seed_object("mp-race.bin", b"winner-mp").await;
                    Ok(None)
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));
    assert_eq!(
        srv.read_object("mp-race.bin").await.as_deref(),
        Some(&b"winner-mp"[..])
    );
    assert_eq!(srv.active_multipart_uploads().await, 0);
}

#[tokio::test]
async fn copy_object_fails_when_source_mutated_via_signed_copy_source_if_match() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-copy-race", "AKIA", "secret", None).await;
    let old_etag = srv.seed_object("from.txt", b"v1").await;
    let _new_etag = srv.seed_object("from.txt", b"v2").await;

    // Force pre-op `stat_wire` HEAD to report `old_etag` so `verify_expected_state` passes and
    // `CopyObject` is actually transmitted with signed `x-amz-copy-source-if-match: old_etag`
    // against the mutated server object (`v2`), asserting server-side HTTP 412 rejection.
    let _ = srv.take_requests().await;
    srv.override_next_head_etag(old_etag.clone()).await;

    let expected_stale = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(2),
        mtime_ms: None,
        file_id: None,
        etag: Some(old_etag.clone()),
        ctag: None,
        expected_hash: None,
    };
    let err = ep
        .move_entry_if_unchanged(
            &rel("from.txt"),
            &rel("to.txt"),
            &expected_stale,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }),
        "expected HTTP 412 PreconditionFailed from signed CopyObject, got {err:?}"
    );
    let reqs = srv.take_requests().await;
    assert!(
        reqs.iter().any(|r| r.method == "PUT"
            && r.key == "to.txt"
            && r.copy_source_if_match.as_deref() == Some(old_etag.as_str())),
        "expected signed PUT CopyObject with x-amz-copy-source-if-match={old_etag}, got {reqs:?}"
    );
    assert_eq!(
        srv.read_object("from.txt").await.as_deref(),
        Some(&b"v2"[..])
    );
    assert!(srv.read_object("to.txt").await.is_none());
}

#[tokio::test]
async fn copy_object_refuses_to_delete_source_on_3xx_or_200_error_body() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-copy-err", "AKIA", "secret", None).await;
    let etag = srv.seed_object("keep.txt", b"precious").await;
    let expected_src = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(8),
        mtime_ms: None,
        file_id: None,
        etag: Some(etag),
        ctag: None,
        expected_hash: None,
    };

    // 1. HTTP 307 redirect on CopyObject must fail closed without deleting source.
    srv.fail_next_copy_status(307).await;
    let err = ep
        .move_entry_if_unchanged(
            &rel("keep.txt"),
            &rel("dst1.txt"),
            &expected_src,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on CopyObject 307, got {err:?}"
    );
    assert_eq!(
        srv.read_object("keep.txt").await.as_deref(),
        Some(&b"precious"[..])
    );

    // 2. HTTP 200 OK with in-body `<Error>` XML must fail closed without deleting source.
    srv.set_copy_returns_200_error(true).await;
    let err = ep
        .move_entry_if_unchanged(
            &rel("keep.txt"),
            &rel("dst2.txt"),
            &expected_src,
            &ExpectedEntryState::absent(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on CopyObject 200 <Error>, got {err:?}"
    );
    assert_eq!(
        srv.read_object("keep.txt").await.as_deref(),
        Some(&b"precious"[..])
    );
}

#[tokio::test]
async fn unreachable_s3_endpoint_returns_root_unavailable_on_probe_and_scan() {
    // Bind and immediately drop a loopback listener to obtain a closed port deterministically.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let store = make_store("s3-unreach", "secret").await;
    let ep = S3Endpoint::new(
        "s3-unreach",
        S3EndpointConfig {
            profile_name: "s3-unreach".to_owned(),
            endpoint_url: Some(format!("http://{addr}")),
            region: "us-east-1".to_owned(),
            bucket: "b".to_owned(),
            base_prefix: None,
            root_path: None,
            access_key_id: "AKIA".to_owned(),
            path_style: true,
            allow_insecure_http: false,
            secret_store: store,
        },
    )
    .unwrap();

    assert!(
        matches!(ep.probe_root().await, Err(StorageError::RootUnavailable(_))),
        "unreachable S3 host on probe_root() must return RootUnavailable (I8)"
    );
    assert!(
        matches!(ep.scan(None).await, Err(StorageError::RootUnavailable(_))),
        "unreachable S3 host on scan() must return RootUnavailable (I8)"
    );
}

#[tokio::test]
async fn list_objects_v2_pagination_faults_fail_closed() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    for i in 0..5 {
        srv.seed_object(&format!("f{i}.txt"), b"x").await;
    }
    srv.set_list_page_size(Some(2)).await;
    let ep = make_endpoint(&srv, "s3-page-fault", "AKIA", "secret", None).await;

    // 1. Page-2 HTTP 500 -> Transient.
    srv.fail_list_page(2, 500).await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));

    // 2. IsTruncated=true with missing NextContinuationToken -> Transient (no infinite loop!).
    srv.set_omit_next_continuation_token(true).await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));
    srv.set_omit_next_continuation_token(false).await;

    // 3. Repeated NextContinuationToken -> Transient (no infinite loop!).
    srv.set_repeat_continuation_token(true).await;
    assert!(matches!(
        ep.scan(None).await,
        Err(StorageError::Transient(_))
    ));
    srv.set_repeat_continuation_token(false).await;

    // 4. Clean multi-page listing succeeds with all 5 entries.
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("multi-page scan ok") else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries.len(), 5);
}

#[tokio::test]
async fn file_and_prefix_collision_emits_scan_issue_and_omits_both() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    srv.seed_object("foo", b"file-contents").await;
    srv.seed_object("foo/bar.txt", b"nested").await;
    srv.seed_object("clean.txt", b"ok").await;

    let ep = make_endpoint(&srv, "s3-collide", "AKIA", "secret", None).await;
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan") else {
        panic!("expected Full scan");
    };
    assert!(snapshot.entries.contains_key(&rel("clean.txt")));
    assert!(!snapshot.entries.contains_key(&rel("foo")));
    assert!(!snapshot.entries.contains_key(&rel("foo/bar.txt")));
    assert!(
        snapshot.issues.iter().any(|i| matches!(
            i,
            ScanIssue::NormalizationCollision { normalized_path, .. } if normalized_path == &rel("foo")
        )),
        "expected NormalizationCollision issue for 'foo', got {:?}",
        snapshot.issues
    );
}

#[tokio::test]
async fn post_write_etag_mismatch_and_mid_stream_416_fail_closed() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-etag-416", "AKIA", "secret", None).await;

    // 1. Post-write ETag mismatch fails closed with Transient.
    srv.override_next_head_etag("\"different-etag\"".to_owned())
        .await;
    let err = ep
        .write_stream(
            "op-etag-mismatch",
            &rel("race-etag.txt"),
            4,
            0,
            reader_of(b"data"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on post-write ETag mismatch, got {err:?}"
    );

    // 2. Mid-stream 416 returns Err instead of clean EOF, and sends GET If-Match.
    let etag = srv.seed_object("big.dat", &vec![0x55u8; 200 * 1024]).await;
    let _ = srv.take_requests().await;
    srv.force_next_range_416().await;
    let mut rd = ep.read_stream(&rel("big.dat"), 0).await.unwrap();
    let mut buf = Vec::new();
    let err = rd.read_to_end(&mut buf).await.unwrap_err();
    assert!(
        err.to_string().contains("416") || err.to_string().contains("shrank"),
        "expected 416 truncation error, got {err}"
    );
    let reqs = srv.take_requests().await;
    assert!(
        reqs.iter().any(|r| r.method == "GET"
            && r.key == "big.dat"
            && r.if_match.as_deref() == Some(etag.as_str())),
        "expected ranged GET to send If-Match strong ETag, got {reqs:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_multipart_uploads_to_same_key_enforce_if_none_match_and_clean_up() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep1 = Arc::new(make_endpoint(&srv, "s3-cmp-1", "AKIA", "secret", None).await);
    let ep2 = Arc::new(make_endpoint(&srv, "s3-cmp-2", "AKIA", "secret", None).await);

    let size = (sumsync_remote::s3::S3_MULTIPART_PART_SIZE + 64 * 1024) as u64;
    let payload_a = vec![0xAAu8; usize::try_from(size).unwrap()];
    let payload_b = vec![0xBBu8; usize::try_from(size).unwrap()];
    let path = rel("race-multipart.bin");

    let e1 = Arc::clone(&ep1);
    let e2 = Arc::clone(&ep2);
    let p1 = path.clone();
    let p2 = path.clone();
    let (r1, r2) = tokio::join!(
        async move {
            e1.write_stream(
                "op-a",
                &p1,
                size,
                0,
                reader_of(&payload_a),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
        },
        async move {
            e2.write_stream(
                "op-b",
                &p2,
                size,
                0,
                reader_of(&payload_b),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
        }
    );

    // Exactly one writer wins `If-None-Match: *`; the loser fails with PreconditionFailed.
    let (wins, losses) = match (&r1, &r2) {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => (err, 1),
        other => panic!("expected exactly one winner and one PreconditionFailed, got {other:?}"),
    };
    assert_eq!(losses, 1);
    assert!(
        matches!(wins, StorageError::PreconditionFailed { .. }),
        "loser must fail with PreconditionFailed, got {wins:?}"
    );
    assert_eq!(srv.active_multipart_uploads().await, 0);
    let stored = srv.read_object("race-multipart.bin").await.unwrap();
    assert_eq!(stored.len(), usize::try_from(size).unwrap());
    assert!(
        stored.iter().all(|&b| b == 0xAA) || stored.iter().all(|&b| b == 0xBB),
        "stored object must contain an uncorrupted winning payload"
    );
}

#[tokio::test]
async fn dropped_multipart_upload_future_does_not_commit_partial_object() {
    struct StallAfterFirstChunk {
        sent: usize,
        limit: usize,
    }
    impl tokio::io::AsyncRead for StallAfterFirstChunk {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.sent >= self.limit {
                return std::task::Poll::Pending;
            }
            let take = buf.remaining().min(self.limit - self.sent).min(64 * 1024);
            let zeros = vec![0x33u8; take];
            buf.put_slice(&zeros);
            self.sent += take;
            std::task::Poll::Ready(Ok(()))
        }
    }

    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-drop-mp", "AKIA", "secret", None).await;
    let size = (sumsync_remote::s3::S3_MULTIPART_PART_SIZE + 128 * 1024) as u64;

    let stalled_reader: BoxAsyncRead = Box::pin(StallAfterFirstChunk {
        sent: 0,
        limit: sumsync_remote::s3::S3_MULTIPART_PART_SIZE + 1024,
    });
    let res = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        ep.write_stream(
            "op-drop-fut",
            &rel("aborted.bin"),
            size,
            0,
            stalled_reader,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        ),
    )
    .await;
    assert!(res.is_err(), "future should time out and be dropped");
    assert!(
        srv.read_object("aborted.bin").await.is_none(),
        "dropped multipart upload must never commit a partial object"
    );
    // Give any spawned abort task a brief moment to settle if used.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(srv.complete_count().await, 0);
}

#[tokio::test]
async fn list_objects_v2_duplicate_boundary_key_and_mid_page_error() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    for i in 0..5 {
        srv.seed_object(&format!("item-{i}.txt"), b"data").await;
    }
    srv.set_list_page_size(Some(2)).await;
    srv.set_duplicate_list_boundary_key(true).await;

    let ep = make_endpoint(&srv, "s3-dup-page", "AKIA", "secret", None).await;
    let scan_res = ep.scan(None).await;
    match scan_res {
        Ok(ScanResult::Full { snapshot, .. }) => {
            // If deduplicated, all 5 unique keys must be present cleanly (no duplicate corruption).
            assert_eq!(snapshot.entries.len(), 5);
        }
        Err(err) => {
            // Failing closed on duplicate key across pages is also valid safe behavior.
            assert!(
                matches!(err, StorageError::Transient(_) | StorageError::Permanent(_)),
                "unexpected error for duplicate boundary key: {err:?}"
            );
        }
        Ok(ScanResult::Delta { .. }) => panic!("expected Full scan"),
    }

    // Mid-page HTTP 500 on page 2 MUST fail closed (never return partial page-1 snapshot).
    srv.set_duplicate_list_boundary_key(false).await;
    srv.fail_list_page(srv.list_page_count().await + 2, 500)
        .await;
    let err = ep.scan(None).await.unwrap_err();
    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient on page-2 ListObjectsV2 500, got {err:?}"
    );
}

#[tokio::test]
async fn probe_root_downgrades_when_put_if_match_is_ignored() {
    let srv = TestS3Server::start(MockS3Config {
        bucket: "cond-bucket".to_owned(),
        enforce_conditionals: true,
        ..Default::default()
    })
    .await;
    srv.set_ignore_put_if_match(true).await;

    let ep = make_endpoint(&srv, "s3-no-if-match", "AKIA", "secret", None).await;
    ep.probe_root().await.expect("probe_root itself succeeds");
    assert!(
        !ep.capabilities().supports_atomic_rename,
        "probe_root must downgrade supports_atomic_rename when PutObject If-Match is ignored"
    );
    assert!(
        srv.list_keys().await.is_empty(),
        "conditional probe key must be cleaned up"
    );
}

proptest::proptest! {
    #[test]
    fn prop_s3_multipart_part_size_stays_within_10000_parts(size in 0u64..=(5u64 * 1024 * 1024 * 1024 * 1024)) {
        let part = sumsync_remote::s3::multipart_part_size_for(size) as u64;
        proptest::prop_assert!(part >= sumsync_remote::s3::S3_MULTIPART_PART_SIZE as u64);
        proptest::prop_assert!(size.div_ceil(part) <= sumsync_remote::s3::S3_MAX_MULTIPART_PARTS);
    }
}
