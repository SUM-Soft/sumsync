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
    BoxAsyncRead, CheckpointCallback, MemorySecretStore, PreCommitHook, ScanOptions, ScanResult,
    SecretStore, StorageEndpoint, StorageError, compute_bytes_hash, job_prefix,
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

    // --- CompleteMultipartUpload persistent failure (500) aborts cleanly ---
    let ep_no_retry = make_endpoint(&srv, "s3-mp-no-retry", "AKIA", "secret", None)
        .await
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 0,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..sumsync_remote::common::RetryPolicy::bounded_defaults()
        });
    srv.fail_next_complete(500).await;
    let err = ep_no_retry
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
    // Use max_retries = 0 so this test verifies exact 429 Retry-After mapping without sleeping.
    let ep = make_endpoint(&srv, "s3-429", "AKIA", "secret", None)
        .await
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 0,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..sumsync_remote::common::RetryPolicy::bounded_defaults()
        });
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

    // 1. Page-2 HTTP 500 with retries disabled -> Transient.
    let ep_no_retry = make_endpoint(&srv, "s3-page-fault-nr", "AKIA", "secret", None)
        .await
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 0,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..sumsync_remote::common::RetryPolicy::bounded_defaults()
        });
    srv.fail_list_page(2, 500).await;
    let discovered = Arc::new(AtomicUsize::new(0));
    let options = ScanOptions {
        discovered: Some(Arc::clone(&discovered)),
        ..ScanOptions::default()
    };
    assert!(matches!(
        ep_no_retry.scan_with_options(None, &options).await,
        Err(StorageError::Transient(_))
    ));
    // Page 1 was counted as it arrived, before the listing as a whole failed.
    assert_eq!(discovered.load(Ordering::SeqCst), 2);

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

    // 2. HTTP 416 returns PreconditionFailed directly from read_stream, and sends If-Match + Range.
    let etag = srv.seed_object("big.dat", &vec![0x55u8; 200 * 1024]).await;
    let _ = srv.take_requests().await;
    srv.force_next_range_416().await;
    let Err(err) = ep.read_stream(&rel("big.dat"), 1024).await else {
        panic!("expected HTTP 416 PreconditionFailed from ranged read_stream");
    };
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. })
            && (err.to_string().contains("416") || err.to_string().contains("shrank")),
        "expected 416 PreconditionFailed truncation error, got {err:?}"
    );
    let reqs = srv.take_requests().await;
    let gets: Vec<_> = reqs
        .iter()
        .filter(|r| r.method == "GET" && r.key == "big.dat")
        .collect();
    assert_eq!(gets.len(), 1, "expected 1 ranged GET request, got {gets:?}");
    assert_eq!(gets[0].if_match.as_deref(), Some(etag.as_str()));
    assert_eq!(gets[0].range.as_deref(), Some("bytes=1024-"));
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

    // Mid-page HTTP 500 on page 2 with retries disabled MUST fail closed (never return partial page-1 snapshot).
    let ep_no_retry = make_endpoint(&srv, "s3-dup-page-nr", "AKIA", "secret", None)
        .await
        .with_retry_policy(sumsync_remote::common::RetryPolicy {
            max_retries: 0,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..sumsync_remote::common::RetryPolicy::bounded_defaults()
        });
    srv.set_duplicate_list_boundary_key(false).await;
    srv.fail_list_page(srv.list_page_count().await + 2, 500)
        .await;
    let err = ep_no_retry.scan(None).await.unwrap_err();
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn s3_retries_transient_statuses_across_metadata_get_put_multipart_copy_delete() {
    use sumsync_remote::common::RetryPolicy;
    use tokio::io::AsyncReadExt;

    let srv = TestS3Server::start(MockS3Config::default()).await;
    for i in 0..4 {
        srv.seed_object(&format!("p{i}.txt"), b"page-data").await;
    }
    srv.set_list_page_size(Some(2)).await;

    let ep = make_endpoint(&srv, "s3-retry", "AKIA", "secret", None)
        .await
        .with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        });

    // 1. ListObjectsV2 page-2 transient 503 retries ONLY page 2 without triggering cycle guard.
    srv.fail_list_page(2, 503).await;
    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan retries page-2 503")
    else {
        panic!("expected Full scan");
    };
    assert_eq!(snapshot.entries.len(), 4);

    // 2. HeadObject transient 502 -> succeeds.
    srv.fail_next_head(502).await;
    assert!(ep.stat(&rel("p0.txt")).await.unwrap().is_some());

    // 3. GetObject transient 504 -> succeeds.
    srv.fail_next_get(504).await;
    let mut rd = ep
        .read_stream(&rel("p0.txt"), 0)
        .await
        .expect("GET retries past 504");
    let mut got = Vec::new();
    rd.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"page-data");

    // 4. Buffered PutObject transient 500 -> succeeds (preserving If-None-Match: *).
    srv.fail_next_put(500).await;
    let put_receipt = ep
        .write_stream(
            "s3-put-retry",
            &rel("new.txt"),
            b"hello-s3".len() as u64,
            1_700_000_000_000,
            reader_of(b"hello-s3"),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("PutObject retries past 500");
    assert_eq!(
        srv.read_object("new.txt").await.as_deref(),
        Some(&b"hello-s3"[..])
    );

    // 5. CopyObject transient 503 (Retry-After: 0) -> succeeds with headers preserved.
    srv.enqueue_throttle(503, Some(0)).await;
    let moved = ep
        .move_entry_if_unchanged(
            &rel("new.txt"),
            &rel("moved.txt"),
            &ExpectedEntryState::from_entry(&put_receipt.entry),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("CopyObject retries past 503");
    assert_eq!(
        srv.read_object("moved.txt").await.as_deref(),
        Some(&b"hello-s3"[..])
    );

    // 6. DeleteObject transient 502 -> succeeds (preserving If-Match).
    srv.fail_next_delete_key("moved.txt", 502).await;
    ep.delete_entry_if_unchanged(&rel("moved.txt"), &ExpectedEntryState::from_entry(&moved))
        .await
        .expect("DeleteObject retries past 502");
    assert!(srv.read_object("moved.txt").await.is_none());

    // 7. Multipart UploadPart (503) + CompleteMultipartUpload (500) -> succeeds with 0 leaks.
    // 3 parts so OpenDAL initiates CreateMultipartUpload + UploadPart before before_commit runs.
    let size = S3_MULTIPART_PART_SIZE * 2 + 512 * 1024;
    let payload: Vec<u8> = (0..size)
        .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
        .collect();
    let hook_runs = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let hook_runs_c = std::sync::Arc::clone(&hook_runs);
    srv.fail_next_upload_part(503).await;
    srv.fail_next_complete(500).await;
    let mp_receipt = ep
        .write_stream(
            "s3-mp-retry",
            &rel("multi.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let c = std::sync::Arc::clone(&hook_runs_c);
                Box::pin(async move {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(None)
                })
            }),
        )
        .await
        .expect("multipart UploadPart/Complete retry past transient 503/500");
    assert_eq!(mp_receipt.bytes_written, size as u64);
    assert_eq!(srv.read_object("multi.bin").await.unwrap(), payload);
    assert_eq!(srv.active_multipart_uploads().await, 0);
    assert_eq!(
        hook_runs.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "before_commit must run strictly once even when CompleteMultipartUpload retries (I12)"
    );

    // 8. Multipart AbortMultipartUpload transient 503 retries cleanly on unrecoverable error (I4).
    srv.fail_next_abort(503).await;
    let abort_err = ep
        .write_stream(
            "s3-mp-abort-retry",
            &rel("aborted.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| {
                Box::pin(async {
                    Err(StorageError::PreconditionFailed {
                        path: rel("aborted.bin"),
                        reason: "hook rejected".to_owned(),
                    })
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(abort_err, StorageError::PreconditionFailed { .. }));
    assert_eq!(srv.active_multipart_uploads().await, 0);

    // 9. Fail-fast on non-retryable 412 / 403 (zero retries).
    srv.take_requests().await;
    srv.fail_next_get(412).await;
    let Err(err) = ep.read_stream(&rel("p0.txt"), 0).await else {
        panic!("expected 412 PreconditionFailed directly from read_stream");
    };
    assert!(
        matches!(err, StorageError::PreconditionFailed { .. }) && err.to_string().contains("412"),
        "expected 412 PreconditionFailed error, got {err:?}"
    );
    assert_eq!(
        srv.take_requests()
            .await
            .iter()
            .filter(|r| r.method == "GET")
            .count(),
        1,
        "412 GET must fail fast without retrying"
    );

    srv.take_requests().await;
    srv.fail_next_get(403).await;
    let Err(err) = ep.read_stream(&rel("p0.txt"), 0).await else {
        panic!("expected 403 PermissionDenied directly from read_stream");
    };
    assert!(
        matches!(err, StorageError::PermissionDenied(_)) && err.to_string().contains("403"),
        "expected 403 PermissionDenied error, got {err:?}"
    );
    assert_eq!(
        srv.take_requests()
            .await
            .iter()
            .filter(|r| r.method == "GET")
            .count(),
        1,
        "403 GET must fail fast without retrying"
    );
}

#[tokio::test]
async fn s3_cancelled_multipart_upload_still_aborts_cleanly() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let ep = make_endpoint(&srv, "s3-mp-cancel-abort", "AKIA", "secret", None)
        .await
        .with_cancel_signal(rx);

    // 3 parts so OpenDAL initiates CreateMultipartUpload + UploadPart before before_commit runs.
    let size = S3_MULTIPART_PART_SIZE * 2 + 512 * 1024;
    let payload: Vec<u8> = (0..size)
        .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
        .collect();
    let aborts_before = srv.abort_count().await;

    let err = ep
        .write_stream(
            "s3-mp-cancel",
            &rel("cancelled.bin"),
            size as u64,
            1_700_000_000_000,
            reader_of(&payload),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                let tx = tx.clone();
                Box::pin(async move {
                    // Fire cooperative cancel BEFORE returning Err so AbortMultipartUpload runs
                    // while cancel is already active (must succeed via with_uncancellable_cleanup).
                    let _ = tx.send(true);
                    Err(StorageError::Transient("cancelled in hook".to_owned()))
                })
            }),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, StorageError::Transient(_)));
    assert!(
        srv.abort_count().await > aborts_before,
        "AbortMultipartUpload must run even after cancel fired (I4)"
    );
    assert_eq!(
        srv.active_multipart_uploads().await,
        0,
        "no leaked multipart uploads allowed after cancel (I4)"
    );
    assert!(srv.read_object("cancelled.bin").await.is_none());
}

#[tokio::test]
async fn s3_long_retry_after_exceeding_sigv4_budget_returns_throttled_without_sleeping() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-sigv4-cap", "AKIA", "secret", None).await;
    // 700 s > MAX_SIGV4_REPLAY_BUDGET (600 s): must NOT sleep and replay stale x-amz-date.
    srv.enqueue_throttle(429, Some(700)).await;
    srv.take_requests().await;

    let started = std::time::Instant::now();
    let err = ep.stat(&rel("any.txt")).await.unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(
            err,
            StorageError::Throttled {
                retry_after_secs: 700
            }
        ),
        "expected Throttled(700) without replaying stale SigV4 headers, got {err:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "expected immediate return when Retry-After exceeds SigV4 replay budget, took {elapsed:?}"
    );
    assert_eq!(srv.take_requests().await.len(), 1);
}

#[tokio::test]
async fn s3_unverified_mutation_disables_blind_retry_on_503() {
    use sumsync_remote::common::RetryPolicy;

    let srv = TestS3Server::start(MockS3Config {
        bucket: "uncond-bucket".to_owned(),
        enforce_conditionals: true,
        ..Default::default()
    })
    .await;
    srv.set_ignore_put_if_match(true).await;
    srv.seed_object("doc.txt", b"original").await;

    let ep = make_endpoint(&srv, "s3-uncond-del", "AKIA", "secret", None)
        .await
        .with_retry_policy(RetryPolicy {
            max_retries: 3,
            base_delay: std::time::Duration::ZERO,
            max_delay: std::time::Duration::ZERO,
            ..RetryPolicy::bounded_defaults()
        });
    ep.probe_root().await.unwrap();
    assert!(!ep.capabilities().supports_atomic_rename);

    let entry = ep.stat(&rel("doc.txt")).await.unwrap().expect("doc exists");
    srv.take_requests().await;
    srv.fail_next_delete_key("doc.txt", 503).await;

    let err = ep
        .delete_entry_if_unchanged(&rel("doc.txt"), &ExpectedEntryState::from_entry(&entry))
        .await
        .unwrap_err();
    assert!(
        matches!(err, StorageError::Throttled { .. }),
        "expected unverified S3 DELETE to fail closed without blind retry, got {err:?}"
    );
    let deletes = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "DELETE" && r.key == "doc.txt")
        .count();
    assert_eq!(deletes, 1, "unverified DELETE must issue only 1 attempt");
    assert_eq!(
        srv.read_object("doc.txt").await.as_deref(),
        Some(&b"original"[..])
    );
}

#[tokio::test]
async fn cleanup_temp_file_is_zero_rpc_noop() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-o1-clean", "AKIA", "secret", None).await;
    srv.take_requests().await;

    assert!(
        !ep.cleanup_temp_file(&rel("deep/nested/file.bin"), "op-123")
            .await
            .expect("S3 cleanup_temp_file is an O(1) no-op")
    );
    assert!(
        srv.take_requests().await.is_empty(),
        "S3 cleanup_temp_file must issue 0 RPCs"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn read_stream_16mib_and_compute_hash_issue_single_get_and_fail_closed_on_anomalies() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-single-get", "AKIA", "secret", None).await;

    // 16 MiB + 17 bytes (would have issued 257 sequential 64 KiB ranged GETs before #152!).
    let size = 16 * 1024 * 1024 + 17;
    let payload: Vec<u8> = (0..size)
        .map(|i: usize| u8::try_from((i.wrapping_mul(31) + 7) & 0xff).expect("masked to u8"))
        .collect();
    let expected_hash = compute_bytes_hash(&payload, HashAlgorithm::Blake3);
    let etag = srv.seed_object("sixteen-mib.bin", &payload).await;
    srv.seed_object("empty.bin", b"").await;

    // 1. Full 16 MiB download issues EXACTLY 1 GET request, no Range header, valid If-Match.
    let _ = srv.take_requests().await;
    let mut rd = ep
        .read_stream(&rel("sixteen-mib.bin"), 0)
        .await
        .expect("open 16 MiB stream");
    let mut got = Vec::with_capacity(size);
    rd.read_to_end(&mut got).await.expect("read 16 MiB stream");
    assert_eq!(got.len(), size);
    assert_eq!(
        compute_bytes_hash(&got, HashAlgorithm::Blake3),
        expected_hash
    );
    let gets: Vec<_> = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET" && r.key == "sixteen-mib.bin")
        .collect();
    assert_eq!(
        gets.len(),
        1,
        "16 MiB S3 read_stream must issue exactly 1 GET request, got {}",
        gets.len()
    );
    assert_eq!(gets[0].range, None, "offset 0 must not send Range header");
    assert_eq!(gets[0].if_match.as_deref(), Some(etag.as_str()));

    // 2. compute_hash also issues EXACTLY 1 GET request and matches Blake3.
    let _ = srv.take_requests().await;
    let hash = ep
        .compute_hash(&rel("sixteen-mib.bin"), HashAlgorithm::Blake3)
        .await
        .expect("compute_hash");
    assert_eq!(hash, expected_hash);
    let hash_gets = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET" && r.key == "sixteen-mib.bin")
        .count();
    assert_eq!(
        hash_gets, 1,
        "16 MiB S3 compute_hash must issue exactly 1 GET request, got {hash_gets}"
    );

    // 3. Non-zero offset sends a single `Range: bytes=<offset>-` + `If-Match` GET.
    let offset = 15 * 1024 * 1024 + 513;
    let _ = srv.take_requests().await;
    let mut tail_rd = ep
        .read_stream(&rel("sixteen-mib.bin"), offset as u64)
        .await
        .expect("open ranged stream");
    let mut tail = Vec::new();
    tail_rd.read_to_end(&mut tail).await.expect("read tail");
    assert_eq!(tail, &payload[offset..]);
    let tail_gets: Vec<_> = srv
        .take_requests()
        .await
        .into_iter()
        .filter(|r| r.method == "GET" && r.key == "sixteen-mib.bin")
        .collect();
    assert_eq!(tail_gets.len(), 1);
    assert_eq!(
        tail_gets[0].range.as_deref(),
        Some(format!("bytes={offset}-").as_str())
    );
    assert_eq!(tail_gets[0].if_match.as_deref(), Some(etag.as_str()));

    // 4. offset == total_size (both non-empty and 0-byte objects) returns clean EOF with 0 GETs.
    let _ = srv.take_requests().await;
    let mut eof_rd = ep
        .read_stream(&rel("sixteen-mib.bin"), size as u64)
        .await
        .expect("offset == size");
    let mut eof_buf = Vec::new();
    eof_rd.read_to_end(&mut eof_buf).await.expect("eof read");
    assert_eq!(eof_buf, [] as [u8; 0]);

    let mut empty_rd = ep.read_stream(&rel("empty.bin"), 0).await.expect("0-byte");
    let mut empty_buf = Vec::new();
    empty_rd
        .read_to_end(&mut empty_buf)
        .await
        .expect("0-byte read");
    assert_eq!(empty_buf, [] as [u8; 0]);
    assert_eq!(
        srv.take_requests()
            .await
            .into_iter()
            .filter(|r| r.method == "GET")
            .count(),
        0,
        "offset == total_size must issue 0 GET requests"
    );

    // 5. offset > total_size fails closed with PreconditionFailed.
    let Err(err) = ep
        .read_stream(&rel("sixteen-mib.bin"), size as u64 + 1)
        .await
    else {
        panic!("expected PreconditionFailed when offset > total_size");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 6. Response ETag mismatch fails closed with PreconditionFailed.
    srv.override_next_get_etag("\"wrong-etag\"".to_owned())
        .await;
    let Err(err) = ep.read_stream(&rel("sixteen-mib.bin"), 0).await else {
        panic!("expected PreconditionFailed on response ETag mismatch");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 7. Unexpected 200 OK when offset > 0 fails closed with Transient.
    srv.set_ignore_next_get_range(true).await;
    let Err(err) = ep.read_stream(&rel("sixteen-mib.bin"), 1024).await else {
        panic!("expected Transient when server ignores Range on offset > 0");
    };
    assert!(matches!(err, StorageError::Transient(_)));

    // 8. Mismatched Content-Range total fails closed with PreconditionFailed.
    srv.override_next_get_content_range("bytes 0-10/999999".to_owned())
        .await;
    let Err(err) = ep.read_stream(&rel("sixteen-mib.bin"), 1024).await else {
        panic!("expected PreconditionFailed on mismatched Content-Range total");
    };
    assert!(matches!(err, StorageError::PreconditionFailed { .. }));

    // 9. Truncated / premature EOF response body fails closed instead of clean EOF.
    let small_payload = vec![0x42u8; 128 * 1024];
    srv.seed_object("trunc.bin", &small_payload).await;
    srv.truncate_next_get_bytes(1000).await;
    let mut trunc_rd = ep.read_stream(&rel("trunc.bin"), 0).await.unwrap();
    let mut trunc_out = Vec::new();
    let err = trunc_rd.read_to_end(&mut trunc_out).await.unwrap_err();
    assert!(
        err.to_string().contains("premature EOF")
            || err.to_string().contains("EOF")
            || err.to_string().contains("error decoding response body"),
        "expected premature EOF / truncated body error, got {err}"
    );
}

#[tokio::test]
async fn read_stream_excess_bytes_chunked_fails_closed() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("HEAD ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"e1\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if req.starts_with("GET ") {
                // Chunked response with no Content-Length sending 10 bytes when HEAD promised 5.
                let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"e1\"\r\nConnection: close\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    });

    let store = make_store("s3-excess", "secret").await;
    let ep = S3Endpoint::new(
        "s3-excess",
        S3EndpointConfig {
            profile_name: "s3-excess".to_owned(),
            endpoint_url: Some(format!("http://127.0.0.1:{}", addr.port())),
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
    .expect("construct S3Endpoint");

    let mut rd = ep
        .read_stream(&rel("grow.bin"), 0)
        .await
        .expect("open chunked GET");
    let mut out = Vec::new();
    let err = rd.read_to_end(&mut out).await.unwrap_err();
    assert!(
        err.to_string().contains("exceeded expected length"),
        "expected excess-byte failure, got {err}"
    );
    server_task.abort();
}

#[tokio::test]
async fn scan_and_stat_match_with_subsecond_list_last_modified_and_etag() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-r2-ms", "AKIA", "secret", None).await;

    // 2026-12-25T16:51:12Z in Unix epoch seconds.
    let ts_secs: u64 = 1_798_217_472;
    let cases = [
        ("r2/zero.txt", b"zero".as_slice(), 0_u16),
        ("r2/one-ms.txt", b"one".as_slice(), 1_u16),
        ("r2/index.html", b"hello r2".as_slice(), 456_u16),
        ("r2/end-ms.txt", b"end".as_slice(), 999_u16),
    ];

    let mut expected_etags = std::collections::HashMap::new();
    for (key, data, subsec_ms) in cases {
        let etag = srv
            .seed_object_with_mtime(key, data, ts_secs, subsec_ms)
            .await;
        expected_etags.insert(key, etag);
    }

    let ScanResult::Full { snapshot, .. } = ep.scan(None).await.expect("scan") else {
        panic!("expected full scan");
    };
    let expected_ms = i64::try_from(ts_secs).unwrap() * 1_000;

    for (key, data, _) in cases {
        let p = rel(key);
        let scanned = snapshot
            .entries
            .get(&p)
            .unwrap_or_else(|| panic!("missing scanned entry {key}"));
        let statted = ep
            .stat(&p)
            .await
            .expect("stat")
            .unwrap_or_else(|| panic!("missing stat entry {key}"));

        assert_eq!(scanned.mtime_ms, expected_ms, "scan mtime_ms for {key}");
        assert_eq!(statted.mtime_ms, expected_ms, "stat mtime_ms for {key}");
        assert_eq!(scanned.mtime_ms, statted.mtime_ms, "scan vs stat for {key}");
        assert_eq!(scanned.etag, statted.etag, "scan vs stat ETag for {key}");
        assert_eq!(
            scanned.etag.as_deref(),
            Some(expected_etags[key].as_str()),
            "decoded XML ETag must match HTTP header ETag for {key}"
        );
        assert!(scanned.hash.is_none());
        assert!(statted.hash.is_none());

        // Download succeeds with matching If-Match from the scanned ETag.
        let mut reader = ep.read_stream(&p, 0).await.expect("read_stream");
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.expect("read_to_end");
        assert_eq!(got, data);
    }
}

proptest::proptest! {
    #[test]
    fn prop_s3_multipart_part_size_stays_within_10000_parts(size in 0u64..=(5u64 * 1024 * 1024 * 1024 * 1024)) {
        let part = sumsync_remote::s3::multipart_part_size_for(size) as u64;
        proptest::prop_assert!(part >= sumsync_remote::s3::S3_MULTIPART_PART_SIZE as u64);
        proptest::prop_assert!(size.div_ceil(part) <= sumsync_remote::s3::S3_MAX_MULTIPART_PARTS);
    }
}

#[tokio::test]
async fn verify_read_back_returns_source_hash_algorithm_quickxor() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    let ep = make_endpoint(&srv, "s3-vrb-qx", "AKIATEST", "secret", None).await;
    ep.probe_root().await.expect("probe succeeds");

    let payload = b"issue-174 quickxor readback payload".to_vec();
    let expected_qx = compute_bytes_hash(&payload, HashAlgorithm::QuickXor);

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
        Some(expected_qx),
        "S3 VerifyReadBack must return the verified read-back hash in source_hash.alg (QuickXor), not streaming Blake3"
    );
    assert!(receipt.entry.hash.is_none());
}

#[tokio::test]
async fn s3_list_dir_and_list_root_dir_contract() {
    let srv = TestS3Server::start(MockS3Config::default()).await;
    srv.seed_object("top.txt", b"top").await;
    srv.seed_object("sub/a.txt", b"alpha").await;
    srv.seed_object("sub/nested/deep.txt", b"deep").await;
    srv.seed_object("empty/", b"").await;
    let ep = make_endpoint(&srv, "s3-list-dir", "AKIATEST", "secret", None).await;

    // 1. Missing directory and regular file return Ok(None).
    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&rel("top.txt")).await.unwrap().is_none());

    // 2. Empty directory marker returns Ok(Some([])).
    let empty = ep
        .list_dir(&rel("empty"))
        .await
        .unwrap()
        .expect("empty dir exists");
    assert_eq!(empty.len(), 0);

    // 3. Non-recursive listing of `sub`: `sub/a.txt` + `sub/nested` (not `sub/nested/deep.txt`).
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

    // 5. NFC collision fails closed with StorageError::Permanent.
    srv.seed_object("nfc/Caf\u{00E9}.txt", b"nfc").await;
    srv.seed_object("nfc/Cafe\u{0301}.txt", b"nfd").await;
    assert!(matches!(
        ep.list_dir(&rel("nfc")).await.unwrap_err(),
        StorageError::Permanent(_)
    ));
}

#[tokio::test]
#[ignore = "requires live S3-compatible server env vars"]
async fn live_s3_list_dir_and_list_root_dir() {
    let endpoint = std::env::var("SUMSYNC_TEST_S3_ENDPOINT").expect("SUMSYNC_TEST_S3_ENDPOINT");
    let bucket = std::env::var("SUMSYNC_TEST_S3_BUCKET").expect("SUMSYNC_TEST_S3_BUCKET");
    let region = std::env::var("SUMSYNC_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());
    let access_key =
        std::env::var("SUMSYNC_TEST_S3_ACCESS_KEY_ID").expect("SUMSYNC_TEST_S3_ACCESS_KEY_ID");
    let secret_key = std::env::var("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY")
        .expect("SUMSYNC_TEST_S3_SECRET_ACCESS_KEY");
    let path_style = std::env::var("SUMSYNC_TEST_S3_PATH_STYLE")
        .map_or(true, |v| !matches!(v.as_str(), "0" | "false" | "FALSE"));

    let profile = "live-s3-list-dir";
    let store = make_store(profile, &secret_key).await;
    let ep = S3Endpoint::new(
        profile,
        S3EndpointConfig {
            profile_name: profile.to_owned(),
            endpoint_url: Some(endpoint),
            region,
            bucket,
            base_prefix: Some(format!("sumsync-listdir-it-{}", std::process::id())),
            root_path: None,
            access_key_id: access_key,
            path_style,
            allow_insecure_http: true,
            secret_store: store,
        },
    )
    .expect("construct live S3Endpoint")
    .with_job_id("s3-listdir-it");

    ep.probe_root().await.expect("live probe_root");

    let top_file = rel("top.txt");
    let sub_file = rel("sub/a.txt");
    let deep_file = rel("sub/nested/deep.txt");
    for (p, body) in [
        (&top_file, b"top".as_slice()),
        (&sub_file, b"alpha".as_slice()),
        (&deep_file, b"deep".as_slice()),
    ] {
        ep.write_stream(
            "op-listdir",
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
        .expect("seed live S3 object");
    }

    assert!(ep.list_dir(&rel("missing")).await.unwrap().is_none());
    assert!(ep.list_dir(&top_file).await.unwrap().is_none());

    let sub_entries = ep.list_dir(&rel("sub")).await.unwrap().expect("sub exists");
    let mut sub_names: Vec<(String, EntryKind)> = sub_entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind))
        .collect();
    sub_names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        sub_names,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File),
            ("sub/nested".to_owned(), EntryKind::Directory),
        ]
    );

    let root_entries = ep.list_root_dir().await.unwrap();
    let mut root_names: Vec<String> = root_entries
        .iter()
        .map(|e| e.path.as_str().to_owned())
        .collect();
    root_names.sort();
    assert_eq!(root_names, vec!["sub".to_owned(), "top.txt".to_owned()]);

    // Cleanup seeded objects.
    for p in [&deep_file, &sub_file, &top_file] {
        if let Some(entry) = ep.stat(p).await.unwrap() {
            ep.delete_entry_if_unchanged(p, &ExpectedEntryState::from_entry(&entry))
                .await
                .unwrap();
        }
    }
}
