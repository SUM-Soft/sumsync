//! Mocked Microsoft Graph v1.0 tests for resumable 320 KiB chunked uploads,
//! per-chunk `session_expires_ms` refresh, final-chunk source mutation guard (I12),
//! post-upload `QuickXorHash` verification (I9), `429`/`503` `Retry-After` + adaptive
//! chunk downsizing, `416` range recovery, session expiry, and cancel cleanup
//! (`docs/specs/onedrive.md` §5.2, Issue #65).

use std::io::{self, Cursor, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sumsync_model::{
    ContentHash, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy,
};
use sumsync_onedrive::mock::{MockGraphServer, MockResponse, RecordingSleeper};
use sumsync_onedrive::{
    DEFAULT_UPLOAD_CHUNK_SIZE, GraphClientConfig, MIN_ADAPTIVE_CHUNK_SIZE, OneDriveEndpoint,
    OneDriveEndpointConfig, QuickXorHash, StaticTokenProvider, UPLOAD_CHUNK_ALIGNMENT,
    parse_rfc3339_to_unix_ms,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, StorageEndpoint, StorageError,
};
use tokio::io::{AsyncRead, ReadBuf};

const SECRET_TOKEN: &str = "test-chunked-upload-bearer-secret";
const SECRET_UPLOAD_PATH_TOKEN: &str = "SUPER_SECRET_UPLOAD_CAPABILITY_TOKEN_987654";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = (i as u64)
                .wrapping_mul(31)
                .wrapping_add(u64::from(seed).wrapping_mul(131))
                ^ ((i as u64) >> 7);
            (x & 0xFF) as u8
        })
        .collect()
}

fn build_endpoint(
    server: &MockGraphServer,
    chunk_size: usize,
) -> (OneDriveEndpoint, Arc<RecordingSleeper>) {
    let sleeper = Arc::new(RecordingSleeper::new());
    let mut graph_cfg = GraphClientConfig::with_base_url(server.base_url());
    graph_cfg.max_jitter = Duration::ZERO;
    graph_cfg.base_backoff = Duration::from_secs(1);
    graph_cfg.max_retries = 4;
    let cfg = OneDriveEndpointConfig::personal_root("od-personal")
        .with_graph_config(graph_cfg)
        .with_upload_chunk_size(chunk_size);
    let ep = OneDriveEndpoint::with_sleeper(
        cfg,
        Arc::new(StaticTokenProvider::new(SECRET_TOKEN)),
        sleeper.clone(),
    )
    .expect("build OneDriveEndpoint");
    (ep, sleeper)
}

fn upload_session_url(server: &MockGraphServer, suffix: &str) -> String {
    let origin = server
        .base_url()
        .strip_suffix("/v1.0")
        .expect("mock base_url ends with /v1.0");
    format!("{origin}/up/{SECRET_UPLOAD_PATH_TOKEN}/{suffix}?sig=secret-sig-value")
}

fn drive_item_json(
    id: &str,
    name: &str,
    size: u64,
    etag: &str,
    mtime_rfc3339: &str,
    quickxor: Option<&str>,
) -> Value {
    let file_obj = match quickxor {
        Some(qx) => json!({ "hashes": { "quickXorHash": qx } }),
        None => json!({}),
    };
    json!({
        "id": id,
        "name": name,
        "size": size,
        "eTag": etag,
        "cTag": "\"ctag-final\"",
        "file": file_obj,
        "fileSystemInfo": {
            "lastModifiedDateTime": mtime_rfc3339
        }
    })
}

fn parse_content_range_header(raw: &str) -> (u64, u64, u64) {
    let rest = raw
        .strip_prefix("bytes ")
        .expect("Content-Range must start with 'bytes '");
    let (range_part, total_part) = rest.split_once('/').expect("Content-Range must have '/'");
    let (start_part, end_part) = range_part
        .split_once('-')
        .expect("Content-Range must have '-'");
    (
        start_part.parse().expect("start"),
        end_part.parse().expect("end"),
        total_part.parse().expect("total"),
    )
}

/// Async reader that yields `prefix` bytes and then fails with `error_kind` (used to test
/// cancellation / I/O failures mid-stream).
struct FailingAfterBytesReader {
    data: Vec<u8>,
    pos: usize,
    fail_kind: ErrorKind,
    fail_msg: String,
}

impl AsyncRead for FailingAfterBytesReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.data.len() {
            let n = (self.data.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(Err(io::Error::new(self.fail_kind, self.fail_msg.clone())))
    }
}

// ============================================================================
// 1. Multi-Chunk Upload (New + Overwrite), Expiry Refresh Per Checkpoint & I9
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn multi_chunk_upload_new_and_overwrite_refreshes_expiry_per_checkpoint_and_verifies_quickxor()
 {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    // 2 * 320 KiB + 12,345 bytes -> 3 chunks: 320 KiB, 320 KiB, 12,345 B.
    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 12_345, 7);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-10T10:20:30.456Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Docs/archive.bin");

    let session_url = upload_session_url(&server, "s1");
    let t0 = "2026-06-10T11:00:00Z";
    let t1 = "2026-06-10T11:15:00Z";
    let t2 = "2026-06-10T11:30:00Z";
    let t1_ms = parse_rfc3339_to_unix_ms(t1).unwrap();
    let t2_ms = parse_rfc3339_to_unix_ms(t2).unwrap();

    // 1. createUploadSession (new file -> conflictBehavior: fail).
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": t0,
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 1 -> 202 Accepted with extended expiry t1.
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t1,
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    // 3. Chunk 2 -> 202 Accepted with extended expiry t2.
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t2,
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    // 4. Chunk 3 (final) -> 201 Created with matching QuickXorHash.
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-new-1",
            "archive.bin",
            total_size,
            "\"etag-created\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let checkpoints: Arc<Mutex<Vec<(u64, i64, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cp_clone = Arc::clone(&checkpoints);
    let pre_commit_saw_put_count = Arc::new(AtomicUsize::new(usize::MAX));
    let pre_commit_put_clone = Arc::clone(&pre_commit_saw_put_count);
    let cp_count = Arc::new(AtomicUsize::new(0));
    let cp_count_for_cp = Arc::clone(&cp_count);
    let cp_count_for_hook = Arc::clone(&cp_count);

    let receipt = endpoint
        .write_stream(
            "op-multi-new",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::new(move |ctx| {
                // Secret hygiene: ResumeContext Debug must never leak the upload URL token.
                let dbg = format!("{ctx:?}");
                assert!(!dbg.contains(SECRET_UPLOAD_PATH_TOKEN));
                assert!(!dbg.contains("secret-sig-value"));
                cp_clone.lock().unwrap().push((
                    ctx.bytes_transferred,
                    ctx.session_expires_ms,
                    ctx.upload_session_url.expose_secret().to_owned(),
                ));
                cp_count_for_cp.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            }),
            PreCommitHook::new(move || {
                // Must run strictly AFTER the 2 non-final checkpoints and BEFORE final chunk PUT.
                let seen_checkpoints = cp_count_for_hook.load(Ordering::SeqCst);
                pre_commit_put_clone.store(seen_checkpoints, Ordering::SeqCst);
                async { Ok(None) }
            }),
        )
        .await
        .expect("multi-chunk upload succeeds");

    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash.as_ref(), Some(&expected_qx));
    assert_eq!(receipt.entry.etag.as_deref(), Some("\"etag-created\""));
    assert_eq!(receipt.entry.mtime_ms, mtime_ms);
    assert_eq!(pre_commit_saw_put_count.load(Ordering::SeqCst), 2);

    // Verify per-chunk expiry refresh persisted at EVERY checkpoint.
    let cps = checkpoints.lock().unwrap().clone();
    assert_eq!(cps.len(), 2);
    assert_eq!(cps[0].0, UPLOAD_CHUNK_ALIGNMENT as u64);
    assert_eq!(cps[0].1, t1_ms);
    assert_eq!(cps[0].2, session_url);
    assert_eq!(cps[1].0, (2 * UPLOAD_CHUNK_ALIGNMENT) as u64);
    assert_eq!(cps[1].1, t2_ms);
    assert!(cps[1].1 > cps[0].1);

    // Inspect recorded HTTP requests and reassembled payload.
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(
        reqs[0].path,
        "/v1.0/me/drive/root:/Docs/archive.bin:/createUploadSession"
    );
    assert_eq!(
        reqs[0].header("authorization"),
        Some("Bearer test-chunked-upload-bearer-secret")
    );
    assert!(reqs[0].header("if-match").is_none());
    let create_body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(
        create_body["item"]["@microsoft.graph.conflictBehavior"],
        json!("fail")
    );
    assert_eq!(
        create_body["item"]["fileSystemInfo"]["lastModifiedDateTime"],
        json!(mtime_str)
    );

    let mut reassembled = Vec::new();
    for (idx, req) in reqs[1..].iter().enumerate() {
        assert_eq!(req.method, "PUT");
        assert!(
            req.header("authorization").is_none(),
            "pre-authenticated uploadUrl PUT must NOT send Authorization header"
        );
        let (start, end, tot) =
            parse_content_range_header(req.header("content-range").expect("Content-Range"));
        assert_eq!(tot, total_size);
        assert_eq!(end - start + 1, req.body.len() as u64);
        if idx < 2 {
            assert_eq!(
                req.body.len() % UPLOAD_CHUNK_ALIGNMENT,
                0,
                "every non-final chunk must be a multiple of 320 KiB"
            );
        }
        reassembled.extend_from_slice(&req.body);
    }
    assert_eq!(reassembled, payload);

    // Now test OVERWRITE of an exact-multiple-of-320 KiB file (`2 * 320 KiB`) with `If-Match`.
    server.reset_recorded();
    let exact_payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT, 42);
    let exact_size = exact_payload.len() as u64;
    let exact_qx = QuickXorHash::digest(&exact_payload);
    let session_url2 = upload_session_url(&server, "s2");

    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url2,
        "expirationDateTime": t0,
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t1,
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    server.enqueue(MockResponse::ok_json(&drive_item_json(
        "item-existing-1",
        "archive.bin",
        exact_size,
        "\"etag-v2\"",
        mtime_str,
        Some(&exact_qx.value),
    )));

    let expected_existing = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(total_size),
        mtime_ms: Some(mtime_ms),
        file_id: Some("item-existing-1".to_owned()),
        etag: Some("\"etag-v1\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };

    let receipt2 = endpoint
        .write_stream(
            "op-multi-overwrite",
            &path,
            exact_size,
            mtime_ms,
            Box::pin(Cursor::new(exact_payload.clone())),
            Some(&expected_existing),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(exact_qx.clone()),
        )
        .await
        .expect("overwrite exact-multiple upload succeeds");

    assert_eq!(receipt2.bytes_written, exact_size);
    assert_eq!(receipt2.verified_hash, Some(exact_qx));
    assert_eq!(receipt2.entry.etag.as_deref(), Some("\"etag-v2\""));

    let reqs2 = server.recorded_requests();
    assert_eq!(
        reqs2.len(),
        3,
        "exact 2 * 320 KiB file sends 1 POST + 2 PUTs (no 0-byte chunk)"
    );
    assert_eq!(
        reqs2[0].path,
        "/v1.0/me/drive/items/item-existing-1/createUploadSession"
    );
    assert_eq!(reqs2[0].header("if-match"), Some("\"etag-v1\""));
    let body2: Value = serde_json::from_slice(&reqs2[0].body).unwrap();
    assert_eq!(
        body2["item"]["@microsoft.graph.conflictBehavior"],
        json!("replace")
    );
    assert_eq!(
        body2["item"]["fileSystemInfo"]["lastModifiedDateTime"],
        json!(mtime_str)
    );
    assert_eq!(
        [reqs2[1].body.as_slice(), reqs2[2].body.as_slice()].concat(),
        exact_payload
    );
}

// ============================================================================
// 2. Resume Mid-File (`nextExpectedRanges` Query + Advance + Behind Guard)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn resume_mid_file_queries_next_expected_ranges_and_completes_verified() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 4096, 13);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-11T08:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Video/clip.bin");
    let resume_url = upload_session_url(&server, "resume-1");
    let t_old = parse_rfc3339_to_unix_ms("2026-06-11T09:00:00Z").unwrap();
    let t_query = "2026-06-11T09:10:00Z";
    let t_chunk2 = "2026-06-11T09:20:00Z";
    let t_query_ms = parse_rfc3339_to_unix_ms(t_query).unwrap();
    let t_chunk2_ms = parse_rfc3339_to_unix_ms(t_chunk2).unwrap();

    // Case A: Runner-style resume — caller already skipped chunk 1 (320 KiB) and passes
    // `ResumeContext { bytes_transferred: 320 KiB }` + `PreCommitHook::with_hash(full_qx)`.
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": t_query,
        "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t_chunk2,
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-clip",
            "clip.bin",
            total_size,
            "\"etag-clip\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let checkpoints: Arc<Mutex<Vec<(u64, i64)>>> = Arc::new(Mutex::new(Vec::new()));
    let cp_clone = Arc::clone(&checkpoints);

    let receipt = endpoint
        .write_stream(
            "op-resume-mid",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload[UPLOAD_CHUNK_ALIGNMENT..].to_vec())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(ResumeContext {
                upload_session_url: SecretString::from(resume_url.clone()),
                bytes_transferred: UPLOAD_CHUNK_ALIGNMENT as u64,
                session_expires_ms: t_old,
            }),
            CheckpointCallback::new(move |ctx| {
                cp_clone
                    .lock()
                    .unwrap()
                    .push((ctx.bytes_transferred, ctx.session_expires_ms));
                async { Ok(()) }
            }),
            PreCommitHook::with_hash(expected_qx.clone()),
        )
        .await
        .expect("mid-file resume succeeds");

    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx.clone()));

    let reqs = server.recorded_requests();
    assert_eq!(
        reqs.len(),
        3,
        "1 GET status + 2 remaining PUTs (no createUploadSession)"
    );
    assert_eq!(reqs[0].method, "GET");
    assert!(reqs[0].header("authorization").is_none());
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(
        reqs[1].header("content-range"),
        Some(
            format!(
                "bytes {}-{}/{}",
                UPLOAD_CHUNK_ALIGNMENT,
                2 * UPLOAD_CHUNK_ALIGNMENT - 1,
                total_size
            )
            .as_str()
        )
    );
    assert_eq!(
        reqs[1].body,
        payload[UPLOAD_CHUNK_ALIGNMENT..2 * UPLOAD_CHUNK_ALIGNMENT]
    );
    assert_eq!(reqs[2].method, "PUT");
    assert_eq!(reqs[2].body, payload[2 * UPLOAD_CHUNK_ALIGNMENT..]);

    let cps = checkpoints.lock().unwrap().clone();
    assert_eq!(
        cps,
        vec![
            (UPLOAD_CHUNK_ALIGNMENT as u64, t_query_ms),
            ((2 * UPLOAD_CHUNK_ALIGNMENT) as u64, t_chunk2_ms),
        ]
    );

    // Case B: Server `nextExpectedRanges` is AHEAD of `bytes_transferred` (e.g. bytes_transferred = 0,
    // server already has chunk 1) -> hashes & skips [0..320 KiB), uploads remaining chunks, verifies I9!
    server.reset_recorded();
    let resume_url2 = upload_session_url(&server, "resume-ahead");
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": t_query,
        "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t_chunk2,
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-clip-2",
            "clip.bin",
            total_size,
            "\"etag-clip-2\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let receipt_ahead = endpoint
        .write_stream(
            "op-resume-ahead",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(ResumeContext {
                upload_session_url: SecretString::from(resume_url2),
                bytes_transferred: 0,
                session_expires_ms: t_old,
            }),
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("server-ahead resume succeeds with full QuickXorHash verification");
    assert_eq!(receipt_ahead.verified_hash, Some(expected_qx));
    assert_eq!(server.request_count(), 3);

    // Case C: Server `nextExpectedRanges` is BEHIND `bytes_transferred` -> fail closed with
    // PreconditionFailed and best-effort DELETE uploadUrl (never upload shifted bytes).
    server.reset_recorded();
    let resume_url3 = upload_session_url(&server, "resume-behind");
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": t_query,
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE uploadUrl

    let err = endpoint
        .write_stream(
            "op-resume-behind",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload[UPLOAD_CHUNK_ALIGNMENT..].to_vec())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(ResumeContext {
                upload_session_url: SecretString::from(resume_url3),
                bytes_transferred: UPLOAD_CHUNK_ALIGNMENT as u64,
                session_expires_ms: t_old,
            }),
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("server behind stream offset must fail closed");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path: ref p, .. } if *p == path
    ));
    let reqs3 = server.recorded_requests();
    assert_eq!(reqs3.len(), 2);
    assert_eq!(reqs3[0].method, "GET");
    assert_eq!(reqs3[1].method, "DELETE");
    assert!(reqs3[1].header("authorization").is_none());
}

// ============================================================================
// 3. Session Expiry: Clean Restart at Offset 0 & Fail-Closed at Non-Zero Offset
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn session_expiry_restarts_cleanly_at_offset_zero_and_fails_closed_at_nonzero_offset() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 777, 99);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-12T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Docs/expired.bin");

    let expired_url = upload_session_url(&server, "expired-old");
    let fresh_url = upload_session_url(&server, "fresh-new");
    let t_fresh0 = "2026-06-12T01:00:00Z";
    let t_fresh1 = "2026-06-12T01:20:00Z";
    let t_fresh1_ms = parse_rfc3339_to_unix_ms(t_fresh1).unwrap();

    // Case A: Expired session (404 on GET) with `bytes_transferred == 0` -> restarts cleanly
    // via `POST .../createUploadSession` and completes full verified upload!
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Upload session expired",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": fresh_url,
        "expirationDateTime": t_fresh0,
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t_fresh1,
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-fresh",
            "expired.bin",
            total_size,
            "\"etag-fresh\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let captured_cp: Arc<Mutex<Vec<(String, u64, i64)>>> = Arc::new(Mutex::new(Vec::new()));
    let cp_clone = Arc::clone(&captured_cp);

    let receipt = endpoint
        .write_stream(
            "op-expired-restart",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(ResumeContext {
                upload_session_url: SecretString::from(expired_url.clone()),
                bytes_transferred: 0,
                session_expires_ms: 1_000,
            }),
            CheckpointCallback::new(move |ctx| {
                cp_clone.lock().unwrap().push((
                    ctx.upload_session_url.expose_secret().to_owned(),
                    ctx.bytes_transferred,
                    ctx.session_expires_ms,
                ));
                async { Ok(()) }
            }),
            PreCommitHook::noop(),
        )
        .await
        .expect("expired session at offset 0 must restart cleanly");

    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx.clone()));

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(
        reqs[1].path,
        "/v1.0/me/drive/root:/Docs/expired.bin:/createUploadSession"
    );
    assert_eq!(reqs[2].method, "PUT");
    assert_eq!(reqs[3].method, "PUT");

    let cps = captured_cp.lock().unwrap().clone();
    assert_eq!(
        cps,
        vec![(fresh_url, UPLOAD_CHUNK_ALIGNMENT as u64, t_fresh1_ms)]
    );

    // Case B: Expired session (410 Gone on GET) with `bytes_transferred > 0` -> fails closed
    // with PreconditionFailed so caller restarts from offset 0 without shifted bytes.
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::GONE,
        "itemNotFound",
        "Upload session expired",
    ));
    let err = endpoint
        .write_stream(
            "op-expired-nonzero",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload[UPLOAD_CHUNK_ALIGNMENT..].to_vec())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(ResumeContext {
                upload_session_url: SecretString::from(expired_url),
                bytes_transferred: UPLOAD_CHUNK_ALIGNMENT as u64,
                session_expires_ms: 1_000,
            }),
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("expired session with non-zero offset cannot rewind stream");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path: ref p, .. } if *p == path
    ));
    assert_eq!(server.request_count(), 1);
    assert!(!err.to_string().contains(SECRET_UPLOAD_PATH_TOKEN));

    // Case C: Session expires on chunk 0 PUT (HTTP 404 before any checkpoint) -> cleanly
    // restarts via a fresh createUploadSession and completes!
    server.reset_recorded();
    let dead_url = upload_session_url(&server, "dead-chunk0");
    let reborn_url = upload_session_url(&server, "reborn-chunk0");
    let small = b"small-file-restarted-cleanly".to_vec();
    let small_qx = QuickXorHash::digest(&small);

    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": dead_url,
        "expirationDateTime": t_fresh0,
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Session expired immediately",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": reborn_url,
        "expirationDateTime": t_fresh1,
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-reborn",
            "expired.bin",
            small.len() as u64,
            "\"etag-reborn\"",
            mtime_str,
            Some(&small_qx.value),
        ),
    ));

    let receipt_reborn = endpoint
        .write_stream(
            "op-chunk0-expired",
            &path,
            small.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(small.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("chunk 0 404 session expiry restarts cleanly");
    assert_eq!(receipt_reborn.verified_hash, Some(small_qx));
    assert_eq!(server.request_count(), 4);
}

// ============================================================================
// 4. Final-Chunk Source Mutation Guard (I12): Abort Before Final PUT + DELETE
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn final_chunk_source_mutation_guard_aborts_before_transmit_and_deletes_upload_session() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    // 2 * 320 KiB + 5,000 bytes -> 3 chunks.
    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 5_000, 21);
    let total_size = payload.len() as u64;
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-06-13T12:00:00Z").unwrap();
    let path = rel("Work/mutable.bin");
    let session_url = upload_session_url(&server, "mutate-abort");

    // 1. createUploadSession
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2026-06-13T13:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 1 -> 202
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-13T13:10:00Z",
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    // 3. Chunk 2 -> 202
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-13T13:20:00Z",
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    // 4. Expected cleanup DELETE uploadUrl (NO Chunk 3 PUT!)
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));

    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_ran_clone = Arc::clone(&hook_ran);
    let mut_path = path.clone();

    let err = endpoint
        .write_stream(
            "op-final-mutation",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(move || {
                hook_ran_clone.store(true, Ordering::SeqCst);
                async move {
                    Err(StorageError::PreconditionFailed {
                        path: mut_path,
                        reason: "source modified during read (size/mtime/etag changed)".to_owned(),
                    })
                }
            }),
        )
        .await
        .expect_err("source mutation must abort upload before final chunk");

    assert!(hook_ran.load(Ordering::SeqCst));
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path: ref p, .. } if *p == path
    ));

    let reqs = server.recorded_requests();
    assert_eq!(
        reqs.len(),
        4,
        "must send POST + 2 non-final PUTs + DELETE uploadUrl (NEVER final chunk PUT)"
    );
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(reqs[2].method, "PUT");
    assert_eq!(reqs[3].method, "DELETE");
    assert!(reqs[3].header("authorization").is_none());

    // Source truncated mid-read -> final chunk NEVER sent, DELETE uploadUrl IS sent.
    server.reset_recorded();
    let trunc_url = upload_session_url(&server, "trunc-abort");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": trunc_url,
        "expirationDateTime": "2026-06-13T13:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-13T13:10:00Z",
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE

    let err_trunc = endpoint
        .write_stream(
            "op-source-truncated",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(
                payload[..UPLOAD_CHUNK_ALIGNMENT + 100].to_vec(),
            )),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("truncated source must abort");
    assert!(matches!(
        err_trunc,
        StorageError::VerificationMismatch { .. }
    ));
    let reqs_trunc = server.recorded_requests();
    assert_eq!(reqs_trunc.len(), 3);
    assert_eq!(reqs_trunc[2].method, "DELETE");

    // Source grew beyond total_size mid-read -> final chunk NEVER sent, DELETE uploadUrl IS sent.
    server.reset_recorded();
    let grow_url = upload_session_url(&server, "grow-abort");
    let mut grown = payload[..1024].to_vec();
    grown.extend_from_slice(b"EXTRA_BYTES");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": grow_url,
        "expirationDateTime": "2026-06-13T13:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE

    let err_grow = endpoint
        .write_stream(
            "op-source-grew",
            &path,
            1024,
            mtime_ms,
            Box::pin(Cursor::new(grown)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("grown source must abort before final chunk");
    assert!(matches!(
        err_grow,
        StorageError::VerificationMismatch { .. }
    ));
    let reqs_grow = server.recorded_requests();
    assert_eq!(
        reqs_grow.len(),
        2,
        "POST + DELETE only (no final chunk PUT)"
    );
    assert_eq!(reqs_grow[1].method, "DELETE");
}

// ============================================================================
// 5. Post-Upload QuickXorHash Verification (I9): Mismatch & Missing Hash
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn post_upload_quickxor_hash_mismatch_and_missing_hash_return_verification_mismatch() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(4096, 55);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let wrong_qx = QuickXorHash::digest(b"completely different corrupted bytes");
    let mtime_str = "2026-06-14T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Docs/verify.bin");

    // Case A: Graph returns wrong file.hashes.quickXorHash -> VerificationMismatch.
    let s1 = upload_session_url(&server, "hash-bad");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": s1,
        "expirationDateTime": "2026-06-14T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-bad-hash",
            "verify.bin",
            total_size,
            "\"etag-1\"",
            mtime_str,
            Some(&wrong_qx.value),
        ),
    ));

    let err = endpoint
        .write_stream(
            "op-hash-mismatch",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("hash mismatch must fail with VerificationMismatch");
    assert!(matches!(
        err,
        StorageError::VerificationMismatch {
            path: ref p,
            ref expected,
            ref actual,
        } if *p == path && *expected == expected_qx.value && *actual == wrong_qx.value
    ));

    // Case B: Graph omits file.hashes.quickXorHash -> VerificationMismatch.
    let s2 = upload_session_url(&server, "hash-missing");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": s2,
        "expirationDateTime": "2026-06-14T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-no-hash",
            "verify.bin",
            total_size,
            "\"etag-2\"",
            mtime_str,
            None,
        ),
    ));

    let err_missing = endpoint
        .write_stream(
            "op-hash-missing",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("missing quickXorHash must fail with VerificationMismatch");
    assert!(matches!(
        err_missing,
        StorageError::VerificationMismatch { path: p, .. } if p == path
    ));

    // Case C: PreCommitHook returns QuickXor hash differing from streamed bytes -> abort BEFORE
    // sending final chunk and DELETE uploadUrl.
    server.reset_recorded();
    let s3 = upload_session_url(&server, "hook-hash-mismatch");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": s3,
        "expirationDateTime": "2026-06-14T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE

    let err_hook_hash = endpoint
        .write_stream(
            "op-hook-hash-mismatch",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(
                ContentHash::new(HashAlgorithm::QuickXor, wrong_qx.value).unwrap(),
            ),
        )
        .await
        .expect_err("pre-commit hash disagreement must abort before final PUT");
    assert!(matches!(
        err_hook_hash,
        StorageError::VerificationMismatch { .. }
    ));
    let reqs3 = server.recorded_requests();
    assert_eq!(
        reqs3.len(),
        2,
        "POST + DELETE only (final chunk never sent)"
    );
    assert_eq!(reqs3[1].method, "DELETE");
}

// ============================================================================
// 6. Session Create 412 / 409, No Unconditional Overwrite & Chunk Alignment
// ============================================================================

#[tokio::test]
async fn session_create_412_409_no_unconditional_overwrite_and_chunk_size_validation() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = b"conditional-upload-payload".to_vec();
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-06-15T00:00:00Z").unwrap();
    let path = rel("Docs/conditional.txt");

    // 1. 412 Precondition Failed on createUploadSession -> PreconditionFailed, zero chunk PUTs.
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "ETag does not match current version",
    ));
    let expected_overwrite = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(10),
        mtime_ms: Some(mtime_ms),
        file_id: Some("item-412".to_owned()),
        etag: Some("\"stale-etag\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    let err_412 = endpoint
        .write_stream(
            "op-412",
            &path,
            payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&expected_overwrite),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("412 on createUploadSession must fail");
    assert!(matches!(err_412, StorageError::PreconditionFailed { path: p, .. } if p == path));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].header("if-match"), Some("\"stale-etag\""));

    // 2. 409 Conflict on createUploadSession (absent target raced) -> PreconditionFailed.
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Item already exists",
    ));
    let err_409 = endpoint
        .write_stream(
            "op-409",
            &path,
            payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("409 on createUploadSession must fail");
    assert!(matches!(err_409, StorageError::PreconditionFailed { path: p, .. } if p == path));
    assert_eq!(server.request_count(), 1);

    // 3. expected_target == None -> refused locally with ZERO HTTP requests.
    server.reset_recorded();
    let err_none = endpoint
        .write_stream(
            "op-unconditional",
            &path,
            payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(payload)),
            None,
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("unconditional write_stream must be refused");
    assert!(matches!(err_none, StorageError::PreconditionFailed { .. }));
    assert_eq!(server.request_count(), 0);

    // 4. Default chunk size is 32 * 320 KiB = 10 MiB; non-320 KiB sizes rejected on construction.
    assert_eq!(DEFAULT_UPLOAD_CHUNK_SIZE, 32 * 320 * 1024);
    assert_eq!(MIN_ADAPTIVE_CHUNK_SIZE, 4 * 320 * 1024);
    let bad_cfg = OneDriveEndpointConfig::personal_root("od-bad")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()))
        .with_upload_chunk_size(100_000);
    assert!(matches!(
        OneDriveEndpoint::new(bad_cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN))),
        Err(StorageError::Permanent(_))
    ));
}

// ============================================================================
// 7. `429`/`503` Retry-After During Chunk PUTs + Adaptive Downsizing to 4 * 320 KiB
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chunk_put_429_503_honors_retry_after_and_adapts_chunk_size_down_to_floor() {
    let server = MockGraphServer::start().await;
    // Start at 8 * 320 KiB (2.56 MiB); floor is 4 * 320 KiB (1.28 MiB).
    let (endpoint, sleeper) = build_endpoint(&server, 8 * UPLOAD_CHUNK_ALIGNMENT);

    // Total 9 * 320 KiB (2.88 MiB):
    // - Attempt 1 tries 8 * 320 KiB -> 429 Retry-After: 3 -> halves to 4 * 320 KiB!
    // - Attempt 2 sends 4 * 320 KiB (0..4) -> 202 Accepted!
    // - Attempt 3 sends 4 * 320 KiB (4..8) -> 503 Retry-After: 2 -> floor holds at 4 * 320 KiB!
    // - Attempt 4 retries 4 * 320 KiB (4..8) -> 202 Accepted!
    // - Attempt 5 sends final 1 * 320 KiB (8..9) -> 201 Created!
    let payload = deterministic_payload(9 * UPLOAD_CHUNK_ALIGNMENT, 77);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-16T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Media/throttled.bin");
    let session_url = upload_session_url(&server, "throttle-adapt");

    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2026-06-16T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::throttled(
        StatusCode::TOO_MANY_REQUESTS,
        Some("3"),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-16T01:10:00Z",
            "nextExpectedRanges": [format!("{}-", 4 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    server.enqueue(MockResponse::throttled(
        StatusCode::SERVICE_UNAVAILABLE,
        Some("2"),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-16T01:20:00Z",
            "nextExpectedRanges": [format!("{}-", 8 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-throttled",
            "throttled.bin",
            total_size,
            "\"etag-ok\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let receipt = endpoint
        .write_stream(
            "op-throttle",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("throttled chunked upload must recover and adapt chunk size");

    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx));
    assert_eq!(
        sleeper.delays(),
        vec![Duration::from_secs(3), Duration::from_secs(2)]
    );

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 6);
    // PUT 1: initial 8 * 320 KiB (throttled with 429)
    assert_eq!(reqs[1].body.len(), 8 * UPLOAD_CHUNK_ALIGNMENT);
    // PUT 2: adapted down to 4 * 320 KiB = 1.28 MiB (202)
    assert_eq!(reqs[2].body.len(), MIN_ADAPTIVE_CHUNK_SIZE);
    // PUT 3: 4 * 320 KiB (throttled with 503)
    assert_eq!(reqs[3].body.len(), MIN_ADAPTIVE_CHUNK_SIZE);
    // PUT 4: floor holds at 4 * 320 KiB (202)
    assert_eq!(reqs[4].body.len(), MIN_ADAPTIVE_CHUNK_SIZE);
    // PUT 5: final 1 * 320 KiB (201)
    assert_eq!(reqs[5].body.len(), UPLOAD_CHUNK_ALIGNMENT);

    let reassembled = [
        reqs[2].body.as_slice(),
        reqs[4].body.as_slice(),
        reqs[5].body.as_slice(),
    ]
    .concat();
    assert_eq!(reassembled, payload);
}

// ============================================================================
// 8. `416 Range Not Satisfiable` Recovery via `GET uploadUrl` (`nextExpectedRanges`)
// ============================================================================

#[tokio::test]
async fn chunk_put_416_range_recovery_resyncs_via_next_expected_ranges() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 8192, 33);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-17T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Sync/recover416.bin");
    let session_url = upload_session_url(&server, "recover-416");
    let t_recover = "2026-06-17T01:15:00Z";
    let t_chunk2 = "2026-06-17T01:30:00Z";
    let t_recover_ms = parse_rfc3339_to_unix_ms(t_recover).unwrap();
    let t_chunk2_ms = parse_rfc3339_to_unix_ms(t_chunk2).unwrap();

    // 1. createUploadSession
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2026-06-17T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 1 PUT -> 416 Range Not Satisfiable (server already has [0..320 KiB))
    server.enqueue(MockResponse::graph_error(
        StatusCode::RANGE_NOT_SATISFIABLE,
        "invalidRange",
        "The uploaded fragment has already been received",
    ));
    // 3. Recovery GET uploadUrl -> nextExpectedRanges: ["327680-"] + refreshed expiry
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": t_recover,
        "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
    })));
    // 4. Chunk 2 PUT (320 KiB..640 KiB) -> 202 Accepted
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": t_chunk2,
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    // 5. Chunk 3 PUT (final) -> 201 Created
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-416",
            "recover416.bin",
            total_size,
            "\"etag-416\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let checkpoints: Arc<Mutex<Vec<(u64, i64)>>> = Arc::new(Mutex::new(Vec::new()));
    let cp_clone = Arc::clone(&checkpoints);

    let receipt = endpoint
        .write_stream(
            "op-416",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::new(move |ctx| {
                cp_clone
                    .lock()
                    .unwrap()
                    .push((ctx.bytes_transferred, ctx.session_expires_ms));
                async { Ok(()) }
            }),
            PreCommitHook::noop(),
        )
        .await
        .expect("416 range recovery must succeed");

    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx));

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(reqs[2].method, "GET");
    assert!(reqs[2].header("authorization").is_none());
    assert_eq!(reqs[3].method, "PUT");
    assert_eq!(
        reqs[3].body,
        payload[UPLOAD_CHUNK_ALIGNMENT..2 * UPLOAD_CHUNK_ALIGNMENT]
    );
    assert_eq!(reqs[4].method, "PUT");
    assert_eq!(reqs[4].body, payload[2 * UPLOAD_CHUNK_ALIGNMENT..]);

    let cps = checkpoints.lock().unwrap().clone();
    assert_eq!(
        cps,
        vec![
            (UPLOAD_CHUNK_ALIGNMENT as u64, t_recover_ms),
            ((2 * UPLOAD_CHUNK_ALIGNMENT) as u64, t_chunk2_ms),
        ]
    );
}

// ============================================================================
// 9. Upload-Session Cleanup on Cancel & Preserving Checkpointed Sessions
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn upload_session_cleanup_on_cancel_and_preserves_checkpointed_resumable_session() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-06-18T00:00:00Z").unwrap();
    let path = rel("Docs/cancel.bin");

    // 1. Explicit `cancel_upload_session` sends pre-authenticated DELETE and is idempotent on 404.
    let explicit_url = SecretString::from(upload_session_url(&server, "explicit-cancel"));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    endpoint
        .cancel_upload_session(&explicit_url)
        .await
        .expect("204 cancel succeeds");
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Already deleted",
    ));
    endpoint
        .cancel_upload_session(&explicit_url)
        .await
        .expect("404 cancel is idempotent");
    let explicit_reqs = server.recorded_requests();
    assert_eq!(explicit_reqs.len(), 2);
    assert_eq!(explicit_reqs[0].method, "DELETE");
    assert!(explicit_reqs[0].header("authorization").is_none());

    // 2. Cancelled mid-read BEFORE any chunk checkpoint -> best-effort DELETE uploadUrl cleans up.
    server.reset_recorded();
    let cancel_early_url = upload_session_url(&server, "cancel-before-cp");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": cancel_early_url,
        "expirationDateTime": "2026-06-18T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE

    let reader_early: BoxAsyncRead = Box::pin(FailingAfterBytesReader {
        data: vec![0xAA; 1024],
        pos: 0,
        fail_kind: ErrorKind::Interrupted,
        fail_msg: "transfer cancelled".to_owned(),
    });

    let err_early = endpoint
        .write_stream(
            "op-cancel-early",
            &path,
            (2 * UPLOAD_CHUNK_ALIGNMENT) as u64,
            mtime_ms,
            reader_early,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("early cancel must return error");
    assert!(matches!(err_early, StorageError::Transient(_)));
    let reqs_early = server.recorded_requests();
    assert_eq!(reqs_early.len(), 2);
    assert_eq!(reqs_early[0].method, "POST");
    assert_eq!(reqs_early[1].method, "DELETE");
    assert!(reqs_early[1].header("authorization").is_none());

    // 3. Cooperative cancel AFTER chunk 1 checkpointed -> preserves uploadUrl (NO DELETE) so
    //    the runner's persisted `resumable` row can resume on the next run!
    server.reset_recorded();
    let cancel_after_cp_url = upload_session_url(&server, "cancel-after-cp");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": cancel_after_cp_url,
        "expirationDateTime": "2026-06-18T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-18T01:15:00Z",
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));

    let reader_after_cp: BoxAsyncRead = Box::pin(FailingAfterBytesReader {
        data: vec![0xBB; UPLOAD_CHUNK_ALIGNMENT + 128],
        pos: 0,
        fail_kind: ErrorKind::Interrupted,
        fail_msg: "transfer cancelled after chunk 1".to_owned(),
    });

    let cp_called = Arc::new(AtomicBool::new(false));
    let cp_called_clone = Arc::clone(&cp_called);

    let err_after_cp = endpoint
        .write_stream(
            "op-cancel-after-cp",
            &path,
            (2 * UPLOAD_CHUNK_ALIGNMENT) as u64,
            mtime_ms,
            reader_after_cp,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::new(move |_| {
                cp_called_clone.store(true, Ordering::SeqCst);
                async { Ok(()) }
            }),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("cancel on chunk 2 must return error");
    assert!(matches!(err_after_cp, StorageError::Transient(_)));
    assert!(cp_called.load(Ordering::SeqCst));

    let reqs_after_cp = server.recorded_requests();
    assert_eq!(
        reqs_after_cp.len(),
        2,
        "POST + chunk 1 PUT only (must NOT DELETE checkpointed resumable session)"
    );
    assert_eq!(reqs_after_cp[0].method, "POST");
    assert_eq!(reqs_after_cp[1].method, "PUT");

    // 4. Transient `PreCommitHook` abort (e.g. LeaseLost I12 / cooperative cancel / transient
    //    source.stat()) AFTER a chunk checkpoint -> NEVER sends final chunk AND preserves the
    //    checkpointed upload session (NO DELETE uploadUrl)!
    server.reset_recorded();
    let precommit_transient_url = upload_session_url(&server, "precommit-transient-after-cp");
    let two_chunk_payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 2048, 88);
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": precommit_transient_url,
        "expirationDateTime": "2026-06-18T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-18T01:15:00Z",
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));

    let err_precommit_transient = endpoint
        .write_stream(
            "op-precommit-lease-lost",
            &path,
            two_chunk_payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(two_chunk_payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::Transient(
                    "lease lost before target commit".to_owned(),
                ))
            }),
        )
        .await
        .expect_err("transient PreCommitHook abort must return error");
    assert!(matches!(
        err_precommit_transient,
        StorageError::Transient(_)
    ));
    let reqs_precommit_transient = server.recorded_requests();
    assert_eq!(
        reqs_precommit_transient.len(),
        2,
        "POST + chunk 1 PUT only (must NOT send final chunk or DELETE checkpointed session on Transient PreCommitHook)"
    );
    assert_eq!(reqs_precommit_transient[0].method, "POST");
    assert_eq!(reqs_precommit_transient[1].method, "PUT");

    // 5. Transient `PreCommitHook` abort BEFORE any checkpoint (single-chunk file) -> DOES clean
    //    up the uncheckpointed upload session via DELETE uploadUrl and never sends the final chunk.
    server.reset_recorded();
    let precommit_single_url = upload_session_url(&server, "precommit-transient-no-cp");
    let single_payload = b"single-chunk-cancelled-before-commit".to_vec();
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": precommit_single_url,
        "expirationDateTime": "2026-06-18T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // DELETE

    let err_single = endpoint
        .write_stream(
            "op-precommit-single-cancel",
            &path,
            single_payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(single_payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(StorageError::Transient(
                    "cancelled before target commit".to_owned(),
                ))
            }),
        )
        .await
        .expect_err("single-chunk transient PreCommitHook abort must return error");
    assert!(matches!(err_single, StorageError::Transient(_)));
    let reqs_single = server.recorded_requests();
    assert_eq!(
        reqs_single.len(),
        2,
        "POST + DELETE only (no final chunk PUT, orphaned uncheckpointed session cleaned up)"
    );
    assert_eq!(reqs_single[0].method, "POST");
    assert_eq!(reqs_single[1].method, "DELETE");
    assert!(reqs_single[1].header("authorization").is_none());

    // 6. Unexpected `2xx` chunk PUT status (e.g. `204 No Content`) must NOT panic; returns
    //    `StorageError::Permanent` and cleans up the upload session via `DELETE uploadUrl`.
    server.reset_recorded();
    let unexpected_204_url = upload_session_url(&server, "unexpected-204");
    let small_payload = b"unexpected-204-payload".to_vec();
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": unexpected_204_url,
        "expirationDateTime": "2026-06-18T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // unexpected 204 on PUT
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // cleanup DELETE

    let err_204 = endpoint
        .write_stream(
            "op-unexpected-204",
            &path,
            small_payload.len() as u64,
            mtime_ms,
            Box::pin(Cursor::new(small_payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect_err("unexpected 204 on chunk PUT must return Permanent error without panicking");
    assert!(
        matches!(err_204, StorageError::Permanent(ref msg) if msg.contains("204")),
        "expected Permanent error mentioning HTTP 204, got {err_204:?}"
    );
    let reqs_204 = server.recorded_requests();
    assert_eq!(reqs_204.len(), 3);
    assert_eq!(reqs_204[0].method, "POST");
    assert_eq!(reqs_204[1].method, "PUT");
    assert_eq!(reqs_204[2].method, "DELETE");
    assert!(reqs_204[2].header("authorization").is_none());
}

// ============================================================================
// 10. Adversarial Resumable Upload Recovery & Malformed Header/Body Handling
// ============================================================================

#[tokio::test]
async fn dropped_response_retry_416_get_upload_url_advances_cleanly() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 4096, 51);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-19T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Sync/drop_then_416.bin");
    let session_url = upload_session_url(&server, "drop-416");

    // 1. createUploadSession
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2026-06-19T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 1 PUT -> transient 503 (simulating response lost AFTER server accepted chunk 1)
    server.enqueue(MockResponse::graph_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "serviceNotAvailable",
        "response dropped",
    ));
    // 3. Retry of Chunk 1 PUT -> 416 Range Not Satisfiable (server already has [0..320 KiB))
    server.enqueue(MockResponse::graph_error(
        StatusCode::RANGE_NOT_SATISFIABLE,
        "invalidRange",
        "already received",
    ));
    // 4. GET uploadUrl -> advances nextExpectedRanges to [320 KiB..]
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": "2026-06-19T01:10:00Z",
        "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
    })));
    // 5. Chunk 2 PUT -> 202 Accepted
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-19T01:20:00Z",
            "nextExpectedRanges": [format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
        }),
    ));
    // 6. Final Chunk 3 PUT -> 201 Created
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-drop-416",
            "drop_then_416.bin",
            total_size,
            "\"etag-drop-416\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let receipt = endpoint
        .write_stream(
            "op-drop-416",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("dropped response -> retry -> 416 -> GET uploadUrl must advance and succeed");
    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 6);
    assert_eq!(reqs[3].method, "GET");
    assert_eq!(
        reqs[4].body,
        payload[UPLOAD_CHUNK_ALIGNMENT..2 * UPLOAD_CHUNK_ALIGNMENT]
    );
    assert_eq!(reqs[5].body, payload[2 * UPLOAD_CHUNK_ALIGNMENT..]);
}

#[tokio::test]
async fn behind_offset_416_and_202_fail_closed_without_corrupting_stream() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 1024, 62);
    let total_size = payload.len() as u64;
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-06-19T00:00:00Z").unwrap();
    let path = rel("Sync/behind_offset.bin");

    // 1. 202 returning a behind-offset nextExpectedRanges (server claims 0- after accepting chunk 1).
    let url_202 = upload_session_url(&server, "behind-202");
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": url_202,
        "expirationDateTime": "2026-06-19T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-19T01:05:00Z",
            "nextExpectedRanges": ["0-"]
        }),
    ));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // cleanup DELETE (if sent)

    let res_202 = endpoint
        .write_stream(
            "op-behind-202",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await;
    assert!(
        res_202.is_err(),
        "behind-offset 202 must fail closed instead of advancing blindly or looping"
    );

    // 2. 416 followed by GET uploadUrl returning a behind-offset (< chunk_start).
    server.reset_recorded();
    let url_416 = upload_session_url(&server, "behind-416");
    let resume_ctx = ResumeContext {
        upload_session_url: SecretString::from(url_416),
        bytes_transferred: UPLOAD_CHUNK_ALIGNMENT as u64,
        session_expires_ms: mtime_ms + 3_600_000,
    };
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": "2026-06-19T01:00:00Z",
        "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::RANGE_NOT_SATISFIABLE,
        "invalidRange",
        "range mismatch",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "expirationDateTime": "2026-06-19T01:05:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT)); // optional cleanup DELETE

    let res_416 = endpoint
        .write_stream(
            "op-behind-416",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            Some(resume_ctx),
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await;
    assert!(
        res_416.is_err(),
        "behind-offset 416 recovery must fail closed without corrupting upload"
    );
}

#[tokio::test]
async fn in_run_duplicate_final_fragment_retry_succeeds() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);

    let payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 2048, 73);
    let total_size = payload.len() as u64;
    let expected_qx = QuickXorHash::digest(&payload);
    let mtime_str = "2026-06-19T00:00:00Z";
    let mtime_ms = parse_rfc3339_to_unix_ms(mtime_str).unwrap();
    let path = rel("Sync/dup_final.bin");
    let session_url = upload_session_url(&server, "dup-final");

    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2026-06-19T01:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2026-06-19T01:05:00Z",
            "nextExpectedRanges": [format!("{UPLOAD_CHUNK_ALIGNMENT}-")]
        }),
    ));
    // Final chunk attempt 1 -> transient 502 Bad Gateway
    server.enqueue(MockResponse::graph_error(
        StatusCode::BAD_GATEWAY,
        "badGateway",
        "transient final chunk failure",
    ));
    // Final chunk attempt 2 -> 201 Created (server accepts duplicate final fragment idempotently)
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &drive_item_json(
            "item-dup-final",
            "dup_final.bin",
            total_size,
            "\"etag-dup-final\"",
            mtime_str,
            Some(&expected_qx.value),
        ),
    ));

    let receipt = endpoint
        .write_stream(
            "op-dup-final",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload.clone())),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("in-run duplicate final fragment retry must succeed");
    assert_eq!(receipt.bytes_written, total_size);
    assert_eq!(receipt.verified_hash, Some(expected_qx));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[2].body, payload[UPLOAD_CHUNK_ALIGNMENT..]);
    assert_eq!(reqs[3].body, payload[UPLOAD_CHUNK_ALIGNMENT..]);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn malformed_next_expected_ranges_and_expiration_date_time_fail_closed() {
    let server = MockGraphServer::start().await;
    let (endpoint, _sleeper) = build_endpoint(&server, UPLOAD_CHUNK_ALIGNMENT);
    // Multi-chunk payload so chunk 1 returns HTTP 202 with malformed `nextExpectedRanges`.
    let payload = vec![0x5Au8; UPLOAD_CHUNK_ALIGNMENT + 128];
    let total_size = payload.len() as u64;
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-06-19T00:00:00Z").unwrap();
    let path = rel("Sync/bad_meta.bin");

    // 1. Malformed nextExpectedRanges (including negative "-100-") on chunk 202 Accepted.
    for bad_range in ["-100-", "abc-", ""] {
        server.reset_recorded();
        let url = upload_session_url(&server, "bad-range-202");
        server.enqueue(MockResponse::ok_json(&json!({
            "uploadUrl": url,
            "expirationDateTime": "2026-06-19T01:00:00Z",
            "nextExpectedRanges": ["0-"]
        })));
        server.enqueue(MockResponse::json(
            StatusCode::ACCEPTED,
            &json!({
                "expirationDateTime": "2026-06-19T01:00:00Z",
                "nextExpectedRanges": [bad_range]
            }),
        ));
        let err = endpoint
            .write_stream(
                "op-bad-range-202",
                &path,
                total_size,
                mtime_ms,
                Box::pin(Cursor::new(payload.clone())),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("nextExpectedRanges"),
            "expected nextExpectedRanges error for '{bad_range}', got: {msg}"
        );
        assert_eq!(
            server.recorded_requests().len(),
            2,
            "createUploadSession + single chunk PUT only"
        );
    }

    // 2. Malformed nextExpectedRanges (including negative "-100-") on GET uploadUrl during resume.
    for bad_range in ["-100-", "abc-", ""] {
        server.reset_recorded();
        let url = upload_session_url(&server, "bad-range-get");
        server.enqueue(MockResponse::json(
            StatusCode::OK,
            &json!({
                "expirationDateTime": "2026-06-19T01:00:00Z",
                "nextExpectedRanges": [bad_range]
            }),
        ));
        let err = endpoint
            .write_stream(
                "op-bad-range-get",
                &path,
                total_size,
                mtime_ms,
                Box::pin(Cursor::new(payload.clone())),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                Some(ResumeContext {
                    upload_session_url: SecretString::from(url),
                    bytes_transferred: 0,
                    session_expires_ms: i64::MAX / 2,
                }),
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("nextExpectedRanges"),
            "expected nextExpectedRanges error on GET uploadUrl for '{bad_range}', got: {msg}"
        );
        assert_eq!(server.recorded_requests().len(), 1);
    }

    // 3. Malformed and missing expirationDateTime on createUploadSession (fails BEFORE any chunk PUT).
    for (body, expected_substr) in [
        (
            json!({
                "uploadUrl": upload_session_url(&server, "bad-exp"),
                "expirationDateTime": "not-a-timestamp",
                "nextExpectedRanges": ["0-"]
            }),
            "RFC 3339 timestamp",
        ),
        (
            json!({
                "uploadUrl": upload_session_url(&server, "missing-exp"),
                "nextExpectedRanges": ["0-"]
            }),
            "RFC 3339 timestamp",
        ),
    ] {
        server.reset_recorded();
        server.enqueue(MockResponse::ok_json(&body));
        let err = endpoint
            .write_stream(
                "op-bad-exp",
                &path,
                total_size,
                mtime_ms,
                Box::pin(Cursor::new(payload.clone())),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::StreamHash,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(expected_substr),
            "expected {expected_substr} error for {body}, got: {msg}"
        );
        assert_eq!(
            server.recorded_requests().len(),
            1,
            "malformed/missing expirationDateTime must fail before sending any chunk PUT"
        );
    }
}

#[tokio::test]
async fn chunked_upload_cancels_promptly_during_retry_after_and_preserves_checkpointed_session() {
    let server = MockGraphServer::start().await;
    let chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    let total_len = chunk_size * 3;
    let total_size = total_len as u64;
    let payload = deterministic_payload(total_len, 0x5A);
    let path = rel("cancel-throttle.bin");
    let mtime_ms = 1_700_000_000_000_i64;
    let session_url = upload_session_url(&server, "sess-cancel-throttle");

    // 1. createUploadSession -> 200 OK
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2099-01-01T00:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 0 -> 202 Accepted (checkpoint will be persisted!)
    server.enqueue(MockResponse::json(
        StatusCode::ACCEPTED,
        &json!({
            "expirationDateTime": "2099-01-01T01:00:00Z",
            "nextExpectedRanges": [format!("{chunk_size}-")]
        }),
    ));
    // 3. Chunk 1 -> 429 Too Many Requests with long Retry-After: 60
    server.enqueue(
        MockResponse::text(
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":{"code":"activityLimitReached","message":"throttled"}}"#,
        )
        .with_header("retry-after", "60"),
    );

    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_in_cb = cancel.clone();
    let mut graph_cfg = GraphClientConfig::with_base_url(server.base_url());
    graph_cfg.max_jitter = Duration::ZERO;
    graph_cfg.max_retries = 4;
    let cfg = OneDriveEndpointConfig::personal_root("od-cancel")
        .with_graph_config(graph_cfg)
        .with_upload_chunk_size(chunk_size);
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint")
        .with_cancel_token(cancel.clone());

    let checkpoints = Arc::new(AtomicUsize::new(0));
    let checkpoints_cb = checkpoints.clone();
    let on_checkpoint = CheckpointCallback::new(move |rctx| {
        let checkpoints_cb = checkpoints_cb.clone();
        let cancel_in_cb = cancel_in_cb.clone();
        async move {
            checkpoints_cb.fetch_add(1, Ordering::AcqRel);
            assert_eq!(rctx.bytes_transferred, chunk_size as u64);
            // Fire cancellation shortly after chunk 0 is checkpointed so chunk 1 hits 429 sleep.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                cancel_in_cb.cancel();
            });
            Ok(())
        }
    });

    let started = std::time::Instant::now();
    let err = endpoint
        .write_stream(
            "op-cancel-throttle",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            on_checkpoint,
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(err, StorageError::Transient(_)),
        "expected Transient cancellation error, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "cancellation stalled on 60s Retry-After sleep: took {elapsed:?}"
    );
    assert_eq!(checkpoints.load(Ordering::Acquire), 1);

    // Must NOT DELETE the checkpointed upload session (Invariant I4d).
    let reqs = server.recorded_requests();
    assert!(
        reqs.iter().all(|r| r.method != "DELETE"),
        "checkpointed upload session must never be DELETEd on cancellation (I4d): {reqs:?}"
    );
}

#[tokio::test]
async fn uncheckpointed_cancel_sends_cleanup_delete_and_cleanup_scope_runs_stat() {
    let server = MockGraphServer::start().await;
    let chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    let total_len = chunk_size * 2;
    let total_size = total_len as u64;
    let payload = deterministic_payload(total_len, 0x33);
    let path = rel("cancel-cleanup.bin");
    let mtime_ms = 1_700_000_000_000_i64;
    let session_url = upload_session_url(&server, "sess-uncheckpointed-cancel");

    // 1. createUploadSession -> 200 OK
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": session_url,
        "expirationDateTime": "2099-01-01T00:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    // 2. Chunk 0 -> 503 with long Retry-After (no checkpoint persisted yet!)
    server.enqueue(
        MockResponse::text(StatusCode::SERVICE_UNAVAILABLE, "busy")
            .with_header("retry-after", "60"),
    );
    // 3. Best-effort cleanup DELETE <uploadUrl> -> 204 No Content
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    // 4. Post-cancel stat inside `with_uncancellable_cleanup` -> 404 Not Found
    server.enqueue(MockResponse::empty(StatusCode::NOT_FOUND));

    let cancel = tokio_util::sync::CancellationToken::new();
    let cancel_task = cancel.clone();
    let mut graph_cfg = GraphClientConfig::with_base_url(server.base_url());
    graph_cfg.max_jitter = Duration::ZERO;
    let cfg = OneDriveEndpointConfig::personal_root("od-cleanup")
        .with_graph_config(graph_cfg)
        .with_upload_chunk_size(chunk_size);
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint")
        .with_cancel_token(cancel.clone());

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_task.cancel();
    });

    let err = endpoint
        .write_stream(
            "op-uncheckpointed-cancel",
            &path,
            total_size,
            mtime_ms,
            Box::pin(Cursor::new(payload)),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Transient(_)));
    assert!(cancel.is_cancelled());

    // Even though `cancel` is already fired, `best_effort_cancel_upload_session` MUST send DELETE.
    let reqs = server.recorded_requests();
    assert!(
        reqs.iter().any(|r| r.method == "DELETE"),
        "expected cleanup DELETE <uploadUrl> to run despite fired cancel token (I3): {reqs:?}"
    );

    // Operations inside `with_uncancellable_cleanup` (victim restore / swap rollback) MUST run
    // promptly without waiting out a stale 60s throttle window from the cancelled upload.
    let stat_started = std::time::Instant::now();
    let stat_res = sumsync_storage::with_uncancellable_cleanup(endpoint.stat(&path)).await;
    let stat_elapsed = stat_started.elapsed();
    assert!(
        matches!(stat_res, Ok(None)),
        "stat inside with_uncancellable_cleanup must not be aborted by cancel token: {stat_res:?}"
    );
    assert!(
        stat_elapsed < Duration::from_secs(5),
        "stat inside with_uncancellable_cleanup stalled on stale throttle deadline: {stat_elapsed:?}"
    );
}
