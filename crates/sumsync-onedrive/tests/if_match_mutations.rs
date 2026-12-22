//! Mocked Microsoft Graph v1.0 tests for the verified `If-Match` mutation matrix,
//! 0-byte `PUT .../content` carve-out, `createUploadSession` plumbing, `eTag`/`cTag` semantics,
//! `create_dir_all`, streaming `read_stream`, `compute_hash`, and `create_symlink`
//! (`docs/specs/onedrive.md` §5.2, Issue #64).

use std::sync::Arc;

use proptest::prelude::*;
use reqwest::StatusCode;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sumsync_model::{
    ContentHash, EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, VerifyPolicy,
};
use sumsync_onedrive::mock::{MockGraphServer, MockResponse};
use sumsync_onedrive::{
    EMPTY_QUICK_XOR_HASH, GraphClientConfig, OneDriveEndpoint, OneDriveEndpointConfig,
    QuickXorHash, StaticTokenProvider, ctags_confirm_unchanged, format_unix_ms_to_rfc3339,
    parse_rfc3339_to_unix_ms,
};
use sumsync_storage::{CheckpointCallback, PreCommitHook, StorageEndpoint, StorageError};
use tokio::io::{AsyncReadExt, AsyncWriteExt, empty};

const SECRET_TOKEN: &str = "test-if-match-bearer-token-secret";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid test RelPath")
}

fn build_endpoint(server: &MockGraphServer) -> OneDriveEndpoint {
    let cfg = OneDriveEndpointConfig::personal_root("od-personal")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build OneDriveEndpoint")
}

fn build_subfolder_endpoint(server: &MockGraphServer, root: &str) -> OneDriveEndpoint {
    let cfg = OneDriveEndpointConfig::personal_root("od-sub")
        .with_root_path(rel(root))
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build subfolder OneDriveEndpoint")
}

fn file_expected(id: &str, etag: &str, size: u64, mtime_ms: i64) -> ExpectedEntryState {
    ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(size),
        mtime_ms: Some(mtime_ms),
        file_id: Some(id.to_owned()),
        etag: Some(etag.to_owned()),
        ctag: None,
        expected_hash: None,
    }
}

// ============================================================================
// 1. PATCH /items/{id} (lastModifiedDateTime) If-Match Matrix
// ============================================================================

#[tokio::test]
async fn patch_mtime_if_match_matrix_covers_match_412_404_and_invalid_etags() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("Docs/notes.txt");
    let target_mtime = parse_rfc3339_to_unix_ms("2026-06-01T12:34:56.789Z").unwrap();
    let qx = QuickXorHash::digest(b"notes");

    // Row 1: Matching eTag -> 200 OK with refreshed eTag.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "item-notes",
        "name": "notes.txt",
        "file": { "hashes": { "quickXorHash": qx.value } },
        "size": 5,
        "eTag": "\"etag-v2\"",
        "cTag": "\"ctag-v1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-06-01T12:34:56.789Z" }
    })));
    let updated = endpoint
        .patch_mtime_if_match("item-notes", &path, target_mtime, "\"etag-v1\"")
        .await
        .expect("PATCH mtime match");
    assert_eq!(updated.etag.as_deref(), Some("\"etag-v2\""));
    assert_eq!(updated.mtime_ms, target_mtime);

    let req0 = &server.recorded_requests()[0];
    assert_eq!(req0.method, "PATCH");
    assert_eq!(req0.path, "/v1.0/me/drive/items/item-notes");
    assert_eq!(req0.header("if-match"), Some("\"etag-v1\""));
    let body0: Value = serde_json::from_slice(&req0.body).expect("json body");
    assert_eq!(
        body0["fileSystemInfo"]["lastModifiedDateTime"],
        json!("2026-06-01T12:34:56.789Z")
    );

    // Row 2: 412 Precondition Failed -> StorageError::PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "ETag mismatch",
    ));
    let err = endpoint
        .patch_mtime_if_match("item-notes", &path, target_mtime, "\"stale-etag\"")
        .await
        .expect_err("412 must fail");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path: p, .. } if p == path
    ));

    // Row 3: 404 Not Found (item missing) -> StorageError::PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Item not found",
    ));
    let err = endpoint
        .patch_mtime_if_match("item-missing", &path, target_mtime, "\"etag-v1\"")
        .await
        .expect_err("404 must map to PreconditionFailed");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path: p, .. } if p == path
    ));

    // Row 4: Wildcard '*' or empty eTag refused locally with ZERO HTTP requests.
    let before_count = server.request_count();
    assert!(matches!(
        endpoint
            .patch_mtime_if_match("item-notes", &path, target_mtime, "*")
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert!(matches!(
        endpoint
            .patch_mtime_if_match("item-notes", &path, target_mtime, "   ")
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), before_count);
}

// ============================================================================
// 2. PATCH /items/{id} (move_entry_if_unchanged) If-Match Matrix & Targets
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn move_entry_if_unchanged_matrix_rename_cross_parent_412_404_and_absent_target_guards() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let qx = QuickXorHash::digest(b"report");

    // 1. Same-parent rename (expected_target.exists == false -> match):
    //    GET target (404 absent) -> PATCH /items/f-1 with If-Match + conflictBehavior: fail.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "f-1",
        "name": "renamed.txt",
        "file": { "hashes": { "quickXorHash": qx.value } },
        "size": 6,
        "eTag": "\"etag-2\"",
        "cTag": "\"ctag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-05-01T00:00:00Z" }
    })));
    let src_exp = file_expected("f-1", "\"etag-1\"", 6, 1_700_000_000_000);
    let moved = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/renamed.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("same-parent rename ok");
    assert_eq!(moved.path, rel("docs/renamed.txt"));
    assert_eq!(moved.etag.as_deref(), Some("\"etag-2\""));

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/v1.0/me/drive/root:/docs/renamed.txt:");
    assert_eq!(reqs[1].method, "PATCH");
    assert_eq!(reqs[1].path, "/v1.0/me/drive/items/f-1");
    assert_eq!(reqs[1].header("if-match"), Some("\"etag-1\""));
    let patch_body: Value = serde_json::from_slice(&reqs[1].body).expect("patch json");
    assert_eq!(patch_body["name"], json!("renamed.txt"));
    assert_eq!(
        patch_body["@microsoft.graph.conflictBehavior"],
        json!("fail")
    );
    assert!(patch_body.get("parentReference").is_none());

    // 2. Cross-parent move (resolves destination parent folder id & passes parentReference.id).
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-archive",
        "name": "archive",
        "parentReference": { "path": "/drive/root:" },
        "folder": { "childCount": 0 },
        "eTag": "\"dir-etag\""
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "f-1",
        "name": "moved.txt",
        "parentReference": { "id": "dir-archive", "path": "/drive/root:/archive" },
        "file": { "hashes": { "quickXorHash": qx.value } },
        "size": 6,
        "eTag": "\"etag-3\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-05-01T00:00:00Z" }
    })));
    let moved2 = endpoint
        .move_entry_if_unchanged(
            &rel("docs/renamed.txt"),
            &rel("archive/moved.txt"),
            &file_expected("f-1", "\"etag-2\"", 6, 1_700_000_000_000),
            &ExpectedEntryState::absent(),
        )
        .await
        .expect("cross-parent move ok");
    assert_eq!(moved2.path, rel("archive/moved.txt"));
    assert_eq!(moved2.etag.as_deref(), Some("\"etag-3\""));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].method, "PATCH");
    assert_eq!(reqs[2].header("if-match"), Some("\"etag-2\""));
    let body2: Value = serde_json::from_slice(&reqs[2].body).expect("json");
    assert_eq!(body2["parentReference"]["id"], json!("dir-archive"));
    assert_eq!(body2["name"], json!("moved.txt"));
    assert_eq!(body2["@microsoft.graph.conflictBehavior"], json!("fail"));

    // 3. 412 Precondition Failed on PATCH -> PreconditionFailed on `from`.
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "eTag mismatch",
    ));
    let err = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/new.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("412 must fail");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("docs/old.txt")
    ));

    // 4. 404 Not Found on PATCH (source vanished) -> PreconditionFailed on `from`.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "target absent",
    ));
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "source gone",
    ));
    let err = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/new.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("404 must fail");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("docs/old.txt")
    ));

    // 5. 409 Conflict (concurrent target creation during PATCH) -> PreconditionFailed on `to`.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "target absent at check",
    ));
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Target created concurrently",
    ));
    let err = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/new.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("409 must fail");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("docs/new.txt")
    ));

    // 6. expected_target.exists == false fails closed BEFORE PATCH when exact item exists.
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "existing-dst",
        "name": "new.txt",
        "parentReference": { "path": "/drive/root:/docs" },
        "file": {},
        "size": 10,
        "eTag": "\"dst-etag\""
    })));
    let err = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/new.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("occupied target must fail closed");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("docs/new.txt")
    ));
    assert_eq!(
        server.request_count(),
        1,
        "must NOT send PATCH when target already exists"
    );

    // 7. expected_target.exists == false fails closed BEFORE PATCH on case-colliding sibling!
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "case-dst",
        "name": "NEW.TXT",
        "parentReference": { "path": "/drive/root:/docs" },
        "file": {},
        "size": 10,
        "eTag": "\"dst-case-etag\""
    })));
    let err = endpoint
        .move_entry_if_unchanged(
            &rel("docs/old.txt"),
            &rel("docs/new.txt"),
            &src_exp,
            &ExpectedEntryState::absent(),
        )
        .await
        .expect_err("case-colliding target must fail closed");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("docs/new.txt")
    ));
    assert_eq!(server.request_count(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn move_entry_if_unchanged_conditional_replace_and_guards() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let src_exp = file_expected("src-1", "\"src-etag-1\"", 5, 1_700_000_000_000);
    let dst_exp = file_expected("dst-1", "\"dst-etag-1\"", 9, 1_700_000_001_000);

    // 1. expected_target.exists == true: verifies source FIRST -> verifies target -> DELETE target
    //    with If-Match -> PATCH source with If-Match.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "a.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dst-1",
        "name": "b.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 9,
        "eTag": "\"dst-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:21Z" }
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "b.txt",
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-2\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    let entry = endpoint
        .move_entry_if_unchanged(&rel("a.txt"), &rel("b.txt"), &src_exp, &dst_exp)
        .await
        .expect("conditional overwrite move ok");
    assert_eq!(entry.etag.as_deref(), Some("\"src-etag-2\""));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/v1.0/me/drive/root:/a.txt:");
    assert_eq!(reqs[1].method, "GET");
    assert_eq!(reqs[1].path, "/v1.0/me/drive/root:/b.txt:");
    assert_eq!(reqs[2].method, "DELETE");
    assert_eq!(reqs[2].path, "/v1.0/me/drive/items/dst-1");
    assert_eq!(reqs[2].header("if-match"), Some("\"dst-etag-1\""));
    assert_eq!(reqs[3].method, "PATCH");
    assert_eq!(reqs[3].path, "/v1.0/me/drive/items/src-1");
    assert_eq!(reqs[3].header("if-match"), Some("\"src-etag-1\""));

    // 2. When expected_target.exists == true and source is STALE (eTag changed), MUST fail closed
    //    with ZERO DELETE calls so `to` is never lost (Invariant I2).
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "a.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-CONCURRENTLY-CHANGED\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    let err = endpoint
        .move_entry_if_unchanged(&rel("a.txt"), &rel("b.txt"), &src_exp, &dst_exp)
        .await
        .expect_err("stale source must abort before deleting target");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("a.txt")
    ));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs.iter()
            .all(|r| r.method != "DELETE" && r.method != "PATCH")
    );

    // 3. When expected_target.exists == true and source is MISSING (404), MUST fail closed with
    //    ZERO DELETE calls so `to` is never lost (Invariant I2).
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "source disappeared",
    ));
    let err = endpoint
        .move_entry_if_unchanged(&rel("a.txt"), &rel("b.txt"), &src_exp, &dst_exp)
        .await
        .expect_err("missing source must abort before deleting target");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("a.txt")
    ));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs.iter()
            .all(|r| r.method != "DELETE" && r.method != "PATCH")
    );

    // 4. When source and target unexpectedly resolve to the SAME item_id, refuse with ZERO DELETEs.
    server.reset_recorded();
    let same_id_dst = file_expected("src-1", "\"src-etag-1\"", 5, 1_700_000_000_000);
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "a.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "b.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    let err = endpoint
        .move_entry_if_unchanged(&rel("a.txt"), &rel("b.txt"), &src_exp, &same_id_dst)
        .await
        .expect_err("same item_id must refuse to delete itself");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("b.txt")
    ));
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs.iter()
            .all(|r| r.method != "DELETE" && r.method != "PATCH")
    );

    // 5. Target DELETE returns 412 -> PreconditionFailed on `to`, source NOT patched!
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "src-1",
        "name": "a.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 5,
        "eTag": "\"src-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dst-1",
        "name": "b.txt",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 9,
        "eTag": "\"dst-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:21Z" }
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "target modified concurrently",
    ));
    let err = endpoint
        .move_entry_if_unchanged(&rel("a.txt"), &rel("b.txt"), &src_exp, &dst_exp)
        .await
        .expect_err("target 412 must abort before PATCH");
    assert!(matches!(
        err,
        StorageError::PreconditionFailed { path, .. } if path == rel("b.txt")
    ));
    assert_eq!(server.request_count(), 3);

    // 6. Case-only rename rejected as Unsupported (`supports_case_only_rename == false`).
    server.reset_recorded();
    assert!(matches!(
        endpoint
            .move_entry_if_unchanged(
                &rel("file.txt"),
                &rel("FILE.TXT"),
                &src_exp,
                &ExpectedEntryState::absent(),
            )
            .await,
        Err(StorageError::Unsupported { op, .. }) if op == "case_only_rename"
    ));

    // 7. Moving directory into its own descendant rejected as Permanent.
    let dir_exp = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::Directory),
        size: None,
        mtime_ms: None,
        file_id: Some("dir-1".to_owned()),
        etag: Some("\"dir-etag\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    assert!(matches!(
        endpoint
            .move_entry_if_unchanged(
                &rel("parent"),
                &rel("parent/child"),
                &dir_exp,
                &ExpectedEntryState::absent(),
            )
            .await,
        Err(StorageError::Permanent(_))
    ));

    // 8. Wildcard eTag and unconstrained source precondition rejected locally with 0 HTTP calls.
    let wildcard_src = file_expected("src-1", "*", 5, 1_700_000_000_000);
    assert!(matches!(
        endpoint
            .move_entry_if_unchanged(
                &rel("a.txt"),
                &rel("b.txt"),
                &wildcard_src,
                &ExpectedEntryState::absent(),
            )
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    let unconstrained_src = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: None,
        mtime_ms: None,
        file_id: None,
        etag: None,
        ctag: None,
        expected_hash: None,
    };
    assert!(matches!(
        endpoint
            .move_entry_if_unchanged(
                &rel("a.txt"),
                &rel("b.txt"),
                &unconstrained_src,
                &ExpectedEntryState::absent(),
            )
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), 0);
}

// ============================================================================
// 3. DELETE /items/{id} (delete_entry_if_unchanged) If-Match Matrix & Dir Guard
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn delete_entry_if_unchanged_matrix_file_directory_empty_guard_412_404_and_absent() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("Docs/obsolete.txt");
    let expected = file_expected("item-del", "\"etag-del-1\"", 42, 1_700_000_000_000);

    // 1. File delete match -> DELETE /items/{id} with If-Match -> 204 No Content.
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    endpoint
        .delete_entry_if_unchanged(&path, &expected)
        .await
        .expect("file delete match");
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "DELETE");
    assert_eq!(reqs[0].path, "/v1.0/me/drive/items/item-del");
    assert_eq!(reqs[0].header("if-match"), Some("\"etag-del-1\""));

    // 2. File delete 412 mismatch -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "ETag mismatch",
    ));
    assert!(matches!(
        endpoint.delete_entry_if_unchanged(&path, &expected).await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));

    // 3. File delete 404 item missing -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Already gone",
    ));
    assert!(matches!(
        endpoint.delete_entry_if_unchanged(&path, &expected).await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));

    // 4. Empty directory delete -> checks childCount == 0, ignores size/mtime_ms, sends DELETE If-Match.
    server.reset_recorded();
    let dir_path = rel("Docs/empty_dir");
    let dir_expected = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::Directory),
        size: Some(999),         // MUST be ignored for directories (§4)
        mtime_ms: Some(123_456), // MUST be ignored for directories (§4)
        file_id: Some("dir-empty".to_owned()),
        etag: Some("\"dir-etag-1\"".to_owned()),
        ctag: None,
        expected_hash: None,
    };
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-empty",
        "name": "empty_dir",
        "parentReference": { "path": "/drive/root:/Docs" },
        "folder": { "childCount": 0 },
        "eTag": "\"dir-etag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-06-01T00:00:00Z" }
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    endpoint
        .delete_entry_if_unchanged(&dir_path, &dir_expected)
        .await
        .expect("empty dir delete ok");
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].method, "DELETE");
    assert_eq!(reqs[1].header("if-match"), Some("\"dir-etag-1\""));

    // 5. Non-empty directory (childCount > 0) MUST fail closed with ZERO DELETE calls (Invariant I10).
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-empty",
        "name": "empty_dir",
        "parentReference": { "path": "/drive/root:/Docs" },
        "folder": { "childCount": 3 },
        "eTag": "\"dir-etag-1\""
    })));
    assert!(matches!(
        endpoint.delete_entry_if_unchanged(&dir_path, &dir_expected).await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == dir_path
    ));
    assert_eq!(
        server.request_count(),
        1,
        "must NOT send DELETE for non-empty directory"
    );

    // 6. Directory missing `childCount` falls back to `/children?$top=1` guard.
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-empty",
        "name": "empty_dir",
        "parentReference": { "path": "/drive/root:/Docs" },
        "folder": {},
        "eTag": "\"dir-etag-1\""
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [{ "id": "child-1" }]
    })));
    assert!(matches!(
        endpoint
            .delete_entry_if_unchanged(&dir_path, &dir_expected)
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), 2);

    // 7. expected.exists == false: idempotent Ok when 404, PreconditionFailed when present.
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    endpoint
        .delete_entry_if_unchanged(&path, &ExpectedEntryState::absent())
        .await
        .expect("absent delete is idempotent");

    server.enqueue(MockResponse::ok_json(&json!({
        "id": "item-del",
        "name": "obsolete.txt",
        "parentReference": { "path": "/drive/root:/Docs" },
        "file": {},
        "size": 5,
        "eTag": "\"etag-live\""
    })));
    assert!(matches!(
        endpoint
            .delete_entry_if_unchanged(&path, &ExpectedEntryState::absent())
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));

    // 8. Wildcard eTag and unconstrained delete refused locally with ZERO HTTP requests.
    let before = server.request_count();
    assert!(matches!(
        endpoint
            .delete_entry_if_unchanged(&path, &file_expected("item-del", "*", 10, 1000))
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    let unconstrained = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: None,
        mtime_ms: None,
        file_id: None,
        etag: None,
        ctag: None,
        expected_hash: None,
    };
    assert!(matches!(
        endpoint
            .delete_entry_if_unchanged(&path, &unconstrained)
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), before);
}

// ============================================================================
// 4. POST .../createUploadSession If-Match Plumbing (Consumed by #65)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn create_upload_session_matrix_overwrite_if_match_create_fail_412_404_409_and_zero_byte_guard()
 {
    let server = MockGraphServer::start().await;
    let endpoint = build_subfolder_endpoint(&server, "SyncRoot");
    let path = rel("Reports/q1.pdf");
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-07-04T15:00:00Z").unwrap();
    let secret_upload_url =
        "https://sn3302.up.1drv.com/up/CAPABILITY_UPLOAD_SECRET_DO_NOT_LOG?tempauth=SIG123";

    // 1. Overwrite existing non-empty file -> POST /items/{id}/createUploadSession with If-Match.
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": secret_upload_url,
        "expirationDateTime": "2026-07-04T16:30:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    let existing = file_expected("pdf-1", "\"pdf-etag-1\"", 1024, mtime_ms);
    let session = endpoint
        .create_upload_session(&path, 4096, mtime_ms, &existing)
        .await
        .expect("overwrite createUploadSession ok");
    assert_eq!(session.upload_url.expose_secret(), secret_upload_url);
    assert_eq!(
        session.session_expires_ms,
        parse_rfc3339_to_unix_ms("2026-07-04T16:30:00Z").unwrap()
    );
    assert_eq!(session.next_expected_ranges, vec!["0-".to_owned()]);

    // Secret hygiene: UploadSession Debug MUST NOT leak capability URL!
    let dbg = format!("{session:?}");
    assert!(!dbg.contains("CAPABILITY_UPLOAD_SECRET"));
    assert!(!dbg.contains("SIG123"));
    assert!(dbg.contains("<redacted>"));

    let resume = session.into_resume_context(327_680);
    assert_eq!(resume.bytes_transferred, 327_680);
    assert!(!format!("{resume:?}").contains("CAPABILITY_UPLOAD_SECRET"));

    let req0 = &server.recorded_requests()[0];
    assert_eq!(req0.method, "POST");
    assert_eq!(req0.path, "/v1.0/me/drive/items/pdf-1/createUploadSession");
    assert_eq!(req0.header("if-match"), Some("\"pdf-etag-1\""));
    let body0: Value = serde_json::from_slice(&req0.body).expect("session req json");
    assert_eq!(
        body0["item"]["fileSystemInfo"]["lastModifiedDateTime"],
        json!("2026-07-04T15:00:00Z")
    );
    assert_eq!(
        body0["item"]["@microsoft.graph.conflictBehavior"],
        json!("replace")
    );

    // 2. Overwrite 412 mismatch -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "ETag mismatch",
    ));
    assert!(matches!(
        endpoint
            .create_upload_session(&path, 4096, mtime_ms, &existing)
            .await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));

    // 3. Overwrite 404 item missing -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Missing item",
    ));
    assert!(matches!(
        endpoint
            .create_upload_session(&path, 4096, mtime_ms, &existing)
            .await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));

    // 4. Create new file (expected_target.exists == false) -> conflictBehavior: fail, NO If-Match.
    server.reset_recorded();
    server.enqueue(MockResponse::ok_json(&json!({
        "uploadUrl": secret_upload_url,
        "expirationDateTime": "2026-07-04T17:00:00Z",
        "nextExpectedRanges": ["0-"]
    })));
    let _created = endpoint
        .create_upload_session(&path, 512, mtime_ms, &ExpectedEntryState::absent())
        .await
        .expect("new createUploadSession ok");
    let req = &server.recorded_requests()[0];
    assert_eq!(req.method, "POST");
    assert_eq!(
        req.path,
        "/v1.0/me/drive/root:/SyncRoot/Reports/q1.pdf:/createUploadSession"
    );
    assert_eq!(req.header("if-match"), None);
    let body: Value = serde_json::from_slice(&req.body).expect("json");
    assert_eq!(
        body["item"]["@microsoft.graph.conflictBehavior"],
        json!("fail")
    );
    assert_eq!(
        body["item"]["fileSystemInfo"]["lastModifiedDateTime"],
        json!("2026-07-04T15:00:00Z")
    );

    // 5. Create new file 409 Conflict -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "File already exists",
    ));
    assert!(matches!(
        endpoint
            .create_upload_session(&path, 512, mtime_ms, &ExpectedEntryState::absent())
            .await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));

    // 6. 0-byte createUploadSession rejected locally (must use 0-byte PUT carve-out) with 0 requests.
    let before = server.request_count();
    assert!(matches!(
        endpoint
            .create_upload_session(&path, 0, mtime_ms, &ExpectedEntryState::absent())
            .await,
        Err(StorageError::Permanent(_))
    ));
    assert_eq!(server.request_count(), before);
}

// ============================================================================
// 5. 0-Byte PUT .../content Carve-Out (`write_stream` with total_size == 0)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn write_stream_zero_byte_carve_out_new_and_overwrite_verifies_hash_and_patches_mtime() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("empty/zero.txt");
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-08-10T09:15:30Z").unwrap();

    // 1. New 0-byte file (expected_target.exists == false):
    //    GET lookup (404) -> PUT .../content (Content-Length: 0, conflictBehavior=fail) -> PATCH mtime (If-Match: put_etag)
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "zero-1",
            "name": "zero.txt",
            "file": { "hashes": { "quickXorHash": EMPTY_QUICK_XOR_HASH } },
            "size": 0,
            "eTag": "\"zero-etag-put\"",
            "cTag": "\"zero-ctag-1\"",
            "fileSystemInfo": { "lastModifiedDateTime": "2026-08-10T09:00:00Z" }
        }),
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "zero-1",
        "name": "zero.txt",
        "file": { "hashes": { "quickXorHash": EMPTY_QUICK_XOR_HASH } },
        "size": 0,
        "eTag": "\"zero-etag-patched\"",
        "cTag": "\"zero-ctag-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-08-10T09:15:30Z" }
    })));

    let receipt = endpoint
        .write_stream(
            "op-zero-new",
            &path,
            0,
            mtime_ms,
            Box::pin(empty()),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::with_hash(QuickXorHash::digest(b"")),
        )
        .await
        .expect("0-byte new write ok");

    assert_eq!(receipt.bytes_written, 0);
    assert_eq!(
        receipt.verified_hash,
        Some(ContentHash::new(HashAlgorithm::QuickXor, EMPTY_QUICK_XOR_HASH).unwrap())
    );
    assert_eq!(receipt.entry.file_id.as_deref(), Some("zero-1"));
    assert_eq!(
        receipt.entry.etag.as_deref(),
        Some("\"zero-etag-patched\""),
        "must capture refreshed eTag from follow-up PATCH"
    );
    assert_eq!(receipt.entry.mtime_ms, mtime_ms);

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(reqs[1].path, "/v1.0/me/drive/root:/empty/zero.txt:/content");
    assert!(
        reqs[1]
            .query
            .as_deref()
            .is_some_and(|q| q.contains("@microsoft.graph.conflictBehavior=fail"))
    );
    assert_eq!(reqs[1].header("content-length"), Some("0"));
    assert_eq!(reqs[1].body.as_slice(), b"");
    assert_eq!(reqs[2].method, "PATCH");
    assert_eq!(reqs[2].path, "/v1.0/me/drive/items/zero-1");
    assert_eq!(reqs[2].header("if-match"), Some("\"zero-etag-put\""));

    // 2. Overwrite existing file with 0-byte file (expected_target.exists == true):
    //    GET lookup (verify expected) -> PUT /items/{id}/content with If-Match + Content-Length: 0 -> PATCH mtime
    server.reset_recorded();
    let existing = file_expected("zero-1", "\"zero-etag-old\"", 10, 1_700_000_000_000);
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "zero-1",
        "name": "zero.txt",
        "parentReference": { "path": "/drive/root:/empty" },
        "file": {},
        "size": 10,
        "eTag": "\"zero-etag-old\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "zero-1",
        "name": "zero.txt",
        "file": { "hashes": { "quickXorHash": EMPTY_QUICK_XOR_HASH } },
        "size": 0,
        "eTag": "\"zero-etag-put-2\""
    })));
    // Graph sometimes omits unchanged hashes on metadata-only PATCH; verified hash must be retained.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "zero-1",
        "name": "zero.txt",
        "file": {},
        "size": 0,
        "eTag": "\"zero-etag-patched-2\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-08-10T09:15:30Z" }
    })));
    let receipt2 = endpoint
        .write_stream(
            "op-zero-ovw",
            &path,
            0,
            mtime_ms,
            Box::pin(empty()),
            Some(&existing),
            VerifyPolicy::VerifyReadBack,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("0-byte overwrite ok");
    assert_eq!(
        receipt2.entry.etag.as_deref(),
        Some("\"zero-etag-patched-2\"")
    );
    assert_eq!(
        receipt2.entry.hash.as_ref().map(|h| h.value.as_str()),
        Some(EMPTY_QUICK_XOR_HASH)
    );
    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(reqs[1].path, "/v1.0/me/drive/items/zero-1/content");
    assert_eq!(reqs[1].header("if-match"), Some("\"zero-etag-old\""));
    assert_eq!(reqs[1].header("content-length"), Some("0"));
    assert_eq!(reqs[2].method, "PATCH");
    assert_eq!(reqs[2].header("if-match"), Some("\"zero-etag-put-2\""));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn write_stream_zero_byte_error_cases_and_no_unconditional_overwrite() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("zero-err.txt");
    let mtime_ms = parse_rfc3339_to_unix_ms("2026-08-10T09:15:30Z").unwrap();

    // 1. expected_target == None MUST fail closed (no unconditional overwrite, 0 requests).
    assert!(matches!(
        endpoint
            .write_stream(
                "op-1",
                &path,
                0,
                mtime_ms,
                Box::pin(empty()),
                None,
                VerifyPolicy::SizeOnly,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), 0);

    // 2. Source stream grows beyond 0 bytes (Invariant I12) -> VerificationMismatch, 0 requests.
    assert!(matches!(
        endpoint
            .write_stream(
                "op-2",
                &path,
                0,
                mtime_ms,
                Box::pin(std::io::Cursor::new(b"grew".to_vec())),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await,
        Err(StorageError::VerificationMismatch { .. })
    ));
    assert_eq!(server.request_count(), 0);

    // 3. PreCommitHook abort -> error propagated, 0 requests.
    let abort_hook = PreCommitHook::new(|| async {
        Err(StorageError::PreconditionFailed {
            path: rel("zero-err.txt"),
            reason: "source mutated".to_owned(),
        })
    });
    assert!(matches!(
        endpoint
            .write_stream(
                "op-3",
                &path,
                0,
                mtime_ms,
                Box::pin(empty()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                abort_hook,
            )
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(server.request_count(), 0);

    // 4. Non-empty QuickXorHash returned by PUT -> VerificationMismatch and NO PATCH sent!
    let wrong_hash = QuickXorHash::digest(b"not empty");
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "z-bad",
        "name": "zero-err.txt",
        "file": { "hashes": { "quickXorHash": wrong_hash.value } },
        "size": 0,
        "eTag": "\"z-etag\""
    })));
    assert!(matches!(
        endpoint
            .write_stream(
                "op-4",
                &path,
                0,
                mtime_ms,
                Box::pin(empty()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await,
        Err(StorageError::VerificationMismatch { .. })
    ));
    assert_eq!(server.request_count(), 2, "must not PATCH on hash mismatch");

    // 5. Follow-up PATCH returns 412 -> PreconditionFailed.
    server.reset_recorded();
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "absent",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "z-race",
        "name": "zero-err.txt",
        "file": { "hashes": { "quickXorHash": EMPTY_QUICK_XOR_HASH } },
        "size": 0,
        "eTag": "\"z-put-etag\""
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::PRECONDITION_FAILED,
        "preconditionFailed",
        "modified between PUT and PATCH",
    ));
    assert!(matches!(
        endpoint
            .write_stream(
                "op-5",
                &path,
                0,
                mtime_ms,
                Box::pin(empty()),
                Some(&ExpectedEntryState::absent()),
                VerifyPolicy::VerifyReadBack,
                None,
                CheckpointCallback::noop(),
                PreCommitHook::noop(),
            )
            .await,
        Err(StorageError::PreconditionFailed { path: p, .. }) if p == path
    ));
}

// ============================================================================
// 6. eTag / cTag Semantics & compute_hash
// ============================================================================

#[tokio::test]
async fn ctag_missing_never_treated_as_unchanged_and_falls_back_to_stat() {
    // 1. Direct truth table for `ctags_confirm_unchanged`.
    assert!(!ctags_confirm_unchanged(None, None));
    assert!(!ctags_confirm_unchanged(Some("\"c1\""), None));
    assert!(!ctags_confirm_unchanged(None, Some("\"c1\"")));
    assert!(!ctags_confirm_unchanged(Some(""), Some("")));
    assert!(!ctags_confirm_unchanged(Some("\"c1\""), Some("\"c2\"")));
    assert!(ctags_confirm_unchanged(Some("\"c1\""), Some("\"c1\"")));

    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("Business/doc.docx");

    // 2. Cached delta file entry with missing cTag triggers stat() fallback to retrieve fresh cTag.
    let delta_without_ctag = FileEntry {
        path: path.clone(),
        kind: EntryKind::File,
        size: 120,
        mtime_ms: 1_700_000_000_000,
        file_id: Some("biz-1".to_owned()),
        etag: Some("\"etag-biz-1\"".to_owned()),
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    };
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "biz-1",
        "name": "doc.docx",
        "parentReference": { "path": "/drive/root:/Business" },
        "file": {},
        "size": 120,
        "eTag": "\"etag-biz-1\"",
        "cTag": "\"ctag-fresh-from-stat\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    let resolved = endpoint
        .resolve_entry_with_ctag(&path, Some(&delta_without_ctag))
        .await
        .expect("resolve fallback ok")
        .expect("entry exists");
    assert_eq!(resolved.ctag.as_deref(), Some("\"ctag-fresh-from-stat\""));
    assert_eq!(server.request_count(), 1);

    // 3. Cached file entry that ALREADY has cTag does NOT make a redundant stat() call.
    let cached_hit = endpoint
        .resolve_entry_with_ctag(&path, Some(&resolved))
        .await
        .expect("cached hit ok")
        .expect("entry exists");
    assert_eq!(cached_hit.ctag.as_deref(), Some("\"ctag-fresh-from-stat\""));
    assert_eq!(server.request_count(), 1);

    // 4. Precondition with expected cTag fails when live item omits cTag (missing != unchanged).
    let exp_with_ctag = ExpectedEntryState {
        exists: true,
        kind: Some(EntryKind::File),
        size: Some(120),
        mtime_ms: Some(1_700_000_000_000),
        file_id: Some("biz-1".to_owned()),
        etag: None, // forces stat verification path
        ctag: Some("\"expected-ctag\"".to_owned()),
        expected_hash: None,
    };
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "biz-1",
        "name": "doc.docx",
        "parentReference": { "path": "/drive/root:/Business" },
        "file": {},
        "size": 120,
        "eTag": "\"etag-biz-1\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2023-11-14T22:13:20Z" }
    })));
    assert!(matches!(
        endpoint
            .delete_entry_if_unchanged(&path, &exp_with_ctag)
            .await,
        Err(StorageError::PreconditionFailed { .. })
    ));
}

#[tokio::test]
async fn compute_hash_uses_graph_quickxor_never_etag_and_rejects_unsupported_algorithms() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);
    let path = rel("data.bin");
    let qx = QuickXorHash::digest(b"hello onedrive");

    // 1. Unsupported algorithms -> explicit Unsupported without network I/O.
    assert!(matches!(
        endpoint.compute_hash(&path, HashAlgorithm::Blake3).await,
        Err(StorageError::Unsupported { op, .. }) if op == "compute_hash(Blake3)"
    ));
    assert!(matches!(
        endpoint.compute_hash(&path, HashAlgorithm::Sha256).await,
        Err(StorageError::Unsupported { op, .. }) if op == "compute_hash(Sha256)"
    ));
    assert_eq!(server.request_count(), 0);

    // 2. QuickXor returns Graph-provided file.hashes.quickXorHash.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "bin-1",
        "name": "data.bin",
        "parentReference": { "path": "/drive/root:" },
        "file": { "hashes": { "quickXorHash": qx.value } },
        "size": 14,
        "eTag": "\"etag-not-a-hash\""
    })));
    let hash = endpoint
        .compute_hash(&path, HashAlgorithm::QuickXor)
        .await
        .expect("compute_hash QuickXor ok");
    assert_eq!(hash, qx);

    // 3. Missing quickXorHash MUST error (NEVER return eTag as a content hash!).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "bin-2",
        "name": "data.bin",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 14,
        "eTag": "\"etag-must-never-be-hash\""
    })));
    let err = endpoint
        .compute_hash(&path, HashAlgorithm::QuickXor)
        .await
        .expect_err("missing quickXorHash must fail");
    assert!(matches!(err, StorageError::Permanent(_)));
    assert!(!err.to_string().contains("etag-must-never-be-hash"));
}

// ============================================================================
// 7. create_dir_all & create_symlink
// ============================================================================

#[tokio::test]
async fn create_dir_all_uses_conflict_fail_is_idempotent_on_folders_and_rejects_file_or_case_clash()
{
    let server = MockGraphServer::start().await;
    let endpoint = build_subfolder_endpoint(&server, "Sync");

    // 1. Nested path `a/b`: `a` already exists (409 -> lookup confirms exact folder -> idempotent),
    //    `b` is newly created under `a`'s item_id with conflictBehavior: fail.
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Folder already exists",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-a",
        "name": "a",
        "parentReference": { "path": "/drive/root:/Sync" },
        "folder": { "childCount": 0 },
        "eTag": "\"a-etag\""
    })));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-b",
            "name": "b",
            "parentReference": { "id": "dir-a", "path": "/drive/root:/Sync/a" },
            "folder": { "childCount": 0 },
            "eTag": "\"b-etag\""
        }),
    ));

    endpoint
        .create_dir_all(&rel("a/b"))
        .await
        .expect("create_dir_all idempotent + nested ok");

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/v1.0/me/drive/root:/Sync:/children");
    let body0: Value = serde_json::from_slice(&reqs[0].body).expect("json");
    assert_eq!(body0["name"], json!("a"));
    assert_eq!(body0["@microsoft.graph.conflictBehavior"], json!("fail"));

    assert_eq!(reqs[2].method, "POST");
    assert_eq!(reqs[2].path, "/v1.0/me/drive/items/dir-a/children");
    let body2: Value = serde_json::from_slice(&reqs[2].body).expect("json");
    assert_eq!(body2["name"], json!("b"));
    assert_eq!(body2["@microsoft.graph.conflictBehavior"], json!("fail"));

    // 2. Existing FILE at folder path -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Exists",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "file-clash",
        "name": "clash",
        "parentReference": { "path": "/drive/root:/Sync" },
        "file": {},
        "size": 12
    })));
    assert!(matches!(
        endpoint.create_dir_all(&rel("clash")).await,
        Err(StorageError::PreconditionFailed { path, .. }) if path == rel("clash")
    ));

    // 3. Existing case-colliding folder (`CLASH` when creating `clash`) -> PreconditionFailed.
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Exists",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-case",
        "name": "CLASH",
        "parentReference": { "path": "/drive/root:/Sync" },
        "folder": { "childCount": 0 }
    })));
    assert!(matches!(
        endpoint.create_dir_all(&rel("clash")).await,
        Err(StorageError::PreconditionFailed { path, .. }) if path == rel("clash")
    ));

    // 4. create_symlink explicitly returns Unsupported per capabilities (`!supports_symlinks`).
    assert!(!endpoint.capabilities().supports_symlinks);
    assert!(matches!(
        endpoint
            .create_symlink(&rel("link"), "target", &ExpectedEntryState::absent())
            .await,
        Err(StorageError::Unsupported { op, .. }) if op == "create_symlink"
    ));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn create_dir_all_caches_ancestor_folder_ids_returns_entry_and_invalidates_on_stale_404_and_delete()
 {
    let server = MockGraphServer::start().await;
    let endpoint = build_subfolder_endpoint(&server, "Sync");

    // 1. Seed `a/b`: creates `a` then `b`, returning the live FileEntry directly (no extra stat).
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-a",
            "name": "a",
            "parentReference": { "path": "/drive/root:/Sync" },
            "folder": { "childCount": 0 },
            "eTag": "\"a-etag\""
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-b",
            "name": "b",
            "parentReference": { "id": "dir-a", "path": "/drive/root:/Sync/a" },
            "folder": { "childCount": 0 },
            "eTag": "\"b-etag\""
        }),
    ));
    let entry_b = endpoint
        .create_dir_all_with_entry(&rel("a/b"))
        .await
        .expect("create a/b ok");
    assert_eq!(entry_b.path, rel("a/b"));
    assert_eq!(entry_b.kind, EntryKind::Directory);
    assert_eq!(entry_b.file_id.as_deref(), Some("dir-b"));
    assert_eq!(entry_b.etag.as_deref(), Some("\"b-etag\""));
    assert_eq!(server.request_count(), 2);

    // 2. Create `a/b/c`: both `a` and `a/b` hit the in-endpoint FolderIdCache -> ONLY 1 HTTP POST!
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-c",
            "name": "c",
            "parentReference": { "id": "dir-b", "path": "/drive/root:/Sync/a/b" },
            "folder": { "childCount": 0 },
            "eTag": "\"c-etag\""
        }),
    ));
    let entry_c = endpoint
        .create_dir_all_with_entry(&rel("a/b/c"))
        .await
        .expect("create a/b/c using cached ancestors ok");
    assert_eq!(entry_c.file_id.as_deref(), Some("dir-c"));
    assert_eq!(server.request_count(), 3);
    let reqs = server.recorded_requests();
    assert_eq!(reqs[2].method, "POST");
    assert_eq!(reqs[2].path, "/v1.0/me/drive/items/dir-b/children");

    // 3. Stale cached ancestor `dir-b` returns 404 -> invalidates chain and retries from root!
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Cached parent dir-b was deleted",
    ));
    // Uncached retry recreates/resolves `a`, `b`, `d`:
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-a-v2",
            "name": "a",
            "parentReference": { "path": "/drive/root:/Sync" },
            "folder": { "childCount": 0 },
            "eTag": "\"a2-etag\""
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-b-v2",
            "name": "b",
            "parentReference": { "id": "dir-a-v2", "path": "/drive/root:/Sync/a" },
            "folder": { "childCount": 0 },
            "eTag": "\"b2-etag\""
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-d",
            "name": "d",
            "parentReference": { "id": "dir-b-v2", "path": "/drive/root:/Sync/a/b" },
            "folder": { "childCount": 0 },
            "eTag": "\"d-etag\""
        }),
    ));
    let entry_d = endpoint
        .create_dir_all_with_entry(&rel("a/b/d"))
        .await
        .expect("stale 404 invalidates cache and recovers cleanly");
    assert_eq!(entry_d.file_id.as_deref(), Some("dir-d"));
    assert_eq!(server.request_count(), 7);

    // 4. Case-differing ancestor `A/b/x` MUST NOT hit cache for `a` (preserves I6 case check).
    server.enqueue(MockResponse::graph_error(
        StatusCode::CONFLICT,
        "nameAlreadyExists",
        "Case clash",
    ));
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-a-v2",
        "name": "a",
        "parentReference": { "path": "/drive/root:/Sync" },
        "folder": { "childCount": 1 },
        "eTag": "\"a2-etag\""
    })));
    assert!(matches!(
        endpoint.create_dir_all_with_entry(&rel("A/b/x")).await,
        Err(StorageError::PreconditionFailed { path, .. }) if path == rel("A")
    ));

    // 5. Deleting `a/b/d` invalidates `d` from cache so creating `a/b/d/e` re-creates `d`
    //    under cached `dir-b-v2` instead of posting into the deleted `dir-d`!
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-d",
        "name": "d",
        "parentReference": { "id": "dir-b-v2", "path": "/drive/root:/Sync/a/b" },
        "folder": { "childCount": 0 },
        "eTag": "\"d-etag\""
    })));
    server.enqueue(MockResponse::empty(StatusCode::NO_CONTENT));
    endpoint
        .delete_entry_if_unchanged(&rel("a/b/d"), &ExpectedEntryState::from_entry(&entry_d))
        .await
        .expect("delete dir-d ok");

    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-d-new",
            "name": "d",
            "parentReference": { "id": "dir-b-v2", "path": "/drive/root:/Sync/a/b" },
            "folder": { "childCount": 0 },
            "eTag": "\"d-new-etag\""
        }),
    ));
    server.enqueue(MockResponse::json(
        StatusCode::CREATED,
        &json!({
            "id": "dir-e",
            "name": "e",
            "parentReference": { "id": "dir-d-new", "path": "/drive/root:/Sync/a/b/d" },
            "folder": { "childCount": 0 },
            "eTag": "\"e-etag\""
        }),
    ));
    let entry_e = endpoint
        .create_dir_all_with_entry(&rel("a/b/d/e"))
        .await
        .expect("recreates invalidated d and creates e");
    assert_eq!(entry_e.file_id.as_deref(), Some("dir-e"));
    let final_reqs = server.recorded_requests();
    let last_two = &final_reqs[final_reqs.len() - 2..];
    assert_eq!(last_two[0].path, "/v1.0/me/drive/items/dir-b-v2/children");
    assert_eq!(last_two[1].path, "/v1.0/me/drive/items/dir-d-new/children");
}

// ============================================================================
// 8. read_stream (Streaming Download via /content Redirect, Range & Errors)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn read_stream_follows_content_redirect_strips_auth_and_supports_range_and_200_fallback() {
    let graph = MockGraphServer::start().await;
    let cdn = MockGraphServer::start().await;
    let endpoint = build_endpoint(&graph);

    let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let path = rel("media/clip.bin");
    let cdn_url = format!("{}/download/CAPABILITY_DL_SECRET_123", cdn.base_url());

    // 1. Full streaming download via 302 Found -> off-origin CDN server (zero Authorization/Referer!).
    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "clip.bin",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": payload.len(),
        "eTag": "\"clip-etag\""
    })));
    graph.enqueue(MockResponse::empty(StatusCode::FOUND).with_header("Location", &cdn_url));
    cdn.enqueue(MockResponse {
        status: StatusCode::OK,
        headers: vec![(
            "Content-Type".to_owned(),
            "application/octet-stream".to_owned(),
        )],
        body: payload.to_vec(),
        delay: std::time::Duration::ZERO,
    });

    let mut reader = endpoint
        .read_stream(&path, 0)
        .await
        .expect("read_stream full ok");
    let mut got = Vec::new();
    reader.read_to_end(&mut got).await.expect("stream read ok");
    assert_eq!(got, payload);

    let cdn_reqs = cdn.recorded_requests();
    assert_eq!(cdn_reqs.len(), 1);
    assert_eq!(
        cdn_reqs[0].header("authorization"),
        None,
        "cross-origin CDN redirect MUST NOT receive Bearer token"
    );
    assert_eq!(cdn_reqs[0].header("referer"), None);

    // 2. Ranged download (offset = 10) -> 206 Partial Content with Content-Range verification.
    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "clip.bin",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": payload.len(),
        "eTag": "\"clip-etag\""
    })));
    graph.enqueue(MockResponse::empty(StatusCode::FOUND).with_header("Location", &cdn_url));
    cdn.enqueue(MockResponse {
        status: StatusCode::PARTIAL_CONTENT,
        headers: vec![(
            "Content-Range".to_owned(),
            format!("bytes 10-{}/{}", payload.len() - 1, payload.len()),
        )],
        body: payload[10..].to_vec(),
        delay: std::time::Duration::ZERO,
    });
    let mut reader_206 = endpoint
        .read_stream(&path, 10)
        .await
        .expect("read_stream 206 ok");
    let mut got_206 = Vec::new();
    reader_206
        .read_to_end(&mut got_206)
        .await
        .expect("read 206 ok");
    assert_eq!(got_206, &payload[10..]);
    assert_eq!(
        cdn.recorded_requests()[1].header("range"),
        Some("bytes=10-")
    );

    // 3. Ranged download where server ignores Range and returns 200 OK -> skips leading bytes.
    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "clip.bin",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": payload.len(),
        "eTag": "\"clip-etag\""
    })));
    graph.enqueue(MockResponse {
        status: StatusCode::OK,
        headers: Vec::new(),
        body: payload.to_vec(),
        delay: std::time::Duration::ZERO,
    });
    let mut reader_200 = endpoint
        .read_stream(&path, 15)
        .await
        .expect("read_stream 200 fallback ok");
    let mut got_200 = Vec::new();
    reader_200
        .read_to_end(&mut got_200)
        .await
        .expect("read 200 fallback ok");
    assert_eq!(got_200, &payload[15..]);

    // 4. offset == size returns empty stream without hitting `/content`.
    graph.reset_recorded();
    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "clip.bin",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": payload.len(),
        "eTag": "\"clip-etag\""
    })));
    let mut eof_reader = endpoint
        .read_stream(&path, payload.len() as u64)
        .await
        .expect("offset == size ok");
    let mut empty_buf = Vec::new();
    eof_reader.read_to_end(&mut empty_buf).await.expect("eof");
    assert_eq!(empty_buf.as_slice(), b"");
    assert_eq!(graph.request_count(), 1);

    // 5. offset > size and case-only alias rejected cleanly.
    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "clip.bin",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": 5
    })));
    assert!(matches!(
        endpoint.read_stream(&path, 6).await,
        Err(StorageError::Permanent(_))
    ));

    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "clip-1",
        "name": "CLIP.BIN",
        "parentReference": { "path": "/drive/root:/media" },
        "file": {},
        "size": 5
    })));
    assert!(matches!(
        endpoint.read_stream(&path, 0).await,
        Err(StorageError::Permanent(_))
    ));
}

#[tokio::test]
async fn read_stream_propagates_mid_stream_truncation_error_and_redacts_secret_cdn_url() {
    let graph = MockGraphServer::start().await;
    let endpoint = build_endpoint(&graph);
    let path = rel("truncated.bin");

    let cdn_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind flaky cdn");
    let cdn_addr = cdn_listener.local_addr().expect("cdn addr");
    let cdn_secret = "SECRET_CDN_STREAM_TOKEN_998877";
    let cdn_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = cdn_listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\npartial",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });

    graph.enqueue(MockResponse::ok_json(&json!({
        "id": "trunc-1",
        "name": "truncated.bin",
        "parentReference": { "path": "/drive/root:" },
        "file": {},
        "size": 4096
    })));
    graph.enqueue(
        MockResponse::empty(StatusCode::FOUND)
            .with_header("Location", format!("http://{cdn_addr}/dl/{cdn_secret}")),
    );

    let mut reader = endpoint
        .read_stream(&path, 0)
        .await
        .expect("stream headers ok");
    let mut out = Vec::new();
    let io_err = reader
        .read_to_end(&mut out)
        .await
        .expect_err("truncated stream MUST error instead of returning silent EOF");
    let _ = cdn_task.await;

    let msg = io_err.to_string();
    assert!(
        !msg.contains(cdn_secret),
        "mid-stream error leaked off-origin CDN secret URL: {msg}"
    );
    assert!(
        !msg.contains(SECRET_TOKEN),
        "mid-stream error leaked bearer token: {msg}"
    );
}

// ============================================================================
// 9. Property-Based Tests (RFC 3339 Round-Trip & cTag Strictness)
// ============================================================================

proptest! {
    #[test]
    fn proptest_rfc3339_format_and_parse_round_trip(
        // Full range covering pre-1970, leap years, modern dates, and far-future valid RFC 3339 years (1900..=2500).
        mtime_ms in -2_208_988_800_000i64..=16_756_761_600_000i64
    ) {
        let formatted = format_unix_ms_to_rfc3339(mtime_ms).expect("valid RFC 3339 range");
        let parsed = parse_rfc3339_to_unix_ms(&formatted).expect("round-trip parse ok");
        prop_assert_eq!(parsed, mtime_ms);
    }

    #[test]
    fn proptest_ctags_confirm_unchanged_never_treats_missing_or_empty_as_unchanged(
        a in prop::option::of(".{0,16}"),
        b in prop::option::of(".{0,16}")
    ) {
        let unchanged = ctags_confirm_unchanged(a.as_deref(), b.as_deref());
        let expected = match (&a, &b) {
            (Some(x), Some(y)) => !x.is_empty() && x == y,
            _ => false,
        };
        prop_assert_eq!(unchanged, expected);
    }
}
