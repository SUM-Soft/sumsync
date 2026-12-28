//! Mocked Microsoft Graph v1.0 `/delta` scan, `enumerate_subtree_by_id`, and `stat()` tests
//! (`docs/specs/onedrive.md` §5.2, Issue #63).

use std::sync::Arc;

use reqwest::StatusCode;
use serde_json::json;
use sumsync_model::{EntryKind, RelPath};
use sumsync_onedrive::mock::{MockGraphServer, MockResponse};
use sumsync_onedrive::{
    GraphClientConfig, OneDriveEndpoint, OneDriveEndpointConfig, QuickXorHash, StaticTokenProvider,
    parse_rfc3339_to_unix_ms,
};
use sumsync_storage::{ScanResult, StorageEndpoint, StorageError};

const SECRET_TOKEN: &str = "test-delta-bearer-token-secret";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid test RelPath")
}

fn build_endpoint(server: &MockGraphServer) -> OneDriveEndpoint {
    let cfg = OneDriveEndpointConfig::personal_root("od-personal")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build OneDriveEndpoint")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scan_initial_multi_page_delta_follows_next_link_dedups_last_and_maps_all_facets() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);

    let hash_v1 = QuickXorHash::digest(b"draft content");
    let hash_v2 = QuickXorHash::digest(b"final content bytes");
    let hash_no_ctag = QuickXorHash::digest(b"business item without ctag");

    let page2_url = format!("{}/me/drive/root/delta?$skiptoken=page2", server.base_url());
    let page3_url = format!("{}/me/drive/root/delta?$skiptoken=page3", server.base_url());
    let delta_link = format!(
        "{}/me/drive/root/delta?token=delta_final_1",
        server.base_url()
    );

    // Page 1: root, folder, file A (v1), file B (alive), file C (deleted), OneNote package (skipped).
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "root-id",
                "name": "root",
                "root": {},
                "folder": { "childCount": 4 },
                "size": 9999,
                "eTag": "\"root-etag\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-01-01T00:00:00Z" }
            },
            {
                "id": "dir-docs",
                "name": "Docs",
                "parentReference": { "id": "root-id", "driveId": "drv-1" },
                "folder": { "childCount": 2 },
                "size": 12345,
                "eTag": "\"dir-etag-1\"",
                "cTag": "\"ignored-folder-ctag\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-02-01T10:20:30.5Z" }
            },
            {
                "id": "file-a",
                "name": "draft.txt",
                "parentReference": { "id": "dir-docs" },
                "file": {
                    "mimeType": "text/plain",
                    "hashes": { "quickXorHash": hash_v1.value }
                },
                "size": 13,
                "eTag": "\"a-etag-1\"",
                "cTag": "\"a-ctag-1\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-02-02T00:00:00Z" }
            },
            {
                "id": "file-b",
                "name": "ephemeral.txt",
                "parentReference": { "id": "root-id" },
                "file": { "mimeType": "text/plain" },
                "size": 4,
                "eTag": "\"b-etag-1\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-02-02T01:00:00Z" }
            },
            {
                "id": "file-c",
                "name": "restored.txt",
                "parentReference": { "id": "root-id" },
                "deleted": { "state": "deleted" }
            },
            {
                "id": "onenote-pkg",
                "name": "My Notebook",
                "parentReference": { "id": "dir-docs" },
                "package": { "type": "oneNote" },
                "folder": { "childCount": 1 }
            }
        ],
        "@odata.nextLink": page2_url
    })));

    // Page 2: file A updated (renamed + new size/hash/etag/ctag/mtime), file without cTag.
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "file-a",
                "name": "final.txt",
                "parentReference": { "id": "dir-docs" },
                "file": {
                    "mimeType": "text/plain",
                    "hashes": { "quickXorHash": hash_v2.value }
                },
                "size": 19,
                "eTag": "\"a-etag-2\"",
                "cTag": "\"a-ctag-2\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-03-15T14:22:35.1234567Z" }
            },
            {
                "id": "file-no-ctag",
                "name": "biz.bin",
                "parentReference": { "id": "dir-docs" },
                "file": {
                    "hashes": { "quickXorHash": hash_no_ctag.value }
                },
                "size": 26,
                "eTag": "\"biz-etag-1\"",
                "lastModifiedDateTime": "2026-03-16T12:00:00+02:00"
            }
        ],
        "@odata.nextLink": page3_url
    })));

    // Page 3: file B deleted (last occurrence wins), file C restored (last occurrence wins).
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "file-b",
                "parentReference": { "id": "root-id" },
                "deleted": { "state": "deleted" }
            },
            {
                "id": "file-c",
                "name": "restored.txt",
                "parentReference": { "id": "root-id" },
                "file": { "mimeType": "text/plain" },
                "size": 7,
                "eTag": "\"c-etag-2\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-03-17T08:00:00Z" }
            }
        ],
        "@odata.deltaLink": delta_link
    })));

    let ScanResult::Delta(batch) = endpoint.scan(None).await.expect("scan(None) ok") else {
        panic!("expected ScanResult::Delta");
    };

    assert!(batch.is_full_reset);
    assert_eq!(batch.new_cursor, delta_link);
    assert_eq!(batch.issues.len(), 0);

    // Verify exact order of LAST occurrences: root-id, dir-docs, file-a (p2), file-no-ctag (p2),
    // file-b (p3 deleted), file-c (p3 restored). OneNote package omitted.
    let ids: Vec<&str> = batch.items.iter().map(|i| i.item_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "root-id",
            "dir-docs",
            "file-a",
            "file-no-ctag",
            "file-b",
            "file-c"
        ]
    );

    let root = &batch.items[0];
    assert_eq!(root.parent_id, None);
    assert!(!root.deleted);
    let root_meta = root.metadata.as_ref().expect("root metadata");
    assert_eq!(root_meta.kind, EntryKind::Directory);
    assert_eq!(root_meta.size, 0);
    assert_eq!(root_meta.ctag, None);

    let docs = &batch.items[1];
    assert_eq!(docs.parent_id.as_deref(), Some("root-id"));
    let docs_meta = docs.metadata.as_ref().expect("docs metadata");
    assert_eq!(docs_meta.kind, EntryKind::Directory);
    assert_eq!(docs_meta.size, 0);
    assert_eq!(docs_meta.ctag, None);
    assert_eq!(
        docs_meta.mtime_ms,
        parse_rfc3339_to_unix_ms("2026-02-01T10:20:30.5Z").unwrap()
    );

    let file_a = &batch.items[2];
    assert_eq!(file_a.name, "final.txt");
    assert!(!file_a.deleted);
    let a_meta = file_a.metadata.as_ref().expect("file-a metadata");
    assert_eq!(a_meta.kind, EntryKind::File);
    assert_eq!(a_meta.size, 19);
    assert_eq!(a_meta.file_id.as_deref(), Some("file-a"));
    assert_eq!(a_meta.etag.as_deref(), Some("\"a-etag-2\""));
    assert_eq!(a_meta.ctag.as_deref(), Some("\"a-ctag-2\""));
    assert_eq!(
        a_meta.mtime_ms,
        parse_rfc3339_to_unix_ms("2026-03-15T14:22:35.123Z").unwrap()
    );
    assert_eq!(a_meta.hash, Some(hash_v2));

    // Missing cTag stays None (NEVER synthesized or defaulted).
    let file_no_ctag = &batch.items[3];
    let no_ctag_meta = file_no_ctag.metadata.as_ref().expect("biz metadata");
    assert_eq!(no_ctag_meta.ctag, None);
    assert_eq!(no_ctag_meta.etag.as_deref(), Some("\"biz-etag-1\""));
    assert_eq!(
        no_ctag_meta.mtime_ms,
        parse_rfc3339_to_unix_ms("2026-03-16T10:00:00Z").unwrap()
    );
    assert_eq!(no_ctag_meta.hash, Some(hash_no_ctag));

    // file-b deleted on page 3 overrides page 1 live entry.
    let file_b = &batch.items[4];
    assert!(file_b.deleted);
    assert_eq!(file_b.metadata, None);

    // file-c restored on page 3 overrides page 1 tombstone.
    let file_c = &batch.items[5];
    assert!(!file_c.deleted);
    assert_eq!(file_c.metadata.as_ref().unwrap().size, 7);

    let reqs = server.recorded_requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].path, "/v1.0/me/drive/root/delta");
    assert_eq!(reqs[1].query.as_deref(), Some("$skiptoken=page2"));
    assert_eq!(reqs[2].query.as_deref(), Some("$skiptoken=page3"));
}

#[tokio::test]
async fn scan_incremental_cursor_sets_is_full_reset_false_and_supports_explicit_drive_id() {
    let server = MockGraphServer::start().await;
    let cfg = OneDriveEndpointConfig::personal_root("od-biz")
        .with_drive_id("b!drive-xyz")
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint");

    let prev_cursor = format!(
        "{}/drives/b%21drive-xyz/root/delta?token=tok1",
        server.base_url()
    );
    let next_cursor = format!(
        "{}/drives/b%21drive-xyz/root/delta?token=tok2",
        server.base_url()
    );
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.deltaLink": next_cursor
    })));

    let ScanResult::Delta(batch) = endpoint
        .scan(Some(&prev_cursor))
        .await
        .expect("incremental scan ok")
    else {
        panic!("expected Delta");
    };
    assert!(!batch.is_full_reset);
    assert_eq!(batch.items.len(), 0);
    assert_eq!(batch.new_cursor, next_cursor);

    // Bare opaque Base64 token cursor containing `/` and `+` and `=` routes to
    // `/drives/{id}/root/delta?token=...` (MUST NOT be misrouted as a raw URL path).
    let next_cursor_3 = format!(
        "{}/drives/b%21drive-xyz/root/delta?token=tok3",
        server.base_url()
    );
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.deltaLink": next_cursor_3
    })));
    let ScanResult::Delta(batch2) = endpoint
        .scan(Some("opaque+tok/with/slash=="))
        .await
        .expect("opaque token scan ok")
    else {
        panic!("expected Delta");
    };
    assert!(!batch2.is_full_reset);
    assert_eq!(batch2.new_cursor, next_cursor_3);

    let reqs = server.recorded_requests();
    assert_eq!(reqs[0].path, "/v1.0/drives/b%21drive-xyz/root/delta");
    assert_eq!(reqs[0].query.as_deref(), Some("token=tok1"));
    assert_eq!(reqs[1].path, "/v1.0/drives/b%21drive-xyz/root/delta");
    assert!(
        reqs[1]
            .query
            .as_deref()
            .is_some_and(|q| q.starts_with("token=opaque%2Btok%2Fwith%2Fslash%3D%3D&")),
        "expected percent-encoded token query, got {:?}",
        reqs[1].query
    );

    // Empty cursor fails closed.
    assert!(matches!(
        endpoint.scan(Some("   ")).await,
        Err(StorageError::Permanent(_))
    ));
}

#[tokio::test]
async fn scan_maps_http_410_gone_on_first_or_subsequent_page_to_cursor_expired() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);

    // 1. Immediate 410 Gone (resyncRequired) on cursor request.
    server.enqueue(MockResponse::graph_error_with_inner(
        StatusCode::GONE,
        "syncStateNotFound",
        "resyncRequired",
        "Delta token expired",
    ));
    let cursor = format!("{}/me/drive/root/delta?token=expired", server.base_url());
    assert!(matches!(
        endpoint.scan(Some(&cursor)).await,
        Err(StorageError::CursorExpired)
    ));

    // 2. 410 Gone mid-pagination on @odata.nextLink.
    let page2 = format!("{}/me/drive/root/delta?$skiptoken=p2", server.base_url());
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.nextLink": page2
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::GONE,
        "resyncRequired",
        "Sync state expired mid-feed",
    ));
    assert!(matches!(
        endpoint.scan(Some(&cursor)).await,
        Err(StorageError::CursorExpired)
    ));
}

#[tokio::test]
async fn scan_rejects_missing_delta_link_pagination_loops_and_cross_origin_next_link() {
    let server = MockGraphServer::start().await;
    let other_origin = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);

    // 1. Missing both nextLink and deltaLink -> Permanent.
    server.enqueue(MockResponse::ok_json(&json!({ "value": [] })));
    assert!(matches!(
        endpoint.scan(None).await,
        Err(StorageError::Permanent(_))
    ));

    // 2. Repeating nextLink loop -> Permanent.
    let loop_url = format!("{}/me/drive/root/delta?$skiptoken=loop", server.base_url());
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.nextLink": loop_url
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.nextLink": loop_url
    })));
    assert!(matches!(
        endpoint.scan(None).await,
        Err(StorageError::Permanent(_))
    ));

    // 3. Cross-origin nextLink -> blocked before leaking bearer token.
    let evil_url = format!(
        "{}/me/drive/root/delta?$skiptoken=steal",
        other_origin.base_url()
    );
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [],
        "@odata.nextLink": evil_url
    })));
    assert!(matches!(
        endpoint.scan(None).await,
        Err(StorageError::Permanent(_))
    ));
    assert_eq!(other_origin.request_count(), 0);
}

#[tokio::test]
async fn enumerate_subtree_by_id_recurses_paginated_children_with_cycle_guard() {
    let server = MockGraphServer::start().await;
    let endpoint = build_endpoint(&server);

    let f1_page2 = format!(
        "{}/me/drive/items/folder-1/children?$skiptoken=p2",
        server.base_url()
    );
    let file_hash = QuickXorHash::digest(b"nested payload");

    // folder-1 page 1: file-1 + folder-2
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "file-1",
                "name": "a.txt",
                "parentReference": { "id": "folder-1" },
                "file": { "hashes": { "quickXorHash": file_hash.value } },
                "size": 14,
                "eTag": "\"f1-etag\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-04-01T12:00:00Z" }
            },
            {
                "id": "folder-2",
                "name": "nested",
                "parentReference": { "id": "folder-1" },
                "folder": { "childCount": 2 },
                "eTag": "\"d2-etag\""
            }
        ],
        "@odata.nextLink": f1_page2
    })));

    // folder-1 page 2: updated file-1 (last occurrence wins) + folder-3
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "file-1",
                "name": "a.txt",
                "parentReference": { "id": "folder-1" },
                "file": { "hashes": { "quickXorHash": file_hash.value } },
                "size": 14,
                "eTag": "\"f1-etag-v2\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-04-01T12:05:00Z" }
            },
            {
                "id": "folder-3",
                "name": "empty",
                "parentReference": { "id": "folder-1" },
                "folder": { "childCount": 0 }
            }
        ]
    })));

    // folder-2 children: file-2 (missing parentReference.id -> falls back to folder-2) +
    // cyclic reference back to folder-1 (must NOT infinite loop!).
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "file-2",
                "name": "deep.txt",
                "file": {},
                "size": 3,
                "eTag": "\"f2-etag\"",
                "fileSystemInfo": { "lastModifiedDateTime": "2026-04-02T00:00:00Z" }
            },
            {
                "id": "folder-1",
                "name": "cycle-ref",
                "parentReference": { "id": "folder-2" },
                "folder": { "childCount": 1 }
            }
        ]
    })));

    // folder-3 children: empty
    server.enqueue(MockResponse::ok_json(&json!({ "value": [] })));

    let items = endpoint
        .enumerate_subtree_by_id("folder-1")
        .await
        .expect("enumerate_subtree_by_id ok");

    // 4 HTTP calls total (folder-1 p1, folder-1 p2, folder-2, folder-3); cycle did not re-queue folder-1.
    assert_eq!(server.request_count(), 4);

    let by_id: std::collections::HashMap<&str, _> =
        items.iter().map(|it| (it.item_id.as_str(), it)).collect();
    assert!(
        !by_id.contains_key("folder-1"),
        "cyclic echo of enumerated root folder-1 must be filtered out"
    );
    assert_eq!(
        by_id["file-1"].metadata.as_ref().unwrap().etag.as_deref(),
        Some("\"f1-etag-v2\"")
    );
    assert_eq!(by_id["file-1"].metadata.as_ref().unwrap().ctag, None);
    assert_eq!(by_id["file-2"].parent_id.as_deref(), Some("folder-2"));
    assert_eq!(
        by_id["folder-2"].metadata.as_ref().unwrap().kind,
        EntryKind::Directory
    );
    assert_eq!(
        by_id["folder-3"].metadata.as_ref().unwrap().kind,
        EntryKind::Directory
    );

    // Empty item_id rejected.
    assert!(matches!(
        endpoint.enumerate_subtree_by_id("").await,
        Err(StorageError::Permanent(_))
    ));
}

#[tokio::test]
async fn stat_returns_fresh_metadata_with_ctag_and_handles_404_deleted_subfolder_and_case_alias() {
    let server = MockGraphServer::start().await;
    let cfg = OneDriveEndpointConfig::personal_root("od-sub")
        .with_root_path(rel("Documents/Café Sync"))
        .with_graph_config(GraphClientConfig::with_base_url(server.base_url()));
    let endpoint = OneDriveEndpoint::new(cfg, Arc::new(StaticTokenProvider::new(SECRET_TOKEN)))
        .expect("build endpoint");

    let qx = QuickXorHash::digest(b"hello stat");

    // 1. Fresh file metadata with cTag (e.g., fetched when /delta omitted cTag) and matching
    //    percent-encoded `parentReference.path`.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "item-42",
        "name": "report #1.docx",
        "parentReference": {
            "id": "dir-7",
            "path": "/drive/root:/Documents/Caf%C3%A9%20Sync/sub"
        },
        "file": { "hashes": { "quickXorHash": qx.value } },
        "size": 10,
        "eTag": "\"etag-42\"",
        "cTag": "\"ctag-fresh-42\"",
        "fileSystemInfo": { "lastModifiedDateTime": "2026-05-01T09:30:00.250Z" }
    })));
    let entry = endpoint
        .stat(&rel("sub/report #1.docx"))
        .await
        .expect("stat ok")
        .expect("file exists");
    assert_eq!(entry.path, rel("sub/report #1.docx"));
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.size, 10);
    assert_eq!(entry.file_id.as_deref(), Some("item-42"));
    assert_eq!(entry.etag.as_deref(), Some("\"etag-42\""));
    assert_eq!(entry.ctag.as_deref(), Some("\"ctag-fresh-42\""));
    assert_eq!(
        entry.mtime_ms,
        parse_rfc3339_to_unix_ms("2026-05-01T09:30:00.250Z").unwrap()
    );
    assert_eq!(entry.hash, Some(qx));

    let reqs = server.recorded_requests();
    assert_eq!(
        reqs[0].path,
        "/v1.0/me/drive/root:/Documents/Caf%C3%A9%20Sync/sub/report%20%231.docx:"
    );

    // 2. Folder metadata -> size 0, cTag None.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-7",
        "name": "sub",
        "folder": { "childCount": 1 },
        "size": 999,
        "eTag": "\"dir-etag-7\""
    })));
    let dir_entry = endpoint
        .stat(&rel("sub"))
        .await
        .expect("stat dir ok")
        .expect("dir exists");
    assert_eq!(dir_entry.kind, EntryKind::Directory);
    assert_eq!(dir_entry.size, 0);
    assert_eq!(dir_entry.ctag, None);

    // 3. HTTP 404 -> Ok(None).
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Not found",
    ));
    assert_eq!(endpoint.stat(&rel("missing.txt")).await.unwrap(), None);

    // 4. Soft-deleted item -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "del-1",
        "name": "gone.txt",
        "deleted": { "state": "deleted" }
    })));
    assert_eq!(endpoint.stat(&rel("gone.txt")).await.unwrap(), None);

    // 5. Case-only alias on basename (`REPORT.TXT` queried when `report.txt` exists) -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "case-1",
        "name": "report.txt",
        "parentReference": { "path": "/drive/root:/Documents/Caf%C3%A9%20Sync" },
        "file": {},
        "size": 5,
        "eTag": "\"case-etag\""
    })));
    assert_eq!(endpoint.stat(&rel("REPORT.TXT")).await.unwrap(), None);

    // 6. Case-only alias on parent ancestor segment (`SUB/report.txt` for `sub/report.txt`) -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "case-parent-1",
        "name": "report.txt",
        "parentReference": { "path": "/drive/root:/Documents/Caf%C3%A9%20Sync/SUB" },
        "file": {},
        "size": 5,
        "eTag": "\"case-parent-etag\""
    })));
    assert_eq!(endpoint.stat(&rel("sub/report.txt")).await.unwrap(), None);

    // 7. Missing/empty `name` fails closed -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "nameless-1",
        "file": {},
        "size": 5,
        "eTag": "\"nameless-etag\""
    })));
    assert_eq!(endpoint.stat(&rel("report.txt")).await.unwrap(), None);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn onedrive_list_dir_and_list_root_dir_contract() {
    let server = MockGraphServer::start().await;
    let endpoint = OneDriveEndpoint::new(
        OneDriveEndpointConfig::personal_root("od-list-dir")
            .with_root_path(rel("SyncRoot"))
            .with_graph_config(GraphClientConfig::with_base_url(server.base_url())),
        Arc::new(StaticTokenProvider::new("tok")),
    )
    .expect("endpoint");

    // 1. Missing directory -> Ok(None).
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Not found",
    ));
    assert!(endpoint.list_dir(&rel("missing")).await.unwrap().is_none());

    // 2. Non-directory file -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "file-1",
        "name": "notes.txt",
        "parentReference": { "path": "/drive/root:/SyncRoot" },
        "file": {},
        "size": 12,
        "eTag": "\"e1\""
    })));
    assert!(
        endpoint
            .list_dir(&rel("notes.txt"))
            .await
            .unwrap()
            .is_none()
    );

    // 3. Case-aliasing directory (`DOCS` when querying `docs`) -> Ok(None).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-upper",
        "name": "DOCS",
        "parentReference": { "path": "/drive/root:/SyncRoot" },
        "folder": { "childCount": 1 },
        "eTag": "\"e-upper\""
    })));
    assert!(endpoint.list_dir(&rel("docs")).await.unwrap().is_none());

    // 4. Paginated regular directory listing (2 pages, non-recursive, deduping repeated item_id).
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-10",
        "name": "sub",
        "parentReference": { "path": "/drive/root:/SyncRoot" },
        "folder": { "childCount": 2 },
        "eTag": "\"e-sub\""
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "child-1",
                "name": "a.txt",
                "file": {},
                "size": 5,
                "eTag": "\"ea-old\""
            },
            {
                "id": "child-dir",
                "name": "nested",
                "folder": { "childCount": 3 },
                "eTag": "\"enested\""
            }
        ],
        "@odata.nextLink": format!("{}/me/drive/items/dir-10/children?skiptoken=p2", server.base_url())
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            {
                "id": "child-1",
                "name": "a.txt",
                "file": {},
                "size": 9,
                "eTag": "\"ea-new\""
            }
        ]
    })));

    let entries = endpoint
        .list_dir(&rel("sub"))
        .await
        .expect("list_dir ok")
        .expect("sub exists");
    let mut summary: Vec<(String, EntryKind, u64)> = entries
        .iter()
        .map(|e| (e.path.as_str().to_owned(), e.kind, e.size))
        .collect();
    summary.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        summary,
        vec![
            ("sub/a.txt".to_owned(), EntryKind::File, 9),
            ("sub/nested".to_owned(), EntryKind::Directory, 0),
        ]
    );

    // 5. Permission denied (HTTP 403) fails closed with StorageError::PermissionDenied.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-denied",
        "name": "private",
        "parentReference": { "path": "/drive/root:/SyncRoot" },
        "folder": { "childCount": 1 },
        "eTag": "\"e-priv\""
    })));
    server.enqueue(MockResponse::graph_error(
        StatusCode::FORBIDDEN,
        "accessDenied",
        "Access denied",
    ));
    assert!(matches!(
        endpoint.list_dir(&rel("private")).await.unwrap_err(),
        StorageError::PermissionDenied(_)
    ));

    // 6. NFC collision between two distinct items fails closed with StorageError::Permanent.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "dir-nfc",
        "name": "nfc",
        "parentReference": { "path": "/drive/root:/SyncRoot" },
        "folder": { "childCount": 2 },
        "eTag": "\"e-nfc\""
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            { "id": "nfc-1", "name": "Caf\u{00E9}.txt", "file": {}, "size": 3, "eTag": "\"e1\"" },
            { "id": "nfc-2", "name": "Cafe\u{0301}.txt", "file": {}, "size": 4, "eTag": "\"e2\"" }
        ]
    })));
    assert!(matches!(
        endpoint.list_dir(&rel("nfc")).await.unwrap_err(),
        StorageError::Permanent(_)
    ));

    // 7. list_root_dir on subfolder root resolves root_path and lists immediate children.
    server.enqueue(MockResponse::ok_json(&json!({
        "id": "root-sub-id",
        "name": "SyncRoot",
        "parentReference": { "path": "/drive/root:" },
        "folder": { "childCount": 1 },
        "eTag": "\"e-root\""
    })));
    server.enqueue(MockResponse::ok_json(&json!({
        "value": [
            { "id": "top-1", "name": "readme.md", "file": {}, "size": 7, "eTag": "\"er\"" }
        ]
    })));
    let root_entries = endpoint.list_root_dir().await.expect("list_root_dir ok");
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].path, rel("readme.md"));

    // 8. Missing subfolder root on list_root_dir returns RootUnavailable.
    server.enqueue(MockResponse::graph_error(
        StatusCode::NOT_FOUND,
        "itemNotFound",
        "Not found",
    ));
    assert!(matches!(
        endpoint.list_root_dir().await.unwrap_err(),
        StorageError::RootUnavailable(_)
    ));
}
