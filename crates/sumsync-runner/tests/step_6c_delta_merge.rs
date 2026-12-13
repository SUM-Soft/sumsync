//! Step 6c tests for DAG-clean `/delta` merge, `remote_item_index` maintenance,
//! `enumerate_subtree_by_id` backfill, `HTTP 410` (`CursorExpired`) recovery, zero-SQLite-lock
//! HTTP I/O, and randomized `proptest` oracle verification (`docs/specs/onedrive.md` §5.2).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proptest::prelude::*;
use sumsync_engine::{PlanInput, PlanOptions};
use sumsync_model::{
    BaselineEntry, CompareMethod, ConflictPolicy, ContentHash, DeltaBatch, DeltaItem,
    EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, FilterRules, HashAlgorithm,
    JobConfig, RelPath, RemoteItemMetadata, RootInfo, SafetyPolicy, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{SyncOptions, prepare_delta_merge, sync_endpoints};
use sumsync_state::{EndpointCursor, NewJob, RemoteItemRecord, StateStore, UpsertRemoteItem};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt,
};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sumsync_{prefix}_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid test RelPath")
}

fn dir_meta(id: &str, mtime_ms: i64) -> RemoteItemMetadata {
    RemoteItemMetadata {
        kind: EntryKind::Directory,
        size: 0,
        mtime_ms,
        file_id: Some(id.to_owned()),
        etag: Some(format!("etag-{id}")),
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    }
}

fn file_meta(
    id: &str,
    size: u64,
    mtime_ms: i64,
    etag: &str,
    ctag: Option<&str>,
    hash: Option<ContentHash>,
) -> RemoteItemMetadata {
    RemoteItemMetadata {
        kind: EntryKind::File,
        size,
        mtime_ms,
        file_id: Some(id.to_owned()),
        etag: Some(etag.to_owned()),
        ctag: ctag.map(str::to_owned),
        hash,
        symlink_target: None,
        unix_mode: None,
    }
}

fn qx_hash(tag: u8) -> ContentHash {
    // 27 base64 chars + '=' (valid 160-bit QuickXorHash format).
    let ch = (b'A' + (tag % 26)) as char;
    let val = format!("{}{}", std::iter::repeat_n(ch, 27).collect::<String>(), '=');
    ContentHash::new(HashAlgorithm::QuickXor, val).expect("valid quickxor format")
}

fn make_job(store: &mut StateStore, job_id: &str, mode: SyncMode) -> sumsync_state::JobRecord {
    let config = JobConfig {
        mode,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy: ConflictPolicy::MarkForReview,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning: VersioningPolicy::PermanentDelete,
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(10_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    };
    store
        .create_job(&NewJob {
            job_id: job_id.to_owned(),
            name: format!("job-{job_id}"),
            config,
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/left"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/right"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .expect("create job")
}

#[derive(Clone)]
enum SubtreeStub {
    Items(Vec<DeltaItem>),
    TransientError(String),
    PermissionDenied(String),
}

type IoHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Scripted delta-capable endpoint for end-to-end `sumsync-runner` integration tests.
struct ScriptedDeltaEndpoint {
    id: String,
    root: RootInfo,
    caps: EndpointCapabilities,
    scan_results: Mutex<VecDeque<Result<ScanResult, StorageError>>>,
    scan_cursors_seen: Mutex<Vec<Option<String>>>,
    subtrees: Mutex<HashMap<String, SubtreeStub>>,
    enumerated_ids: Mutex<Vec<String>>,
    /// Optional hook invoked inside `scan()` and `enumerate_subtree_by_id()` to assert no SQLite
    /// write transaction is held during HTTP I/O.
    io_hook: Option<IoHook>,
}

impl ScriptedDeltaEndpoint {
    fn new(id: &str, root_item_id: &str) -> Self {
        Self {
            id: id.to_owned(),
            root: RootInfo {
                fingerprint: format!("onedrive:drv-1:{root_item_id}"),
                root_id: Some(root_item_id.to_owned()),
            },
            caps: EndpointCapabilities::onedrive_business(),
            scan_results: Mutex::new(VecDeque::new()),
            scan_cursors_seen: Mutex::new(Vec::new()),
            subtrees: Mutex::new(HashMap::new()),
            enumerated_ids: Mutex::new(Vec::new()),
            io_hook: None,
        }
    }

    fn with_io_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.io_hook = Some(Arc::new(hook));
        self
    }

    fn push_scan(&self, res: Result<ScanResult, StorageError>) {
        self.scan_results.lock().unwrap().push_back(res);
    }

    fn set_subtree(&self, folder_id: &str, stub: SubtreeStub) {
        self.subtrees
            .lock()
            .unwrap()
            .insert(folder_id.to_owned(), stub);
    }

    fn cursors_seen(&self) -> Vec<Option<String>> {
        self.scan_cursors_seen.lock().unwrap().clone()
    }

    fn enumerated_ids(&self) -> Vec<String> {
        self.enumerated_ids.lock().unwrap().clone()
    }
}

#[async_trait]
impl StorageEndpoint for ScriptedDeltaEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.caps.clone()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        Ok(self.root.clone())
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        if let Some(hook) = &self.io_hook {
            hook("scan");
        }
        self.scan_cursors_seen
            .lock()
            .unwrap()
            .push(cursor.map(str::to_owned));
        self.scan_results
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted scan result available")
    }

    async fn enumerate_subtree_by_id(&self, item_id: &str) -> Result<Vec<DeltaItem>, StorageError> {
        if let Some(hook) = &self.io_hook {
            hook("enumerate_subtree_by_id");
        }
        self.enumerated_ids.lock().unwrap().push(item_id.to_owned());
        match self.subtrees.lock().unwrap().get(item_id).cloned() {
            Some(SubtreeStub::Items(items)) => Ok(items),
            Some(SubtreeStub::TransientError(msg)) => Err(StorageError::Transient(msg)),
            Some(SubtreeStub::PermissionDenied(msg)) => Err(StorageError::PermissionDenied(msg)),
            None => Ok(Vec::new()),
        }
    }

    async fn stat(&self, _path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        Ok(None)
    }

    async fn read_stream(
        &self,
        _path: &RelPath,
        _offset: u64,
    ) -> Result<BoxAsyncRead, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "read_stream".to_owned(),
        })
    }

    async fn write_stream(
        &self,
        _op_id: &str,
        _path: &RelPath,
        _total_size: u64,
        _mtime_ms: i64,
        _stream: BoxAsyncRead,
        _expected_target: Option<&ExpectedEntryState>,
        _verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        _before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "write_stream".to_owned(),
        })
    }

    async fn create_dir_all(&self, _path: &RelPath) -> Result<(), StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "create_dir_all".to_owned(),
        })
    }

    async fn create_symlink(
        &self,
        _path: &RelPath,
        _target: &str,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "create_symlink".to_owned(),
        })
    }

    async fn move_entry_if_unchanged(
        &self,
        _from: &RelPath,
        _to: &RelPath,
        _expected_source: &ExpectedEntryState,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "move_entry_if_unchanged".to_owned(),
        })
    }

    async fn delete_entry_if_unchanged(
        &self,
        _path: &RelPath,
        _expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "delete_entry_if_unchanged".to_owned(),
        })
    }

    async fn cleanup_temp_files(&self, _op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        Ok(0)
    }

    async fn compute_hash(
        &self,
        _path: &RelPath,
        _alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "compute_hash".to_owned(),
        })
    }

    async fn compute_temp_hash(
        &self,
        _op_id: &str,
        _path: &RelPath,
        _alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "compute_temp_hash".to_owned(),
        })
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn delta_merge_subfolder_moves_in_out_renames_deletes_and_missing_ctag() {
    let mut store = StateStore::open_in_memory().expect("open memory store");
    let job = make_job(&mut store, "job-delta-1", SyncMode::TwoWay);
    let lease = store
        .acquire_lease(&job.job_id, "owner-1", 30_000, 1_700_000_000_000)
        .expect("acquire lease");

    let root_id = "sync-root";

    // Step 1: Initial full reset with in-scope + out-of-scope ancestor chains.
    let batch1 = DeltaBatch {
        items: vec![
            DeltaItem {
                item_id: "drive-root".to_owned(),
                parent_id: None,
                name: "root".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("drive-root", 1000)),
            },
            DeltaItem {
                item_id: root_id.to_owned(),
                parent_id: Some("drive-root".to_owned()),
                name: "SyncRoot".to_owned(),
                deleted: false,
                metadata: Some(dir_meta(root_id, 1000)),
            },
            DeltaItem {
                item_id: "outside".to_owned(),
                parent_id: Some("drive-root".to_owned()),
                name: "Archive".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("outside", 1000)),
            },
            DeltaItem {
                item_id: "moved-folder".to_owned(),
                parent_id: Some("outside".to_owned()),
                name: "Project".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("moved-folder", 1000)),
            },
            // Stale child present while out of scope (will be gone by the time Project moves in).
            DeltaItem {
                item_id: "stale-child".to_owned(),
                parent_id: Some("moved-folder".to_owned()),
                name: "stale.txt".to_owned(),
                deleted: false,
                metadata: Some(file_meta("stale-child", 5, 1000, "e-stale", None, None)),
            },
            DeltaItem {
                item_id: "docs-dir".to_owned(),
                parent_id: Some(root_id.to_owned()),
                name: "Docs".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("docs-dir", 1000)),
            },
            DeltaItem {
                item_id: "readme".to_owned(),
                parent_id: Some("docs-dir".to_owned()),
                name: "readme.md".to_owned(),
                deleted: false,
                metadata: Some(file_meta(
                    "readme",
                    10,
                    1000,
                    "e-r1",
                    Some("ctag-v1"),
                    Some(qx_hash(1)),
                )),
            },
        ],
        issues: Vec::new(),
        new_cursor: "cursor-1".to_owned(),
        is_full_reset: true,
    };

    let prep1 = prepare_delta_merge(&[], root_id, batch1);
    assert!(
        prep1.folders_to_enumerate().is_empty(),
        "full reset must not trigger enumerate_subtree_by_id"
    );
    let res1 = prep1.finalize(Vec::new());
    assert_eq!(
        res1.snapshot.entries.keys().cloned().collect::<Vec<_>>(),
        vec![rel("Docs"), rel("Docs/readme.md")]
    );
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            res1.is_full_reset,
            &res1.upserts,
            &res1.deleted_item_ids,
            Some(&EndpointCursor {
                job_id: job.job_id.clone(),
                side: Side::Right,
                delta_cursor: Some(res1.new_cursor.clone()),
                root_item_id: Some(root_id.to_owned()),
                root_fingerprint: Some("fp-1".to_owned()),
                last_full_scan_ms: Some(1_700_000_000_000),
            }),
        )
        .expect("commit step 1");

    // Step 2: Incremental delta moves `moved-folder` INTO `sync-root` WITHOUT emitting its children,
    // AND updates `readme` with MISSING `cTag` (`None`) — MUST NOT retain stale `"ctag-v1"`!
    let loaded_step2 = store
        .load_remote_item_index(&job.job_id, Side::Right)
        .expect("load step 2");
    let batch2 = DeltaBatch {
        items: vec![
            DeltaItem {
                item_id: "moved-folder".to_owned(),
                parent_id: Some(root_id.to_owned()),
                name: "Project".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("moved-folder", 2000)),
            },
            DeltaItem {
                item_id: "readme".to_owned(),
                parent_id: Some("docs-dir".to_owned()),
                name: "readme.md".to_owned(),
                deleted: false,
                metadata: Some(file_meta(
                    "readme",
                    12,
                    2000,
                    "e-r2",
                    None, // Business /delta omitted cTag!
                    Some(qx_hash(2)),
                )),
            },
        ],
        issues: Vec::new(),
        new_cursor: "cursor-2".to_owned(),
        is_full_reset: false,
    };

    let prep2 = prepare_delta_merge(&loaded_step2, root_id, batch2);
    assert_eq!(prep2.folders_to_enumerate(), &["moved-folder".to_owned()]);

    // Simulate `enumerate_subtree_by_id("moved-folder")` returning live children (no `stale-child`!).
    let res2 = prep2.finalize(vec![(
        "moved-folder".to_owned(),
        vec![
            DeltaItem {
                item_id: "sub-deep".to_owned(),
                parent_id: Some("moved-folder".to_owned()),
                name: "deep".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("sub-deep", 2000)),
            },
            DeltaItem {
                item_id: "deep-file".to_owned(),
                parent_id: Some("sub-deep".to_owned()),
                name: "code.rs".to_owned(),
                deleted: false,
                metadata: Some(file_meta(
                    "deep-file",
                    42,
                    2000,
                    "e-code",
                    Some("c-code"),
                    Some(qx_hash(3)),
                )),
            },
        ],
    )]);

    assert_eq!(
        res2.snapshot.entries.keys().cloned().collect::<Vec<_>>(),
        vec![
            rel("Docs"),
            rel("Docs/readme.md"),
            rel("Project"),
            rel("Project/deep"),
            rel("Project/deep/code.rs"),
        ]
    );
    // Missing cTag MUST stay None (never inherited stale "ctag-v1").
    assert_eq!(res2.snapshot.entries[&rel("Docs/readme.md")].ctag, None);
    // And feeding a same-size/same-mtime entry with missing `cTag` into `sumsync-engine`
    // MUST NOT fast-path as unchanged against a baseline that had `ctag: Some("ctag-v1")`!
    let missing_ctag_plan = {
        let right_entry = FileEntry {
            path: rel("Docs/readme.md"),
            kind: EntryKind::File,
            size: 10,
            mtime_ms: 1000,
            file_id: Some("readme".to_owned()),
            etag: Some("e-r1".to_owned()),
            ctag: None, // Omitted by Business /delta!
            hash: Some(qx_hash(2)),
            symlink_target: None,
            unix_mode: None,
        };
        let left_entry = FileEntry {
            path: rel("Docs/readme.md"),
            kind: EntryKind::File,
            size: 10,
            mtime_ms: 1000,
            file_id: Some("l-readme".to_owned()),
            etag: None,
            ctag: None,
            hash: Some(qx_hash(1)),
            symlink_target: None,
            unix_mode: None,
        };
        let mut left_snap = sumsync_model::EndpointSnapshot::default();
        left_snap.entries.insert(rel("Docs/readme.md"), left_entry);
        let mut right_snap = sumsync_model::EndpointSnapshot::default();
        right_snap
            .entries
            .insert(rel("Docs/readme.md"), right_entry);
        let mut baseline = BTreeMap::new();
        baseline.insert(
            rel("Docs/readme.md"),
            BaselineEntry {
                path: rel("Docs/readme.md"),
                kind: EntryKind::File,
                size: 10,
                left_file_id: Some("l-readme".to_owned()),
                right_file_id: Some("readme".to_owned()),
                left_mtime_ms: 1000,
                right_mtime_ms: 1000,
                left_etag: None,
                right_etag: Some("e-r1".to_owned()),
                left_ctag: None,
                right_ctag: Some("ctag-v1".to_owned()),
                hash: Some(qx_hash(1)),
                symlink_target: None,
                synced_at_ms: 1000,
            },
        );
        let left_caps = EndpointCapabilities::linux_ext4();
        let right_caps = EndpointCapabilities::onedrive_business();
        let cfg = JobConfig::default();
        sumsync_engine::plan(&PlanInput {
            left: &left_snap,
            right: &right_snap,
            baseline: &baseline,
            left_caps: &left_caps,
            right_caps: &right_caps,
            config: &cfg,
            plan_now_ms: 2000,
            options: PlanOptions::default(),
        })
        .expect("engine plan")
    };
    assert_eq!(
        missing_ctag_plan.actions.len(),
        1,
        "missing cTag must never suppress change detection against baseline"
    );
    assert!(
        res2.deleted_item_ids.contains(&"stale-child".to_owned()),
        "stale child omitted from enumerate_subtree_by_id must be pruned"
    );

    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            res2.is_full_reset,
            &res2.upserts,
            &res2.deleted_item_ids,
            None,
        )
        .expect("commit step 2");

    // Step 3: Rename `moved-folder` in-scope (`Project` -> `ProjectV2`). Must NOT re-enumerate!
    let loaded_step3 = store
        .load_remote_item_index(&job.job_id, Side::Right)
        .expect("load step 3");
    let batch3 = DeltaBatch {
        items: vec![DeltaItem {
            item_id: "moved-folder".to_owned(),
            parent_id: Some(root_id.to_owned()),
            name: "ProjectV2".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("moved-folder", 3000)),
        }],
        issues: Vec::new(),
        new_cursor: "cursor-3".to_owned(),
        is_full_reset: false,
    };
    let prep3 = prepare_delta_merge(&loaded_step3, root_id, batch3);
    assert!(
        prep3.folders_to_enumerate().is_empty(),
        "already-in-scope folder rename must not call enumerate_subtree_by_id"
    );
    let res3 = prep3.finalize(Vec::new());
    assert!(
        res3.snapshot
            .entries
            .contains_key(&rel("ProjectV2/deep/code.rs"))
    );
    assert!(
        !res3
            .snapshot
            .entries
            .contains_key(&rel("Project/deep/code.rs"))
    );
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            res3.is_full_reset,
            &res3.upserts,
            &res3.deleted_item_ids,
            None,
        )
        .expect("commit step 3");

    // Step 4: Move `moved-folder` OUT of `sync-root` back to `outside` (Graph emits ONLY folder).
    let loaded_step4 = store
        .load_remote_item_index(&job.job_id, Side::Right)
        .expect("load step 4");
    let batch4 = DeltaBatch {
        items: vec![DeltaItem {
            item_id: "moved-folder".to_owned(),
            parent_id: Some("outside".to_owned()),
            name: "ProjectV2".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("moved-folder", 4000)),
        }],
        issues: Vec::new(),
        new_cursor: "cursor-4".to_owned(),
        is_full_reset: false,
    };
    let prep4 = prepare_delta_merge(&loaded_step4, root_id, batch4);
    assert_eq!(prep4.folders_to_enumerate(), &[] as &[String]);
    let res4 = prep4.finalize(Vec::new());
    // Moved-out folder and ALL its descendants are treated as deleted from scope.
    assert_eq!(
        res4.snapshot.entries.keys().cloned().collect::<Vec<_>>(),
        vec![rel("Docs"), rel("Docs/readme.md")]
    );
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            res4.is_full_reset,
            &res4.upserts,
            &res4.deleted_item_ids,
            None,
        )
        .expect("commit step 4");
    // Out-of-scope ancestor chain stays tracked in SQLite with rel_path = NULL.
    let moved_row = store
        .get_remote_item(&job.job_id, Side::Right, "moved-folder")
        .unwrap()
        .expect("out-of-scope row retained");
    assert_eq!(moved_row.rel_path, None);
    let deep_row = store
        .get_remote_item(&job.job_id, Side::Right, "deep-file")
        .unwrap()
        .expect("out-of-scope descendant retained");
    assert_eq!(deep_row.rel_path, None);

    // Step 5: Delete `docs-dir` in Graph WITHOUT emitting tombstone for `readme`.
    let loaded_step5 = store
        .load_remote_item_index(&job.job_id, Side::Right)
        .expect("load step 5");
    let batch5 = DeltaBatch {
        items: vec![DeltaItem {
            item_id: "docs-dir".to_owned(),
            parent_id: Some(root_id.to_owned()),
            name: "Docs".to_owned(),
            deleted: true,
            metadata: None,
        }],
        issues: Vec::new(),
        new_cursor: "cursor-5".to_owned(),
        is_full_reset: false,
    };
    let prep5 = prepare_delta_merge(&loaded_step5, root_id, batch5);
    let res5 = prep5.finalize(Vec::new());
    assert!(res5.snapshot.entries.is_empty());
    assert!(res5.deleted_item_ids.contains(&"docs-dir".to_owned()));
    assert!(res5.deleted_item_ids.contains(&"readme".to_owned()));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sync_endpoints_handles_410_cursor_expired_and_holds_no_sqlite_lock_during_http_io() {
    let dir = TempTestDir::new("delta_410");
    let db_path = dir.path().join("state.db");
    let db_path_for_hook = db_path.clone();

    let mut store_init = StateStore::open(&db_path).expect("open file-backed StateStore");
    let job = make_job(&mut store_init, "job-410", SyncMode::TwoWay);

    // Seed an expired delta cursor and a stale ghost row in `remote_item_index`.
    let seed_lease = store_init
        .acquire_lease(&job.job_id, "seed-owner", 30_000, 1_700_000_000_000)
        .expect("seed lease");
    store_init
        .commit_remote_index_delta(
            &seed_lease,
            Side::Right,
            true,
            &[UpsertRemoteItem {
                item_id: "ghost-item".to_owned(),
                parent_id: Some("od-root".to_owned()),
                name: "ghost.txt".to_owned(),
                rel_path: Some(rel("ghost.txt")),
                metadata: file_meta("ghost-item", 1, 1000, "e-ghost", None, None),
            }],
            &[],
            Some(&EndpointCursor {
                job_id: job.job_id.clone(),
                side: Side::Right,
                delta_cursor: Some("expired-cursor-token".to_owned()),
                root_item_id: Some("od-root".to_owned()),
                root_fingerprint: Some("onedrive:drv-1:od-root".to_owned()),
                last_full_scan_ms: Some(1_700_000_000_000),
            }),
        )
        .expect("seed cursor & ghost");
    store_init.release_lease(&seed_lease).expect("release seed");

    let store = Arc::new(Mutex::new(store_init));
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    // Probe hook: proves that while `scan()` or `enumerate_subtree_by_id()` is executing,
    // an independent SQLite connection can immediately execute a write transaction (i.e. ZERO
    // SQLite write transactions are held open during HTTP I/O!).
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_ok = Arc::new(AtomicBool::new(true));
    let hook_calls_bg = Arc::clone(&hook_calls);
    let hook_ok_bg = Arc::clone(&hook_ok);

    let right = Arc::new(
        ScriptedDeltaEndpoint::new("right", "od-root").with_io_hook(move |_op| {
            hook_calls_bg.fetch_add(1, Ordering::SeqCst);
            let conn = rusqlite::Connection::open(&db_path_for_hook).expect("open probe conn");
            conn.busy_timeout(std::time::Duration::from_millis(50))
                .expect("busy timeout");
            if conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").is_err() {
                hook_ok_bg.store(false, Ordering::SeqCst);
            }
        }),
    );

    // Run 1:
    //  - First `scan(Some("expired-cursor-token"))` returns `StorageError::CursorExpired` (410).
    //  - Runner clears cursor and retries `scan(None)` -> full reset with empty drive + fresh cursor.
    right.push_scan(Err(StorageError::CursorExpired));
    right.push_scan(Ok(ScanResult::Delta(DeltaBatch {
        items: vec![DeltaItem {
            item_id: "od-root".to_owned(),
            parent_id: None,
            name: "root".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("od-root", 2_000)),
        }],
        issues: Vec::new(),
        new_cursor: "fresh-cursor-v2".to_owned(),
        is_full_reset: true,
    })));

    let outcome1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            locks_dir_override: Some(dir.path().join("locks")),
            now_ms_override: Some(1_700_000_010_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync 1 recovers from 410");
    assert_eq!(outcome1.actions_executed, 0);
    assert!(
        hook_ok.load(Ordering::SeqCst),
        "SQLite write lock was held during endpoint HTTP I/O!"
    );
    assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        right.cursors_seen(),
        vec![Some("expired-cursor-token".to_owned()), None]
    );

    // Verify ghost row was wiped and cursor advanced to fresh-cursor-v2.
    {
        let guard = store.lock().unwrap();
        let cursor = guard
            .get_endpoint_cursor(&job.job_id, Side::Right)
            .unwrap()
            .expect("right cursor");
        assert_eq!(cursor.delta_cursor.as_deref(), Some("fresh-cursor-v2"));
        assert_eq!(cursor.last_full_scan_ms, Some(1_700_000_010_000));
        let idx = guard
            .load_remote_item_index(&job.job_id, Side::Right)
            .unwrap();
        assert!(
            idx.iter().all(|r| r.item_id != "ghost-item"),
            "full reset must wipe stale ghost rows"
        );
    }

    // Run 2: Incremental delta with newly moved-in folder triggers `enumerate_subtree_by_id`
    // while ALSO verifying no SQLite write lock is held during `enumerate_subtree_by_id`!
    // Pre-create the same empty directory on Left so sync produces 0 actions (no writes to mock).
    left.create_dir_all(&rel("Inbox")).await.unwrap();

    right.push_scan(Ok(ScanResult::Delta(DeltaBatch {
        items: vec![DeltaItem {
            item_id: "inbox-dir".to_owned(),
            parent_id: Some("od-root".to_owned()),
            name: "Inbox".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("inbox-dir", 3_000)),
        }],
        issues: Vec::new(),
        new_cursor: "fresh-cursor-v3".to_owned(),
        is_full_reset: false,
    })));
    right.set_subtree("inbox-dir", SubtreeStub::Items(Vec::new()));

    let outcome2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        left.clone(),
        right.clone(),
        SyncOptions {
            locks_dir_override: Some(dir.path().join("locks")),
            now_ms_override: Some(1_700_000_020_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync 2 incremental ok");
    assert_eq!(outcome2.plan.conflicts.len(), 0);
    assert!(hook_ok.load(Ordering::SeqCst));
    assert_eq!(right.enumerated_ids(), vec!["inbox-dir".to_owned()]);
    assert_eq!(
        right.cursors_seen(),
        vec![
            Some("expired-cursor-token".to_owned()),
            None,
            Some("fresh-cursor-v2".to_owned()),
        ]
    );

    // Verify incremental delta preserved `last_full_scan_ms` from Run 1 while advancing `delta_cursor`.
    {
        let guard = store.lock().unwrap();
        let cursor = guard
            .get_endpoint_cursor(&job.job_id, Side::Right)
            .unwrap()
            .expect("right cursor");
        assert_eq!(cursor.delta_cursor.as_deref(), Some("fresh-cursor-v3"));
        assert_eq!(cursor.last_full_scan_ms, Some(1_700_000_010_000));
        let inbox = guard
            .get_remote_item(&job.job_id, Side::Right, "inbox-dir")
            .unwrap()
            .expect("inbox indexed");
        assert_eq!(inbox.rel_path, Some(rel("Inbox")));
    }

    // Run 3: Failed `enumerate_subtree_by_id` MUST leave SQLite cursor and index untouched!
    right.push_scan(Ok(ScanResult::Delta(DeltaBatch {
        items: vec![DeltaItem {
            item_id: "broken-dir".to_owned(),
            parent_id: Some("od-root".to_owned()),
            name: "Broken".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("broken-dir", 4_000)),
        }],
        issues: Vec::new(),
        new_cursor: "cursor-should-not-commit".to_owned(),
        is_full_reset: false,
    })));
    right.set_subtree(
        "broken-dir",
        SubtreeStub::TransientError("network drop during children".to_owned()),
    );

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions {
            locks_dir_override: Some(dir.path().join("locks")),
            now_ms_override: Some(1_700_000_030_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect_err("failed enumerate must abort scan");
    assert!(matches!(
        err,
        sumsync_runner::RunnerError::Storage(StorageError::Transient(_))
    ));

    let guard = store.lock().unwrap();
    let cursor = guard
        .get_endpoint_cursor(&job.job_id, Side::Right)
        .unwrap()
        .expect("cursor still v3");
    assert_eq!(cursor.delta_cursor.as_deref(), Some("fresh-cursor-v3"));
    assert_eq!(
        guard
            .get_remote_item(&job.job_id, Side::Right, "broken-dir")
            .unwrap(),
        None
    );
}

#[test]
fn cyclic_root_echo_in_enumerated_subtree_does_not_reparent_or_drop_subtree() {
    let batch = DeltaBatch {
        items: vec![DeltaItem {
            item_id: "folder-1".to_owned(),
            parent_id: Some("sync-root".to_owned()),
            name: "Imported".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("folder-1", 1000)),
        }],
        issues: Vec::new(),
        new_cursor: "cur-cycle".to_owned(),
        is_full_reset: false,
    };

    let prep = prepare_delta_merge(&[], "sync-root", batch);
    assert_eq!(prep.folders_to_enumerate(), &["folder-1".to_owned()]);

    // Simulate a malformed backend returning a cyclic self-reference to `folder-1` alongside
    // valid children: `finalize` MUST ignore the self-echo and keep the whole subtree in scope.
    let res = prep.finalize(vec![(
        "folder-1".to_owned(),
        vec![
            DeltaItem {
                item_id: "sub-2".to_owned(),
                parent_id: Some("folder-1".to_owned()),
                name: "sub".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("sub-2", 1000)),
            },
            DeltaItem {
                item_id: "folder-1".to_owned(),
                parent_id: Some("sub-2".to_owned()),
                name: "cycle-ref".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("folder-1", 1000)),
            },
            DeltaItem {
                item_id: "leaf-1".to_owned(),
                parent_id: Some("sub-2".to_owned()),
                name: "ok.txt".to_owned(),
                deleted: false,
                metadata: Some(file_meta("leaf-1", 3, 1000, "e-leaf", None, None)),
            },
        ],
    )]);

    assert_eq!(
        res.snapshot.entries.keys().cloned().collect::<Vec<_>>(),
        vec![
            rel("Imported"),
            rel("Imported/sub"),
            rel("Imported/sub/ok.txt"),
        ]
    );
}

#[test]
fn nested_newly_moved_in_folders_only_enumerate_top_most_ancestor() {
    let batch = DeltaBatch {
        items: vec![
            DeltaItem {
                item_id: "outer".to_owned(),
                parent_id: Some("sync-root".to_owned()),
                name: "Outer".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("outer", 1000)),
            },
            DeltaItem {
                item_id: "inner".to_owned(),
                parent_id: Some("outer".to_owned()),
                name: "Inner".to_owned(),
                deleted: false,
                metadata: Some(dir_meta("inner", 1000)),
            },
        ],
        issues: Vec::new(),
        new_cursor: "cur-nested".to_owned(),
        is_full_reset: false,
    };

    let prep = prepare_delta_merge(&[], "sync-root", batch);
    assert_eq!(
        prep.folders_to_enumerate(),
        &["outer".to_owned()],
        "must enumerate only top-most newly moved-in folder"
    );
}

#[tokio::test]
async fn root_fingerprint_mismatch_ignores_stale_cursor_and_forces_full_reset() {
    let dir = TempTestDir::new("delta_fp_mismatch");
    let mut store_init = StateStore::open_in_memory().expect("open memory store");
    let job = make_job(&mut store_init, "job-fp", SyncMode::TwoWay);

    let seed_lease = store_init
        .acquire_lease(&job.job_id, "seed", 30_000, 1_700_000_000_000)
        .expect("seed lease");
    store_init
        .upsert_endpoint_cursor(
            &seed_lease,
            &EndpointCursor {
                job_id: job.job_id.clone(),
                side: Side::Right,
                delta_cursor: Some("old-root-cursor".to_owned()),
                root_item_id: Some("old-root-id".to_owned()),
                root_fingerprint: Some("onedrive:drv-1:old-root-id".to_owned()),
                last_full_scan_ms: Some(1_700_000_000_000),
            },
        )
        .expect("seed old cursor");
    store_init.release_lease(&seed_lease).expect("release");

    let store = Arc::new(Mutex::new(store_init));
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(ScriptedDeltaEndpoint::new("right", "new-root-id"));
    right.push_scan(Ok(ScanResult::Delta(DeltaBatch {
        items: vec![DeltaItem {
            item_id: "new-root-id".to_owned(),
            parent_id: None,
            name: "root".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("new-root-id", 5_000)),
        }],
        issues: Vec::new(),
        new_cursor: "new-root-cursor".to_owned(),
        is_full_reset: true,
    })));

    sync_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right.clone(),
        SyncOptions {
            locks_dir_override: Some(dir.path().join("locks")),
            now_ms_override: Some(1_700_000_050_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync ok");

    // Must have passed `None` (NOT `"old-root-cursor"`) because root_item_id/fingerprint changed.
    assert_eq!(right.cursors_seen(), vec![None]);
    let guard = store.lock().unwrap();
    let cur = guard
        .get_endpoint_cursor(&job.job_id, Side::Right)
        .unwrap()
        .expect("updated cursor");
    assert_eq!(cur.delta_cursor.as_deref(), Some("new-root-cursor"));
    assert_eq!(cur.root_item_id.as_deref(), Some("new-root-id"));
}

#[tokio::test]
async fn enumerate_subtree_permission_denied_emits_barrier_and_preserves_cursor_i10() {
    let dir = TempTestDir::new("delta_perm_denied");
    let mut store_init = StateStore::open_in_memory().expect("open memory store");
    let job = make_job(&mut store_init, "job-perm", SyncMode::TwoWay);

    let seed_lease = store_init
        .acquire_lease(&job.job_id, "seed", 30_000, 1_700_000_000_000)
        .expect("seed lease");
    store_init
        .upsert_endpoint_cursor(
            &seed_lease,
            &EndpointCursor {
                job_id: job.job_id.clone(),
                side: Side::Right,
                delta_cursor: Some("complete-cursor-1".to_owned()),
                root_item_id: Some("od-root".to_owned()),
                root_fingerprint: Some("onedrive:drv-1:od-root".to_owned()),
                last_full_scan_ms: Some(1_700_000_000_000),
            },
        )
        .expect("seed cursor");
    store_init.release_lease(&seed_lease).expect("release");

    let store = Arc::new(Mutex::new(store_init));
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(ScriptedDeltaEndpoint::new("right", "od-root"));

    right.push_scan(Ok(ScanResult::Delta(DeltaBatch {
        items: vec![DeltaItem {
            item_id: "locked-dir".to_owned(),
            parent_id: Some("od-root".to_owned()),
            name: "Private".to_owned(),
            deleted: false,
            metadata: Some(dir_meta("locked-dir", 5_000)),
        }],
        issues: Vec::new(),
        new_cursor: "incomplete-cursor-2".to_owned(),
        is_full_reset: false,
    })));
    right.set_subtree(
        "locked-dir",
        SubtreeStub::PermissionDenied("403 Forbidden on Private/children".to_owned()),
    );

    let outcome = sync_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions {
            locks_dir_override: Some(dir.path().join("locks")),
            now_ms_override: Some(1_700_000_050_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("PermissionDenied on enumerate_subtree_by_id must emit barrier instead of failing");

    assert!(
        outcome.plan.issues.iter().any(|iss| matches!(
            &iss.kind,
            sumsync_model::PlanIssueKind::SubtreeScanIncomplete { .. }
        )),
        "expected SubtreeScanIncomplete barrier, got {:?}",
        outcome.plan.issues
    );
    // Delta cursor MUST NOT advance past an incomplete PermissionDenied scan!
    let guard = store.lock().unwrap();
    let cur = guard
        .get_endpoint_cursor(&job.job_id, Side::Right)
        .unwrap()
        .expect("cursor preserved");
    assert_eq!(cur.delta_cursor.as_deref(), Some("complete-cursor-1"));
}

// -----------------------------------------------------------------------------
// Property-Based Oracle Verification for Runner Delta Merge + SQLite Persistence
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CloudOp {
    CreateDir {
        parent_pick: usize,
        name_idx: u8,
    },
    CreateFile {
        parent_pick: usize,
        name_idx: u8,
        size: u64,
        omit_ctag: bool,
    },
    ModifyFile {
        target_pick: usize,
        new_size: u64,
        omit_ctag: bool,
    },
    RenameItem {
        target_pick: usize,
        new_name_idx: u8,
    },
    MoveItem {
        target_pick: usize,
        new_parent_pick: usize,
    },
    DeleteItem {
        target_pick: usize,
    },
    FullReset,
}

#[derive(Debug, Clone)]
struct OracleNode {
    item_id: String,
    parent_id: Option<String>,
    name: String,
    metadata: RemoteItemMetadata,
}

struct CloudOracle {
    nodes: HashMap<String, OracleNode>,
    next_id: usize,
    tick: i64,
}

impl CloudOracle {
    fn new() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            "drive-root".to_owned(),
            OracleNode {
                item_id: "drive-root".to_owned(),
                parent_id: None,
                name: "root".to_owned(),
                metadata: dir_meta("drive-root", 1),
            },
        );
        nodes.insert(
            "sync-root".to_owned(),
            OracleNode {
                item_id: "sync-root".to_owned(),
                parent_id: Some("drive-root".to_owned()),
                name: "SyncRoot".to_owned(),
                metadata: dir_meta("sync-root", 1),
            },
        );
        nodes.insert(
            "outside-root".to_owned(),
            OracleNode {
                item_id: "outside-root".to_owned(),
                parent_id: Some("drive-root".to_owned()),
                name: "Outside".to_owned(),
                metadata: dir_meta("outside-root", 1),
            },
        );
        Self {
            nodes,
            next_id: 1,
            tick: 10,
        }
    }

    fn all_dir_ids(&self) -> Vec<String> {
        let mut dirs: Vec<String> = self
            .nodes
            .values()
            .filter(|n| n.metadata.kind == EntryKind::Directory)
            .map(|n| n.item_id.clone())
            .collect();
        dirs.sort();
        dirs
    }

    fn mutable_item_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .nodes
            .keys()
            .filter(|id| !matches!(id.as_str(), "drive-root" | "sync-root" | "outside-root"))
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    fn mutable_file_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .nodes
            .values()
            .filter(|n| n.metadata.kind == EntryKind::File)
            .map(|n| n.item_id.clone())
            .collect();
        ids.sort();
        ids
    }

    fn is_ancestor<'a>(&'a self, potential_anc: &str, mut node_id: &'a str) -> bool {
        if potential_anc == node_id {
            return true;
        }
        let mut seen = HashSet::new();
        while let Some(node) = self.nodes.get(node_id) {
            let Some(pid) = node.parent_id.as_deref() else {
                break;
            };
            if pid == potential_anc {
                return true;
            }
            if !seen.insert(pid) {
                break;
            }
            node_id = pid;
        }
        false
    }

    fn has_sibling_named(&self, parent_id: &str, name: &str, ignore_id: Option<&str>) -> bool {
        self.nodes.values().any(|n| {
            n.parent_id.as_deref() == Some(parent_id)
                && Some(n.item_id.as_str()) != ignore_id
                && n.name.eq_ignore_ascii_case(name)
        })
    }

    fn make_delta_item(node: &OracleNode) -> DeltaItem {
        DeltaItem {
            item_id: node.item_id.clone(),
            parent_id: node.parent_id.clone(),
            name: node.name.clone(),
            deleted: false,
            metadata: Some(node.metadata.clone()),
        }
    }

    fn enumerate_subtree(&self, folder_id: &str) -> Vec<DeltaItem> {
        let mut out = Vec::new();
        let mut queue = VecDeque::from([folder_id.to_owned()]);
        while let Some(dir_id) = queue.pop_front() {
            let mut children: Vec<&OracleNode> = self
                .nodes
                .values()
                .filter(|n| n.parent_id.as_deref() == Some(dir_id.as_str()))
                .collect();
            children.sort_by(|a, b| a.item_id.cmp(&b.item_id));
            for child in children {
                if child.metadata.kind == EntryKind::Directory {
                    queue.push_back(child.item_id.clone());
                }
                out.push(Self::make_delta_item(child));
            }
        }
        out
    }

    fn full_reset_batch(&mut self, cursor: String) -> DeltaBatch {
        let mut items: Vec<DeltaItem> = self.nodes.values().map(Self::make_delta_item).collect();
        items.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        DeltaBatch {
            items,
            issues: Vec::new(),
            new_cursor: cursor,
            is_full_reset: true,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_op(&mut self, op: &CloudOp, emitted: &mut Vec<DeltaItem>) {
        self.tick += 1000;
        match *op {
            CloudOp::CreateDir {
                parent_pick,
                name_idx,
            } => {
                let dirs = self.all_dir_ids();
                let parent_id = dirs[parent_pick % dirs.len()].clone();
                let name = format!("d_{name_idx}");
                if self.has_sibling_named(&parent_id, &name, None) {
                    return;
                }
                let id = format!("id-{}", self.next_id);
                self.next_id += 1;
                let node = OracleNode {
                    item_id: id.clone(),
                    parent_id: Some(parent_id),
                    name,
                    metadata: dir_meta(&id, self.tick),
                };
                emitted.push(Self::make_delta_item(&node));
                self.nodes.insert(id, node);
            }
            CloudOp::CreateFile {
                parent_pick,
                name_idx,
                size,
                omit_ctag,
            } => {
                let dirs = self.all_dir_ids();
                let parent_id = dirs[parent_pick % dirs.len()].clone();
                let name = format!("f_{name_idx}.txt");
                if self.has_sibling_named(&parent_id, &name, None) {
                    return;
                }
                let id = format!("id-{}", self.next_id);
                self.next_id += 1;
                let ctag_val = format!("ctag-{}-{}", id, self.tick);
                let node = OracleNode {
                    item_id: id.clone(),
                    parent_id: Some(parent_id),
                    name,
                    metadata: file_meta(
                        &id,
                        size,
                        self.tick,
                        &format!("etag-{}-{}", id, self.tick),
                        if omit_ctag { None } else { Some(&ctag_val) },
                        Some(qx_hash(u8::try_from(self.tick.rem_euclid(26)).unwrap())),
                    ),
                };
                emitted.push(Self::make_delta_item(&node));
                self.nodes.insert(id, node);
            }
            CloudOp::ModifyFile {
                target_pick,
                new_size,
                omit_ctag,
            } => {
                let files = self.mutable_file_ids();
                if files.is_empty() {
                    return;
                }
                let id = files[target_pick % files.len()].clone();
                let ctag_val = format!("ctag-{}-{}", id, self.tick);
                let node = self.nodes.get_mut(&id).unwrap();
                node.metadata = file_meta(
                    &id,
                    new_size,
                    self.tick,
                    &format!("etag-{}-{}", id, self.tick),
                    if omit_ctag { None } else { Some(&ctag_val) },
                    Some(qx_hash(u8::try_from(self.tick.rem_euclid(26)).unwrap())),
                );
                emitted.push(Self::make_delta_item(node));
            }
            CloudOp::RenameItem {
                target_pick,
                new_name_idx,
            } => {
                let items = self.mutable_item_ids();
                if items.is_empty() {
                    return;
                }
                let id = items[target_pick % items.len()].clone();
                let (parent_id, kind) = {
                    let n = &self.nodes[&id];
                    (n.parent_id.clone().unwrap(), n.metadata.kind)
                };
                let new_name = match kind {
                    EntryKind::Directory => format!("d_{new_name_idx}"),
                    _ => format!("f_{new_name_idx}.txt"),
                };
                if self.has_sibling_named(&parent_id, &new_name, Some(&id)) {
                    return;
                }
                let node = self.nodes.get_mut(&id).unwrap();
                node.name = new_name;
                node.metadata.etag = Some(format!("etag-{}-{}", id, self.tick));
                // Emit ONLY the renamed item (NOT its children), matching Graph `/delta`!
                emitted.push(Self::make_delta_item(node));
            }
            CloudOp::MoveItem {
                target_pick,
                new_parent_pick,
            } => {
                let items = self.mutable_item_ids();
                if items.is_empty() {
                    return;
                }
                let id = items[target_pick % items.len()].clone();
                let dirs = self.all_dir_ids();
                let new_parent = dirs[new_parent_pick % dirs.len()].clone();
                // Cannot move a directory into itself or one of its own descendants.
                if self.is_ancestor(&id, &new_parent) {
                    return;
                }
                let name = self.nodes[&id].name.clone();
                if self.has_sibling_named(&new_parent, &name, Some(&id)) {
                    return;
                }
                let node = self.nodes.get_mut(&id).unwrap();
                node.parent_id = Some(new_parent);
                node.metadata.etag = Some(format!("etag-{}-{}", id, self.tick));
                // Emit ONLY the moved item (NOT its children), matching Graph `/delta`!
                emitted.push(Self::make_delta_item(node));
            }
            CloudOp::DeleteItem { target_pick } => {
                let items = self.mutable_item_ids();
                if items.is_empty() {
                    return;
                }
                let id = items[target_pick % items.len()].clone();
                let removed = self.nodes.remove(&id).unwrap();
                // Remove all descendants in oracle, while emitting ONLY the deleted root item
                // tombstone (matching Graph `/delta` folder-delete behavior!).
                let descendants: Vec<String> = self
                    .nodes
                    .keys()
                    .filter(|other| {
                        let mut cur = self.nodes.get(*other).and_then(|n| n.parent_id.as_deref());
                        while let Some(pid) = cur {
                            if pid == id {
                                return true;
                            }
                            cur = self.nodes.get(pid).and_then(|n| n.parent_id.as_deref());
                        }
                        false
                    })
                    .cloned()
                    .collect();
                for d in descendants {
                    self.nodes.remove(&d);
                }
                emitted.push(DeltaItem {
                    item_id: removed.item_id,
                    parent_id: removed.parent_id,
                    name: removed.name,
                    deleted: true,
                    metadata: None,
                });
            }
            CloudOp::FullReset => {}
        }
    }

    fn expected_snapshot(&self, root_id: &str) -> BTreeMap<RelPath, FileEntry> {
        let mut out = BTreeMap::new();
        for node in self.nodes.values() {
            if node.item_id == root_id {
                continue;
            }
            let mut segments = Vec::new();
            let mut cur = node;
            let mut reached_root = false;
            let mut steps = 0usize;
            while steps <= self.nodes.len() {
                steps += 1;
                segments.push(cur.name.as_str());
                match cur.parent_id.as_deref() {
                    Some(pid) if pid == root_id => {
                        reached_root = true;
                        break;
                    }
                    Some(pid) => {
                        let Some(parent) = self.nodes.get(pid) else {
                            break;
                        };
                        cur = parent;
                    }
                    None => break,
                }
            }
            if !reached_root {
                continue;
            }
            segments.reverse();
            let path = RelPath::from_segments(segments).expect("valid oracle RelPath");
            let meta = &node.metadata;
            out.insert(
                path.clone(),
                FileEntry {
                    path,
                    kind: meta.kind,
                    size: meta.size,
                    mtime_ms: meta.mtime_ms,
                    file_id: meta.file_id.clone(),
                    etag: meta.etag.clone(),
                    ctag: meta.ctag.clone(),
                    hash: meta.hash.clone(),
                    symlink_target: None,
                    unix_mode: None,
                },
            );
        }
        out
    }
}

fn arb_cloud_op() -> impl Strategy<Value = CloudOp> {
    prop_oneof![
        3 => (0usize..12, 0u8..8).prop_map(|(parent_pick, name_idx)| CloudOp::CreateDir { parent_pick, name_idx }),
        4 => (0usize..12, 0u8..8, 0u64..1024, any::<bool>()).prop_map(|(parent_pick, name_idx, size, omit_ctag)| CloudOp::CreateFile { parent_pick, name_idx, size, omit_ctag }),
        3 => (0usize..12, 0u64..1024, any::<bool>()).prop_map(|(target_pick, new_size, omit_ctag)| CloudOp::ModifyFile { target_pick, new_size, omit_ctag }),
        3 => (0usize..12, 0u8..8).prop_map(|(target_pick, new_name_idx)| CloudOp::RenameItem { target_pick, new_name_idx }),
        4 => (0usize..12, 0usize..12).prop_map(|(target_pick, new_parent_pick)| CloudOp::MoveItem { target_pick, new_parent_pick }),
        3 => (0usize..12).prop_map(|target_pick| CloudOp::DeleteItem { target_pick }),
        1 => Just(CloudOp::FullReset),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn proptest_delta_merge_and_sqlite_index_always_match_cloud_oracle(
        batches in prop::collection::vec(prop::collection::vec(arb_cloud_op(), 1..=5), 1..=10)
    ) {
        let mut store = StateStore::open_in_memory().expect("open store");
        let job = make_job(&mut store, "prop-job", SyncMode::TwoWay);
        let lease = store
            .acquire_lease(&job.job_id, "prop-owner", 30_000, 1_700_000_000_000)
            .expect("lease");

        let mut oracle = CloudOracle::new();

        // Initial full-reset seed.
        let init_batch = oracle.full_reset_batch("cur-0".to_owned());
        let init_res = prepare_delta_merge(&[], "sync-root", init_batch).finalize(Vec::new());
        store
            .commit_remote_index_delta(
                &lease,
                Side::Right,
                init_res.is_full_reset,
                &init_res.upserts,
                &init_res.deleted_item_ids,
                Some(&EndpointCursor {
                    job_id: job.job_id.clone(),
                    side: Side::Right,
                    delta_cursor: Some(init_res.new_cursor),
                    root_item_id: Some("sync-root".to_owned()),
                    root_fingerprint: Some("fp-prop".to_owned()),
                    last_full_scan_ms: Some(1_700_000_000_000),
                }),
            )
            .expect("seed commit");

        for (step_idx, ops) in batches.iter().enumerate() {
            let mut force_reset = false;
            let mut emitted = Vec::new();
            for op in ops {
                if matches!(op, CloudOp::FullReset) {
                    force_reset = true;
                } else {
                    oracle.apply_op(op, &mut emitted);
                }
            }

            let cursor_str = format!("cur-{}", step_idx + 1);
            let batch = if force_reset {
                oracle.full_reset_batch(cursor_str)
            } else {
                DeltaBatch {
                    items: emitted,
                    issues: Vec::new(),
                    new_cursor: cursor_str,
                    is_full_reset: false,
                }
            };

            let prev_records: Vec<RemoteItemRecord> = if batch.is_full_reset {
                Vec::new()
            } else {
                store
                    .load_remote_item_index(&job.job_id, Side::Right)
                    .expect("load prev")
            };

            let prepared = prepare_delta_merge(&prev_records, "sync-root", batch);
            let enumerated: Vec<(String, Vec<DeltaItem>)> = prepared
                .folders_to_enumerate()
                .iter()
                .map(|fid| (fid.clone(), oracle.enumerate_subtree(fid)))
                .collect();
            let merged = prepared.finalize(enumerated);

            let expected = oracle.expected_snapshot("sync-root");
            prop_assert_eq!(
                &merged.snapshot.entries,
                &expected,
                "merged snapshot diverged from ground-truth oracle at step {}",
                step_idx
            );
            prop_assert!(merged.snapshot.issues.is_empty());

            store
                .commit_remote_index_delta(
                    &lease,
                    Side::Right,
                    merged.is_full_reset,
                    &merged.upserts,
                    &merged.deleted_item_ids,
                    Some(&EndpointCursor {
                        job_id: job.job_id.clone(),
                        side: Side::Right,
                        delta_cursor: Some(merged.new_cursor),
                        root_item_id: Some("sync-root".to_owned()),
                        root_fingerprint: Some("fp-prop".to_owned()),
                        last_full_scan_ms: Some(1_700_000_000_000),
                    }),
                )
                .expect("commit step");

            // Reload from SQLite and assert persisted `rel_path` set matches `expected` exactly!
            let persisted = store
                .load_remote_item_index(&job.job_id, Side::Right)
                .expect("reload");
            let persisted_in_scope: BTreeMap<RelPath, String> = persisted
                .iter()
                .filter_map(|r| r.rel_path.clone().map(|p| (p, r.item_id.clone())))
                .collect();
            let expected_ids: BTreeMap<RelPath, String> = expected
                .iter()
                .map(|(p, e)| (p.clone(), e.file_id.clone().unwrap()))
                .collect();
            prop_assert_eq!(persisted_in_scope, expected_ids);
        }
    }
}
