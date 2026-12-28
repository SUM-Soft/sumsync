#![allow(clippy::too_many_lines)]
//! Comprehensive integration tests for the public `sumsync-state` API covering:
//! - Owner-only permissions (`0600` / `0700` on Unix)
//! - Jobs CRUD, validation, lock guards, and `ON DELETE CASCADE`
//! - Monotonic `fencing_token` `job_locks` & split-brain exclusion across connections
//! - `endpoint_cursors` and `remote_item_index` (including nullable out-of-scope `rel_path`)
//! - `baseline_entries` (files, directories, symlinks, `RefreshFileIdOnly`, pruning)
//! - 9-state `transfer_journal` lifecycle, Startup Reconciliation, compound `action_group_id`
//!   atomic baseline commit, clean cross-run `resumable` upload adoption, and secret redaction
//! - `run_audit_events` (`UnchangedBothSides` omitted by default, conflicts queryable)
//! - Retention pruning protecting active, `reconcile_required`, and `resumable` rows

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, CompareMethod, ConflictKind, ConflictPolicy, ContentHash,
    DecisionReason, EntryKind, ExpectedEntryState, FilterRules, HashAlgorithm, JobConfig,
    JournalStatus, RelPath, RemoteItemMetadata, SafetyPolicy, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};
use sumsync_state::{
    BaselineMutation, CURRENT_SCHEMA_VERSION, DEFAULT_LEASE_TTL_MS, EndpointCursor, NewAuditEvent,
    NewJob, NewJournalEntry, RetentionPolicy, RunStatus, StateError, StateStore, SyncRunCounters,
    UpsertRemoteItem, is_terminal_journal_status, is_valid_journal_transition,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("sumsync-state-it-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_blake3() -> ContentHash {
    ContentHash::new(HashAlgorithm::Blake3, "a".repeat(64)).unwrap()
}

fn sample_quickxor() -> ContentHash {
    ContentHash::new(HashAlgorithm::QuickXor, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap()
}

fn sample_job(job_id: &str, name: &str) -> NewJob {
    NewJob {
        job_id: job_id.to_owned(),
        name: name.to_owned(),
        config: JobConfig {
            mode: SyncMode::TwoWay,
            compare_method: CompareMethod::HashIfAvailable,
            conflict_policy: ConflictPolicy::MarkForReview,
            symlink_policy: SymlinkPolicy::PreserveIfSupported,
            verify_policy: VerifyPolicy::VerifyReadBack,
            versioning: VersioningPolicy::default(),
            safety: SafetyPolicy::default(),
            filters: FilterRules {
                include_globs: vec![],
                exclude_globs: vec!["**/node_modules/**".to_owned()],
                min_size: Some(1),
                max_size: Some(10_000_000),
            },
        },
        left_endpoint_json: r#"{"kind":"local","root":"/home/user/Docs"}"#.to_owned(),
        right_endpoint_json: r#"{"kind":"onedrive","account_id":"acct-personal"}"#.to_owned(),
        now_ms: 1_700_000_000_000,
    }
}

fn copy_journal_entry(
    run_id: &str,
    op_index: u64,
    op_id: &str,
    rel_path: &str,
    status: JournalStatus,
    action_group_id: Option<&str>,
) -> NewJournalEntry {
    let path = RelPath::new(rel_path).unwrap();
    NewJournalEntry {
        run_id: run_id.to_owned(),
        op_index,
        op_id: op_id.to_owned(),
        action_group_id: action_group_id.map(str::to_owned),
        resumed_from_op_id: None,
        rel_path: path.clone(),
        action: Action::Copy {
            from: Side::Left,
            to: Side::Right,
            path,
            expected_target: ExpectedEntryState::absent(),
            action_group_id: action_group_id.map(str::to_owned),
        },
        status,
        source_pre_state: Some(ExpectedEntryState {
            exists: true,
            kind: Some(EntryKind::File),
            size: Some(4096),
            mtime_ms: Some(1_700_000_000_000),
            file_id: Some("left-1".to_owned()),
            etag: None,
            ctag: None,
            expected_hash: None,
        }),
        target_pre_state: Some(ExpectedEntryState::absent()),
        expected_size: Some(4096),
        expected_hash: Some(sample_blake3()),
        upload_session_url_enc: None,
        session_expires_ms: None,
        bytes_transferred: 0,
        total_bytes: 4096,
        last_error: None,
        updated_at_ms: 1_700_000_000_100,
    }
}

#[test]
fn file_backed_store_creates_nested_dir_and_owner_only_permissions() {
    let dir = TempDir::new("perms");
    let nested_dir = dir.path.join("nested").join("state");
    let db_path = nested_dir.join("state.db");

    let mut store = StateStore::open(&db_path).expect("open file-backed store");
    assert_eq!(store.db_path(), Some(db_path.as_path()));
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    // Trigger a write so SQLite WAL/SHM sidecars are created.
    store.create_job(&sample_job("job-1", "Home")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "created state dir must be 0700");

        let db_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "state.db must be 0600");

        for suffix in ["-wal", "-shm"] {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                let mode = fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "sidecar {sidecar:?} must be 0600");
            }
        }
    }

    #[cfg(windows)]
    {
        assert_windows_protected_owner_only_dacl(&nested_dir, true);
        assert_windows_protected_owner_only_dacl(&db_path, false);
        for suffix in ["-wal", "-shm"] {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                assert_windows_protected_owner_only_dacl(&sidecar, false);
            }
        }
    }
}

#[test]
fn jobs_crud_validation_lock_guard_and_cascade_delete() {
    let mut store = StateStore::open_in_memory().unwrap();

    // Invalid SafetyPolicy rejected early.
    let mut bad_job = sample_job("bad", "Bad");
    bad_job.config.safety.max_delete_percent = Some(f32::NAN);
    assert!(matches!(
        store.create_job(&bad_job),
        Err(StateError::InvalidConfig(_))
    ));

    // Invalid endpoint JSON rejected early.
    let mut bad_json = sample_job("bad-json", "BadJson");
    bad_json.left_endpoint_json = "{not valid json".to_owned();
    assert!(matches!(
        store.create_job(&bad_json),
        Err(StateError::InvalidArgument(_))
    ));

    let created = store
        .create_job(&sample_job("job-1", "Home-Backup"))
        .unwrap();
    assert_eq!(created.name, "Home-Backup");
    assert_eq!(store.get_job("job-1").unwrap(), Some(created.clone()));
    assert_eq!(store.get_job_by_name("Home-Backup").unwrap(), Some(created));
    assert_eq!(store.list_jobs().unwrap().len(), 1);

    // Duplicate name rejected.
    assert!(matches!(
        store.create_job(&sample_job("job-2", "Home-Backup")),
        Err(StateError::JobAlreadyExists(_))
    ));

    // Acquire lease and populate child tables across every schema relation.
    let lease = store
        .acquire_lease("job-1", "host:100:abc", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();

    // Locked job cannot be updated or deleted while lease is active.
    assert!(matches!(
        store.update_job(
            "job-1",
            "Renamed",
            &JobConfig::default(),
            r#"{"kind":"local"}"#,
            r#"{"kind":"local"}"#,
            2_000
        ),
        Err(StateError::JobLocked { .. })
    ));
    assert!(matches!(
        store.delete_job("job-1"),
        Err(StateError::JobLocked { .. })
    ));

    store
        .upsert_endpoint_cursor(
            &lease,
            &EndpointCursor {
                job_id: "job-1".to_owned(),
                side: Side::Right,
                delta_cursor: Some("delta-1".to_owned()),
                root_item_id: Some("root-id".to_owned()),
                root_fingerprint: Some("fp-1".to_owned()),
                last_full_scan_ms: Some(1_000),
            },
        )
        .unwrap();
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            true,
            &[UpsertRemoteItem {
                item_id: "remote-1".to_owned(),
                parent_id: Some("root-id".to_owned()),
                name: "readme.md".to_owned(),
                rel_path: Some(RelPath::new("docs/readme.md").unwrap()),
                metadata: RemoteItemMetadata {
                    kind: EntryKind::File,
                    size: 42,
                    mtime_ms: 1_000,
                    file_id: Some("remote-1".to_owned()),
                    etag: Some("etag-1".to_owned()),
                    ctag: Some("ctag-1".to_owned()),
                    hash: None,
                    symlink_target: None,
                    unix_mode: None,
                },
            }],
            &[],
            None,
        )
        .unwrap();
    store
        .upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: RelPath::new("docs/readme.md").unwrap(),
                kind: EntryKind::File,
                size: 42,
                left_file_id: Some("l1".to_owned()),
                right_file_id: Some("r1".to_owned()),
                left_mtime_ms: 1_000,
                right_mtime_ms: 1_000,
                left_etag: None,
                right_etag: Some("etag-1".to_owned()),
                left_ctag: None,
                right_ctag: Some("ctag-1".to_owned()),
                hash: Some(sample_blake3()),
                symlink_target: None,
                synced_at_ms: 1_000,
            },
        )
        .unwrap();
    store
        .start_sync_run(&lease, "run-1", RunStatus::Running, 1_000)
        .unwrap();
    store
        .insert_journal_entries(
            &lease,
            &[copy_journal_entry(
                "run-1",
                0,
                "op-1",
                "docs/readme.md",
                JournalStatus::Pending,
                None,
            )],
        )
        .unwrap();
    store
        .record_audit_events_default(
            &lease,
            "run-1",
            &[NewAuditEvent {
                seq: 0,
                rel_path: RelPath::new("docs/readme.md").unwrap(),
                decision_reason: DecisionReason::CreatedOnSource,
                action_summary: Some("copy left->right".to_owned()),
                outcome: AuditOutcome::Executed,
                detail_json: None,
                timestamp_ms: 1_000,
            }],
        )
        .unwrap();

    // Release lease, update succeeds, then delete cascades cleanly.
    store.release_lease(&lease).unwrap();
    let updated = store
        .update_job(
            "job-1",
            "Renamed-Backup",
            &JobConfig {
                mode: SyncMode::Mirror,
                ..JobConfig::default()
            },
            r#"{"kind":"local","root":"/a"}"#,
            r#"{"kind":"local","root":"/b"}"#,
            2_000,
        )
        .unwrap();
    assert_eq!(updated.name, "Renamed-Backup");
    assert_eq!(updated.config.mode, SyncMode::Mirror);
    assert_eq!(updated.created_at_ms, 1_700_000_000_000);
    assert_eq!(updated.updated_at_ms, 2_000);

    assert!(store.delete_job("job-1").unwrap());
    assert!(!store.delete_job("job-1").unwrap());
    assert!(store.get_job("job-1").unwrap().is_none());
    assert!(store.get_job_lock("job-1").unwrap().is_none());
    assert!(
        store
            .get_endpoint_cursor("job-1", Side::Right)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .load_remote_item_index("job-1", Side::Right)
            .unwrap()
            .len(),
        0
    );
    assert!(store.load_baseline("job-1").unwrap().is_empty());
    assert!(store.get_sync_run("run-1").unwrap().is_none());
    assert!(store.get_journal_entry("op-1").unwrap().is_none());
    assert_eq!(store.list_audit_events("run-1", None).unwrap().len(), 0);
}

#[test]
fn monotonic_fencing_token_never_resets_and_blocks_stale_writers_across_connections() {
    let dir = TempDir::new("split-brain");
    let db_path = dir.path.join("state.db");

    let mut conn_a = StateStore::open(&db_path).unwrap();
    conn_a.create_job(&sample_job("job-1", "Shared")).unwrap();

    // Process A acquires token 1 and heartbeats cleanly.
    let lease_a1 = conn_a
        .acquire_lease("job-1", "host:10:proc-a", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    assert_eq!(lease_a1.fencing_token, 1);
    conn_a.heartbeat_lease(&lease_a1, 2_000).unwrap();
    conn_a.verify_lease(&lease_a1).unwrap();

    // Release retains job_locks row with owner_id = NULL and fencing_token = 1.
    conn_a.release_lease(&lease_a1).unwrap();
    let lock_after_release = conn_a.get_job_lock("job-1").unwrap().expect("row retained");
    assert_eq!(lock_after_release.fencing_token, 1);
    assert_eq!(lock_after_release.owner_id, None);
    assert_eq!(lock_after_release.acquired_at_ms, None);
    assert_eq!(lock_after_release.heartbeat_at_ms, None);

    // Released lease can no longer write or heartbeat.
    assert!(matches!(
        conn_a.verify_lease(&lease_a1),
        Err(StateError::LeaseLost {
            fencing_token: 1,
            ..
        })
    ));
    assert!(matches!(
        conn_a.start_sync_run(&lease_a1, "run-stale", RunStatus::Running, 3_000),
        Err(StateError::LeaseLost { .. })
    ));

    // Re-acquiring by the SAME owner advances fencing_token to 2 (never resets!).
    let lease_a2 = conn_a
        .acquire_lease("job-1", "host:10:proc-a", DEFAULT_LEASE_TTL_MS, 4_000)
        .unwrap();
    assert_eq!(lease_a2.fencing_token, 2);

    // Simulate crash releasing Layer 1 OS lock while job_locks.owner_id is still non-NULL.
    // Process B opens a second WAL connection and immediately supersedes without waiting TTL.
    let mut conn_b = StateStore::open(&db_path).unwrap();
    let lease_b = conn_b
        .acquire_lease("job-1", "host:20:proc-b", DEFAULT_LEASE_TTL_MS, 4_001)
        .unwrap();
    assert_eq!(lease_b.fencing_token, 3);

    // Resumed stale Process A task MUST fail with LeaseLost before mutating SQLite!
    assert!(matches!(
        conn_a.heartbeat_lease(&lease_a2, 4_002),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
    assert!(matches!(
        conn_a.release_lease(&lease_a2),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
    let stale_baseline = BaselineEntry {
        path: RelPath::new("stale.txt").unwrap(),
        kind: EntryKind::File,
        size: 1,
        left_file_id: None,
        right_file_id: None,
        left_mtime_ms: 1,
        right_mtime_ms: 1,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: None,
        synced_at_ms: 4_002,
    };
    assert!(matches!(
        conn_a.upsert_baseline_entry(&lease_a2, &stale_baseline),
        Err(StateError::LeaseLost { .. })
    ));
    assert_eq!(conn_b.count_baseline_entries("job-1").unwrap(), 0);

    // Process B continues writing normally under token 3.
    conn_b
        .upsert_baseline_entry(&lease_b, &stale_baseline)
        .unwrap();
    assert_eq!(conn_b.count_baseline_entries("job-1").unwrap(), 1);
    conn_b.release_lease(&lease_b).unwrap();
}

#[test]
fn endpoint_cursors_and_remote_item_index_support_nullable_out_of_scope_ancestors() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "OneDrive")).unwrap();
    let lease = store
        .acquire_lease("job-1", "host:1:uuid", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();

    let dir_meta = RemoteItemMetadata {
        kind: EntryKind::Directory,
        size: 0,
        mtime_ms: 1_000,
        file_id: Some("item-ancestor".to_owned()),
        etag: Some("etag-anc".to_owned()),
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    };
    let file_meta = RemoteItemMetadata {
        kind: EntryKind::File,
        size: 1234,
        mtime_ms: 2_000,
        file_id: Some("item-file".to_owned()),
        etag: Some("etag-file".to_owned()),
        ctag: Some("ctag-file".to_owned()),
        hash: Some(sample_quickxor()),
        symlink_target: None,
        unix_mode: None,
    };

    let initial_cursor = EndpointCursor {
        job_id: "job-1".to_owned(),
        side: Side::Right,
        delta_cursor: Some("delta-link-1".to_owned()),
        root_item_id: Some("item-root".to_owned()),
        root_fingerprint: Some("drive-123".to_owned()),
        last_full_scan_ms: Some(1_000),
    };

    // Full reset seeds both an out-of-scope ancestor (rel_path = None) and an in-scope file.
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            true,
            &[
                UpsertRemoteItem {
                    item_id: "item-ancestor".to_owned(),
                    parent_id: None,
                    name: "Documents".to_owned(),
                    rel_path: None,
                    metadata: dir_meta.clone(),
                },
                UpsertRemoteItem {
                    item_id: "item-file".to_owned(),
                    parent_id: Some("item-root".to_owned()),
                    name: "report.pdf".to_owned(),
                    rel_path: Some(RelPath::new("report.pdf").unwrap()),
                    metadata: file_meta.clone(),
                },
            ],
            &[],
            Some(&initial_cursor),
        )
        .unwrap();

    let loaded = store.load_remote_item_index("job-1", Side::Right).unwrap();
    assert_eq!(loaded.len(), 2);
    let ancestor = store
        .get_remote_item("job-1", Side::Right, "item-ancestor")
        .unwrap()
        .unwrap();
    assert_eq!(ancestor.rel_path, None);
    assert_eq!(ancestor.name, "Documents");

    let by_path = store
        .find_remote_items_by_path("job-1", Side::Right, &RelPath::new("report.pdf").unwrap())
        .unwrap();
    assert_eq!(by_path.len(), 1);
    assert_eq!(by_path[0].item_id, "item-file");
    assert_eq!(by_path[0].metadata, file_meta);

    // Incremental delta deletes item-file and updates cursor.
    let next_cursor = EndpointCursor {
        delta_cursor: Some("delta-link-2".to_owned()),
        ..initial_cursor.clone()
    };
    store
        .commit_remote_index_delta(
            &lease,
            Side::Right,
            false,
            &[],
            &["item-file".to_owned()],
            Some(&next_cursor),
        )
        .unwrap();
    assert_eq!(
        store
            .load_remote_item_index("job-1", Side::Right)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.get_endpoint_cursor("job-1", Side::Right).unwrap(),
        Some(next_cursor)
    );

    // Also verify Side::Left isolation (separate cursor and item index, plus whitespace-only filename).
    let left_cursor = EndpointCursor {
        job_id: "job-1".to_owned(),
        side: Side::Left,
        delta_cursor: Some("left-delta-1".to_owned()),
        root_item_id: Some("left-root".to_owned()),
        root_fingerprint: Some("left-fp".to_owned()),
        last_full_scan_ms: Some(1_500),
    };
    store
        .commit_remote_index_delta(
            &lease,
            Side::Left,
            true,
            &[UpsertRemoteItem {
                item_id: "left-item-1".to_owned(),
                parent_id: Some("left-root".to_owned()),
                name: " ".to_owned(),
                rel_path: Some(RelPath::new(" ").unwrap()),
                metadata: file_meta.clone(),
            }],
            &[],
            Some(&left_cursor),
        )
        .unwrap();
    assert_eq!(
        store
            .load_remote_item_index("job-1", Side::Left)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.get_endpoint_cursor("job-1", Side::Left).unwrap(),
        Some(left_cursor)
    );
    assert_eq!(
        store
            .load_remote_item_index("job-1", Side::Right)
            .unwrap()
            .len(),
        1
    );

    // HTTP 410 Gone cursor clear wipes only delta_cursor on Side::Right, leaving Side::Left intact.
    store.clear_delta_cursor(&lease, Side::Right).unwrap();
    let cleared = store
        .get_endpoint_cursor("job-1", Side::Right)
        .unwrap()
        .unwrap();
    assert_eq!(cleared.delta_cursor, None);
    assert_eq!(cleared.root_item_id.as_deref(), Some("item-root"));
    assert_eq!(cleared.root_fingerprint.as_deref(), Some("drive-123"));
    assert_eq!(
        store
            .get_endpoint_cursor("job-1", Side::Left)
            .unwrap()
            .unwrap()
            .delta_cursor
            .as_deref(),
        Some("left-delta-1")
    );
}

#[test]
fn baseline_entries_roundtrip_all_kinds_refresh_file_ids_and_prune() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Local")).unwrap();
    let lease = store
        .acquire_lease("job-1", "host:1:uuid", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();

    let file_entry = BaselineEntry {
        path: RelPath::new("dir/notes.txt").unwrap(),
        kind: EntryKind::File,
        size: 512,
        left_file_id: Some("ino:10".to_owned()),
        right_file_id: Some("ino:20".to_owned()),
        left_mtime_ms: 1_100,
        right_mtime_ms: 1_200,
        left_etag: Some("le".to_owned()),
        right_etag: Some("re".to_owned()),
        left_ctag: Some("lc".to_owned()),
        right_ctag: Some("rc".to_owned()),
        hash: Some(sample_blake3()),
        symlink_target: None,
        synced_at_ms: 1_500,
    };
    let dir_entry = BaselineEntry {
        path: RelPath::new("dir").unwrap(),
        kind: EntryKind::Directory,
        size: 0,
        left_file_id: Some("ino:1".to_owned()),
        right_file_id: Some("ino:2".to_owned()),
        left_mtime_ms: 1_000,
        right_mtime_ms: 1_000,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: None,
        synced_at_ms: 1_500,
    };
    let symlink_entry = BaselineEntry {
        path: RelPath::new("dir/latest").unwrap(),
        kind: EntryKind::Symlink,
        size: 0,
        left_file_id: Some("ino:30".to_owned()),
        right_file_id: Some("ino:40".to_owned()),
        left_mtime_ms: 1_300,
        right_mtime_ms: 1_300,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: Some("notes.txt".to_owned()),
        synced_at_ms: 1_500,
    };

    store
        .apply_baseline_mutations(
            &lease,
            &[
                BaselineMutation::Upsert(dir_entry.clone()),
                BaselineMutation::Upsert(file_entry.clone()),
                BaselineMutation::Upsert(symlink_entry.clone()),
            ],
        )
        .unwrap();

    let loaded = store.load_baseline("job-1").unwrap();
    assert_eq!(loaded.len(), 3);
    assert_eq!(loaded.get(&dir_entry.path), Some(&dir_entry));
    assert_eq!(loaded.get(&file_entry.path), Some(&file_entry));
    assert_eq!(loaded.get(&symlink_entry.path), Some(&symlink_entry));

    // RefreshFileIdOnly updates ONLY file IDs and synced_at_ms.
    assert!(
        store
            .refresh_baseline_file_ids(
                &lease,
                &file_entry.path,
                Some("ino:10-new"),
                Some("ino:20-new"),
                2_000
            )
            .unwrap()
    );
    let refreshed = store
        .get_baseline_entry("job-1", &file_entry.path)
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.left_file_id.as_deref(), Some("ino:10-new"));
    assert_eq!(refreshed.right_file_id.as_deref(), Some("ino:20-new"));
    assert_eq!(refreshed.synced_at_ms, 2_000);
    assert_eq!(refreshed.size, file_entry.size);
    assert_eq!(refreshed.hash, file_entry.hash);
    assert_eq!(refreshed.left_etag, file_entry.left_etag);

    // Prune excluded paths removes only targeted rows.
    let pruned = store
        .prune_baseline_paths(
            &lease,
            &[
                symlink_entry.path.clone(),
                RelPath::new("nonexistent").unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(pruned, 1);
    assert_eq!(store.count_baseline_entries("job-1").unwrap(), 2);
}

#[test]
fn transfer_journal_9_state_lifecycle_reconciliation_and_compound_action_groups() {
    // Verify static transition helper invariants across terminal states.
    for terminal in [
        JournalStatus::Superseded,
        JournalStatus::Reconciled,
        JournalStatus::Done,
        JournalStatus::Failed,
        JournalStatus::Aborted,
    ] {
        assert!(is_terminal_journal_status(terminal));
        for next in [
            JournalStatus::Pending,
            JournalStatus::InProgress,
            JournalStatus::ReconcileRequired,
            JournalStatus::Resumable,
            JournalStatus::Superseded,
            JournalStatus::Reconciled,
            JournalStatus::Done,
            JournalStatus::Failed,
            JournalStatus::Aborted,
        ] {
            assert!(!is_valid_journal_transition(terminal, next));
        }
    }

    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Sync")).unwrap();

    // Run 1 starts a compound Directory -> File replacement under action_group_id = "grp-1".
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    // Seed old baseline directory & child.
    let old_dir = RelPath::new("Project").unwrap();
    let old_child = RelPath::new("Project/old.txt").unwrap();
    for (p, kind) in [
        (old_dir.clone(), EntryKind::Directory),
        (old_child.clone(), EntryKind::File),
    ] {
        store
            .upsert_baseline_entry(
                &lease1,
                &BaselineEntry {
                    path: p,
                    kind,
                    size: 10,
                    left_file_id: None,
                    right_file_id: None,
                    left_mtime_ms: 500,
                    right_mtime_ms: 500,
                    left_etag: None,
                    right_etag: None,
                    left_ctag: None,
                    right_ctag: None,
                    hash: None,
                    symlink_target: None,
                    synced_at_ms: 500,
                },
            )
            .unwrap();
    }

    let replace_step = NewJournalEntry {
        run_id: "run-1".to_owned(),
        op_index: 0,
        op_id: "op-replace".to_owned(),
        action_group_id: Some("grp-1".to_owned()),
        resumed_from_op_id: None,
        rel_path: old_dir.clone(),
        action: Action::ReplaceSubtree {
            target_side: Side::Right,
            path: old_dir.clone(),
            descendants_deepest_first: vec![(old_child.clone(), EntryKind::File)],
            replacement_kind: EntryKind::File,
            action_group_id: "grp-1".to_owned(),
        },
        status: JournalStatus::Pending,
        source_pre_state: None,
        target_pre_state: None,
        expected_size: None,
        expected_hash: None,
        upload_session_url_enc: None,
        session_expires_ms: None,
        bytes_transferred: 0,
        total_bytes: 0,
        last_error: None,
        updated_at_ms: 1_000,
    };
    let copy_step = copy_journal_entry(
        "run-1",
        1,
        "op-copy",
        "Project",
        JournalStatus::Pending,
        Some("grp-1"),
    );

    store
        .insert_journal_entries(&lease1, &[replace_step, copy_step])
        .unwrap();
    assert_eq!(
        store
            .list_action_group_entries("run-1", "grp-1")
            .unwrap()
            .len(),
        2
    );

    // Step 1 starts executing.
    store
        .transition_journal_status(
            &lease1,
            "op-replace",
            JournalStatus::InProgress,
            None,
            1_100,
        )
        .unwrap();

    // Attempting to mutate baseline before Step 2 finishes MUST fail with IncompleteActionGroup!
    let premature = store.complete_journal_op_with_baseline(
        &lease1,
        "op-replace",
        JournalStatus::Done,
        &[BaselineMutation::Delete(old_child.clone())],
        1_200,
    );
    assert!(matches!(
        premature,
        Err(StateError::IncompleteActionGroup {
            incomplete_siblings: 1,
            ..
        })
    ));
    // Rollback verified: op-replace still InProgress and baseline untouched!
    assert_eq!(
        store
            .get_journal_entry("op-replace")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::InProgress
    );
    assert_eq!(store.count_baseline_entries("job-1").unwrap(), 2);

    // Completing Step 1 with ZERO baseline mutations succeeds.
    store
        .complete_journal_op_with_baseline(&lease1, "op-replace", JournalStatus::Done, &[], 1_250)
        .unwrap();
    assert_eq!(
        store
            .get_journal_entry("op-replace")
            .unwrap()
            .unwrap()
            .status,
        JournalStatus::Done
    );

    // Step 2 begins executing and process crashes mid-Copy!
    store
        .transition_journal_status(&lease1, "op-copy", JournalStatus::InProgress, None, 1_300)
        .unwrap();

    // Recovery run (Run 2) takes over lease (fencing_token = 2).
    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 2_000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 2);

    // New lease CANNOT directly mark Run 1's InProgress op Done without reconciliation!
    assert!(matches!(
        store.complete_journal_op_with_baseline(
            &lease2,
            "op-copy",
            JournalStatus::Done,
            &[],
            2_050
        ),
        Err(StateError::LeaseLost { .. })
    ));

    // Startup Reconciliation transitions interrupted InProgress -> ReconcileRequired.
    let to_reconcile = store
        .mark_interrupted_ops_for_reconciliation(&lease2, 2_100)
        .unwrap();
    assert_eq!(to_reconcile.len(), 1);
    assert_eq!(to_reconcile[0].op_id, "op-copy");
    assert_eq!(to_reconcile[0].status, JournalStatus::ReconcileRequired);

    // Case A verified on target: commit Step 2 as Reconciled + atomic full-group baseline update!
    let new_file_baseline = BaselineEntry {
        path: old_dir.clone(),
        kind: EntryKind::File,
        size: 4096,
        left_file_id: Some("l-new".to_owned()),
        right_file_id: Some("r-new".to_owned()),
        left_mtime_ms: 1_500,
        right_mtime_ms: 1_500,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: Some(sample_blake3()),
        symlink_target: None,
        synced_at_ms: 2_200,
    };
    let reconciled = store
        .complete_journal_op_with_baseline(
            &lease2,
            "op-copy",
            JournalStatus::Reconciled,
            &[
                BaselineMutation::Delete(old_child.clone()),
                BaselineMutation::Delete(old_dir.clone()),
                BaselineMutation::Upsert(new_file_baseline.clone()),
            ],
            2_200,
        )
        .unwrap();
    assert_eq!(reconciled.status, JournalStatus::Reconciled);

    // Baseline now atomically contains ONLY the replacement file!
    let baseline = store.load_baseline("job-1").unwrap();
    assert_eq!(baseline.len(), 1);
    assert_eq!(baseline.get(&old_dir), Some(&new_file_baseline));
    assert!(!baseline.contains_key(&old_child));
}

#[test]
fn clean_resumable_upload_adoption_preserves_old_run_and_redacts_debug() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "OneDrive")).unwrap();

    // Run 1 starts chunked upload and persists AEAD-encrypted upload_session_url_enc.
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    let mut entry1 = copy_journal_entry(
        "run-1",
        0,
        "op-old",
        "videos/clip.mp4",
        JournalStatus::InProgress,
        None,
    );
    entry1.total_bytes = 20_000_000;
    entry1.upload_session_url_enc = Some(b"SECRET_CIPHERTEXT_RUN1".to_vec());
    entry1.session_expires_ms = Some(10_000);

    // Secret hygiene: Debug output MUST redact upload_session_url_enc bytes.
    let debug_new = format!("{entry1:?}");
    assert!(debug_new.contains("<redacted 22 bytes>"));
    assert!(!debug_new.contains("SECRET_CIPHERTEXT"));

    store.insert_journal_entries(&lease1, &[entry1]).unwrap();

    // Chunk checkpoint refreshes bytes_transferred and session_expires_ms.
    let checkpointed = store
        .checkpoint_upload_progress(&lease1, "op-old", 10_485_760, None, Some(20_000), 1_500)
        .unwrap();
    assert_eq!(checkpointed.bytes_transferred, 10_485_760);
    assert_eq!(checkpointed.session_expires_ms, Some(20_000));
    let debug_loaded = format!("{checkpointed:?}");
    assert!(debug_loaded.contains("<redacted 22 bytes>"));
    assert!(!debug_loaded.contains("SECRET_CIPHERTEXT"));

    // Run 1 is interrupted and marks op-old as resumable; run-1 finishes as aborted.
    let resumable = store
        .mark_journal_resumable(
            &lease1,
            "op-old",
            None,
            20_000,
            10_485_760,
            Some("network timeout"),
            1_800,
        )
        .unwrap();
    assert_eq!(resumable.status, JournalStatus::Resumable);
    store
        .update_sync_run(
            &lease1,
            "run-1",
            RunStatus::Aborted,
            SyncRunCounters {
                bytes_transferred: 10_485_760,
                ..SyncRunCounters::default()
            },
            Some(1_900),
            Some("network timeout"),
        )
        .unwrap();
    store.release_lease(&lease1).unwrap();

    // Run 2 starts under fencing_token = 2, discovers op-old, and adopts it cleanly.
    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 5_000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 2);
    store
        .start_sync_run(&lease2, "run-2", RunStatus::Running, 5_000)
        .unwrap();

    let found = store
        .find_latest_resumable_upload("job-1", &RelPath::new("videos/clip.mp4").unwrap())
        .unwrap()
        .expect("should find resumable upload");
    assert_eq!(found.op_id, "op-old");

    let mut adopted_new = copy_journal_entry(
        "run-2",
        0,
        "op-new",
        "videos/clip.mp4",
        JournalStatus::InProgress,
        None,
    );
    adopted_new.total_bytes = 20_000_000;
    adopted_new.bytes_transferred = 10_485_760;
    adopted_new.upload_session_url_enc = Some(b"REENCRYPTED_CIPHERTEXT_RUN2".to_vec());
    adopted_new.session_expires_ms = Some(25_000);
    adopted_new.updated_at_ms = 5_100;

    let created = store
        .adopt_resumable_upload(&lease2, "op-old", &adopted_new, 5_100)
        .unwrap();
    assert_eq!(created.run_id, "run-2");
    assert_eq!(created.op_id, "op-new");
    assert_eq!(created.fencing_token, 2);
    assert_eq!(created.resumed_from_op_id.as_deref(), Some("op-old"));
    assert_eq!(
        created.upload_session_url_enc.as_deref(),
        Some(b"REENCRYPTED_CIPHERTEXT_RUN2".as_slice())
    );

    // Old row is now Superseded with upload_session_url_enc = NULL, while its fencing_token
    // and run-1 summary remain immutable!
    let old_after = store.get_journal_entry("op-old").unwrap().unwrap();
    assert_eq!(old_after.status, JournalStatus::Superseded);
    assert_eq!(old_after.upload_session_url_enc, None);
    assert_eq!(old_after.session_expires_ms, None);
    assert_eq!(old_after.fencing_token, 1);
    assert_eq!(old_after.bytes_transferred, 10_485_760);

    let run1_after = store.get_sync_run("run-1").unwrap().unwrap();
    assert_eq!(run1_after.fencing_token, 1);
    assert_eq!(run1_after.status, RunStatus::Aborted);
    assert_eq!(run1_after.counters.bytes_transferred, 10_485_760);

    // Completing op-new clears its upload_session_url_enc as well.
    let done = store
        .transition_journal_status(&lease2, "op-new", JournalStatus::Done, None, 6_000)
        .unwrap();
    assert_eq!(done.status, JournalStatus::Done);
    assert_eq!(done.upload_session_url_enc, None);
    assert_eq!(done.session_expires_ms, None);
}

#[test]
fn audit_events_omit_unchanged_by_default_and_persist_conflicts() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Docs")).unwrap();
    let lease = store
        .acquire_lease("job-1", "host:1:u", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    let events = vec![
        NewAuditEvent {
            seq: 0,
            rel_path: RelPath::new("unchanged.txt").unwrap(),
            decision_reason: DecisionReason::UnchangedBothSides,
            action_summary: None,
            outcome: AuditOutcome::Skipped,
            detail_json: None,
            timestamp_ms: 1_001,
        },
        NewAuditEvent {
            seq: 1,
            rel_path: RelPath::new("conflict.txt").unwrap(),
            decision_reason: DecisionReason::ConflictDetected(ConflictKind::TypeMismatch {
                left_kind: EntryKind::File,
                right_kind: EntryKind::Directory,
            }),
            action_summary: Some("mark_for_review".to_owned()),
            outcome: AuditOutcome::Conflict,
            detail_json: Some(
                r#"{"left":{"kind":"file"},"right":{"kind":"directory"}}"#.to_owned(),
            ),
            timestamp_ms: 1_002,
        },
        NewAuditEvent {
            seq: 2,
            rel_path: RelPath::new("added.txt").unwrap(),
            decision_reason: DecisionReason::CreatedOnSource,
            action_summary: Some("copy left->right".to_owned()),
            outcome: AuditOutcome::Executed,
            detail_json: None,
            timestamp_ms: 1_003,
        },
    ];

    // Default omits UnchangedBothSides.
    let stats = store
        .record_audit_events_default(&lease, "run-1", &events)
        .unwrap();
    assert_eq!(stats.inserted, 2);
    assert_eq!(stats.omitted_unchanged, 1);

    let stored = store.list_audit_events("run-1", None).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .all(|e| e.decision_reason != DecisionReason::UnchangedBothSides)
    );

    // Conflicts query returns conflict record with intact ConflictKind and detail_json.
    let conflicts = store.list_latest_run_conflicts("job-1").unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(
        conflicts[0].decision_reason,
        DecisionReason::ConflictDetected(ConflictKind::TypeMismatch {
            left_kind: EntryKind::File,
            right_kind: EntryKind::Directory,
        })
    );
    assert!(conflicts[0].detail_json.is_some());

    // Verbose diagnostics (include_unchanged = true) persists UnchangedBothSides.
    store
        .start_sync_run(&lease, "run-2", RunStatus::Running, 2_000)
        .unwrap();
    let verbose_stats = store
        .record_audit_events(&lease, "run-2", &events, true)
        .unwrap();
    assert_eq!(verbose_stats.inserted, 3);
    assert_eq!(verbose_stats.omitted_unchanged, 0);
    assert_eq!(store.list_audit_events("run-2", None).unwrap().len(), 3);
}

#[test]
fn retention_pruning_never_deletes_active_reconcile_required_or_resumable_runs() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Backup")).unwrap();
    let lease = store
        .acquire_lease("job-1", "host:1:u", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();

    let day_ms: i64 = 86_400_000;
    let now_ms = 200 * day_ms;

    // 1. Old completed run (150 days old) -> SHOULD be pruned.
    store
        .start_sync_run(&lease, "run-old-completed", RunStatus::Running, 50 * day_ms)
        .unwrap();
    store
        .update_sync_run(
            &lease,
            "run-old-completed",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(50 * day_ms + 1_000),
            None,
        )
        .unwrap();

    // 2. Old aborted run (150 days old) holding a RESUMABLE upload -> MUST NOT be pruned!
    store
        .start_sync_run(&lease, "run-old-resumable", RunStatus::Running, 51 * day_ms)
        .unwrap();
    let mut res_entry = copy_journal_entry(
        "run-old-resumable",
        0,
        "op-res",
        "big.iso",
        JournalStatus::Resumable,
        None,
    );
    res_entry.upload_session_url_enc = Some(vec![9, 9, 9]);
    res_entry.session_expires_ms = Some(now_ms + day_ms);
    store.insert_journal_entries(&lease, &[res_entry]).unwrap();
    store
        .update_sync_run(
            &lease,
            "run-old-resumable",
            RunStatus::Aborted,
            SyncRunCounters::default(),
            Some(51 * day_ms + 1_000),
            Some("interrupted"),
        )
        .unwrap();

    // 3. Old run (150 days old) holding a RECONCILE_REQUIRED op -> MUST NOT be pruned!
    store
        .start_sync_run(&lease, "run-old-reconcile", RunStatus::Running, 52 * day_ms)
        .unwrap();
    store
        .insert_journal_entries(
            &lease,
            &[copy_journal_entry(
                "run-old-reconcile",
                0,
                "op-rec",
                "other.bin",
                JournalStatus::ReconcileRequired,
                None,
            )],
        )
        .unwrap();
    store
        .update_sync_run(
            &lease,
            "run-old-reconcile",
            RunStatus::Failed,
            SyncRunCounters::default(),
            Some(52 * day_ms + 1_000),
            Some("crashed"),
        )
        .unwrap();

    // 4. Old active run (`Running`) -> MUST NOT be pruned!
    store
        .start_sync_run(&lease, "run-active", RunStatus::Running, 53 * day_ms)
        .unwrap();

    // 5. Two recent completed runs (within 90 days) -> with max_runs = 1, only older recent one pruned.
    store
        .start_sync_run(&lease, "run-recent-1", RunStatus::Running, 198 * day_ms)
        .unwrap();
    store
        .update_sync_run(
            &lease,
            "run-recent-1",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(198 * day_ms + 100),
            None,
        )
        .unwrap();

    store
        .start_sync_run(&lease, "run-recent-2", RunStatus::Running, 199 * day_ms)
        .unwrap();
    store
        .update_sync_run(
            &lease,
            "run-recent-2",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(199 * day_ms + 100),
            None,
        )
        .unwrap();

    let policy = RetentionPolicy {
        retention_days: 90,
        max_runs: 1,
    };
    let stats = store.prune_history(&lease, &policy, now_ms).unwrap();
    assert_eq!(stats.runs_deleted, 2);

    assert!(store.get_sync_run("run-old-completed").unwrap().is_none());
    assert!(store.get_sync_run("run-recent-1").unwrap().is_none());

    // Protected runs are all still intact!
    assert!(store.get_sync_run("run-old-resumable").unwrap().is_some());
    assert!(store.get_journal_entry("op-res").unwrap().is_some());
    assert!(store.get_sync_run("run-old-reconcile").unwrap().is_some());
    assert!(store.get_journal_entry("op-rec").unwrap().is_some());
    assert!(store.get_sync_run("run-active").unwrap().is_some());
    assert!(store.get_sync_run("run-recent-2").unwrap().is_some());

    // Once op-res transitions to Aborted (terminal), run-old-resumable can be pruned cleanly.
    store
        .transition_journal_status(&lease, "op-res", JournalStatus::Aborted, None, now_ms)
        .unwrap();
    let stats2 = store.prune_history(&lease, &policy, now_ms).unwrap();
    assert_eq!(stats2.runs_deleted, 1);
    assert!(store.get_sync_run("run-old-resumable").unwrap().is_none());
    assert!(store.get_journal_entry("op-res").unwrap().is_none());
}

#[test]
fn cross_run_fencing_isolation_for_pending_ops_journal_inserts_and_audit_events() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Docs")).unwrap();

    // Run 1 starts under fencing_token = 1 with one Pending op.
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();
    store
        .insert_journal_entries(
            &lease1,
            &[copy_journal_entry(
                "run-1",
                0,
                "op-r1-pending",
                "a.txt",
                JournalStatus::Pending,
                None,
            )],
        )
        .unwrap();

    // Run 1 finishes as Completed -> terminal run cannot accept new journal or audit rows.
    store
        .update_sync_run(
            &lease1,
            "run-1",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(1_500),
            None,
        )
        .unwrap();
    assert!(matches!(
        store.insert_journal_entries(
            &lease1,
            &[copy_journal_entry(
                "run-1",
                1,
                "op-r1-late",
                "b.txt",
                JournalStatus::Pending,
                None,
            )],
        ),
        Err(StateError::InvalidArgument(_))
    ));
    assert!(matches!(
        store.record_audit_events_default(
            &lease1,
            "run-1",
            &[NewAuditEvent {
                seq: 0,
                rel_path: RelPath::new("a.txt").unwrap(),
                decision_reason: DecisionReason::CreatedOnSource,
                action_summary: None,
                outcome: AuditOutcome::Executed,
                detail_json: None,
                timestamp_ms: 1_600,
            }],
        ),
        Err(StateError::InvalidArgument(_))
    ));

    // Also create a second still-running Run 1b under token 1, then simulate crash -> token 2.
    store
        .start_sync_run(&lease1, "run-1b", RunStatus::Running, 1_700)
        .unwrap();
    store
        .insert_journal_entries(
            &lease1,
            &[copy_journal_entry(
                "run-1b",
                0,
                "op-r1b-pending",
                "c.txt",
                JournalStatus::Pending,
                None,
            )],
        )
        .unwrap();

    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 2_000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 2);

    // Run 2 (token 2) MUST NOT hijack Run 1b's Pending op into InProgress or mutate its token!
    assert!(matches!(
        store.transition_journal_status(
            &lease2,
            "op-r1b-pending",
            JournalStatus::InProgress,
            None,
            2_100
        ),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
    let untouched = store.get_journal_entry("op-r1b-pending").unwrap().unwrap();
    assert_eq!(untouched.status, JournalStatus::Pending);
    assert_eq!(untouched.fencing_token, 1);

    // Run 2 CAN abort an orphaned Pending op from Run 1b WITHOUT changing its fencing_token.
    let aborted = store
        .transition_journal_status(
            &lease2,
            "op-r1b-pending",
            JournalStatus::Aborted,
            Some("superseded by fresh scan"),
            2_200,
        )
        .unwrap();
    assert_eq!(aborted.status, JournalStatus::Aborted);
    assert_eq!(aborted.fencing_token, 1);

    // Run 2 (token 2) MUST NOT insert journal or audit rows into Run 1b (token 1).
    assert!(matches!(
        store.insert_journal_entries(
            &lease2,
            &[copy_journal_entry(
                "run-1b",
                1,
                "op-cross-run",
                "d.txt",
                JournalStatus::Pending,
                None,
            )],
        ),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
    assert!(matches!(
        store.record_audit_events_default(
            &lease2,
            "run-1b",
            &[NewAuditEvent {
                seq: 0,
                rel_path: RelPath::new("d.txt").unwrap(),
                decision_reason: DecisionReason::CreatedOnSource,
                action_summary: None,
                outcome: AuditOutcome::Executed,
                detail_json: None,
                timestamp_ms: 2_250,
            }],
        ),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
}

#[test]
fn resumable_invariants_adoption_validation_and_rollback_safety() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "OneDrive")).unwrap();

    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    // 1. Inserting Resumable without upload_session_url_enc or session_expires_ms is rejected.
    let mut missing_blob = copy_journal_entry(
        "run-1",
        0,
        "op-no-blob",
        "vid.mp4",
        JournalStatus::Resumable,
        None,
    );
    missing_blob.session_expires_ms = Some(10_000);
    assert!(matches!(
        store.insert_journal_entries(&lease1, &[missing_blob]),
        Err(StateError::InvalidArgument(_))
    ));

    let mut missing_exp = copy_journal_entry(
        "run-1",
        0,
        "op-no-exp",
        "vid.mp4",
        JournalStatus::Resumable,
        None,
    );
    missing_exp.upload_session_url_enc = Some(b"BLOB_V1".to_vec());
    assert!(matches!(
        store.insert_journal_entries(&lease1, &[missing_exp]),
        Err(StateError::InvalidArgument(_))
    ));

    // 2. Empty action_group_id or mismatch with Action::action_group_id() is rejected.
    let mut bad_group = copy_journal_entry(
        "run-1",
        0,
        "op-bad-group",
        "vid.mp4",
        JournalStatus::Pending,
        Some("grp-1"),
    );
    bad_group.action_group_id = Some("grp-other".to_owned());
    assert!(matches!(
        store.insert_journal_entries(&lease1, &[bad_group]),
        Err(StateError::InvalidArgument(_))
    ));
    let mut empty_group = copy_journal_entry(
        "run-1",
        0,
        "op-empty-group",
        "vid.mp4",
        JournalStatus::Pending,
        Some(""),
    );
    empty_group.action_group_id = Some("   ".to_owned());
    assert!(matches!(
        store.insert_journal_entries(&lease1, &[empty_group]),
        Err(StateError::InvalidArgument(_))
    ));

    // Insert a valid Resumable row in Run 1 expiring at t = 10_000.
    let mut valid_resumable = copy_journal_entry(
        "run-1",
        0,
        "op-res-1",
        "vid.mp4",
        JournalStatus::Resumable,
        None,
    );
    valid_resumable.upload_session_url_enc = Some(b"OLD_CIPHERTEXT_AAD_R1".to_vec());
    valid_resumable.session_expires_ms = Some(10_000);
    store
        .insert_journal_entries(&lease1, &[valid_resumable])
        .unwrap();
    store.release_lease(&lease1).unwrap();

    // Start Run 2 under lease 2.
    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 5_000)
        .unwrap();
    store
        .start_sync_run(&lease2, "run-2", RunStatus::Running, 5_000)
        .unwrap();

    let make_new = |op_id: &str, status: JournalStatus, enc: Vec<u8>, exp: Option<i64>| {
        let mut e = copy_journal_entry("run-2", 0, op_id, "vid.mp4", status, None);
        e.upload_session_url_enc = Some(enc);
        e.session_expires_ms = exp;
        e
    };

    // 3a. Expired session (now_ms >= old.session_expires_ms) MUST fail.
    let err_expired = store.adopt_resumable_upload(
        &lease2,
        "op-res-1",
        &make_new(
            "op-new-exp",
            JournalStatus::InProgress,
            b"NEW_CIPHERTEXT_AAD_R2".to_vec(),
            Some(20_000),
        ),
        10_000,
    );
    assert!(matches!(
        err_expired,
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 3b. Un-re-encrypted identical ciphertext MUST fail (violates §9.3 AAD re-encryption).
    let err_same_blob = store.adopt_resumable_upload(
        &lease2,
        "op-res-1",
        &make_new(
            "op-new-same",
            JournalStatus::InProgress,
            b"OLD_CIPHERTEXT_AAD_R1".to_vec(),
            Some(20_000),
        ),
        5_100,
    );
    assert!(matches!(
        err_same_blob,
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 3c. Invalid starting status (ReconcileRequired / Resumable) MUST fail.
    let err_status = store.adopt_resumable_upload(
        &lease2,
        "op-res-1",
        &make_new(
            "op-new-status",
            JournalStatus::ReconcileRequired,
            b"NEW_CIPHERTEXT_AAD_R2".to_vec(),
            Some(20_000),
        ),
        5_100,
    );
    assert!(matches!(
        err_status,
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 3d. Missing new session_expires_ms MUST fail.
    let err_no_exp = store.adopt_resumable_upload(
        &lease2,
        "op-res-1",
        &make_new(
            "op-new-noexp",
            JournalStatus::InProgress,
            b"NEW_CIPHERTEXT_AAD_R2".to_vec(),
            None,
        ),
        5_100,
    );
    assert!(matches!(
        err_no_exp,
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 3e. Transactional rollback: colliding op_id on insert MUST leave old row Resumable with
    //     its upload_session_url_enc completely intact!
    let err_dup_op = store.adopt_resumable_upload(
        &lease2,
        "op-res-1",
        &make_new(
            "op-res-1",
            JournalStatus::InProgress,
            b"NEW_CIPHERTEXT_AAD_R2".to_vec(),
            Some(20_000),
        ),
        5_100,
    );
    assert!(err_dup_op.is_err());

    let old_intact = store.get_journal_entry("op-res-1").unwrap().unwrap();
    assert_eq!(old_intact.status, JournalStatus::Resumable);
    assert_eq!(
        old_intact.upload_session_url_enc.as_deref(),
        Some(b"OLD_CIPHERTEXT_AAD_R1".as_slice())
    );
    assert_eq!(old_intact.session_expires_ms, Some(10_000));
}

#[test]
fn update_sync_run_enforces_fencing_and_terminal_immutability_and_abort_interrupted_runs() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Docs")).unwrap();

    // Lease 1 creates a completed run and an interrupted (still-running) run.
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1-done", RunStatus::Running, 1_000)
        .unwrap();
    store
        .update_sync_run(
            &lease1,
            "run-1-done",
            RunStatus::Completed,
            SyncRunCounters {
                files_copied: 3,
                ..SyncRunCounters::default()
            },
            Some(1_100),
            None,
        )
        .unwrap();

    // Even under the SAME lease, a terminal run cannot be re-opened or mutated.
    assert!(matches!(
        store.update_sync_run(
            &lease1,
            "run-1-done",
            RunStatus::Running,
            SyncRunCounters::default(),
            None,
            None,
        ),
        Err(StateError::InvalidArgument(_))
    ));

    store
        .start_sync_run(&lease1, "run-1-crashed", RunStatus::Running, 1_200)
        .unwrap();
    store
        .update_sync_run(
            &lease1,
            "run-1-crashed",
            RunStatus::Running,
            SyncRunCounters {
                files_copied: 2,
                bytes_transferred: 2048,
                ..SyncRunCounters::default()
            },
            None,
            None,
        )
        .unwrap();

    // Lease 2 takes over after simulated crash (fencing_token = 2).
    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 2_000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 2);

    // Empty journal batch with stale lease1 must still fail fast with LeaseLost.
    assert!(matches!(
        store.insert_journal_entries(&lease1, &[]),
        Err(StateError::LeaseLost {
            fencing_token: 1,
            ..
        })
    ));

    // Lease 2 MUST NOT mutate Lease 1's runs via update_sync_run.
    assert!(matches!(
        store.update_sync_run(
            &lease2,
            "run-1-done",
            RunStatus::Failed,
            SyncRunCounters::default(),
            Some(2_100),
            Some("tamper"),
        ),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));
    assert!(matches!(
        store.update_sync_run(
            &lease2,
            "run-1-crashed",
            RunStatus::Aborted,
            SyncRunCounters::default(),
            Some(2_100),
            Some("overwrite"),
        ),
        Err(StateError::LeaseLost {
            fencing_token: 2,
            ..
        })
    ));

    // Start Run 2 under lease 2, then finalize interrupted prior runs cleanly.
    store
        .start_sync_run(&lease2, "run-2-active", RunStatus::Running, 2_200)
        .unwrap();
    let finalized = store
        .abort_interrupted_runs(&lease2, 2_250, "process crashed before completion")
        .unwrap();
    assert_eq!(finalized, 1);

    // Crashed run is now Aborted with original counters and fencing_token preserved!
    let crashed = store.get_sync_run("run-1-crashed").unwrap().unwrap();
    assert_eq!(crashed.status, RunStatus::Aborted);
    assert_eq!(crashed.fencing_token, 1);
    assert_eq!(crashed.finished_at_ms, Some(2_250));
    assert_eq!(crashed.counters.files_copied, 2);
    assert_eq!(crashed.counters.bytes_transferred, 2048);
    assert_eq!(
        crashed.error_summary.as_deref(),
        Some("process crashed before completion")
    );

    // Completed historical run and active Run 2 remain completely untouched.
    let done = store.get_sync_run("run-1-done").unwrap().unwrap();
    assert_eq!(done.status, RunStatus::Completed);
    assert_eq!(done.counters.files_copied, 3);
    assert_eq!(done.finished_at_ms, Some(1_100));

    let active = store.get_sync_run("run-2-active").unwrap().unwrap();
    assert_eq!(active.status, RunStatus::Running);
    assert_eq!(active.finished_at_ms, None);
}

#[test]
fn sync_run_counters_listing_baseline_delete_journal_queries_and_atomic_rollback() {
    let mut store = StateStore::open_in_memory_at_time(1_700_000_000_000).unwrap();
    let migrations = store.list_schema_migrations().unwrap();
    assert_eq!(migrations.len(), 2);
    assert_eq!(migrations[0].applied_at_ms, 1_700_000_000_000);
    assert_eq!(migrations[1].applied_at_ms, 1_700_000_000_000);

    store.create_job(&sample_job("job-1", "Docs")).unwrap();
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();

    // start_sync_run must reject terminal initial RunStatus.
    assert!(matches!(
        store.start_sync_run(&lease1, "run-bad", RunStatus::Completed, 1_000),
        Err(StateError::InvalidArgument(_))
    ));

    // Exercise non-zero SyncRunCounters (including unchanged_count) round-trip.
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();
    let expected_counters = SyncRunCounters {
        unchanged_count: 12_345,
        files_copied: 7,
        files_moved: 3,
        files_deleted: 2,
        conflicts_count: 1,
        bytes_transferred: 987_654,
    };
    let updated_run1 = store
        .update_sync_run(
            &lease1,
            "run-1",
            RunStatus::Completed,
            expected_counters,
            Some(1_500),
            None,
        )
        .unwrap();
    assert_eq!(updated_run1.counters, expected_counters);
    assert_eq!(
        store.get_sync_run("run-1").unwrap().unwrap().counters,
        expected_counters
    );

    // Create two more runs (including under a newer fencing token) and verify list_sync_runs ordering & limit.
    store
        .start_sync_run(&lease1, "run-2", RunStatus::Running, 2_000)
        .unwrap();
    store
        .update_sync_run(
            &lease1,
            "run-2",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(2_100),
            None,
        )
        .unwrap();
    store.release_lease(&lease1).unwrap();

    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 3_000)
        .unwrap();
    store
        .start_sync_run(&lease2, "run-3", RunStatus::Running, 3_000)
        .unwrap();

    let all_runs = store.list_sync_runs("job-1", None).unwrap();
    let all_ids: Vec<&str> = all_runs.iter().map(|r| r.run_id.as_str()).collect();
    assert_eq!(all_ids, vec!["run-3", "run-2", "run-1"]);

    let top2 = store.list_sync_runs("job-1", Some(2)).unwrap();
    let top2_ids: Vec<&str> = top2.iter().map(|r| r.run_id.as_str()).collect();
    assert_eq!(top2_ids, vec!["run-3", "run-2"]);

    // Exercise delete_baseline_entry (true on existing, false on absent).
    let path_keep = RelPath::new("keep.txt").unwrap();
    let path_del = RelPath::new("delete-me.txt").unwrap();
    for p in [&path_keep, &path_del] {
        store
            .upsert_baseline_entry(
                &lease2,
                &BaselineEntry {
                    path: p.clone(),
                    kind: EntryKind::File,
                    size: 100,
                    left_file_id: None,
                    right_file_id: None,
                    left_mtime_ms: 1_000,
                    right_mtime_ms: 1_000,
                    left_etag: None,
                    right_etag: None,
                    left_ctag: None,
                    right_ctag: None,
                    hash: None,
                    symlink_target: None,
                    synced_at_ms: 3_000,
                },
            )
            .unwrap();
    }
    assert!(store.delete_baseline_entry(&lease2, &path_del).unwrap());
    assert!(!store.delete_baseline_entry(&lease2, &path_del).unwrap());
    assert!(
        store
            .get_baseline_entry("job-1", &path_del)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_baseline_entry("job-1", &path_keep)
            .unwrap()
            .is_some()
    );

    // Exercise list_journal_entries_for_run and list_journal_entries_by_status.
    let op0 = copy_journal_entry(
        "run-3",
        0,
        "op-3-0",
        "a.txt",
        JournalStatus::InProgress,
        None,
    );
    let op1 = copy_journal_entry("run-3", 1, "op-3-1", "b.txt", JournalStatus::Pending, None);
    store.insert_journal_entries(&lease2, &[op1, op0]).unwrap();

    let for_run = store.list_journal_entries_for_run("run-3").unwrap();
    assert_eq!(for_run.len(), 2);
    assert_eq!(for_run[0].op_index, 0);
    assert_eq!(for_run[1].op_index, 1);

    let in_progress = store
        .list_journal_entries_by_status("job-1", JournalStatus::InProgress)
        .unwrap();
    assert_eq!(in_progress.len(), 1);
    assert_eq!(in_progress[0].op_id, "op-3-0");

    let pending = store
        .list_journal_entries_by_status("job-1", JournalStatus::Pending)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].op_id, "op-3-1");

    // Atomic rollback in complete_journal_op_with_baseline: if a later baseline mutation fails,
    // BOTH the journal status update AND earlier baseline deletions MUST roll back completely!
    let bad_symlink = BaselineEntry {
        path: RelPath::new("broken-link").unwrap(),
        kind: EntryKind::Symlink,
        size: 0,
        left_file_id: None,
        right_file_id: None,
        left_mtime_ms: 1_000,
        right_mtime_ms: 1_000,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: None,
        synced_at_ms: 3_100,
    };
    let rollback_err = store.complete_journal_op_with_baseline(
        &lease2,
        "op-3-0",
        JournalStatus::Done,
        &[
            BaselineMutation::Delete(path_keep.clone()),
            BaselineMutation::Upsert(bad_symlink),
        ],
        3_100,
    );
    assert!(matches!(rollback_err, Err(StateError::InvalidArgument(_))));

    // Verify full transactional rollback: op-3-0 is still InProgress and keep.txt is still in baseline!
    assert_eq!(
        store.get_journal_entry("op-3-0").unwrap().unwrap().status,
        JournalStatus::InProgress
    );
    assert!(
        store
            .get_baseline_entry("job-1", &path_keep)
            .unwrap()
            .is_some()
    );
}

#[test]
fn resumable_source_pre_state_expiry_transition_and_double_crash_reconciliation() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "OneDrive")).unwrap();

    // Run 1 creates two resumable ops: one with source_pre_state = None, one with exists = false,
    // one valid resumable op, plus an InProgress op with an upload session expiring at t = 5_000.
    let lease1 = store
        .acquire_lease("job-1", "host:1:r1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    let mut res_none_src = copy_journal_entry(
        "run-1",
        0,
        "op-none-src",
        "a.bin",
        JournalStatus::Resumable,
        None,
    );
    res_none_src.source_pre_state = None;
    res_none_src.upload_session_url_enc = Some(b"ENC_NONE_SRC".to_vec());
    res_none_src.session_expires_ms = Some(20_000);

    let mut res_absent_src = copy_journal_entry(
        "run-1",
        1,
        "op-absent-src",
        "b.bin",
        JournalStatus::Resumable,
        None,
    );
    res_absent_src.source_pre_state = Some(ExpectedEntryState::absent());
    res_absent_src.upload_session_url_enc = Some(b"ENC_ABSENT_SRC".to_vec());
    res_absent_src.session_expires_ms = Some(20_000);

    let mut res_valid_src = copy_journal_entry(
        "run-1",
        2,
        "op-valid-src",
        "c.bin",
        JournalStatus::Resumable,
        None,
    );
    res_valid_src.upload_session_url_enc = Some(b"ENC_VALID_SRC".to_vec());
    res_valid_src.session_expires_ms = Some(20_000);

    let mut in_prog_expiring = copy_journal_entry(
        "run-1",
        3,
        "op-expiring",
        "d.bin",
        JournalStatus::InProgress,
        None,
    );
    in_prog_expiring.upload_session_url_enc = Some(b"ENC_EXPIRING".to_vec());
    in_prog_expiring.session_expires_ms = Some(5_000);

    store
        .insert_journal_entries(
            &lease1,
            &[
                res_none_src,
                res_absent_src,
                res_valid_src,
                in_prog_expiring,
            ],
        )
        .unwrap();

    // Transitioning an already-expired InProgress session (exp=5_000 <= now=5_000) to Resumable MUST fail.
    assert!(matches!(
        store.transition_journal_status(
            &lease1,
            "op-expiring",
            JournalStatus::Resumable,
            None,
            5_000
        ),
        Err(StateError::InvalidArgument(_))
    ));

    // Crash 1: Lease 2 marks op-expiring ReconcileRequired, then crashes BEFORE finishing reconciliation!
    let lease2 = store
        .acquire_lease("job-1", "host:2:r2", DEFAULT_LEASE_TTL_MS, 6_000)
        .unwrap();
    let rec2 = store
        .mark_interrupted_ops_for_reconciliation(&lease2, 6_000)
        .unwrap();
    assert_eq!(rec2.len(), 1);
    assert_eq!(rec2[0].op_id, "op-expiring");
    assert_eq!(rec2[0].status, JournalStatus::ReconcileRequired);

    // Crash 2: Lease 3 calls mark_interrupted_ops_for_reconciliation again -> idempotently returns
    // the still-unresolved ReconcileRequired op!
    let lease3 = store
        .acquire_lease("job-1", "host:3:r3", DEFAULT_LEASE_TTL_MS, 7_000)
        .unwrap();
    let rec3 = store
        .mark_interrupted_ops_for_reconciliation(&lease3, 7_000)
        .unwrap();
    assert_eq!(rec3.len(), 1);
    assert_eq!(rec3[0].op_id, "op-expiring");
    assert_eq!(rec3[0].status, JournalStatus::ReconcileRequired);

    // Even from ReconcileRequired, expired session cannot transition to Resumable.
    assert!(matches!(
        store.transition_journal_status(
            &lease3,
            "op-expiring",
            JournalStatus::Resumable,
            None,
            7_000
        ),
        Err(StateError::InvalidArgument(_))
    ));

    // Start Run 3 under Lease 3 and test source_pre_state enforcement in adopt_resumable_upload.
    store
        .start_sync_run(&lease3, "run-3", RunStatus::Running, 7_000)
        .unwrap();

    // 1. Both source_pre_state = None MUST be rejected.
    let mut adopt_none = copy_journal_entry(
        "run-3",
        0,
        "op-adopt-none",
        "a.bin",
        JournalStatus::InProgress,
        None,
    );
    adopt_none.source_pre_state = None;
    adopt_none.upload_session_url_enc = Some(b"REENC_A".to_vec());
    adopt_none.session_expires_ms = Some(30_000);
    assert!(matches!(
        store.adopt_resumable_upload(&lease3, "op-none-src", &adopt_none, 7_100),
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 2. Both source_pre_state = Some(absent) (exists == false) MUST be rejected.
    let mut adopt_absent = copy_journal_entry(
        "run-3",
        1,
        "op-adopt-absent",
        "b.bin",
        JournalStatus::InProgress,
        None,
    );
    adopt_absent.source_pre_state = Some(ExpectedEntryState::absent());
    adopt_absent.upload_session_url_enc = Some(b"REENC_B".to_vec());
    adopt_absent.session_expires_ms = Some(30_000);
    assert!(matches!(
        store.adopt_resumable_upload(&lease3, "op-absent-src", &adopt_absent, 7_100),
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 3. Mismatched source_pre_state (source file changed size) MUST be rejected.
    let mut adopt_mismatch = copy_journal_entry(
        "run-3",
        2,
        "op-adopt-mismatch",
        "c.bin",
        JournalStatus::InProgress,
        None,
    );
    adopt_mismatch.source_pre_state.as_mut().unwrap().size = Some(9999);
    adopt_mismatch.upload_session_url_enc = Some(b"REENC_C".to_vec());
    adopt_mismatch.session_expires_ms = Some(30_000);
    assert!(matches!(
        store.adopt_resumable_upload(&lease3, "op-valid-src", &adopt_mismatch, 7_100),
        Err(StateError::InvalidResumableAdoption { .. })
    ));

    // 4. Adding expected_hash on adoption when prior source_pre_state had expected_hash = None
    //    and metadata matches MUST succeed; mismatched expected_hash MUST be rejected.
    let mut adopt_with_hash = copy_journal_entry(
        "run-3",
        3,
        "op-adopt-hash-added",
        "c.bin",
        JournalStatus::InProgress,
        None,
    );
    adopt_with_hash
        .source_pre_state
        .as_mut()
        .unwrap()
        .expected_hash = Some(ContentHash {
        alg: HashAlgorithm::Blake3,
        value: "11".repeat(32),
    });
    adopt_with_hash.upload_session_url_enc = Some(b"REENC_C_HASH".to_vec());
    adopt_with_hash.session_expires_ms = Some(30_000);
    store
        .adopt_resumable_upload(&lease3, "op-valid-src", &adopt_with_hash, 7_100)
        .expect("adopting with verified hash added on matching metadata must succeed");
}

#[test]
fn set_journal_expected_hash_enforces_in_progress_fencing_and_validation() {
    let mut store = StateStore::open_in_memory().unwrap();
    store
        .create_job(&sample_job("job-hash", "hash-job"))
        .unwrap();
    let lease1 = store
        .acquire_lease("job-hash", "owner-1", 30_000, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();

    let mut pending_entry = copy_journal_entry(
        "run-1",
        0,
        "op-pending",
        "docs/a.bin",
        JournalStatus::Pending,
        None,
    );
    pending_entry.expected_hash = None;

    let mut active_entry = copy_journal_entry(
        "run-1",
        1,
        "op-active",
        "docs/b.bin",
        JournalStatus::InProgress,
        None,
    );
    active_entry.expected_hash = None;

    store
        .insert_journal_entries(&lease1, &[pending_entry, active_entry])
        .unwrap();

    let valid_hash = ContentHash::new(HashAlgorithm::Blake3, "a".repeat(64)).unwrap();

    // Pending row MUST be rejected (restricted to `in_progress` rows only).
    assert!(matches!(
        store.set_journal_expected_hash(&lease1, "op-pending", &valid_hash, 1_100),
        Err(StateError::InvalidJournalTransition {
            from: JournalStatus::Pending,
            to: JournalStatus::InProgress,
            ..
        })
    ));

    // Malformed hash MUST be rejected before mutating SQLite.
    let invalid_hash = ContentHash {
        alg: HashAlgorithm::Blake3,
        value: "not-hex".to_owned(),
    };
    assert!(matches!(
        store.set_journal_expected_hash(&lease1, "op-active", &invalid_hash, 1_100),
        Err(StateError::InvalidHash(_))
    ));
    assert!(
        store
            .get_journal_entry("op-active")
            .unwrap()
            .unwrap()
            .expected_hash
            .is_none()
    );

    // Happy path: persists `expected_hash` onto active `in_progress` row owned by `lease1`.
    let updated = store
        .set_journal_expected_hash(&lease1, "op-active", &valid_hash, 1_200)
        .unwrap();
    assert_eq!(updated.expected_hash.as_ref(), Some(&valid_hash));
    assert_eq!(updated.updated_at_ms, 1_200);

    // Supersede lease -> stale `lease1` MUST fail with `LeaseLost`, and `lease2` MUST NOT mutate
    // `run-1`'s `op-active` row either (different fencing_token / run ownership).
    let lease2 = store
        .acquire_lease("job-hash", "owner-2", 30_000, 2_000)
        .unwrap();
    let other_hash = ContentHash::new(HashAlgorithm::Blake3, "b".repeat(64)).unwrap();
    assert!(matches!(
        store.set_journal_expected_hash(&lease1, "op-active", &other_hash, 2_100),
        Err(StateError::LeaseLost { .. })
    ));
    assert!(matches!(
        store.set_journal_expected_hash(&lease2, "op-active", &other_hash, 2_100),
        Err(StateError::LeaseLost { .. })
    ));

    // Transitioning `op-active` to `reconcile_required` preserves `expected_hash`, and
    // `set_journal_expected_hash` refuses `reconcile_required` rows.
    let reconciled_req = store
        .mark_interrupted_ops_for_reconciliation(&lease2, 2_200)
        .unwrap();
    assert_eq!(reconciled_req.len(), 1);
    assert_eq!(reconciled_req[0].expected_hash.as_ref(), Some(&valid_hash));
}

#[cfg(windows)]
fn assert_windows_protected_owner_only_dacl(path: &std::path::Path, is_dir: bool) {
    use std::collections::BTreeSet;

    use sumsync_state::permissions::{
        WIN_ACE_FLAG_CONTAINER_INHERIT, WIN_ACE_FLAG_INHERITED, WIN_ACE_FLAG_OBJECT_INHERIT,
        WIN_ACE_TYPE_ACCESS_ALLOWED, inspect_windows_dacl,
    };

    let display = path.display();
    let snap = inspect_windows_dacl(path)
        .unwrap_or_else(|err| panic!("inspect_windows_dacl({display}) failed: {err}"));
    assert!(snap.dacl_present, "DACL must be present on {display}");
    assert!(
        snap.dacl_protected,
        "SE_DACL_PROTECTED must be set on {display}"
    );

    let mut expected_sids = BTreeSet::new();
    expected_sids.insert(snap.current_user_sid.clone());
    expected_sids.insert("S-1-5-18".to_owned());

    let expected_flags = if is_dir {
        WIN_ACE_FLAG_OBJECT_INHERIT | WIN_ACE_FLAG_CONTAINER_INHERIT
    } else {
        0
    };

    let mut observed_sids = BTreeSet::new();
    for ace in &snap.aces {
        assert_eq!(
            ace.ace_flags & WIN_ACE_FLAG_INHERITED,
            0,
            "unexpected inherited ACE on {display}: {ace:?}"
        );
        assert_eq!(
            ace.ace_type, WIN_ACE_TYPE_ACCESS_ALLOWED,
            "expected only ACCESS_ALLOWED ACEs on {display}: {ace:?}"
        );
        assert_eq!(
            ace.ace_flags, expected_flags,
            "unexpected ACE flags on {display}: {ace:?}"
        );
        assert_ne!(
            ace.sid, "S-1-1-0",
            "Everyone (S-1-1-0) must not appear on {display}"
        );
        assert_ne!(
            ace.sid, "S-1-5-32-545",
            "BUILTIN\\Users (S-1-5-32-545) must not appear on {display}"
        );
        assert_ne!(
            ace.sid, "S-1-5-32-544",
            "BUILTIN\\Administrators (S-1-5-32-544) must not appear on {display}"
        );
        observed_sids.insert(ace.sid.clone());
    }
    assert_eq!(
        observed_sids, expected_sids,
        "unexpected trustee SIDs on {display}: {snap:?}"
    );
}

#[cfg(windows)]
fn run_icacls(args: &[&str]) {
    let output = std::process::Command::new("icacls")
        .args(args)
        .output()
        .expect("spawn icacls");
    assert!(
        output.status.success(),
        "icacls {args:?} failed (status={}): stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
#[test]
fn windows_state_db_sidecars_and_dirs_strip_inherited_broad_aces() {
    use sumsync_state::permissions::inspect_windows_dacl;

    let dir = TempDir::new("win-dacl");
    let broad_parent = dir.path.join("broad");
    fs::create_dir_all(&broad_parent).unwrap();
    let broad_str = broad_parent.to_str().expect("UTF-8 temp path");
    run_icacls(&[broad_str, "/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    run_icacls(&[broad_str, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"]);

    // 1. Nested state dirs, state.db, -wal, and -shm all strip inherited Everyone / Users ACEs.
    let nested_root = broad_parent.join("nested");
    let nested_state = nested_root.join("state");
    let nested_db = nested_state.join("state.db");
    {
        let mut store = StateStore::open(&nested_db).expect("open nested store");
        store
            .create_job(&sample_job("job-nested", "Nested"))
            .unwrap();

        assert_windows_protected_owner_only_dacl(&nested_root, true);
        assert_windows_protected_owner_only_dacl(&nested_state, true);
        assert_windows_protected_owner_only_dacl(&nested_db, false);

        let mut saw_sidecar = false;
        for suffix in ["-wal", "-shm"] {
            let mut os = nested_db.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                saw_sidecar = true;
                assert_windows_protected_owner_only_dacl(&sidecar, false);
            }
        }
        assert!(
            saw_sidecar,
            "expected at least one WAL/SHM sidecar file while connection is open"
        );
    }

    // Pre-existing broad parent directory must not have its DACL overwritten.
    let broad_snap = inspect_windows_dacl(&broad_parent).unwrap();
    assert!(
        broad_snap.aces.iter().any(|a| a.sid == "S-1-1-0"),
        "pre-existing parent directory must retain its original ACL"
    );

    // 2. Direct DB inside broad parent: open -> close (removes sidecars) -> reopen -> write
    //    must harden both state.db and lazily recreated -wal / -shm sidecars.
    let direct_db = broad_parent.join("direct.db");
    {
        let mut store = StateStore::open(&direct_db).expect("open direct store");
        store
            .create_job(&sample_job("job-direct", "Direct"))
            .unwrap();
        assert_windows_protected_owner_only_dacl(&direct_db, false);
        for suffix in ["-wal", "-shm"] {
            let mut os = direct_db.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                assert_windows_protected_owner_only_dacl(&sidecar, false);
            }
        }
    }
    {
        let mut reopened = StateStore::open(&direct_db).expect("reopen direct store");
        reopened
            .update_job(
                "job-direct",
                "Direct-Renamed",
                &JobConfig::default(),
                r#"{"kind":"local","path":"C:/left"}"#,
                r#"{"kind":"local","path":"C:/right"}"#,
                1_700_000_000_500,
            )
            .unwrap();
        assert_windows_protected_owner_only_dacl(&direct_db, false);
        for suffix in ["-wal", "-shm"] {
            let mut os = direct_db.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                assert_windows_protected_owner_only_dacl(&sidecar, false);
            }
        }
    }

    // 3. Pre-existing weak DB file (inheriting Everyone + Users) is hardened on StateStore::open.
    let weak_db = broad_parent.join("preexisting.db");
    fs::write(&weak_db, b"").unwrap();
    let weak_before = inspect_windows_dacl(&weak_db).unwrap();
    assert!(
        weak_before.aces.iter().any(|a| a.sid == "S-1-1-0"),
        "expected broad inherited Everyone ACE before StateStore::open"
    );
    let _hardened = StateStore::open(&weak_db).expect("open & harden pre-existing empty db");
    assert_windows_protected_owner_only_dacl(&weak_db, false);
}

#[test]
fn acquire_lease_preserves_monotonicity_when_job_locks_row_missing_and_rejects_overflow_or_corruption()
 {
    let tmp = TempDir::new("fencing-hardening");
    let db_path = tmp.path.join("state.db");
    let mut store = StateStore::open(&db_path).unwrap();
    let job = store.create_job(&sample_job("job-mono", "Mono")).unwrap();

    // 1. Seed run + journal at fencing_token = 5, then delete the `job_locks` row.
    let valid_action_json = serde_json::to_string(&Action::CreateDir {
        side: Side::Right,
        path: RelPath::new("a.txt").unwrap(),
        action_group_id: None,
    })
    .unwrap();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO sync_runs (run_id, job_id, fencing_token, started_at_ms, status)
             VALUES ('run-5', ?1, 5, 1000, 'running')",
            [&job.job_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO transfer_journal (
                 run_id, job_id, op_index, op_id, fencing_token, rel_path, action_json,
                 status, updated_at_ms
             ) VALUES ('run-5', ?1, 0, 'op-5', 5, 'a.txt', ?2, 'in_progress', 1000)",
            rusqlite::params![&job.job_id, &valid_action_json],
        )
        .unwrap();
        conn.execute("DELETE FROM job_locks WHERE job_id = ?1", [&job.job_id])
            .unwrap();
    }

    // Next lease MUST jump strictly past token 5 -> 6 (never resetting to 1!).
    let lease = store
        .acquire_lease(&job.job_id, "host:1:a", DEFAULT_LEASE_TTL_MS, 2000)
        .unwrap();
    assert_eq!(lease.fencing_token, 6);

    // `abort_interrupted_runs` and `mark_interrupted_ops_for_reconciliation` MUST now see token 5.
    let interrupted = store
        .mark_interrupted_ops_for_reconciliation(&lease, 2001)
        .unwrap();
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].op_id, "op-5");
    let aborted = store
        .abort_interrupted_runs(&lease, 2002, "reconciled")
        .unwrap();
    assert_eq!(aborted, 1);
    store.release_lease(&lease).unwrap();

    // 2. Only `transfer_journal` has higher token (9) while `job_locks` row is missing -> 10.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO transfer_journal (
                 run_id, job_id, op_index, op_id, fencing_token, rel_path, action_json,
                 status, updated_at_ms
             ) VALUES ('run-5', ?1, 1, 'op-9', 9, 'b.txt', '{}', 'in_progress', 2005)",
            [&job.job_id],
        )
        .unwrap();
        conn.execute("DELETE FROM job_locks WHERE job_id = ?1", [&job.job_id])
            .unwrap();
    }
    let lease2 = store
        .acquire_lease(&job.job_id, "host:1:b", DEFAULT_LEASE_TTL_MS, 3000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 10);
    store.release_lease(&lease2).unwrap();

    // 3. Explicit `i64::MAX` overflow rejection (ValueOutOfRange).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE job_locks SET fencing_token = ?1 WHERE job_id = ?2",
            rusqlite::params![i64::MAX, &job.job_id],
        )
        .unwrap();
    }
    let overflow_err = store
        .acquire_lease(&job.job_id, "host:1:c", DEFAULT_LEASE_TTL_MS, 4000)
        .expect_err("i64::MAX fencing token must fail closed with explicit overflow error");
    assert!(
        matches!(overflow_err, StateError::ValueOutOfRange { .. }),
        "expected ValueOutOfRange, got {overflow_err:?}"
    );

    // 4. Corrupted negative fencing token rejection (CorruptData), bypassing SQLite CHECK
    //    to simulate on-disk corruption.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "UPDATE job_locks SET fencing_token = -3 WHERE job_id = ?1",
            [&job.job_id],
        )
        .unwrap();
    }
    let neg_err = store
        .acquire_lease(&job.job_id, "host:1:d", DEFAULT_LEASE_TTL_MS, 5000)
        .expect_err("negative fencing token must fail closed with CorruptData");
    assert!(
        matches!(neg_err, StateError::CorruptData(_)),
        "expected CorruptData for negative token, got {neg_err:?}"
    );

    // 5. Corrupted non-integer fencing token rejection (CorruptData).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "UPDATE job_locks SET fencing_token = 'corrupt' WHERE job_id = ?1",
            [&job.job_id],
        )
        .unwrap();
    }
    let text_err = store
        .acquire_lease(&job.job_id, "host:1:e", DEFAULT_LEASE_TTL_MS, 6000)
        .expect_err("non-integer fencing token must fail closed with CorruptData");
    assert!(
        matches!(text_err, StateError::CorruptData(_)),
        "expected CorruptData for text token, got {text_err:?}"
    );
}

#[test]
fn clear_stale_lease_respects_expiry_and_preserves_fencing_token() {
    let mut store = StateStore::open_in_memory().unwrap();
    let job = store.create_job(&sample_job("job-stale", "Stale")).unwrap();
    let lease = store
        .acquire_lease(&job.job_id, "dead-host:123:uuid", 10_000, 1_000)
        .unwrap();
    assert_eq!(lease.fencing_token, 1);

    // Unexpired lease fails closed when `allow_unexpired = false`.
    let err = store
        .clear_stale_lease(&job.job_id, 5_000, false)
        .expect_err("unexpired lease must not be cleared without allow_unexpired");
    assert!(matches!(err, StateError::JobLocked { .. }));

    // Expired lease clears cleanly while preserving fencing_token = 1.
    assert!(store.clear_stale_lease(&job.job_id, 11_000, false).unwrap());
    let row = store.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(row.owner_id.is_none());
    assert_eq!(row.fencing_token, 1);

    // Clearing again is a no-op returning Ok(false).
    assert!(!store.clear_stale_lease(&job.job_id, 12_000, false).unwrap());

    // Next lease strictly advances to fencing_token = 2.
    let lease2 = store
        .acquire_lease(&job.job_id, "new-host:456:uuid", 10_000, 12_000)
        .unwrap();
    assert_eq!(lease2.fencing_token, 2);

    // Forced clear (`allow_unexpired = true`) clears even an unexpired lease, preserving token = 2.
    assert!(store.clear_stale_lease(&job.job_id, 12_100, true).unwrap());
    let row2 = store.get_job_lock(&job.job_id).unwrap().unwrap();
    assert!(row2.owner_id.is_none());
    assert_eq!(row2.fencing_token, 2);
}

#[test]
fn sqlite_busy_timeout_exhaustion_readonly_and_raw_corruption_fail_closed() {
    struct RestoreWritable(std::path::PathBuf);
    impl Drop for RestoreWritable {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o600));
            }
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            if let Ok(meta) = std::fs::metadata(&self.0) {
                let mut perms = meta.permissions();
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(&self.0, perms);
            }
        }
    }

    let tmp = TempDir::new("sqlite-faults");
    let db_path = tmp.path.join("state.db");
    let mut store = StateStore::open(&db_path).unwrap();
    let job = store.create_job(&sample_job("job-fault", "Fault")).unwrap();

    // 1. SQLITE_BUSY timeout exhaustion directly through `StateStore` APIs:
    //    hold an EXCLUSIVE write transaction on another connection until `PRAGMA busy_timeout`
    //    (5 000 ms) expires and `store.create_job(...)` returns `StateError::Sqlite(DatabaseBusy)`.
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let busy_err = store
        .create_job(&sample_job("job-blocked", "Blocked"))
        .unwrap_err();
    assert!(
        matches!(
            busy_err,
            StateError::Sqlite(rusqlite::Error::SqliteFailure(ref f, _))
                if f.code == rusqlite::ErrorCode::DatabaseBusy
        ),
        "expected StateError::Sqlite(DatabaseBusy) from StateStore under exclusive lock, got {busy_err:?}"
    );
    blocker.execute_batch("ROLLBACK;").unwrap();
    drop(blocker);

    // 2. Read-only DB file exercised through `StateStore`: mark the DB file read-only (and close
    //    the writer connection first so SQLite opens fresh against the read-only file).
    drop(store);
    let writable_guard = RestoreWritable(db_path.clone());
    let mut perms = std::fs::metadata(&db_path).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&db_path, perms).unwrap();
    let ro_outcome = StateStore::open(&db_path).and_then(|mut s| {
        s.create_job(&sample_job("job-ro", "ReadOnly"))?;
        Ok(())
    });
    // Running as root on Unix bypasses chmod 0444 via CAP_DAC_OVERRIDE.
    #[cfg(unix)]
    let skip_ro = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .is_some_and(|s| s.trim() == "0");
    #[cfg(not(unix))]
    let skip_ro = false;
    if !skip_ro {
        let ro_err = ro_outcome.expect_err("read-only DB must fail StateStore open/write");
        assert!(
            matches!(ro_err, StateError::Sqlite(_)),
            "expected StateError::Sqlite on read-only DB, got {ro_err:?}"
        );
    }
    drop(writable_guard);
    let store = StateStore::open(&db_path).unwrap();

    // 3. Raw DB corruption (`SQLITE_CORRUPT` / `SQLITE_NOTADB`): overwrite header with garbage.
    let corrupt_path = tmp.path.join("corrupt.db");
    std::fs::write(
        &corrupt_path,
        b"not-a-sqlite-database-file-corrupt-header!!",
    )
    .unwrap();
    let corrupt_err = StateStore::open(&corrupt_path).unwrap_err();
    assert!(
        matches!(corrupt_err, StateError::Sqlite(_)),
        "corrupt database must fail closed with StateError::Sqlite, got {corrupt_err:?}"
    );

    // 4. Corrupt `baseline_entries` row (invalid JSON / unknown enum value) fails closed.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON;")
            .unwrap();
        conn.execute(
            "INSERT INTO baseline_entries (job_id, rel_path, kind, size_bytes, left_mtime_ms, right_mtime_ms, hash_alg, hash_value, synced_at_ms)
             VALUES (?1, 'bad.txt', 'file', 10, 0, 0, 'invalid_alg', 'deadbeef', 1000)",
            [&job.job_id],
        )
        .unwrap();
    }
    let bad_base_err = store.load_baseline(&job.job_id).unwrap_err();
    assert!(
        matches!(bad_base_err, StateError::CorruptData(_)),
        "corrupt baseline_entries row must fail closed with CorruptData, got {bad_base_err:?}"
    );
}

#[test]
fn bulk_abort_unstarted_ops_is_fast_preserves_resumable_and_enforces_fencing_i12() {
    let tmp = TempDir::new("bulk-abort");
    let db_path = tmp.path.join("state.db");
    let mut store = StateStore::open(&db_path).unwrap();
    let job = store
        .create_job(&sample_job("job-bulk", "Bulk Abort"))
        .unwrap();

    // Prior lease holds a valid unexpired `resumable` upload session (I4d).
    let lease1 = store
        .acquire_lease(&job.job_id, "owner-1", DEFAULT_LEASE_TTL_MS, 1_000)
        .unwrap();
    store
        .start_sync_run(&lease1, "run-1", RunStatus::Running, 1_000)
        .unwrap();
    let mut resumable = copy_journal_entry(
        "run-1",
        0,
        "op-resumable-prior",
        "big.bin",
        JournalStatus::Resumable,
        None,
    );
    resumable.upload_session_url_enc = Some(vec![1, 2, 3, 4]);
    resumable.session_expires_ms = Some(9_999_999);
    resumable.bytes_transferred = 327_680;
    store.insert_journal_entries(&lease1, &[resumable]).unwrap();
    store
        .update_sync_run(
            &lease1,
            "run-1",
            RunStatus::Aborted,
            SyncRunCounters::default(),
            Some(2_000),
            Some("interrupted"),
        )
        .unwrap();
    store.release_lease(&lease1).unwrap();

    // New lease starts a 10,000-op plan (under PRAGMA synchronous = FULL).
    let lease2 = store
        .acquire_lease(&job.job_id, "owner-2", DEFAULT_LEASE_TTL_MS, 3_000)
        .unwrap();
    store
        .start_sync_run(&lease2, "run-2", RunStatus::Running, 3_000)
        .unwrap();

    let pending_count: usize = 10_000;
    let mut pending_entries = Vec::with_capacity(pending_count);
    for i in 0..pending_count {
        let mut entry = copy_journal_entry(
            "run-2",
            i as u64,
            &format!("op-p-{i}"),
            &format!("dir/{i:05}.bin"),
            JournalStatus::Pending,
            None,
        );
        if i == 0 {
            entry.status = JournalStatus::Done;
        } else if i == 1 {
            entry.status = JournalStatus::InProgress;
        }
        pending_entries.push(entry);
    }
    store
        .insert_journal_entries(&lease2, &pending_entries)
        .unwrap();

    // Deferred resumable candidate rows to insert as Aborted inside the same transaction.
    let mut deferred_aborted = Vec::with_capacity(5);
    for i in 0..5 {
        let mut entry = copy_journal_entry(
            "run-2",
            (pending_count + i) as u64,
            &format!("op-def-{i}"),
            &format!("deferred/{i}.bin"),
            JournalStatus::Aborted,
            None,
        );
        entry.last_error = Some("run cancelled before starting operation".to_owned());
        deferred_aborted.push(entry);
    }

    // Superseded fencing token must abort with LeaseLost without mutating SQLite (I12).
    let lease_err = store
        .bulk_abort_unstarted_ops(&lease1, "run-2", None, &deferred_aborted, "stale", 4_000)
        .unwrap_err();
    assert!(
        matches!(lease_err, StateError::LeaseLost { .. }),
        "expected LeaseLost for stale lease, got {lease_err:?}"
    );
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Pending)
            .unwrap(),
        pending_count - 2
    );
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
            .unwrap(),
        0
    );

    // Reject non-Aborted deferred entry without mutating SQLite.
    let mut bad_deferred = deferred_aborted.clone();
    bad_deferred[0].status = JournalStatus::Pending;
    assert!(matches!(
        store.bulk_abort_unstarted_ops(&lease2, "run-2", None, &bad_deferred, "cancelled", 4_000,),
        Err(StateError::InvalidArgument(_))
    ));
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Pending)
            .unwrap(),
        pending_count - 2
    );

    // Subset mode (`op_ids = Some(...)`) updates only requested pending ops.
    let subset = vec!["op-p-2".to_owned(), "op-p-3".to_owned()];
    let subset_affected = store
        .bulk_abort_unstarted_ops(&lease2, "run-2", Some(&subset), &[], "subset", 4_100)
        .unwrap();
    assert_eq!(subset_affected, 2);
    assert_eq!(
        store.get_journal_entry("op-p-2").unwrap().unwrap().status,
        JournalStatus::Aborted
    );
    assert_eq!(
        store.get_journal_entry("op-p-4").unwrap().unwrap().status,
        JournalStatus::Pending
    );

    // Pin the current WAL cycle with a read-only snapshot so SQLite cannot reset the `-wal`
    // file mid-test, letting us deterministically prove `bulk_abort_unstarted_ops` performs
    // exactly 1 SQLite transaction commit (1 `synchronous=FULL` fsync) across ~10,000 rows.
    let wal_pin = rusqlite::Connection::open(&db_path).unwrap();
    wal_pin
        .execute_batch("BEGIN; SELECT 1 FROM schema_migrations LIMIT 1;")
        .unwrap();
    let before_wal = read_wal_commit_state(&db_path);

    // Bulk abort all remaining pending rows + deferred inserts in one fenced transaction.
    let started = std::time::Instant::now();
    let affected = store
        .bulk_abort_unstarted_ops(
            &lease2,
            "run-2",
            None,
            &deferred_aborted,
            "run cancelled before starting operation",
            4_200,
        )
        .unwrap();
    let elapsed = started.elapsed();
    let after_wal = read_wal_commit_state(&db_path);
    wal_pin.execute_batch("ROLLBACK;").unwrap();
    drop(wal_pin);

    let wal_commits = match (before_wal, after_wal) {
        (Some((before_salts, before_commits)), Some((after_salts, after_commits)))
            if before_salts == after_salts =>
        {
            after_commits.saturating_sub(before_commits)
        }
        (_, Some((_, after_commits))) => after_commits,
        (_, None) => 0,
    };

    eprintln!(
        "[issue-150] bulk_abort_unstarted_ops(9996 pending + 5 deferred) took {elapsed:?} (wal_commits={wal_commits})"
    );
    assert_eq!(affected, (pending_count - 4) + deferred_aborted.len());
    assert_eq!(
        wal_commits, 1,
        "bulk_abort_unstarted_ops must commit all pending updates and deferred inserts in exactly 1 SQLite transaction (before={before_wal:?}, after={after_wal:?})"
    );
    assert!(
        elapsed.as_millis() < 15_000,
        "bulk_abort_unstarted_ops unexpectedly slow under synchronous=FULL: {elapsed:?}"
    );

    // Verify exact journal accounting: Done and InProgress untouched; Pending = 0; Aborted = 9998 + 5.
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Pending)
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Done)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::InProgress)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .count_journal_entries_by_status(&job.job_id, JournalStatus::Aborted)
            .unwrap(),
        (pending_count - 2) + deferred_aborted.len()
    );

    // Prior-lease resumable upload session MUST be preserved intact (I4d).
    let preserved = store
        .get_journal_entry("op-resumable-prior")
        .unwrap()
        .unwrap();
    assert_eq!(preserved.status, JournalStatus::Resumable);
    assert_eq!(preserved.upload_session_url_enc, Some(vec![1, 2, 3, 4]));
    assert_eq!(preserved.session_expires_ms, Some(9_999_999));
    assert_eq!(preserved.bytes_transferred, 327_680);

    store.release_lease(&lease2).unwrap();
}

#[test]
fn version_restores_crud_filtering_ordering_fencing_cascade_and_retention() {
    use sumsync_state::{NewVersionRestore, RestoreStatus, VersionRestoreFilter};

    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Docs")).unwrap();
    store.create_job(&sample_job("job-2", "Photos")).unwrap();

    let hash_a = ContentHash::new(HashAlgorithm::Blake3, "a".repeat(64)).unwrap();

    // Helper to build a NewVersionRestore.
    let make_restore = |id: &str,
                        job_id: &str,
                        side: Side,
                        src: &str,
                        dst: &str,
                        status: RestoreStatus,
                        started: i64,
                        finished: i64,
                        journal_run_id: Option<&str>| {
        NewVersionRestore {
            restore_id: id.to_owned(),
            job_id: job_id.to_owned(),
            side,
            version_folder: ".sumsync-versions".to_owned(),
            source_run_id: "sync-run-1".to_owned(),
            source_op_id: "op-1".to_owned(),
            source_timestamp_ms: 1_700_000_000_000,
            source_rel_path: RelPath::new(src).unwrap(),
            dest_rel_path: RelPath::new(dst).unwrap(),
            status,
            overwritten: status == RestoreStatus::Completed && src == dst,
            preserved_existing_path: (status == RestoreStatus::Completed && src == dst).then(
                || {
                    RelPath::new(format!(
                        ".sumsync-versions/2026-01-01_00-00-00_restore-1/op-b/{dst}"
                    ))
                    .unwrap()
                },
            ),
            bytes_written: if status == RestoreStatus::Completed {
                42
            } else {
                0
            },
            verified_hash: (status == RestoreStatus::Completed).then(|| hash_a.clone()),
            journal_run_id: journal_run_id.map(str::to_owned),
            started_at_ms: started,
            finished_at_ms: finished,
            error_summary: (status != RestoreStatus::Completed).then(|| "failed safely".to_owned()),
        }
    };

    // 1. Insert without lease when unlocked (non-vacating restore path).
    let r1 = store
        .record_version_restore(
            None,
            &make_restore(
                "res-1",
                "job-1",
                Side::Left,
                "docs/a.txt",
                "docs/a.txt",
                RestoreStatus::Completed,
                1_000,
                1_100,
                None,
            ),
        )
        .unwrap();
    assert_eq!(r1.restore_id, "res-1");
    assert_eq!(
        store.get_version_restore("res-1").unwrap(),
        Some(r1.clone())
    );
    assert_eq!(store.get_version_restore("missing").unwrap(), None);

    // 2. I12 Lease Fencing: while a foreign active lease is held, lease=None MUST fail with
    //    JobLocked and write zero rows; stale lease MUST fail with LeaseLost and write zero rows.
    let lease1 = store
        .acquire_lease("job-1", "owner-1", DEFAULT_LEASE_TTL_MS, 2_000)
        .unwrap();
    let locked_err = store
        .record_version_restore(
            None,
            &make_restore(
                "res-blocked",
                "job-1",
                Side::Left,
                "docs/b.txt",
                "docs/b.txt",
                RestoreStatus::Completed,
                2_000,
                2_100,
                None,
            ),
        )
        .expect_err("foreign active lease must reject lease=None write");
    assert!(matches!(locked_err, StateError::JobLocked { .. }));
    assert!(store.get_version_restore("res-blocked").unwrap().is_none());

    // Valid active lease can insert with a linked `journal_run_id`.
    store
        .start_sync_run(&lease1, "restore-run-done", RunStatus::Running, 2_000)
        .unwrap();
    store
        .update_sync_run(
            &lease1,
            "restore-run-done",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(2_050),
            None,
        )
        .unwrap();
    let r2 = store
        .record_version_restore(
            Some(&lease1),
            &make_restore(
                "res-2",
                "job-1",
                Side::Right,
                "docs/nested/c.txt",
                "restored/c-copy.txt",
                RestoreStatus::Aborted,
                2_000,
                2_200,
                Some("restore-run-done"),
            ),
        )
        .unwrap();
    assert_eq!(r2.journal_run_id.as_deref(), Some("restore-run-done"));

    // Supersede lease1 -> lease2, verify stale lease1 fails with LeaseLost (I12).
    let lease2 = store
        .acquire_lease("job-1", "owner-2", DEFAULT_LEASE_TTL_MS, 2_500)
        .unwrap();
    let lost_err = store
        .record_version_restore(
            Some(&lease1),
            &make_restore(
                "res-stale",
                "job-1",
                Side::Left,
                "docs/c.txt",
                "docs/c.txt",
                RestoreStatus::Failed,
                2_600,
                2_700,
                None,
            ),
        )
        .expect_err("stale lease must fail with LeaseLost");
    assert!(matches!(lost_err, StateError::LeaseLost { .. }));
    assert!(store.get_version_restore("res-stale").unwrap().is_none());

    // Release lease2 and insert more rows for ordering & filtering checks (including tie-breakers
    // and prefix boundary `docs2/x.txt` vs `docs`).
    store.release_lease(&lease2).unwrap();
    store
        .record_version_restore(
            None,
            &make_restore(
                "res-3a",
                "job-1",
                Side::Left,
                "docs2/x.txt",
                "docs2/x.txt",
                RestoreStatus::Failed,
                3_000,
                3_100,
                None,
            ),
        )
        .unwrap();
    store
        .record_version_restore(
            None,
            &make_restore(
                "res-3b",
                "job-1",
                Side::Left,
                "other/src.txt",
                "docs/moved-in.txt",
                RestoreStatus::Completed,
                3_000,
                3_100,
                None,
            ),
        )
        .unwrap();
    store
        .record_version_restore(
            None,
            &make_restore(
                "res-job2",
                "job-2",
                Side::Left,
                "docs/a.txt",
                "docs/a.txt",
                RestoreStatus::Completed,
                4_000,
                4_100,
                None,
            ),
        )
        .unwrap();

    // 3. Newest-first ordering: (started_at_ms DESC, finished_at_ms DESC, restore_id DESC).
    let all_job1 = store
        .list_version_restores("job-1", &VersionRestoreFilter::default())
        .unwrap();
    let ids: Vec<&str> = all_job1.iter().map(|r| r.restore_id.as_str()).collect();
    assert_eq!(ids, vec!["res-3b", "res-3a", "res-2", "res-1"]);
    assert_eq!(store.count_version_restores("job-1").unwrap(), 4);

    // 4. Filters: side, status, path (exact + strict segment-boundary descendant on source OR dest), limit.
    let by_side = store
        .list_version_restores(
            "job-1",
            &VersionRestoreFilter {
                side: Some(Side::Right),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(by_side.len(), 1);
    assert_eq!(by_side[0].restore_id, "res-2");

    let by_status = store
        .list_version_restores(
            "job-1",
            &VersionRestoreFilter {
                status: Some(RestoreStatus::Failed),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(by_status.len(), 1);
    assert_eq!(by_status[0].restore_id, "res-3a");

    // `docs` must match `docs/moved-in.txt` (dest), `docs/nested/c.txt` (source), and `docs/a.txt`,
    // and MUST NOT match `docs2/x.txt` (segment boundary!).
    let by_path = store
        .list_version_restores(
            "job-1",
            &VersionRestoreFilter {
                path: Some(RelPath::new("docs").unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
    let path_ids: Vec<&str> = by_path.iter().map(|r| r.restore_id.as_str()).collect();
    assert_eq!(path_ids, vec!["res-3b", "res-2", "res-1"]);

    // Limit works newest-first and rejects 0.
    let limited = store
        .list_version_restores(
            "job-1",
            &VersionRestoreFilter {
                limit: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].restore_id, "res-3b");
    assert_eq!(limited[1].restore_id, "res-3a");
    assert!(matches!(
        store.list_version_restores(
            "job-1",
            &VersionRestoreFilter {
                limit: Some(0),
                ..Default::default()
            },
        ),
        Err(StateError::InvalidArgument(_))
    ));

    // 5. `ON DELETE SET NULL` when `sync_runs` is pruned + `prune_history` retention skipping
    //    rows whose `journal_run_id` still has a non-terminal `transfer_journal` row.
    let lease3 = store
        .acquire_lease("job-1", "owner-3", DEFAULT_LEASE_TTL_MS, 5_000)
        .unwrap();
    // Create an old vacating restore run with a `reconcile_required` journal row.
    store
        .start_sync_run(&lease3, "restore-run-reconcile", RunStatus::Running, 500)
        .unwrap();
    let path_rec = RelPath::new("vacated.txt").unwrap();
    store
        .insert_journal_entries(
            &lease3,
            &[NewJournalEntry {
                run_id: "restore-run-reconcile".to_owned(),
                op_index: 0,
                op_id: "op-rec".to_owned(),
                action_group_id: None,
                resumed_from_op_id: None,
                rel_path: path_rec.clone(),
                action: Action::Delete {
                    side: Side::Left,
                    path: path_rec,
                    kind: EntryKind::File,
                    expected_target: ExpectedEntryState::absent(),
                    pre_replace: true,
                    action_group_id: None,
                },
                status: JournalStatus::ReconcileRequired,
                source_pre_state: None,
                target_pre_state: None,
                expected_size: Some(10),
                expected_hash: None,
                upload_session_url_enc: None,
                session_expires_ms: None,
                bytes_transferred: 0,
                total_bytes: 10,
                last_error: Some("awaiting reconcile".to_owned()),
                updated_at_ms: 500,
            }],
        )
        .unwrap();
    store
        .update_sync_run(
            &lease3,
            "restore-run-reconcile",
            RunStatus::Failed,
            SyncRunCounters::default(),
            Some(600),
            Some("incomplete rollback"),
        )
        .unwrap();
    store
        .record_version_restore(
            Some(&lease3),
            &make_restore(
                "res-protected-reconcile",
                "job-1",
                Side::Left,
                "vacated.txt",
                "vacated.txt",
                RestoreStatus::Failed,
                500,
                600,
                Some("restore-run-reconcile"),
            ),
        )
        .unwrap();

    // First verify `ON DELETE SET NULL`: prune `sync_runs` (cutoff prunes `restore-run-done` at 2_050,
    // keeping `res-2` by having `res-2` newer than `res-1`? Let's set `retention_days = 1`, `max_runs = 2`
    // at `now_ms = 2_000 + 2 * 86_400_000`? Wait: let's test `ON DELETE SET NULL` specifically first!).
    // Seed a newer `sync_run` so `max_runs = 1` prunes `restore-run-done` while `res-2` (with `finished_at_ms = 2_200`)
    // is within `retention_days = 10` and `max_runs = 10`? No, `policy.max_runs` applies to both, so
    // seed 2 newer `sync_runs` (total 3 terminal runs) while `res-2` is still among top 3 restores!
    for (run_id, ts) in [("run-keep-1", 4_000), ("run-keep-2", 4_500)] {
        store
            .start_sync_run(&lease3, run_id, RunStatus::Running, ts)
            .unwrap();
        store
            .update_sync_run(
                &lease3,
                run_id,
                RunStatus::Completed,
                SyncRunCounters::default(),
                Some(ts + 100),
                None,
            )
            .unwrap();
    }
    // Now we have 4 terminal sync_runs: run-keep-2 (4600), run-keep-1 (4100), restore-run-done (2050),
    // restore-run-reconcile (600, protected by reconcile_required).
    // And 5 version_restores: res-3b (3100), res-3a (3100), res-2 (2200, journal=restore-run-done),
    // res-1 (1100), res-protected-reconcile (600, journal=restore-run-reconcile).
    // With `max_runs = 3`, `retention_days = 30`, `now_ms = 5_000`:
    // - `sync_runs`: top 3 are `run-keep-2`, `run-keep-1`, `restore-run-done` -> wait: `restore-run-reconcile`
    //   is #4 (oldest) and protected, so let's add 1 more run `run-keep-3` so `restore-run-done` is #4!
    store
        .start_sync_run(&lease3, "run-keep-3", RunStatus::Running, 4_800)
        .unwrap();
    store
        .update_sync_run(
            &lease3,
            "run-keep-3",
            RunStatus::Completed,
            SyncRunCounters::default(),
            Some(4_900),
            None,
        )
        .unwrap();

    let stats = store
        .prune_history(
            &lease3,
            &RetentionPolicy {
                retention_days: 30,
                max_runs: 3,
            },
            5_000,
        )
        .unwrap();
    // `restore-run-done` was pruned (1 run); `res-1` was pruned (1 restore), while `res-protected-reconcile`
    // was SKIPPED despite being #5 because its `journal_run_id` still has a `reconcile_required` row!
    assert_eq!(stats.runs_deleted, 1);
    assert_eq!(stats.restores_deleted, 1);
    assert!(store.get_sync_run("restore-run-done").unwrap().is_none());
    assert!(store.get_version_restore("res-1").unwrap().is_none());

    // `res-2` survived AND its `journal_run_id` was cleared to NULL via `ON DELETE SET NULL`!
    let r2_after = store.get_version_restore("res-2").unwrap().unwrap();
    assert_eq!(r2_after.journal_run_id, None);

    // `res-protected-reconcile` MUST still exist!
    let protected = store
        .get_version_restore("res-protected-reconcile")
        .unwrap()
        .expect("restore tied to non-terminal transfer_journal MUST NOT be pruned");
    assert_eq!(
        protected.journal_run_id.as_deref(),
        Some("restore-run-reconcile")
    );

    // Age-based pruning (`retention_days = 1` at `now_ms = 5_000 + 2 * 86_400_000`) prunes all
    // unprotected restores while STILL keeping `res-protected-reconcile`!
    let stats_age = store
        .prune_history(
            &lease3,
            &RetentionPolicy {
                retention_days: 1,
                max_runs: 200,
            },
            5_000 + 2 * 86_400_000,
        )
        .unwrap();
    assert_eq!(stats_age.restores_deleted, 3); // res-3b, res-3a, res-2
    assert!(
        store
            .get_version_restore("res-protected-reconcile")
            .unwrap()
            .is_some()
    );

    // 6. `ON DELETE CASCADE` on `delete_job`.
    store.release_lease(&lease3).unwrap();
    assert_eq!(store.count_version_restores("job-1").unwrap(), 1);
    assert_eq!(store.count_version_restores("job-2").unwrap(), 1);
    assert!(store.delete_job("job-1").unwrap());
    assert_eq!(store.count_version_restores("job-1").unwrap(), 0);
    assert!(
        store
            .get_version_restore("res-protected-reconcile")
            .unwrap()
            .is_none()
    );
    // job-2 rows remain completely unaffected.
    assert_eq!(store.count_version_restores("job-2").unwrap(), 1);
    assert!(store.get_version_restore("res-job2").unwrap().is_some());
}

/// Reads the current SQLite WAL header salts and valid commit-frame count
/// (`db_size_after_commit != 0` with matching WAL header salts).
fn read_wal_commit_state(db_path: &std::path::Path) -> Option<([u8; 8], usize)> {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let bytes = std::fs::read(PathBuf::from(wal_os)).ok()?;
    if bytes.len() < 32 {
        return None;
    }
    let page_size = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    assert!(
        page_size >= 512,
        "invalid SQLite WAL page size: {page_size}"
    );
    let salts: [u8; 8] = bytes[16..24].try_into().unwrap();
    let frame_len = 24 + page_size;
    let mut commits = 0usize;
    let mut offset = 32;
    while offset + frame_len <= bytes.len() {
        let hdr = &bytes[offset..offset + 24];
        if hdr[8..16] != salts {
            break;
        }
        let db_size_after_commit = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        if db_size_after_commit != 0 {
            commits += 1;
        }
        offset += frame_len;
    }
    Some((salts, commits))
}
