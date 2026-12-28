//! White-box unit tests for `sumsync-state` covering pragmas, online pre-migration backups,
//! transactional migration rollback, downgrade guard, SQLite CHECK constraints, and permissions.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use sumsync_model::{
    Action, EntryKind, ExpectedEntryState, JobConfig, JournalStatus, RelPath, Side,
};

use crate::error::StateError;
use crate::permissions::append_suffix;
use crate::schema::{
    BUSY_TIMEOUT_MS, CURRENT_SCHEMA_VERSION, Migration, SCHEMA_V1_SQL, SCHEMA_V2_SQL,
};
use crate::store::StateStore;
use crate::types::{
    DEFAULT_LEASE_TTL_MS, IncompleteGroupJournalTransition, NewJob, NewJournalEntry, RunStatus,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("sumsync-state-unit-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("state.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_job(job_id: &str, name: &str) -> NewJob {
    NewJob {
        job_id: job_id.to_owned(),
        name: name.to_owned(),
        config: JobConfig::default(),
        left_endpoint_json: r#"{"kind":"local","root":"/left"}"#.to_owned(),
        right_endpoint_json: r#"{"kind":"local","root":"/right"}"#.to_owned(),
        now_ms: 1_700_000_000_000,
    }
}

#[test]
fn file_backed_open_enforces_all_durability_pragmas() {
    let dir = TempDir::new("pragmas");
    let db_path = dir.db_path();
    let store = StateStore::open_at_time(&db_path, 1_700_000_000_000).expect("open store");

    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    let migrations = store.list_schema_migrations().unwrap();
    assert_eq!(migrations.len(), 2);
    assert_eq!(migrations[0].version, 1);
    assert_eq!(migrations[0].app_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(migrations[0].applied_at_ms, 1_700_000_000_000);
    assert_eq!(migrations[1].version, 2);
    assert_eq!(migrations[1].app_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(migrations[1].applied_at_ms, 1_700_000_000_000);

    // Directly assert all four mandatory pragmas on the live StateStore connection.
    let live_journal: String = store
        .conn()
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_journal.to_ascii_lowercase(), "wal");
    let live_sync: i64 = store
        .conn()
        .query_row("PRAGMA synchronous;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_sync, 2);
    let live_fk: i64 = store
        .conn()
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_fk, 1);
    let live_busy: i64 = store
        .conn()
        .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_busy, BUSY_TIMEOUT_MS);

    // Inspect persisted journal_mode on a fresh raw connection as well.
    let raw = Connection::open(&db_path).expect("raw open");
    let journal_mode: String = raw
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    drop(raw);
    drop(store);
    let reopened = StateStore::open(&db_path).expect("reopen store");
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert!(!append_suffix(&db_path, ".bak.v0").exists());
    assert!(!append_suffix(&db_path, ".bak.v1").exists());
}

#[test]
fn downgrade_guard_refuses_newer_schema_version() {
    let dir = TempDir::new("downgrade");
    let db_path = dir.db_path();

    {
        let _store = StateStore::open(&db_path).expect("init v1");
    }

    // Simulate a future binary that upgraded user_version to CURRENT + 1.
    {
        let raw = Connection::open(&db_path).expect("raw open");
        raw.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION + 1)
            .expect("bump user_version");
    }

    let err = StateStore::open(&db_path).expect_err("must reject newer schema");
    assert!(matches!(
        err,
        StateError::NewerSchemaVersion {
            found,
            supported
        } if found == CURRENT_SCHEMA_VERSION + 1 && supported == CURRENT_SCHEMA_VERSION
    ));
}

#[test]
fn forward_migration_creates_online_backup_and_upgrades_atomically() {
    let dir = TempDir::new("migrate-v2");
    let db_path = dir.db_path();

    let v1_only = [Migration {
        target_version: 1,
        sql: SCHEMA_V1_SQL,
    }];

    // Initialize a real v1 DB and populate existing tables to prove v1 -> v2 migration + backup
    // preserve all live data.
    {
        let mut store =
            StateStore::open_with_migrations(Some(&db_path), &v1_only, 1_000).expect("open v1");
        assert_eq!(store.schema_version().unwrap(), 1);
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
        let lease = store
            .acquire_lease("job-1", "host:1:v1", DEFAULT_LEASE_TTL_MS, 1_000)
            .unwrap();
        store
            .start_sync_run(&lease, "run-v1", RunStatus::Running, 1_000)
            .unwrap();
        store
            .update_sync_run(
                &lease,
                "run-v1",
                RunStatus::Completed,
                crate::types::SyncRunCounters {
                    files_copied: 2,
                    ..Default::default()
                },
                Some(1_500),
                None,
            )
            .unwrap();
        store.release_lease(&lease).unwrap();
    }

    // Upgrade via built-in `StateStore::open_at_time` (v1 -> v2).
    let upgraded = StateStore::open_at_time(&db_path, 2_000).expect("upgrade v1 -> v2");
    assert_eq!(upgraded.schema_version().unwrap(), 2);
    let migrations = upgraded.list_schema_migrations().unwrap();
    assert_eq!(migrations.len(), 2);
    assert_eq!(migrations[0].version, 1);
    assert_eq!(migrations[1].version, 2);
    assert_eq!(migrations[1].applied_at_ms, 2_000);
    assert!(upgraded.get_job("job-1").unwrap().is_some());
    assert_eq!(
        upgraded
            .get_sync_run("run-v1")
            .unwrap()
            .expect("v1 sync_run preserved")
            .counters
            .files_copied,
        2
    );
    assert_eq!(upgraded.count_version_restores("job-1").unwrap(), 0);

    // Pre-migration online backup `state.db.bak.v1` must exist and hold valid v1 schema + data.
    let backup_path = append_suffix(&db_path, ".bak.v1");
    assert!(
        backup_path.exists(),
        "expected online backup at {backup_path:?}"
    );
    let backup_store = StateStore::open_with_migrations(Some(&backup_path), &v1_only, 2_000)
        .expect("open v1 backup cleanly with v1 reader");
    assert_eq!(backup_store.schema_version().unwrap(), 1);
    let backed_up_job = backup_store
        .get_job("job-1")
        .unwrap()
        .expect("job-1 present in backup");
    assert_eq!(backed_up_job.name, "Docs");

    // Downgrade guard: a v1-only binary MUST refuse to open the upgraded v2 DB.
    let downgrade_err = StateStore::open_with_migrations(Some(&db_path), &v1_only, 2_500)
        .expect_err("v1 reader must reject upgraded v2 DB");
    assert!(matches!(
        downgrade_err,
        StateError::NewerSchemaVersion {
            found: 2,
            supported: 1
        }
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&backup_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup file must be owner-only 0600");
    }

    #[cfg(windows)]
    {
        assert_windows_protected_owner_only_dacl(&backup_path, false);
    }
}

#[test]
fn failed_forward_migration_rolls_back_and_preserves_online_backup() {
    let dir = TempDir::new("migrate-rollback");
    let db_path = dir.db_path();

    {
        let mut store = StateStore::open_at_time(&db_path, 1_000).expect("open v2");
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
    }

    let broken_v3 = [
        Migration {
            target_version: 1,
            sql: SCHEMA_V1_SQL,
        },
        Migration {
            target_version: 2,
            sql: SCHEMA_V2_SQL,
        },
        Migration {
            target_version: 3,
            sql: "CREATE TABLE partial_table (id INTEGER PRIMARY KEY); THIS IS INVALID SQL;",
        },
    ];

    let err = StateStore::open_with_migrations(Some(&db_path), &broken_v3, 2_000)
        .expect_err("broken migration must fail");
    assert!(matches!(
        err,
        StateError::MigrationFailed {
            target_version: 3,
            ..
        }
    ));

    // Backup exists and live DB rolled back cleanly to v2 with no partial table.
    let backup_path = append_suffix(&db_path, ".bak.v2");
    assert!(backup_path.exists());

    let reopened = StateStore::open(&db_path).expect("live DB still opens at v2");
    assert_eq!(reopened.schema_version().unwrap(), 2);
    assert_eq!(reopened.list_schema_migrations().unwrap().len(), 2);
    assert!(reopened.get_job("job-1").unwrap().is_some());

    let raw = Connection::open(&db_path).unwrap();
    let partial_exists: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'partial_table'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(partial_exists, 0, "failed migration DDL must roll back");
}

#[test]
fn sqlite_check_constraint_forbids_upload_session_blob_on_terminal_journal_status() {
    let dir = TempDir::new("check-terminal-blob");
    let db_path = dir.db_path();

    {
        let mut store = StateStore::open(&db_path).unwrap();
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
        let lease = store
            .acquire_lease("job-1", "host:1:uuid", DEFAULT_LEASE_TTL_MS, 100)
            .unwrap();
        store
            .start_sync_run(&lease, "run-1", RunStatus::Running, 100)
            .unwrap();
        let path = RelPath::new("file.bin").unwrap();
        store
            .insert_journal_entries(
                &lease,
                &[NewJournalEntry {
                    run_id: "run-1".to_owned(),
                    op_index: 0,
                    op_id: "op-1".to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: path.clone(),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path,
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: None,
                    target_pre_state: Some(ExpectedEntryState::absent()),
                    expected_size: Some(10),
                    expected_hash: None,
                    upload_session_url_enc: Some(vec![1, 2, 3, 4]),
                    session_expires_ms: Some(9_999),
                    bytes_transferred: 5,
                    total_bytes: 10,
                    last_error: None,
                    updated_at_ms: 100,
                }],
            )
            .unwrap();
        store.release_lease(&lease).unwrap();
    }

    // Attempt raw SQL update to terminal status without clearing upload_session_url_enc.
    let raw = Connection::open(&db_path).unwrap();
    let res = raw.execute(
        "UPDATE transfer_journal SET status = 'done' WHERE op_id = 'op-1'",
        [],
    );
    assert!(
        res.is_err(),
        "SQLite CHECK constraint must reject terminal status with non-NULL upload_session_url_enc"
    );

    // Also verify partial hash columns are rejected by SQLite CHECK constraint.
    let partial_hash = raw.execute(
        "INSERT INTO baseline_entries (
            job_id, rel_path, kind, size_bytes, left_mtime_ms, right_mtime_ms,
            hash_alg, hash_value, synced_at_ms
         ) VALUES ('job-1', 'a.txt', 'file', 1, 1, 1, 'blake3', NULL, 1)",
        [],
    );
    assert!(
        partial_hash.is_err(),
        "SQLite CHECK constraint must reject hash_alg without hash_value"
    );

    // SQLite CHECK constraint must also reject resumable rows missing upload_session_url_enc or session_expires_ms.
    let resumable_no_blob = raw.execute(
        "INSERT INTO transfer_journal (
            run_id, job_id, op_index, op_id, fencing_token, rel_path, action_json,
            status, upload_session_url_enc, session_expires_ms, updated_at_ms
         ) VALUES ('run-1', 'job-1', 1, 'op-bad-res-1', 1, 'b.bin', '{}', 'resumable', NULL, 9999, 100)",
        [],
    );
    assert!(
        resumable_no_blob.is_err(),
        "SQLite CHECK constraint must reject resumable row without upload_session_url_enc"
    );

    let resumable_no_exp = raw.execute(
        "INSERT INTO transfer_journal (
            run_id, job_id, op_index, op_id, fencing_token, rel_path, action_json,
            status, upload_session_url_enc, session_expires_ms, updated_at_ms
         ) VALUES ('run-1', 'job-1', 2, 'op-bad-res-2', 1, 'c.bin', '{}', 'resumable', X'0102', NULL, 100)",
        [],
    );
    assert!(
        resumable_no_exp.is_err(),
        "SQLite CHECK constraint must reject resumable row without session_expires_ms"
    );
}

#[test]
fn corrupt_safety_policy_on_disk_is_rejected_on_load() {
    let dir = TempDir::new("corrupt-safety");
    let db_path = dir.db_path();

    {
        let mut store = StateStore::open(&db_path).unwrap();
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
    }

    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE jobs SET safety_json = '{\"max_delete_count\":500,\"max_delete_percent\":150.0,\"block_if_root_empty\":true,\"allow_unattended_deletes\":false,\"allow_non_atomic_overwrite\":false}' WHERE job_id = 'job-1'",
            [],
        )
        .unwrap();
    }

    let store = StateStore::open(&db_path).unwrap();
    let err = store
        .get_job("job-1")
        .expect_err("invalid max_delete_percent must fail on load");
    assert!(matches!(err, StateError::InvalidConfig(_)));
}

#[test]
fn symlink_baseline_without_target_is_rejected() {
    let mut store = StateStore::open_in_memory().unwrap();
    store.create_job(&sample_job("job-1", "Docs")).unwrap();
    let lease = store
        .acquire_lease("job-1", "host:1:uuid", DEFAULT_LEASE_TTL_MS, 100)
        .unwrap();

    let err = store
        .upsert_baseline_entry(
            &lease,
            &sumsync_model::BaselineEntry {
                path: RelPath::new("link").unwrap(),
                kind: EntryKind::Symlink,
                size: 0,
                left_file_id: None,
                right_file_id: None,
                left_mtime_ms: 100,
                right_mtime_ms: 100,
                left_etag: None,
                right_etag: None,
                left_ctag: None,
                right_ctag: None,
                hash: None,
                symlink_target: None,
                synced_at_ms: 100,
            },
        )
        .expect_err("symlink baseline entry must have symlink_target");
    assert!(matches!(err, StateError::InvalidArgument(_)));

    let err_non_symlink = store
        .upsert_baseline_entry(
            &lease,
            &sumsync_model::BaselineEntry {
                path: RelPath::new("regular.txt").unwrap(),
                kind: EntryKind::File,
                size: 5,
                left_file_id: None,
                right_file_id: None,
                left_mtime_ms: 100,
                right_mtime_ms: 100,
                left_etag: None,
                right_etag: None,
                left_ctag: None,
                right_ctag: None,
                hash: None,
                symlink_target: Some("target".to_owned()),
                synced_at_ms: 100,
            },
        )
        .expect_err("non-symlink baseline entry must not have symlink_target");
    assert!(matches!(err_non_symlink, StateError::InvalidArgument(_)));
}

#[test]
fn concurrent_open_initializes_and_migrates_without_race_or_backup_collision() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    // 1. Concurrent v0 -> v1 initialization across 6 threads.
    let dir = TempDir::new("concurrent-init");
    let db_path = dir.db_path();
    let threads = 6;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::new();
    for _ in 0..threads {
        let p = db_path.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let v1_only = [Migration {
                target_version: 1,
                sql: SCHEMA_V1_SQL,
            }];
            b.wait();
            let store = StateStore::open_with_migrations(Some(&p), &v1_only, 1_000)
                .expect("concurrent v0->v1 open");
            assert_eq!(store.schema_version().unwrap(), 1);
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // Insert a v1 job before testing concurrent v1 -> v2 upgrade.
    {
        let v1_only = [Migration {
            target_version: 1,
            sql: SCHEMA_V1_SQL,
        }];
        let mut store = StateStore::open_with_migrations(Some(&db_path), &v1_only, 1_000).unwrap();
        store.create_job(&sample_job("job-1", "Shared")).unwrap();
    }

    // 2. Concurrent v1 -> v2 upgrade with online backup across 6 threads.
    let barrier2 = Arc::new(Barrier::new(threads));
    let mut handles2 = Vec::new();
    for _ in 0..threads {
        let p = db_path.clone();
        let b = Arc::clone(&barrier2);
        handles2.push(thread::spawn(move || {
            b.wait();
            let store = StateStore::open_at_time(&p, 2_000).expect("concurrent v1->v2 migration");
            assert_eq!(store.schema_version().unwrap(), 2);
            assert!(store.get_job("job-1").unwrap().is_some());
        }));
    }
    for h in handles2 {
        h.join().expect("thread join");
    }

    // Backup `state.db.bak.v1` must exist, be intact at v1, and leave zero stray `.tmp.*` files.
    let backup_path = append_suffix(&db_path, ".bak.v1");
    assert!(backup_path.exists());
    let v1_only = [Migration {
        target_version: 1,
        sql: SCHEMA_V1_SQL,
    }];
    let backup_store = StateStore::open_with_migrations(Some(&backup_path), &v1_only, 2_000)
        .expect("open v1 backup");
    assert_eq!(backup_store.schema_version().unwrap(), 1);
    assert!(backup_store.get_job("job-1").unwrap().is_some());

    let leftover_temps: Vec<_> = fs::read_dir(&dir.path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_temps.is_empty(),
        "unexpected leftover backup temp files: {leftover_temps:?}"
    );
}

#[test]
fn downgrade_guard_does_not_mutate_non_wal_or_readonly_newer_schema_db() {
    let dir = TempDir::new("downgrade-nomutate");
    let db_path = dir.db_path();

    // Create a DELETE-mode SQLite DB at CURRENT_SCHEMA_VERSION + 1 with zero WAL/SHM sidecars.
    {
        let raw = Connection::open(&db_path).expect("raw create");
        let mode: String = raw
            .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "delete");
        raw.execute_batch("CREATE TABLE future_table (id INTEGER PRIMARY KEY);")
            .unwrap();
        raw.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION + 1)
            .unwrap();
    }

    assert!(!append_suffix(&db_path, "-wal").exists());
    assert!(!append_suffix(&db_path, "-shm").exists());

    // Opening must return NewerSchemaVersion WITHOUT flipping journal_mode to WAL or creating sidecars.
    let err = StateStore::open(&db_path).expect_err("must reject newer schema");
    assert!(matches!(
        err,
        StateError::NewerSchemaVersion {
            found,
            supported
        } if found == CURRENT_SCHEMA_VERSION + 1 && supported == CURRENT_SCHEMA_VERSION
    ));
    assert!(!append_suffix(&db_path, "-wal").exists());
    assert!(!append_suffix(&db_path, "-shm").exists());

    {
        let raw = Connection::open(&db_path).unwrap();
        let mode: String = raw
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            mode.to_ascii_lowercase(),
            "delete",
            "downgrade guard must not mutate journal_mode on disk"
        );
    }

    // Even when the newer-schema file is read-only, downgrade guard must still return NewerSchemaVersion.
    let mut perms = fs::metadata(&db_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&db_path, perms).unwrap();

    let ro_err = StateStore::open(&db_path).expect_err("must reject readonly newer schema");

    // Restore write bit before assertions so TempDir Drop can clean up cleanly on Windows.
    let mut restore = fs::metadata(&db_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    restore.set_readonly(false);
    fs::set_permissions(&db_path, restore).unwrap();

    assert!(matches!(
        ro_err,
        StateError::NewerSchemaVersion {
            found,
            supported
        } if found == CURRENT_SCHEMA_VERSION + 1 && supported == CURRENT_SCHEMA_VERSION
    ));
}

#[test]
fn multi_step_migration_backs_up_existing_db_and_fresh_db_creates_no_spurious_backups() {
    let v1_to_v3 = [
        Migration {
            target_version: 1,
            sql: SCHEMA_V1_SQL,
        },
        Migration {
            target_version: 2,
            sql: "ALTER TABLE jobs ADD COLUMN tag TEXT NOT NULL DEFAULT '';",
        },
        Migration {
            target_version: 3,
            sql: "CREATE TABLE extra_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);",
        },
    ];

    // 1. Fresh v0 DB initialized directly to v3 must NOT create spurious .bak.v1 or .bak.v2 files.
    let fresh_dir = TempDir::new("fresh-v3");
    let fresh_path = fresh_dir.db_path();
    let fresh_store =
        StateStore::open_with_migrations(Some(&fresh_path), &v1_to_v3, 1_000).unwrap();
    assert_eq!(fresh_store.schema_version().unwrap(), 3);
    assert!(!append_suffix(&fresh_path, ".bak.v1").exists());
    assert!(!append_suffix(&fresh_path, ".bak.v2").exists());
    drop(fresh_store);

    // 2. Pre-existing v1 DB with active WAL writes upgraded v1 -> v2 -> v3 creates both backups.
    let upgrade_dir = TempDir::new("upgrade-v1-v3");
    let upgrade_path = upgrade_dir.db_path();
    {
        let v1_only = [Migration {
            target_version: 1,
            sql: SCHEMA_V1_SQL,
        }];
        let mut v1 =
            StateStore::open_with_migrations(Some(&upgrade_path), &v1_only, 1_000).unwrap();
        v1.create_job(&sample_job("job-1", "Vault")).unwrap();
    }

    let v3 = StateStore::open_with_migrations(Some(&upgrade_path), &v1_to_v3, 3_000).unwrap();
    assert_eq!(v3.schema_version().unwrap(), 3);
    assert_eq!(v3.list_schema_migrations().unwrap().len(), 3);
    assert!(v3.get_job("job-1").unwrap().is_some());

    let bak1 = append_suffix(&upgrade_path, ".bak.v1");
    let bak2 = append_suffix(&upgrade_path, ".bak.v2");
    assert!(bak1.exists());
    assert!(bak2.exists());

    let raw1 = Connection::open(&bak1).unwrap();
    let v_bak1: u32 = raw1
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_bak1, 1);

    let raw2 = Connection::open(&bak2).unwrap();
    let v_bak2: u32 = raw2
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v_bak2, 2);
}

#[cfg(windows)]
fn assert_windows_protected_owner_only_dacl(path: &std::path::Path, is_dir: bool) {
    use std::collections::BTreeSet;

    use crate::permissions::{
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
fn windows_migration_backup_strips_inherited_broad_aces() {
    let dir = TempDir::new("win-bak-dacl");
    let broad_dir = dir.path.join("broad");
    fs::create_dir_all(&broad_dir).unwrap();
    let broad_str = broad_dir.to_str().expect("UTF-8 temp path");
    run_icacls(&[broad_str, "/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    run_icacls(&[broad_str, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"]);

    let db_path = broad_dir.join("state.db");
    let v1_only = [Migration {
        target_version: 1,
        sql: SCHEMA_V1_SQL,
    }];
    {
        let mut store =
            StateStore::open_with_migrations(Some(&db_path), &v1_only, 1_000).expect("open v1");
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
    }

    let _upgraded = StateStore::open_at_time(&db_path, 2_000).expect("upgrade v1 -> v2");
    let backup_path = append_suffix(&db_path, ".bak.v1");
    assert!(
        backup_path.exists(),
        "expected backup at {}",
        backup_path.display()
    );

    assert_windows_protected_owner_only_dacl(&db_path, false);
    assert_windows_protected_owner_only_dacl(&backup_path, false);
    for suffix in ["-wal", "-shm"] {
        let sidecar = append_suffix(&db_path, suffix);
        if sidecar.exists() {
            assert_windows_protected_owner_only_dacl(&sidecar, false);
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_create_new_owner_only_file_supports_write_flush_sync_and_rename() {
    use crate::permissions::create_new_owner_only_file_handle;
    use std::io::Write;

    let dir = TempDir::new("win-create-write");
    let broad = dir.path.join("broad");
    fs::create_dir_all(&broad).unwrap();
    let broad_str = broad.to_str().unwrap();
    run_icacls(&[broad_str, "/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    run_icacls(&[broad_str, "/grant", "*S-1-5-32-545:(OI)(CI)(R)"]);

    let tmp = broad.join("atomic.tmp");
    let final_path = broad.join("atomic.dat");
    {
        let mut f = create_new_owner_only_file_handle(&tmp).expect("create_new");
        f.write_all(b"SSVAULT1\x01payload-test-bytes")
            .expect("write_all");
        f.flush().expect("flush");
        f.sync_all().expect("sync_all");
    }
    assert_windows_protected_owner_only_dacl(&tmp, false);
    fs::rename(&tmp, &final_path).expect("rename");
    assert_windows_protected_owner_only_dacl(&final_path, false);
}

#[cfg(windows)]
#[test]
fn windows_ensure_owner_only_dir_handles_long_paths_on_create_and_reopen() {
    use crate::permissions::{
        create_new_owner_only_file_handle, ensure_owner_only_dir, restrict_path_owner_only,
    };

    let dir = TempDir::new("win-long-dacl");
    let mut deep = dir.path.clone();
    // Push non-verbatim path well beyond Windows MAX_PATH (260 chars).
    for i in 0..8 {
        deep = deep.join(format!("segment_{i}_0123456789abcdef0123456789abcdef"));
    }
    assert!(
        deep.as_os_str().len() >= 260,
        "expected long path >= 260 chars, got {}",
        deep.as_os_str().len()
    );

    // 1. Initial creation succeeds and hardens the deep directory.
    ensure_owner_only_dir(&deep).expect("create long owner-only dir");
    assert_windows_protected_owner_only_dacl(&deep, true);

    // 2. Re-calling on the already-existing long path must be an idempotent Ok(()).
    ensure_owner_only_dir(&deep).expect("reopen existing long owner-only dir");

    // 3. Creating & hardening a file inside the long path also works.
    let file_path = deep.join("state.db");
    drop(create_new_owner_only_file_handle(&file_path).expect("create long owner-only file"));
    restrict_path_owner_only(&file_path).expect("harden existing long owner-only file");
    assert_windows_protected_owner_only_dacl(&file_path, false);

    // Clean up deep tree via extended-length prefix so TempDir::drop doesn't hit MAX_PATH.
    let ext_root = PathBuf::from(format!(r"\\?\{}", dir.path.display()));
    let _ = fs::remove_dir_all(&ext_root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn finalize_incomplete_group_reconciliation_commits_atomically_and_rolls_back_on_error() {
    use sumsync_model::BaselineEntry;

    let mut store = StateStore::open_in_memory().expect("open in-memory store");
    let now_ms = 1_700_000_000_000_i64;
    let job = store
        .create_job(&sample_job("job-grp-rec", "grp-rec"))
        .unwrap();
    let lease = store
        .acquire_lease(&job.job_id, "owner-1", DEFAULT_LEASE_TTL_MS, now_ms)
        .unwrap();

    let p_target = RelPath::new("dir/file.txt").unwrap();
    let p_keep = RelPath::new("keep.txt").unwrap();
    store
        .upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: p_target.clone(),
                kind: EntryKind::File,
                size: 4,
                left_file_id: Some("L1".to_owned()),
                right_file_id: Some("R1".to_owned()),
                left_mtime_ms: now_ms,
                right_mtime_ms: now_ms,
                left_etag: None,
                right_etag: None,
                left_ctag: None,
                right_ctag: None,
                hash: None,
                symlink_target: None,
                synced_at_ms: now_ms,
            },
        )
        .unwrap();
    store
        .upsert_baseline_entry(
            &lease,
            &BaselineEntry {
                path: p_keep.clone(),
                kind: EntryKind::File,
                size: 4,
                left_file_id: Some("L2".to_owned()),
                right_file_id: Some("R2".to_owned()),
                left_mtime_ms: now_ms,
                right_mtime_ms: now_ms,
                left_etag: None,
                right_etag: None,
                left_ctag: None,
                right_ctag: None,
                hash: None,
                symlink_target: None,
                synced_at_ms: now_ms,
            },
        )
        .unwrap();

    store
        .start_sync_run(&lease, "run-1", RunStatus::Running, now_ms)
        .unwrap();
    store
        .insert_journal_entries(
            &lease,
            &[
                NewJournalEntry {
                    run_id: "run-1".to_owned(),
                    op_index: 0,
                    op_id: "op-del".to_owned(),
                    action_group_id: Some("grp-1".to_owned()),
                    resumed_from_op_id: None,
                    rel_path: p_target.clone(),
                    action: Action::Delete {
                        side: Side::Right,
                        path: p_target.clone(),
                        kind: EntryKind::File,
                        expected_target: ExpectedEntryState::absent(),
                        pre_replace: true,
                        action_group_id: Some("grp-1".to_owned()),
                    },
                    status: JournalStatus::Done,
                    source_pre_state: None,
                    target_pre_state: None,
                    expected_size: None,
                    expected_hash: None,
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: 0,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
                NewJournalEntry {
                    run_id: "run-1".to_owned(),
                    op_index: 1,
                    op_id: "op-copy".to_owned(),
                    action_group_id: Some("grp-1".to_owned()),
                    resumed_from_op_id: None,
                    rel_path: p_target.clone(),
                    action: Action::CreateSymlink {
                        side: Side::Right,
                        path: p_target.clone(),
                        target: "keep.txt".to_owned(),
                        expected_target: ExpectedEntryState::absent(),
                        action_group_id: Some("grp-1".to_owned()),
                    },
                    status: JournalStatus::ReconcileRequired,
                    source_pre_state: None,
                    target_pre_state: None,
                    expected_size: None,
                    expected_hash: None,
                    upload_session_url_enc: Some(vec![1, 2, 3, 4]),
                    session_expires_ms: Some(now_ms + 60_000),
                    bytes_transferred: 10,
                    total_bytes: 20,
                    last_error: None,
                    updated_at_ms: now_ms,
                },
            ],
        )
        .unwrap();

    // Reject disallowed terminal status (`Done`) and roll back entire tx (baseline stays intact!).
    let bad_err = store
        .finalize_incomplete_group_reconciliation(
            &lease,
            &[IncompleteGroupJournalTransition::Terminal {
                op_id: "op-copy",
                status: JournalStatus::Done,
                last_error: Some("bad"),
            }],
            std::slice::from_ref(&p_target),
            now_ms + 100,
        )
        .unwrap_err();
    assert!(matches!(bad_err, StateError::InvalidArgument(_)));
    assert!(
        store
            .get_baseline_entry(&job.job_id, &p_target)
            .unwrap()
            .is_some(),
        "failed tx must not delete baseline entry"
    );

    // Reject expired resumable transition and leave both journal row and baseline intact.
    let exp_err = store
        .finalize_incomplete_group_reconciliation(
            &lease,
            &[IncompleteGroupJournalTransition::Resumable {
                op_id: "op-copy",
                session_expires_ms: now_ms + 50,
                bytes_transferred: 10,
                last_error: Some("expired"),
            }],
            std::slice::from_ref(&p_target),
            now_ms + 100,
        )
        .unwrap_err();
    assert!(matches!(exp_err, StateError::InvalidArgument(_)));
    assert!(
        store
            .get_baseline_entry(&job.job_id, &p_target)
            .unwrap()
            .is_some()
    );

    // Valid atomic finalization: aborts `op-copy` (clearing upload_session_url_enc) AND forgets
    // ONLY `p_target` while keeping `p_keep` intact.
    store
        .finalize_incomplete_group_reconciliation(
            &lease,
            &[IncompleteGroupJournalTransition::Terminal {
                op_id: "op-copy",
                status: JournalStatus::Aborted,
                last_error: Some("aborted incomplete pre-replace group"),
            }],
            std::slice::from_ref(&p_target),
            now_ms + 200,
        )
        .unwrap();

    let op_copy = store.get_journal_entry("op-copy").unwrap().unwrap();
    assert_eq!(op_copy.status, JournalStatus::Aborted);
    assert!(op_copy.upload_session_url_enc.is_none());
    assert!(op_copy.session_expires_ms.is_none());
    assert!(
        store
            .get_baseline_entry(&job.job_id, &p_target)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_baseline_entry(&job.job_id, &p_keep)
            .unwrap()
            .is_some()
    );

    // Stale lease MUST be rejected with LeaseLost.
    let stale_lease = lease.clone();
    store.release_lease(&lease).unwrap();
    let _new_lease = store
        .acquire_lease(&job.job_id, "owner-2", DEFAULT_LEASE_TTL_MS, now_ms + 300)
        .unwrap();
    let lease_err = store
        .finalize_incomplete_group_reconciliation(&stale_lease, &[], &[], now_ms + 400)
        .unwrap_err();
    assert!(matches!(lease_err, StateError::LeaseLost { .. }));
}

#[test]
fn sqlite_check_constraints_enforce_version_restores_invariants() {
    let dir = TempDir::new("check-version-restores");
    let db_path = dir.db_path();

    {
        let mut store = StateStore::open(&db_path).unwrap();
        store.create_job(&sample_job("job-1", "Docs")).unwrap();
    }

    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch("PRAGMA foreign_keys = ON;").unwrap();

    // Invalid status rejected.
    assert!(
        raw.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, bytes_written, started_at_ms, finished_at_ms
             ) VALUES ('r-bad-status', 'job-1', 'left', '.sumsync-versions',
                       'run-1', 'op-1', 1000, 'a.txt', 'a.txt', 'running',
                       0, 0, 1000, 1001)",
            [],
        )
        .is_err()
    );

    // Invalid side rejected.
    assert!(
        raw.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, bytes_written, started_at_ms, finished_at_ms
             ) VALUES ('r-bad-side', 'job-1', 'center', '.sumsync-versions',
                       'run-1', 'op-1', 1000, 'a.txt', 'a.txt', 'completed',
                       0, 0, 1000, 1001)",
            [],
        )
        .is_err()
    );

    // Partial verified_hash (alg without value) rejected.
    assert!(
        raw.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, bytes_written, verified_hash_alg, verified_hash_value,
                started_at_ms, finished_at_ms
             ) VALUES ('r-bad-hash', 'job-1', 'left', '.sumsync-versions',
                       'run-1', 'op-1', 1000, 'a.txt', 'a.txt', 'completed',
                       0, 10, 'blake3', NULL, 1000, 1001)",
            [],
        )
        .is_err()
    );

    // Negative bytes_written rejected.
    assert!(
        raw.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, bytes_written, started_at_ms, finished_at_ms
             ) VALUES ('r-bad-bytes', 'job-1', 'left', '.sumsync-versions',
                       'run-1', 'op-1', 1000, 'a.txt', 'a.txt', 'completed',
                       0, -1, 1000, 1001)",
            [],
        )
        .is_err()
    );

    // Invalid overwritten flag rejected.
    assert!(
        raw.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, bytes_written, started_at_ms, finished_at_ms
             ) VALUES ('r-bad-ow', 'job-1', 'left', '.sumsync-versions',
                       'run-1', 'op-1', 1000, 'a.txt', 'a.txt', 'completed',
                       2, 0, 1000, 1001)",
            [],
        )
        .is_err()
    );
}
