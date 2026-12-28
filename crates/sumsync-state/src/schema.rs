//! SQLite connection pragma enforcement, `v1`/`v2` schema DDL, downgrade guard,
//! pre-migration online backup (`state.db.bak.v<N>`), and transactional migrations.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::backup::Backup;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior, params};

use crate::error::StateError;
use crate::permissions::{
    append_suffix, create_new_owner_only_file, restrict_file_permissions, restrict_sqlite_sidecars,
};

static BACKUP_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Current SQLite schema version supported by this binary.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// SQLite busy timeout enforced on every connection (milliseconds).
pub const BUSY_TIMEOUT_MS: i64 = 5_000;

/// Single forward-only schema migration step (`target_version - 1 -> target_version`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Migration {
    pub target_version: u32,
    pub sql: &'static str,
}

/// Complete normative SQLite `v1` schema (`docs/specs/state.md` §7.2).
pub(crate) const SCHEMA_V1_SQL: &str = r"
CREATE TABLE schema_migrations (
    version             INTEGER PRIMARY KEY,
    app_version         TEXT NOT NULL,
    applied_at_ms       INTEGER NOT NULL
);

CREATE TABLE jobs (
    job_id              TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    mode                TEXT NOT NULL CHECK (mode IN ('two_way', 'mirror', 'update')),
    compare_method      TEXT NOT NULL CHECK (compare_method IN ('time_and_size', 'hash_if_available', 'content_hash_always')),
    conflict_policy     TEXT NOT NULL CHECK (conflict_policy IN ('mark_for_review', 'keep_both_rename', 'prefer_left', 'prefer_right', 'prefer_newer_mtime')),
    symlink_policy      TEXT NOT NULL CHECK (symlink_policy IN ('skip', 'follow', 'preserve_if_supported')),
    verify_policy       TEXT NOT NULL CHECK (verify_policy IN ('stream_hash', 'verify_read_back', 'size_only')),
    left_endpoint_json  TEXT NOT NULL,
    right_endpoint_json TEXT NOT NULL,
    filter_rules_json   TEXT NOT NULL,
    versioning_json     TEXT NOT NULL,
    safety_json         TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Monotonic fencing-token lease paired with mandatory OS exclusive file lock (`locks/<job_id>.lock`).
-- Row is retained on unlock (owner_id = NULL) so `fencing_token` NEVER resets or decreases.
CREATE TABLE job_locks (
    job_id              TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    owner_id            TEXT,
    acquired_at_ms      INTEGER,
    heartbeat_at_ms     INTEGER,
    lease_ttl_ms        INTEGER NOT NULL DEFAULT 30000 CHECK (lease_ttl_ms > 0)
);

CREATE TABLE endpoint_cursors (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL CHECK (side IN ('left', 'right')),
    delta_cursor        TEXT,
    root_item_id        TEXT,
    root_fingerprint    TEXT,
    last_full_scan_ms   INTEGER,
    PRIMARY KEY (job_id, side)
);

-- Maintained by `sumsync-runner` via `sumsync-state` (never touched directly by `sumsync-onedrive`).
CREATE TABLE remote_item_index (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL CHECK (side IN ('left', 'right')),
    item_id             TEXT NOT NULL,
    parent_id           TEXT,
    name                TEXT NOT NULL,
    rel_path            TEXT,
    entry_json          TEXT NOT NULL,
    PRIMARY KEY (job_id, side, item_id)
);
CREATE INDEX idx_remote_item_path ON remote_item_index(job_id, side, rel_path);

-- Canonical 3-way sync baseline (updated ATOMICALLY per completed & verified action or action_group).
CREATE TABLE baseline_entries (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    rel_path            TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('file', 'directory', 'symlink')),
    size_bytes          INTEGER NOT NULL CHECK (size_bytes >= 0),
    left_file_id        TEXT,
    right_file_id       TEXT,
    left_mtime_ms       INTEGER NOT NULL,
    right_mtime_ms      INTEGER NOT NULL,
    left_etag           TEXT,
    right_etag          TEXT,
    left_ctag           TEXT,
    right_ctag          TEXT,
    hash_alg            TEXT CHECK (hash_alg IS NULL OR hash_alg IN ('blake3', 'quick_xor', 'sha256')),
    hash_value          TEXT,
    symlink_target      TEXT,
    synced_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (job_id, rel_path),
    CHECK ((hash_alg IS NULL) = (hash_value IS NULL)),
    CHECK ((kind = 'symlink') = (symlink_target IS NOT NULL))
);

CREATE TABLE sync_runs (
    run_id              TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL CHECK (fencing_token >= 0),
    started_at_ms       INTEGER NOT NULL,
    finished_at_ms      INTEGER,
    status              TEXT NOT NULL CHECK (status IN ('planned', 'reconciling', 'running', 'completed', 'aborted', 'failed')),
    unchanged_count     INTEGER NOT NULL DEFAULT 0 CHECK (unchanged_count >= 0),
    files_copied        INTEGER NOT NULL DEFAULT 0 CHECK (files_copied >= 0),
    files_moved         INTEGER NOT NULL DEFAULT 0 CHECK (files_moved >= 0),
    files_deleted       INTEGER NOT NULL DEFAULT 0 CHECK (files_deleted >= 0),
    conflicts_count     INTEGER NOT NULL DEFAULT 0 CHECK (conflicts_count >= 0),
    bytes_transferred   INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferred >= 0),
    error_summary       TEXT
);

-- Two-phase intent journal closing the FS/Cloud-vs-SQLite dual-write crash window.
CREATE TABLE transfer_journal (
    run_id                  TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    op_index                INTEGER NOT NULL CHECK (op_index >= 0),
    op_id                   TEXT NOT NULL UNIQUE,
    action_group_id         TEXT,
    resumed_from_op_id      TEXT,
    fencing_token           INTEGER NOT NULL CHECK (fencing_token >= 0),
    rel_path                TEXT NOT NULL,
    action_json             TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN (
                                'pending',
                                'in_progress',
                                'reconcile_required',
                                'resumable',
                                'superseded',
                                'reconciled',
                                'done',
                                'failed',
                                'aborted'
                            )),
    source_pre_state_json   TEXT,
    target_pre_state_json   TEXT,
    expected_size           INTEGER CHECK (expected_size IS NULL OR expected_size >= 0),
    expected_hash_alg       TEXT CHECK (expected_hash_alg IS NULL OR expected_hash_alg IN ('blake3', 'quick_xor', 'sha256')),
    expected_hash_value     TEXT,
    upload_session_url_enc  BLOB,
    session_expires_ms      INTEGER,
    bytes_transferred       INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferred >= 0),
    total_bytes             INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    last_error              TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY (run_id, op_index),
    CHECK ((expected_hash_alg IS NULL) = (expected_hash_value IS NULL)),
    CHECK (
        status NOT IN ('done', 'reconciled', 'superseded', 'failed', 'aborted')
        OR upload_session_url_enc IS NULL
    ),
    CHECK (
        status != 'resumable'
        OR (
            upload_session_url_enc IS NOT NULL
            AND length(upload_session_url_enc) > 0
            AND session_expires_ms IS NOT NULL
        )
    )
);
CREATE INDEX idx_journal_resumable ON transfer_journal(job_id, status, rel_path);
CREATE INDEX idx_journal_group ON transfer_journal(run_id, action_group_id);

-- By default, persists ONLY non-UnchangedBothSides decisions (unless verbose diagnostics requested);
-- unchanged totals are recorded in `sync_runs.unchanged_count`.
CREATE TABLE run_audit_events (
    run_id              TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL CHECK (seq >= 0),
    rel_path            TEXT NOT NULL,
    decision_reason     TEXT NOT NULL,
    action_summary      TEXT,
    outcome             TEXT NOT NULL CHECK (outcome IN ('planned', 'executed', 'skipped', 'conflict', 'blocked', 'failed')),
    detail_json         TEXT,
    timestamp_ms        INTEGER NOT NULL,
    PRIMARY KEY (run_id, seq)
);
";

/// Normative SQLite `v1 -> v2` migration (`docs/specs/state.md` §7.2): adds the
/// `version_restores` audit history table and newest-first job index.
pub(crate) const SCHEMA_V2_SQL: &str = r"
CREATE TABLE version_restores (
    restore_id              TEXT PRIMARY KEY,
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                    TEXT NOT NULL CHECK (side IN ('left', 'right')),
    version_folder          TEXT NOT NULL,
    source_run_id           TEXT NOT NULL,
    source_op_id            TEXT NOT NULL,
    source_timestamp_ms     INTEGER NOT NULL,
    source_rel_path         TEXT NOT NULL,
    dest_rel_path           TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('completed', 'aborted', 'failed')),
    overwritten             INTEGER NOT NULL CHECK (overwritten IN (0, 1)),
    preserved_existing_path TEXT,
    bytes_written           INTEGER NOT NULL DEFAULT 0 CHECK (bytes_written >= 0),
    verified_hash_alg       TEXT CHECK (verified_hash_alg IS NULL OR verified_hash_alg IN ('blake3', 'quick_xor', 'sha256')),
    verified_hash_value     TEXT,
    journal_run_id          TEXT REFERENCES sync_runs(run_id) ON DELETE SET NULL,
    started_at_ms           INTEGER NOT NULL,
    finished_at_ms          INTEGER NOT NULL,
    error_summary           TEXT,
    CHECK ((verified_hash_alg IS NULL) = (verified_hash_value IS NULL))
);
CREATE INDEX idx_version_restores_job_recent
    ON version_restores(job_id, started_at_ms DESC, finished_at_ms DESC, restore_id DESC);
CREATE INDEX idx_version_restores_journal_run
    ON version_restores(journal_run_id)
    WHERE journal_run_id IS NOT NULL;
";

/// Built-in forward-only migration sequence.
pub(crate) const BUILTIN_MIGRATIONS: &[Migration] = &[
    Migration {
        target_version: 1,
        sql: SCHEMA_V1_SQL,
    },
    Migration {
        target_version: 2,
        sql: SCHEMA_V2_SQL,
    },
];

/// Configures mandatory durability, WAL, foreign-key, and busy-timeout pragmas on every connection.
pub(crate) fn configure_connection(
    conn: &Connection,
    is_file_backed: bool,
) -> Result<(), StateError> {
    conn.busy_timeout(Duration::from_millis(
        u64::try_from(BUSY_TIMEOUT_MS).unwrap_or(5_000),
    ))?;

    let journal_mode = enable_wal_with_retry(conn)?;
    if is_file_backed && !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(StateError::PragmaEnforcementFailed {
            pragma: "journal_mode",
            expected: "wal".to_owned(),
            actual: journal_mode,
        });
    }

    conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;

    let sync_mode: i64 = conn.query_row("PRAGMA synchronous;", [], |row| row.get(0))?;
    if sync_mode != 2 {
        return Err(StateError::PragmaEnforcementFailed {
            pragma: "synchronous",
            expected: "2 (FULL)".to_owned(),
            actual: sync_mode.to_string(),
        });
    }

    let fk_enabled: i64 = conn.query_row("PRAGMA foreign_keys;", [], |row| row.get(0))?;
    if fk_enabled != 1 {
        return Err(StateError::PragmaEnforcementFailed {
            pragma: "foreign_keys",
            expected: "1 (ON)".to_owned(),
            actual: fk_enabled.to_string(),
        });
    }

    let busy_ms: i64 = conn.query_row("PRAGMA busy_timeout;", [], |row| row.get(0))?;
    if busy_ms != BUSY_TIMEOUT_MS {
        return Err(StateError::PragmaEnforcementFailed {
            pragma: "busy_timeout",
            expected: BUSY_TIMEOUT_MS.to_string(),
            actual: busy_ms.to_string(),
        });
    }

    Ok(())
}

/// Switches a connection into WAL mode, retrying brief `SQLITE_BUSY` / `SQLITE_LOCKED`
/// deadlock-avoidance responses that SQLite emits immediately (bypassing `busy_timeout`) when
/// multiple connections concurrently initialize a fresh database into WAL mode.
fn enable_wal_with_retry(conn: &Connection) -> Result<String, StateError> {
    let deadline =
        Instant::now() + Duration::from_millis(u64::try_from(BUSY_TIMEOUT_MS).unwrap_or(5_000));
    let mut backoff_ms = 5u64;

    loop {
        match conn.query_row("PRAGMA journal_mode = WAL;", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(mode) => return Ok(mode),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if matches!(
                    err.code,
                    ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(err) => return Err(StateError::Sqlite(err)),
        }
    }
}

/// Reads `PRAGMA user_version` as a non-negative `u32`.
pub(crate) fn read_user_version(conn: &Connection) -> Result<u32, StateError> {
    let raw: i64 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    u32::try_from(raw).map_err(|_| {
        StateError::CorruptData(format!("PRAGMA user_version out of u32 range: {raw}"))
    })
}

/// Non-mutating pre-flight downgrade guard for an existing file-backed database.
///
/// Opens `db_path` strictly read-only and checks `PRAGMA user_version` BEFORE the caller touches
/// file permissions, opens read-write, or switches `journal_mode = WAL`, ensuring a newer-schema
/// database is never mutated on disk and read-only newer-schema DBs still return
/// [`StateError::NewerSchemaVersion`].
pub(crate) fn preflight_downgrade_guard(
    db_path: &Path,
    migrations: &[Migration],
) -> Result<(), StateError> {
    if !db_path.exists() {
        return Ok(());
    }
    let supported_version = migrations.last().map_or(0, |m| m.target_version);
    let ro_conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    ro_conn.busy_timeout(Duration::from_millis(
        u64::try_from(BUSY_TIMEOUT_MS).unwrap_or(5_000),
    ))?;
    let found = read_user_version(&ro_conn)?;
    ro_conn.close().map_err(|(_, err)| err)?;
    if found > supported_version {
        return Err(StateError::NewerSchemaVersion {
            found,
            supported: supported_version,
        });
    }
    Ok(())
}

/// Enforces the downgrade guard and applies any pending forward migrations transactionally,
/// taking an online SQLite backup (`<db_path>.bak.v<v>`) before each upgrade from `v >= 1`
/// on a pre-existing database.
pub(crate) fn run_migrations(
    conn: &mut Connection,
    db_path: Option<&Path>,
    migrations: &[Migration],
    now_ms: i64,
) -> Result<(), StateError> {
    let supported_version = migrations.last().map_or(0, |m| m.target_version);

    for (idx, migration) in migrations.iter().enumerate() {
        let expected_version = u32::try_from(idx + 1).map_err(|_| {
            StateError::InvalidArgument("migration index exceeds u32::MAX".to_owned())
        })?;
        if migration.target_version != expected_version {
            return Err(StateError::InvalidArgument(format!(
                "non-sequential migration target_version: expected {expected_version}, got {}",
                migration.target_version
            )));
        }
    }

    let initial_version = read_user_version(conn)?;
    if initial_version > supported_version {
        return Err(StateError::NewerSchemaVersion {
            found: initial_version,
            supported: supported_version,
        });
    }

    if initial_version == supported_version {
        return Ok(());
    }

    for migration in migrations
        .iter()
        .filter(|m| m.target_version > initial_version)
    {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|source| StateError::MigrationFailed {
                target_version: migration.target_version,
                source,
            })?;

        // Re-check `PRAGMA user_version` under the exclusive write lock so concurrent
        // `StateStore::open` calls never race or re-execute an already-applied migration.
        let live_version = read_user_version(&tx)?;
        if live_version > supported_version {
            return Err(StateError::NewerSchemaVersion {
                found: live_version,
                supported: supported_version,
            });
        }
        if live_version >= migration.target_version {
            tx.commit().map_err(|source| StateError::MigrationFailed {
                target_version: migration.target_version,
                source,
            })?;
            continue;
        }

        let from_version = migration.target_version - 1;
        // Only back up pre-existing databases (never a brand-new `v0` DB initializing through
        // multiple versions in a single fresh open).
        if initial_version > 0
            && from_version > 0
            && let Some(path) = db_path
        {
            create_online_backup_from_path(path, from_version)?;
        }

        tx.execute_batch(migration.sql)
            .map_err(|source| StateError::MigrationFailed {
                target_version: migration.target_version,
                source,
            })?;

        tx.execute(
            "INSERT INTO schema_migrations (version, app_version, applied_at_ms) VALUES (?1, ?2, ?3)",
            params![
                i64::from(migration.target_version),
                env!("CARGO_PKG_VERSION"),
                now_ms
            ],
        )
        .map_err(|source| StateError::MigrationFailed {
            target_version: migration.target_version,
            source,
        })?;

        tx.pragma_update(None, "user_version", migration.target_version)
            .map_err(|source| StateError::MigrationFailed {
                target_version: migration.target_version,
                source,
            })?;

        tx.commit().map_err(|source| StateError::MigrationFailed {
            target_version: migration.target_version,
            source,
        })?;

        if let Some(path) = db_path {
            restrict_sqlite_sidecars(path)?;
        }
    }

    Ok(())
}

/// Copies the live SQLite database to `<db_path>.bak.v<from_version>` using SQLite's online
/// backup API from a dedicated read-only connection while the caller holds `BEGIN IMMEDIATE`,
/// writing via a unique owner-only temporary file before atomically replacing the backup path.
fn create_online_backup_from_path(db_path: &Path, from_version: u32) -> Result<(), StateError> {
    let backup_path = append_suffix(db_path, &format!(".bak.v{from_version}"));
    let seq = BACKUP_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp_backup_path = append_suffix(&backup_path, &format!(".tmp.{pid}.{seq}"));

    create_new_owner_only_file(&temp_backup_path).map_err(|err| StateError::BackupFailed {
        from_version,
        backup_path: backup_path.clone(),
        reason: err.to_string(),
    })?;

    let backup_result = (|| -> Result<(), StateError> {
        let source_conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        source_conn.busy_timeout(Duration::from_millis(
            u64::try_from(BUSY_TIMEOUT_MS).unwrap_or(5_000),
        ))?;
        let mut dest_conn = Connection::open(&temp_backup_path)?;
        {
            let backup = Backup::new(&source_conn, &mut dest_conn)?;
            backup.run_to_completion(100, Duration::from_millis(5), None)?;
        }
        dest_conn.close().map_err(|(_, err)| err)?;
        source_conn.close().map_err(|(_, err)| err)?;
        restrict_file_permissions(&temp_backup_path)?;
        Ok(())
    })();

    if let Err(err) = backup_result {
        let _ = fs::remove_file(&temp_backup_path);
        return Err(StateError::BackupFailed {
            from_version,
            backup_path,
            reason: err.to_string(),
        });
    }

    // Remove any stale WAL/SHM sidecars left behind if a previous backup was opened in WAL mode.
    for suffix in ["-wal", "-shm"] {
        let sidecar = append_suffix(&backup_path, suffix);
        if sidecar.exists() {
            let _ = fs::remove_file(&sidecar);
        }
    }

    fs::rename(&temp_backup_path, &backup_path).map_err(|source| {
        let _ = fs::remove_file(&temp_backup_path);
        StateError::BackupFailed {
            from_version,
            backup_path: backup_path.clone(),
            reason: source.to_string(),
        }
    })?;

    restrict_file_permissions(&backup_path).map_err(|err| StateError::BackupFailed {
        from_version,
        backup_path,
        reason: err.to_string(),
    })?;
    Ok(())
}
