//! Transactional SQLite WAL state store (`StateStore`) implementing schema migrations,
//! monotonic fencing locks, canonical baseline, remote delta index, 9-state transfer journal,
//! audit logging, and safe retention pruning.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{
    Connection, ErrorCode, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use sumsync_model::{
    Action, AuditOutcome, BaselineEntry, ContentHash, DecisionReason, EntryKind,
    ExpectedEntryState, FilterRules, JobConfig, JournalStatus, RelPath, RemoteItemMetadata,
    SafetyPolicy, Side, VersioningPolicy,
};

use crate::error::StateError;
use crate::permissions::{ensure_owner_only_file, restrict_sqlite_sidecars};
use crate::schema::{
    BUILTIN_MIGRATIONS, Migration, configure_connection, preflight_downgrade_guard,
    read_user_version, run_migrations,
};
use crate::types::{
    AuditInsertStats, BaselineMutation, EndpointCursor, IncompleteGroupJournalTransition, JobLease,
    JobLockRecord, JobRecord, NewAuditEvent, NewJob, NewJournalEntry, NewVersionRestore,
    PruneStats, RemoteItemRecord, RestoreStatus, RetentionPolicy, RunAuditEvent, RunStatus,
    SchemaMigrationRecord, SyncRun, SyncRunCounters, TransferJournalEntry, UpsertRemoteItem,
    VersionRestoreFilter, VersionRestoreRecord, audit_outcome_from_str, audit_outcome_to_str,
    compare_method_from_str, compare_method_to_str, conflict_policy_from_str,
    conflict_policy_to_str, entry_kind_from_str, entry_kind_to_str, hash_alg_from_str,
    hash_alg_to_str, is_terminal_journal_status, is_valid_journal_transition,
    journal_status_from_str, journal_status_to_str, side_from_str, side_to_str,
    symlink_policy_from_str, symlink_policy_to_str, sync_mode_from_str, sync_mode_to_str,
    verify_policy_from_str, verify_policy_to_str,
};

const MS_PER_DAY: i64 = 86_400_000;

/// Persistent SQLite WAL state store for SumSync.
#[derive(Debug)]
pub struct StateStore {
    conn: Connection,
    db_path: Option<PathBuf>,
}

impl StateStore {
    /// Opens (or creates with owner-only `0600` permissions on Unix) a file-backed SQLite WAL
    /// state database, enforces all durability pragmas, checks the downgrade guard, and runs
    /// any pending forward migrations with online pre-migration backups.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateError> {
        Self::open_at_time(path, current_unix_ms())
    }

    /// Deterministic-clock variant of [`Self::open`] for testing migration timestamps.
    pub fn open_at_time(path: impl AsRef<Path>, now_ms: i64) -> Result<Self, StateError> {
        Self::open_with_migrations(Some(path.as_ref()), BUILTIN_MIGRATIONS, now_ms)
    }

    /// Opens an in-memory SQLite state database initialized to the current schema version.
    pub fn open_in_memory() -> Result<Self, StateError> {
        Self::open_in_memory_at_time(current_unix_ms())
    }

    /// Deterministic-clock variant of [`Self::open_in_memory`].
    pub fn open_in_memory_at_time(now_ms: i64) -> Result<Self, StateError> {
        Self::open_with_migrations(None, BUILTIN_MIGRATIONS, now_ms)
    }

    /// Internal opener accepting an explicit migration list so tests can verify forward upgrades,
    /// online backups (`state.db.bak.v<N>`), transactional rollback, and downgrade guards.
    pub(crate) fn open_with_migrations(
        path: Option<&Path>,
        migrations: &[Migration],
        now_ms: i64,
    ) -> Result<Self, StateError> {
        let mut conn = match path {
            Some(db_path) => {
                preflight_downgrade_guard(db_path, migrations)?;
                ensure_owner_only_file(db_path)?;
                Connection::open(db_path)?
            }
            None => Connection::open_in_memory()?,
        };

        configure_connection(&conn, path.is_some())?;
        run_migrations(&mut conn, path, migrations, now_ms)?;

        if let Some(db_path) = path {
            restrict_sqlite_sidecars(db_path)?;
        }

        Ok(Self {
            conn,
            db_path: path.map(Path::to_path_buf),
        })
    }

    /// Returns the filesystem path for a file-backed database, or `None` for `:memory:`.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Returns the database's current `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32, StateError> {
        read_user_version(&self.conn)
    }

    /// Lists all applied rows from `schema_migrations` ordered by `version ASC`.
    pub fn list_schema_migrations(&self) -> Result<Vec<SchemaMigrationRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT version, app_version, applied_at_ms
             FROM schema_migrations
             ORDER BY version ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;

        let mut records = Vec::new();
        for row in rows {
            let (raw_version, app_version, applied_at_ms) = row?;
            let version = u32::try_from(raw_version).map_err(|_| {
                StateError::CorruptData(format!(
                    "schema_migrations.version out of u32 range: {raw_version}"
                ))
            })?;
            records.push(SchemaMigrationRecord {
                version,
                app_version,
                applied_at_ms,
            });
        }
        Ok(records)
    }

    // -------------------------------------------------------------------------
    // Jobs CRUD
    // -------------------------------------------------------------------------

    /// Inserts a new validated job into `jobs`.
    pub fn create_job(&mut self, job: &NewJob) -> Result<JobRecord, StateError> {
        validate_non_empty("job_id", &job.job_id)?;
        validate_non_empty("name", &job.name)?;
        job.config.validate()?;
        validate_json_str("left_endpoint_json", &job.left_endpoint_json)?;
        validate_json_str("right_endpoint_json", &job.right_endpoint_json)?;

        let filter_rules_json = serde_json::to_string(&job.config.filters)?;
        let versioning_json = serde_json::to_string(&job.config.versioning)?;
        let safety_json = serde_json::to_string(&job.config.safety)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let insert_res = tx.execute(
            "INSERT INTO jobs (
                job_id, name, mode, compare_method, conflict_policy, symlink_policy, verify_policy,
                left_endpoint_json, right_endpoint_json,
                filter_rules_json, versioning_json, safety_json,
                created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
            params![
                job.job_id,
                job.name,
                sync_mode_to_str(job.config.mode),
                compare_method_to_str(job.config.compare_method),
                conflict_policy_to_str(job.config.conflict_policy),
                symlink_policy_to_str(job.config.symlink_policy),
                verify_policy_to_str(job.config.verify_policy),
                job.left_endpoint_json,
                job.right_endpoint_json,
                filter_rules_json,
                versioning_json,
                safety_json,
                job.now_ms,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StateError::JobAlreadyExists(format!(
                    "{} ({})",
                    job.job_id, job.name
                )));
            }
            Err(err) => return Err(StateError::Sqlite(err)),
        }

        tx.commit()?;
        self.restrict_sidecars_if_file_backed()?;

        Ok(JobRecord {
            job_id: job.job_id.clone(),
            name: job.name.clone(),
            config: job.config.clone(),
            left_endpoint_json: job.left_endpoint_json.clone(),
            right_endpoint_json: job.right_endpoint_json.clone(),
            created_at_ms: job.now_ms,
            updated_at_ms: job.now_ms,
        })
    }

    /// Loads a job by `job_id`, validating its deserialized [`JobConfig`].
    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT job_id, name, mode, compare_method, conflict_policy, symlink_policy, verify_policy,
                    left_endpoint_json, right_endpoint_json,
                    filter_rules_json, versioning_json, safety_json,
                    created_at_ms, updated_at_ms
             FROM jobs
             WHERE job_id = ?1",
        )?;
        let raw = stmt.query_row([job_id], decode_job_row).optional()?;
        raw.transpose()
    }

    /// Loads a job by its unique `name`, validating its deserialized [`JobConfig`].
    pub fn get_job_by_name(&self, name: &str) -> Result<Option<JobRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT job_id, name, mode, compare_method, conflict_policy, symlink_policy, verify_policy,
                    left_endpoint_json, right_endpoint_json,
                    filter_rules_json, versioning_json, safety_json,
                    created_at_ms, updated_at_ms
             FROM jobs
             WHERE name = ?1",
        )?;
        let raw = stmt.query_row([name], decode_job_row).optional()?;
        raw.transpose()
    }

    /// Lists all configured jobs ordered by `name ASC`.
    pub fn list_jobs(&self) -> Result<Vec<JobRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT job_id, name, mode, compare_method, conflict_policy, symlink_policy, verify_policy,
                    left_endpoint_json, right_endpoint_json,
                    filter_rules_json, versioning_json, safety_json,
                    created_at_ms, updated_at_ms
             FROM jobs
             ORDER BY name ASC, job_id ASC",
        )?;
        let rows = stmt.query_map([], decode_job_row)?;
        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row??);
        }
        Ok(jobs)
    }

    /// Updates an existing job's configuration. Fails with [`StateError::JobLocked`] if an active
    /// fencing lease is currently held for `job_id`.
    pub fn update_job(
        &mut self,
        job_id: &str,
        name: &str,
        config: &JobConfig,
        left_endpoint_json: &str,
        right_endpoint_json: &str,
        now_ms: i64,
    ) -> Result<JobRecord, StateError> {
        validate_non_empty("name", name)?;
        config.validate()?;
        validate_json_str("left_endpoint_json", left_endpoint_json)?;
        validate_json_str("right_endpoint_json", right_endpoint_json)?;

        let filter_rules_json = serde_json::to_string(&config.filters)?;
        let versioning_json = serde_json::to_string(&config.versioning)?;
        let safety_json = serde_json::to_string(&config.safety)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_job_not_locked_tx(&tx, job_id)?;

        let created_at_ms: i64 = tx
            .query_row(
                "SELECT created_at_ms FROM jobs WHERE job_id = ?1",
                [job_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| StateError::JobNotFound(job_id.to_owned()))?;

        let update_res = tx.execute(
            "UPDATE jobs
             SET name = ?2,
                 mode = ?3,
                 compare_method = ?4,
                 conflict_policy = ?5,
                 symlink_policy = ?6,
                 verify_policy = ?7,
                 left_endpoint_json = ?8,
                 right_endpoint_json = ?9,
                 filter_rules_json = ?10,
                 versioning_json = ?11,
                 safety_json = ?12,
                 updated_at_ms = ?13
             WHERE job_id = ?1",
            params![
                job_id,
                name,
                sync_mode_to_str(config.mode),
                compare_method_to_str(config.compare_method),
                conflict_policy_to_str(config.conflict_policy),
                symlink_policy_to_str(config.symlink_policy),
                verify_policy_to_str(config.verify_policy),
                left_endpoint_json,
                right_endpoint_json,
                filter_rules_json,
                versioning_json,
                safety_json,
                now_ms,
            ],
        );

        match update_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                return Err(StateError::JobAlreadyExists(name.to_owned()));
            }
            Err(err) => return Err(StateError::Sqlite(err)),
        }

        tx.commit()?;
        self.restrict_sidecars_if_file_backed()?;

        Ok(JobRecord {
            job_id: job_id.to_owned(),
            name: name.to_owned(),
            config: config.clone(),
            left_endpoint_json: left_endpoint_json.to_owned(),
            right_endpoint_json: right_endpoint_json.to_owned(),
            created_at_ms,
            updated_at_ms: now_ms,
        })
    }

    /// Deletes a job and cascades all child state (`job_locks`, `endpoint_cursors`,
    /// `remote_item_index`, `baseline_entries`, `sync_runs`, `transfer_journal`, `run_audit_events`,
    /// `version_restores`).
    ///
    /// Fails with [`StateError::JobLocked`] if an active lease is currently held.
    pub fn delete_job(&mut self, job_id: &str) -> Result<bool, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_job_not_locked_tx(&tx, job_id)?;
        let affected = tx.execute("DELETE FROM jobs WHERE job_id = ?1", [job_id])?;
        tx.commit()?;
        self.restrict_sidecars_if_file_backed()?;
        Ok(affected > 0)
    }

    // -------------------------------------------------------------------------
    // Monotonic Fencing-Token Leases (`job_locks`)
    // -------------------------------------------------------------------------

    /// Acquires the Layer-2 SQLite monotonic fencing-token lease for `job_id`.
    ///
    /// Per `docs/specs/state.md` §7.3, callers MUST already hold the Layer-1 OS exclusive file
    /// lock (`locks/<job_id>.lock`). Any prior non-`NULL` `owner_id` belongs to a dead local
    /// process and is immediately superseded. The issued `fencing_token` is guaranteed strictly
    /// greater than the maximum token across `job_locks`, `sync_runs`, and `transfer_journal`
    /// for `job_id` (even if the `job_locks` row is missing), failing closed with
    /// [`StateError::CorruptData`] on negative/non-integer tokens and
    /// [`StateError::ValueOutOfRange`] at `i64::MAX`.
    pub fn acquire_lease(
        &mut self,
        job_id: &str,
        owner_id: &str,
        lease_ttl_ms: i64,
        now_ms: i64,
    ) -> Result<JobLease, StateError> {
        validate_non_empty("job_id", job_id)?;
        validate_non_empty("owner_id", owner_id)?;
        if lease_ttl_ms <= 0 {
            return Err(StateError::InvalidArgument(format!(
                "lease_ttl_ms must be > 0, got {lease_ttl_ms}"
            )));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let job_exists: Option<i64> = tx
            .query_row("SELECT 1 FROM jobs WHERE job_id = ?1", [job_id], |row| {
                row.get(0)
            })
            .optional()?;
        if job_exists.is_none() {
            return Err(StateError::JobNotFound(job_id.to_owned()));
        }

        let max_seen = max_fencing_token_for_job_tx(&tx, job_id)?;
        let fencing_token = max_seen
            .checked_add(1)
            .ok_or_else(|| StateError::ValueOutOfRange {
                field: "job_locks.fencing_token",
                value: format!("{max_seen} + 1 (exhausted i64 fencing token range)"),
            })?;

        tx.execute(
            "INSERT INTO job_locks (job_id, fencing_token, owner_id, acquired_at_ms, heartbeat_at_ms, lease_ttl_ms)
             VALUES (?1, ?2, ?3, ?4, ?4, ?5)
             ON CONFLICT(job_id) DO UPDATE SET
                 fencing_token = excluded.fencing_token,
                 owner_id = excluded.owner_id,
                 acquired_at_ms = excluded.acquired_at_ms,
                 heartbeat_at_ms = excluded.heartbeat_at_ms,
                 lease_ttl_ms = excluded.lease_ttl_ms",
            params![job_id, fencing_token, owner_id, now_ms, lease_ttl_ms],
        )?;

        tx.commit()?;
        self.restrict_sidecars_if_file_backed()?;

        Ok(JobLease {
            job_id: job_id.to_owned(),
            owner_id: owner_id.to_owned(),
            fencing_token,
            acquired_at_ms: now_ms,
            lease_ttl_ms,
        })
    }

    /// Updates `heartbeat_at_ms` for an active [`JobLease`]. Fails with [`StateError::LeaseLost`]
    /// if the lease was released or superseded by a newer `fencing_token`.
    pub fn heartbeat_lease(&mut self, lease: &JobLease, now_ms: i64) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "UPDATE job_locks
             SET heartbeat_at_ms = ?1
             WHERE job_id = ?2 AND owner_id = ?3 AND fencing_token = ?4",
            params![now_ms, lease.job_id, lease.owner_id, lease.fencing_token],
        )?;
        if affected == 0 {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }
        tx.commit()?;
        Ok(())
    }

    /// Verifies that `(job_id, owner_id, fencing_token)` is still the active lock holder.
    pub fn verify_lease(&self, lease: &JobLease) -> Result<(), StateError> {
        let active: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM job_locks
                 WHERE job_id = ?1 AND owner_id = ?2 AND fencing_token = ?3",
                params![lease.job_id, lease.owner_id, lease.fencing_token],
                |row| row.get(0),
            )
            .optional()?;
        if active.is_none() {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }
        Ok(())
    }

    /// Releases an active [`JobLease`] by clearing `owner_id = NULL`, `acquired_at_ms = NULL`,
    /// and `heartbeat_at_ms = NULL` while **retaining the `job_locks` row** so `fencing_token`
    /// never resets or decreases.
    pub fn release_lease(&mut self, lease: &JobLease) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let affected = tx.execute(
            "UPDATE job_locks
             SET owner_id = NULL, acquired_at_ms = NULL, heartbeat_at_ms = NULL
             WHERE job_id = ?1 AND owner_id = ?2 AND fencing_token = ?3",
            params![lease.job_id, lease.owner_id, lease.fencing_token],
        )?;
        if affected == 0 {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }
        tx.commit()?;
        Ok(())
    }

    /// Clears an orphaned SQLite lease row (`owner_id = NULL`, `acquired_at_ms = NULL`,
    /// `heartbeat_at_ms = NULL`) while **preserving `fencing_token`** for monotonicity (Invariant I12).
    ///
    /// Callers MUST already hold the Layer-1 kernel-enforced OS exclusive file lock
    /// (`locks/<job_id>.lock`), proving no local sync process is alive.
    ///
    /// When `allow_unexpired` is `false`, fails closed with [`StateError::JobLocked`] if the
    /// lease TTL has not yet expired relative to `now_ms`.
    ///
    /// Returns `Ok(true)` if an active lease was cleared, or `Ok(false)` if no active lease existed.
    pub fn clear_stale_lease(
        &mut self,
        job_id: &str,
        now_ms: i64,
        allow_unexpired: bool,
    ) -> Result<bool, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record: Option<JobLockRecord> = tx
            .query_row(
                "SELECT job_id, fencing_token, owner_id, acquired_at_ms, heartbeat_at_ms, lease_ttl_ms
                 FROM job_locks
                 WHERE job_id = ?1",
                [job_id],
                |row| {
                    Ok(JobLockRecord {
                        job_id: row.get(0)?,
                        fencing_token: row.get(1)?,
                        owner_id: row.get(2)?,
                        acquired_at_ms: row.get(3)?,
                        heartbeat_at_ms: row.get(4)?,
                        lease_ttl_ms: row.get(5)?,
                    })
                },
            )
            .optional()?;
        let Some(record) = record else {
            return Ok(false);
        };
        let Some(owner_id) = record.owner_id.clone() else {
            return Ok(false);
        };
        if !allow_unexpired && !is_lease_expired(&record, now_ms) {
            return Err(StateError::JobLocked {
                job_id: record.job_id,
                owner_id,
            });
        }
        let affected = tx.execute(
            "UPDATE job_locks
             SET owner_id = NULL, acquired_at_ms = NULL, heartbeat_at_ms = NULL
             WHERE job_id = ?1 AND owner_id = ?2 AND fencing_token = ?3",
            params![record.job_id, owner_id, record.fencing_token],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Reads the current `job_locks` row for `job_id`, if one has ever been acquired.
    pub fn get_job_lock(&self, job_id: &str) -> Result<Option<JobLockRecord>, StateError> {
        self.conn
            .query_row(
                "SELECT job_id, fencing_token, owner_id, acquired_at_ms, heartbeat_at_ms, lease_ttl_ms
                 FROM job_locks
                 WHERE job_id = ?1",
                [job_id],
                |row| {
                    Ok(JobLockRecord {
                        job_id: row.get(0)?,
                        fencing_token: row.get(1)?,
                        owner_id: row.get(2)?,
                        acquired_at_ms: row.get(3)?,
                        heartbeat_at_ms: row.get(4)?,
                        lease_ttl_ms: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    // -------------------------------------------------------------------------
    // Endpoint Cursors & Remote Item Index
    // -------------------------------------------------------------------------

    /// Loads the persisted cursor and root identity for `(job_id, side)`.
    pub fn get_endpoint_cursor(
        &self,
        job_id: &str,
        side: Side,
    ) -> Result<Option<EndpointCursor>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT job_id, side, delta_cursor, root_item_id, root_fingerprint, last_full_scan_ms
                 FROM endpoint_cursors
                 WHERE job_id = ?1 AND side = ?2",
                params![job_id, side_to_str(side)],
                decode_cursor_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Fenced upsert of an `endpoint_cursors` row.
    pub fn upsert_endpoint_cursor(
        &mut self,
        lease: &JobLease,
        cursor: &EndpointCursor,
    ) -> Result<(), StateError> {
        if cursor.job_id != lease.job_id {
            return Err(StateError::InvalidArgument(format!(
                "cursor.job_id `{}` does not match lease.job_id `{}`",
                cursor.job_id, lease.job_id
            )));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        upsert_endpoint_cursor_tx(&tx, cursor)?;
        tx.commit()?;
        Ok(())
    }

    /// Clears `delta_cursor` for `(lease.job_id, side)` (used after `HTTP 410 Gone` cursor expiry)
    /// while preserving `root_item_id` and `root_fingerprint`.
    pub fn clear_delta_cursor(&mut self, lease: &JobLease, side: Side) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        tx.execute(
            "UPDATE endpoint_cursors
             SET delta_cursor = NULL
             WHERE job_id = ?1 AND side = ?2",
            params![lease.job_id, side_to_str(side)],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Loads all `remote_item_index` rows for `(job_id, side)` ordered by `item_id ASC`,
    /// including out-of-scope ancestor rows whose `rel_path` is `None`.
    pub fn load_remote_item_index(
        &self,
        job_id: &str,
        side: Side,
    ) -> Result<Vec<RemoteItemRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT job_id, side, item_id, parent_id, name, rel_path, entry_json
             FROM remote_item_index
             WHERE job_id = ?1 AND side = ?2
             ORDER BY item_id ASC",
        )?;
        let rows = stmt.query_map(params![job_id, side_to_str(side)], decode_remote_item_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row??);
        }
        Ok(items)
    }

    /// Loads a single `remote_item_index` row by `(job_id, side, item_id)`.
    pub fn get_remote_item(
        &self,
        job_id: &str,
        side: Side,
        item_id: &str,
    ) -> Result<Option<RemoteItemRecord>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT job_id, side, item_id, parent_id, name, rel_path, entry_json
                 FROM remote_item_index
                 WHERE job_id = ?1 AND side = ?2 AND item_id = ?3",
                params![job_id, side_to_str(side), item_id],
                decode_remote_item_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Queries indexed remote items by reconstructed `rel_path` using `idx_remote_item_path`.
    pub fn find_remote_items_by_path(
        &self,
        job_id: &str,
        side: Side,
        rel_path: &RelPath,
    ) -> Result<Vec<RemoteItemRecord>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT job_id, side, item_id, parent_id, name, rel_path, entry_json
             FROM remote_item_index
             WHERE job_id = ?1 AND side = ?2 AND rel_path = ?3
             ORDER BY item_id ASC",
        )?;
        let rows = stmt.query_map(
            params![job_id, side_to_str(side), rel_path.as_str()],
            decode_remote_item_row,
        )?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row??);
        }
        Ok(items)
    }

    /// Commits a delta merge to `remote_item_index` and (optionally) `endpoint_cursors` in one
    /// short fenced `BEGIN IMMEDIATE` transaction (`docs/specs/onedrive.md` §5.2).
    pub fn commit_remote_index_delta(
        &mut self,
        lease: &JobLease,
        side: Side,
        is_full_reset: bool,
        upserts: &[UpsertRemoteItem],
        deleted_item_ids: &[String],
        cursor: Option<&EndpointCursor>,
    ) -> Result<(), StateError> {
        if let Some(c) = cursor
            && (c.job_id != lease.job_id || c.side != side)
        {
            return Err(StateError::InvalidArgument(format!(
                "cursor ({}, {:?}) does not match lease/side ({}, {:?})",
                c.job_id, c.side, lease.job_id, side
            )));
        }

        for item in upserts {
            validate_non_empty("item_id", &item.item_id)?;
            if item.name.is_empty() {
                return Err(StateError::InvalidArgument(
                    "`name` must not be empty".to_owned(),
                ));
            }
            if let Some(hash) = &item.metadata.hash {
                hash.validate()?;
            }
        }

        let side_str = side_to_str(side);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        if is_full_reset {
            tx.execute(
                "DELETE FROM remote_item_index WHERE job_id = ?1 AND side = ?2",
                params![lease.job_id, side_str],
            )?;
        } else if !deleted_item_ids.is_empty() {
            let mut del_stmt = tx.prepare(
                "DELETE FROM remote_item_index WHERE job_id = ?1 AND side = ?2 AND item_id = ?3",
            )?;
            for item_id in deleted_item_ids {
                del_stmt.execute(params![lease.job_id, side_str, item_id])?;
            }
        }

        if !upserts.is_empty() {
            let mut upsert_stmt = tx.prepare(
                "INSERT INTO remote_item_index (job_id, side, item_id, parent_id, name, rel_path, entry_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(job_id, side, item_id) DO UPDATE SET
                     parent_id = excluded.parent_id,
                     name = excluded.name,
                     rel_path = excluded.rel_path,
                     entry_json = excluded.entry_json",
            )?;
            for item in upserts {
                let entry_json = serde_json::to_string(&item.metadata)?;
                upsert_stmt.execute(params![
                    lease.job_id,
                    side_str,
                    item.item_id,
                    item.parent_id,
                    item.name,
                    item.rel_path.as_ref().map(RelPath::as_str),
                    entry_json,
                ])?;
            }
        }

        if let Some(c) = cursor {
            upsert_endpoint_cursor_tx(&tx, c)?;
        }

        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Canonical 3-Way Baseline (`baseline_entries`)
    // -------------------------------------------------------------------------

    /// Loads the complete baseline map for `job_id` directly in the format consumed by
    /// `sumsync-engine`.
    pub fn load_baseline(
        &self,
        job_id: &str,
    ) -> Result<BTreeMap<RelPath, BaselineEntry>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, kind, size_bytes, left_file_id, right_file_id,
                    left_mtime_ms, right_mtime_ms, left_etag, right_etag, left_ctag, right_ctag,
                    hash_alg, hash_value, symlink_target, synced_at_ms
             FROM baseline_entries
             WHERE job_id = ?1
             ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map([job_id], decode_baseline_row)?;
        let mut map = BTreeMap::new();
        for row in rows {
            let entry = row??;
            map.insert(entry.path.clone(), entry);
        }
        Ok(map)
    }

    /// Loads a single baseline entry by `(job_id, path)`.
    pub fn get_baseline_entry(
        &self,
        job_id: &str,
        path: &RelPath,
    ) -> Result<Option<BaselineEntry>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT rel_path, kind, size_bytes, left_file_id, right_file_id,
                        left_mtime_ms, right_mtime_ms, left_etag, right_etag, left_ctag, right_ctag,
                        hash_alg, hash_value, symlink_target, synced_at_ms
                 FROM baseline_entries
                 WHERE job_id = ?1 AND rel_path = ?2",
                params![job_id, path.as_str()],
                decode_baseline_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Returns the total number of persisted baseline entries for `job_id`.
    pub fn count_baseline_entries(&self, job_id: &str) -> Result<usize, StateError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM baseline_entries WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )?;
        i64_to_usize("baseline_entries.count", count)
    }

    /// Atomically applies a batch of [`BaselineMutation`] changes under an active [`JobLease`].
    pub fn apply_baseline_mutations(
        &mut self,
        lease: &JobLease,
        mutations: &[BaselineMutation],
    ) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        apply_baseline_mutations_tx(&tx, &lease.job_id, mutations)?;
        tx.commit()?;
        Ok(())
    }

    /// Fenced upsert of a single verified [`BaselineEntry`].
    pub fn upsert_baseline_entry(
        &mut self,
        lease: &JobLease,
        entry: &BaselineEntry,
    ) -> Result<(), StateError> {
        self.apply_baseline_mutations(lease, &[BaselineMutation::Upsert(entry.clone())])
    }

    /// Fenced delete of a single `baseline_entries` row. Returns `true` if a row existed.
    pub fn delete_baseline_entry(
        &mut self,
        lease: &JobLease,
        path: &RelPath,
    ) -> Result<bool, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        let affected = tx.execute(
            "DELETE FROM baseline_entries WHERE job_id = ?1 AND rel_path = ?2",
            params![lease.job_id, path.as_str()],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Refreshes ONLY `left_file_id`, `right_file_id`, and `synced_at_ms` for an existing
    /// baseline entry (`docs/specs/state.md` §7.5 `RefreshFileIdOnly`).
    pub fn refresh_baseline_file_ids(
        &mut self,
        lease: &JobLease,
        path: &RelPath,
        left_file_id: Option<&str>,
        right_file_id: Option<&str>,
        synced_at_ms: i64,
    ) -> Result<bool, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        let affected = tx.execute(
            "UPDATE baseline_entries
             SET left_file_id = ?3, right_file_id = ?4, synced_at_ms = ?5
             WHERE job_id = ?1 AND rel_path = ?2",
            params![
                lease.job_id,
                path.as_str(),
                left_file_id,
                right_file_id,
                synced_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Removes explicitly pruned (e.g., user-excluded) baseline rows in one fenced transaction
    /// (`sumsync baseline prune-excluded`). Returns the number of deleted rows.
    pub fn prune_baseline_paths(
        &mut self,
        lease: &JobLease,
        paths: &[RelPath],
    ) -> Result<usize, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        let mut deleted = 0usize;
        {
            let mut stmt =
                tx.prepare("DELETE FROM baseline_entries WHERE job_id = ?1 AND rel_path = ?2")?;
            for path in paths {
                deleted += stmt.execute(params![lease.job_id, path.as_str()])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    // -------------------------------------------------------------------------
    // Sync Runs (`sync_runs`)
    // -------------------------------------------------------------------------

    /// Starts a new non-terminal `sync_runs` record stamped with `lease.fencing_token`.
    pub fn start_sync_run(
        &mut self,
        lease: &JobLease,
        run_id: &str,
        status: RunStatus,
        started_at_ms: i64,
    ) -> Result<SyncRun, StateError> {
        validate_non_empty("run_id", run_id)?;
        if status.is_terminal() {
            return Err(StateError::InvalidArgument(format!(
                "start_sync_run requires a non-terminal RunStatus, got {status:?}"
            )));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        tx.execute(
            "INSERT INTO sync_runs (run_id, job_id, fencing_token, started_at_ms, status)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run_id,
                lease.job_id,
                lease.fencing_token,
                started_at_ms,
                status.as_str()
            ],
        )?;
        tx.commit()?;

        Ok(SyncRun {
            run_id: run_id.to_owned(),
            job_id: lease.job_id.clone(),
            fencing_token: lease.fencing_token,
            started_at_ms,
            finished_at_ms: None,
            status,
            counters: SyncRunCounters::default(),
            error_summary: None,
        })
    }

    /// Fetches a `sync_runs` row by `run_id`.
    pub fn get_sync_run(&self, run_id: &str) -> Result<Option<SyncRun>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT run_id, job_id, fencing_token, started_at_ms, finished_at_ms, status,
                        unchanged_count, files_copied, files_moved, files_deleted,
                        conflicts_count, bytes_transferred, error_summary
                 FROM sync_runs
                 WHERE run_id = ?1",
                [run_id],
                decode_sync_run_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Lists `sync_runs` for `job_id` ordered most-recent first
    /// (`fencing_token DESC, started_at_ms DESC, run_id DESC`).
    pub fn list_sync_runs(
        &self,
        job_id: &str,
        limit: Option<usize>,
    ) -> Result<Vec<SyncRun>, StateError> {
        let mut runs = Vec::new();
        if let Some(lim) = limit {
            let lim_i64 = usize_to_i64("limit", lim)?;
            let mut stmt = self.conn.prepare(
                "SELECT run_id, job_id, fencing_token, started_at_ms, finished_at_ms, status,
                        unchanged_count, files_copied, files_moved, files_deleted,
                        conflicts_count, bytes_transferred, error_summary
                 FROM sync_runs
                 WHERE job_id = ?1
                 ORDER BY fencing_token DESC, started_at_ms DESC, run_id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![job_id, lim_i64], decode_sync_run_row)?;
            for row in rows {
                runs.push(row??);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT run_id, job_id, fencing_token, started_at_ms, finished_at_ms, status,
                        unchanged_count, files_copied, files_moved, files_deleted,
                        conflicts_count, bytes_transferred, error_summary
                 FROM sync_runs
                 WHERE job_id = ?1
                 ORDER BY fencing_token DESC, started_at_ms DESC, run_id DESC",
            )?;
            let rows = stmt.query_map([job_id], decode_sync_run_row)?;
            for row in rows {
                runs.push(row??);
            }
        }
        Ok(runs)
    }

    /// Returns the total number of persisted `sync_runs` rows for `job_id`.
    pub fn count_sync_runs(&self, job_id: &str) -> Result<usize, StateError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sync_runs WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )?;
        i64_to_usize("sync_runs.count", count)
    }

    /// Updates an active `sync_runs` row owned by `lease` (matching `lease.fencing_token` and not
    /// yet in a terminal [`RunStatus`]).
    ///
    /// Historical or terminal runs are immutable; to finalize crashed prior-lease runs during
    /// Startup Reconciliation, use [`Self::abort_interrupted_runs`].
    pub fn update_sync_run(
        &mut self,
        lease: &JobLease,
        run_id: &str,
        status: RunStatus,
        counters: SyncRunCounters,
        finished_at_ms: Option<i64>,
        error_summary: Option<&str>,
    ) -> Result<SyncRun, StateError> {
        let unchanged = u64_to_i64("unchanged_count", counters.unchanged_count)?;
        let copied = u64_to_i64("files_copied", counters.files_copied)?;
        let moved = u64_to_i64("files_moved", counters.files_moved)?;
        let deleted = u64_to_i64("files_deleted", counters.files_deleted)?;
        let conflicts = u64_to_i64("conflicts_count", counters.conflicts_count)?;
        let bytes = u64_to_i64("bytes_transferred", counters.bytes_transferred)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        ensure_active_run_for_lease_tx(&tx, run_id, lease)?;

        tx.execute(
            "UPDATE sync_runs
             SET status = ?3,
                 unchanged_count = ?4,
                 files_copied = ?5,
                 files_moved = ?6,
                 files_deleted = ?7,
                 conflicts_count = ?8,
                 bytes_transferred = ?9,
                 finished_at_ms = ?10,
                 error_summary = ?11
             WHERE run_id = ?1 AND job_id = ?2",
            params![
                run_id,
                lease.job_id,
                status.as_str(),
                unchanged,
                copied,
                moved,
                deleted,
                conflicts,
                bytes,
                finished_at_ms,
                error_summary,
            ],
        )?;

        let updated = tx.query_row(
            "SELECT run_id, job_id, fencing_token, started_at_ms, finished_at_ms, status,
                    unchanged_count, files_copied, files_moved, files_deleted,
                    conflicts_count, bytes_transferred, error_summary
             FROM sync_runs
             WHERE run_id = ?1",
            [run_id],
            decode_sync_run_row,
        )??;

        tx.commit()?;
        Ok(updated)
    }

    /// Startup Reconciliation recovery helper that marks any non-terminal `sync_runs` rows from
    /// crashed prior leases (`fencing_token < lease.fencing_token`) as `'aborted'` without
    /// mutating their counters, `fencing_token`, or already-terminal historical runs.
    ///
    /// Returns the number of interrupted runs finalized.
    pub fn abort_interrupted_runs(
        &mut self,
        lease: &JobLease,
        finished_at_ms: i64,
        error_summary: &str,
    ) -> Result<usize, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let affected = tx.execute(
            "UPDATE sync_runs
             SET status = 'aborted',
                 finished_at_ms = COALESCE(finished_at_ms, ?3),
                 error_summary = COALESCE(error_summary, ?4)
             WHERE job_id = ?1
               AND fencing_token < ?2
               AND status IN ('planned', 'reconciling', 'running')",
            params![
                lease.job_id,
                lease.fencing_token,
                finished_at_ms,
                error_summary,
            ],
        )?;

        tx.commit()?;
        Ok(affected)
    }

    // -------------------------------------------------------------------------
    // 9-State Transfer Journal (`transfer_journal`) & Recovery
    // -------------------------------------------------------------------------

    /// Inserts one or more `transfer_journal` rows atomically under an active [`JobLease`].
    ///
    /// Automatically stamps `job_id = lease.job_id` and `fencing_token = lease.fencing_token`.
    pub fn insert_journal_entries(
        &mut self,
        lease: &JobLease,
        entries: &[NewJournalEntry],
    ) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        for entry in entries {
            ensure_active_run_for_lease_tx(&tx, &entry.run_id, lease)?;
            insert_journal_entry_tx(&tx, lease, entry)?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Loads a single `transfer_journal` row by its unique `op_id`.
    pub fn get_journal_entry(
        &self,
        op_id: &str,
    ) -> Result<Option<TransferJournalEntry>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                        fencing_token, rel_path, action_json, status,
                        source_pre_state_json, target_pre_state_json,
                        expected_size, expected_hash_alg, expected_hash_value,
                        upload_session_url_enc, session_expires_ms,
                        bytes_transferred, total_bytes, last_error, updated_at_ms
                 FROM transfer_journal
                 WHERE op_id = ?1",
                [op_id],
                decode_journal_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Lists all `transfer_journal` entries for a `run_id` ordered by `op_index ASC`.
    pub fn list_journal_entries_for_run(
        &self,
        run_id: &str,
    ) -> Result<Vec<TransferJournalEntry>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                    fencing_token, rel_path, action_json, status,
                    source_pre_state_json, target_pre_state_json,
                    expected_size, expected_hash_alg, expected_hash_value,
                    upload_session_url_enc, session_expires_ms,
                    bytes_transferred, total_bytes, last_error, updated_at_ms
             FROM transfer_journal
             WHERE run_id = ?1
             ORDER BY op_index ASC",
        )?;
        let rows = stmt.query_map([run_id], decode_journal_row)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row??);
        }
        Ok(entries)
    }

    /// Lists all `transfer_journal` entries for `(job_id, status)` ordered by
    /// `(updated_at_ms ASC, run_id ASC, op_index ASC)`.
    pub fn list_journal_entries_by_status(
        &self,
        job_id: &str,
        status: JournalStatus,
    ) -> Result<Vec<TransferJournalEntry>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                    fencing_token, rel_path, action_json, status,
                    source_pre_state_json, target_pre_state_json,
                    expected_size, expected_hash_alg, expected_hash_value,
                    upload_session_url_enc, session_expires_ms,
                    bytes_transferred, total_bytes, last_error, updated_at_ms
             FROM transfer_journal
             WHERE job_id = ?1 AND status = ?2
             ORDER BY updated_at_ms ASC, run_id ASC, op_index ASC",
        )?;
        let rows = stmt.query_map(
            params![job_id, journal_status_to_str(status)],
            decode_journal_row,
        )?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row??);
        }
        Ok(entries)
    }

    /// Returns the count of `transfer_journal` rows matching `(job_id, status)` using
    /// `idx_journal_resumable`, without decoding row payloads or encrypted session blobs.
    pub fn count_journal_entries_by_status(
        &self,
        job_id: &str,
        status: JournalStatus,
    ) -> Result<usize, StateError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM transfer_journal WHERE job_id = ?1 AND status = ?2",
            params![job_id, journal_status_to_str(status)],
            |row| row.get(0),
        )?;
        i64_to_usize("transfer_journal.count", count)
    }

    /// Returns the distinct `run_id`s in `transfer_journal` for `job_id` that still have any
    /// non-terminal row (`pending`, `in_progress`, `reconcile_required`, `resumable`) so
    /// version-folder retention pruning never deletes backups needed for recovery or resumption.
    pub fn list_protected_version_run_ids(
        &self,
        job_id: &str,
    ) -> Result<HashSet<String>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT run_id FROM transfer_journal
             WHERE job_id = ?1
               AND status IN ('pending', 'in_progress', 'reconcile_required', 'resumable')",
        )?;
        let rows = stmt.query_map([job_id], |row| row.get::<_, String>(0))?;
        let mut run_ids = HashSet::new();
        for row in rows {
            run_ids.insert(row?);
        }
        Ok(run_ids)
    }

    /// Lists all `transfer_journal` steps belonging to a compound `action_group_id` within `run_id`,
    /// ordered by `op_index ASC` (uses `idx_journal_group`).
    pub fn list_action_group_entries(
        &self,
        run_id: &str,
        action_group_id: &str,
    ) -> Result<Vec<TransferJournalEntry>, StateError> {
        let mut stmt = self.conn.prepare(
            "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                    fencing_token, rel_path, action_json, status,
                    source_pre_state_json, target_pre_state_json,
                    expected_size, expected_hash_alg, expected_hash_value,
                    upload_session_url_enc, session_expires_ms,
                    bytes_transferred, total_bytes, last_error, updated_at_ms
             FROM transfer_journal
             WHERE run_id = ?1 AND action_group_id = ?2
             ORDER BY op_index ASC",
        )?;
        let rows = stmt.query_map(params![run_id, action_group_id], decode_journal_row)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row??);
        }
        Ok(entries)
    }

    /// Startup Reconciliation pre-step (`docs/specs/state.md` §7.4):
    /// transitions all interrupted `'in_progress'` rows for `lease.job_id` to
    /// `'reconcile_required'` atomically and returns every `'reconcile_required'` row awaiting
    /// endpoint inspection.
    pub fn mark_interrupted_ops_for_reconciliation(
        &mut self,
        lease: &JobLease,
        now_ms: i64,
    ) -> Result<Vec<TransferJournalEntry>, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        tx.execute(
            "UPDATE transfer_journal
             SET status = 'reconcile_required', updated_at_ms = ?2
             WHERE job_id = ?1 AND status = 'in_progress' AND fencing_token < ?3",
            params![lease.job_id, now_ms, lease.fencing_token],
        )?;

        let mut entries = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                        fencing_token, rel_path, action_json, status,
                        source_pre_state_json, target_pre_state_json,
                        expected_size, expected_hash_alg, expected_hash_value,
                        upload_session_url_enc, session_expires_ms,
                        bytes_transferred, total_bytes, last_error, updated_at_ms
                 FROM transfer_journal
                 WHERE job_id = ?1 AND status = 'reconcile_required'
                 ORDER BY fencing_token ASC, run_id ASC, op_index ASC",
            )?;
            let rows = stmt.query_map([&lease.job_id], decode_journal_row)?;
            for row in rows {
                entries.push(row??);
            }
        }

        tx.commit()?;
        Ok(entries)
    }

    /// Persists a chunk-upload checkpoint (`bytes_transferred`, optional refreshed
    /// `upload_session_url_enc`, and refreshed `session_expires_ms`) for an actively executing
    /// `'in_progress'` row owned by `lease`.
    pub fn checkpoint_upload_progress(
        &mut self,
        lease: &JobLease,
        op_id: &str,
        bytes_transferred: u64,
        upload_session_url_enc: Option<&[u8]>,
        session_expires_ms: Option<i64>,
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        let bytes_i64 = u64_to_i64("bytes_transferred", bytes_transferred)?;
        if let Some(enc) = upload_session_url_enc
            && enc.is_empty()
        {
            return Err(StateError::InvalidArgument(
                "upload_session_url_enc cannot be empty when Some".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let existing = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        ensure_active_run_for_lease_tx(&tx, &existing.run_id, lease)?;
        if existing.status != JournalStatus::InProgress {
            return Err(StateError::InvalidJournalTransition {
                op_id: op_id.to_owned(),
                from: existing.status,
                to: JournalStatus::InProgress,
            });
        }
        if existing.fencing_token != lease.fencing_token {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }

        let next_enc = upload_session_url_enc.or(existing.upload_session_url_enc.as_deref());
        let next_expires = session_expires_ms.or(existing.session_expires_ms);

        tx.execute(
            "UPDATE transfer_journal
             SET bytes_transferred = ?2,
                 upload_session_url_enc = ?3,
                 session_expires_ms = ?4,
                 updated_at_ms = ?5
             WHERE op_id = ?1",
            params![op_id, bytes_i64, next_enc, next_expires, now_ms],
        )?;

        let updated = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Persists the pre-commit verified `expected_hash` onto an actively executing `'in_progress'`
    /// `transfer_journal` row owned by `lease` strictly before target atomic commit
    /// (`docs/specs/state.md` §7.4, Invariant I3).
    ///
    /// Rejects non-`'in_progress'` rows, stale/superseded fencing leases, non-active runs, and
    /// malformed [`ContentHash`] digests.
    pub fn set_journal_expected_hash(
        &mut self,
        lease: &JobLease,
        op_id: &str,
        expected_hash: &ContentHash,
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        expected_hash.validate()?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let existing = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        ensure_active_run_for_lease_tx(&tx, &existing.run_id, lease)?;
        if existing.status != JournalStatus::InProgress {
            return Err(StateError::InvalidJournalTransition {
                op_id: op_id.to_owned(),
                from: existing.status,
                to: JournalStatus::InProgress,
            });
        }
        if existing.fencing_token != lease.fencing_token {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }

        tx.execute(
            "UPDATE transfer_journal
             SET expected_hash_alg = ?2,
                 expected_hash_value = ?3,
                 updated_at_ms = ?4
             WHERE op_id = ?1",
            params![
                op_id,
                hash_alg_to_str(expected_hash.alg),
                expected_hash.value,
                now_ms,
            ],
        )?;

        let updated = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Transitions an `'in_progress'` or `'reconcile_required'` upload operation to `'resumable'`,
    /// ensuring an encrypted upload session envelope and expiration timestamp are stored.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_journal_resumable(
        &mut self,
        lease: &JobLease,
        op_id: &str,
        upload_session_url_enc: Option<&[u8]>,
        session_expires_ms: i64,
        bytes_transferred: u64,
        last_error: Option<&str>,
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        let bytes_i64 = u64_to_i64("bytes_transferred", bytes_transferred)?;
        if session_expires_ms <= now_ms {
            return Err(StateError::InvalidArgument(format!(
                "resumable journal op `{op_id}` requires session_expires_ms ({session_expires_ms}) > now_ms ({now_ms})"
            )));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let existing = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        if !is_valid_journal_transition(existing.status, JournalStatus::Resumable) {
            return Err(StateError::InvalidJournalTransition {
                op_id: op_id.to_owned(),
                from: existing.status,
                to: JournalStatus::Resumable,
            });
        }
        if existing.status == JournalStatus::InProgress
            && existing.fencing_token != lease.fencing_token
        {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }

        let enc = upload_session_url_enc.or(existing.upload_session_url_enc.as_deref());
        if enc.is_none_or(<[u8]>::is_empty) {
            return Err(StateError::InvalidArgument(format!(
                "resumable journal op `{op_id}` requires non-empty upload_session_url_enc"
            )));
        }

        tx.execute(
            "UPDATE transfer_journal
             SET status = 'resumable',
                 upload_session_url_enc = ?2,
                 session_expires_ms = ?3,
                 bytes_transferred = ?4,
                 last_error = ?5,
                 updated_at_ms = ?6
             WHERE op_id = ?1",
            params![
                op_id,
                enc,
                session_expires_ms,
                bytes_i64,
                last_error,
                now_ms
            ],
        )?;

        let updated = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Transitions a `transfer_journal` row to `new_status` after validating the 9-state
    /// lifecycle transition table.
    ///
    /// Automatically clears `upload_session_url_enc = NULL` and `session_expires_ms = NULL`
    /// whenever `new_status` is terminal (`superseded`, `reconciled`, `done`, `failed`, `aborted`).
    pub fn transition_journal_status(
        &mut self,
        lease: &JobLease,
        op_id: &str,
        new_status: JournalStatus,
        last_error: Option<&str>,
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let existing = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        if !is_valid_journal_transition(existing.status, new_status) {
            return Err(StateError::InvalidJournalTransition {
                op_id: op_id.to_owned(),
                from: existing.status,
                to: new_status,
            });
        }
        if ((existing.status == JournalStatus::InProgress
            && new_status != JournalStatus::ReconcileRequired)
            || new_status == JournalStatus::InProgress)
            && existing.fencing_token != lease.fencing_token
        {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }
        if new_status == JournalStatus::InProgress {
            ensure_active_run_for_lease_tx(&tx, &existing.run_id, lease)?;
        }

        if new_status == JournalStatus::Resumable
            && (existing
                .upload_session_url_enc
                .as_deref()
                .is_none_or(<[u8]>::is_empty)
                || existing.session_expires_ms.is_none_or(|exp| exp <= now_ms))
        {
            return Err(StateError::InvalidArgument(format!(
                "cannot transition op `{op_id}` to resumable without non-empty upload_session_url_enc and unexpired session_expires_ms (> {now_ms}); use mark_journal_resumable"
            )));
        }

        if is_terminal_journal_status(new_status) {
            tx.execute(
                "UPDATE transfer_journal
                 SET status = ?2,
                     upload_session_url_enc = NULL,
                     session_expires_ms = NULL,
                     last_error = ?3,
                     updated_at_ms = ?4
                 WHERE op_id = ?1",
                params![op_id, journal_status_to_str(new_status), last_error, now_ms],
            )?;
        } else {
            tx.execute(
                "UPDATE transfer_journal
                 SET status = ?2,
                     last_error = ?3,
                     updated_at_ms = ?4
                 WHERE op_id = ?1",
                params![op_id, journal_status_to_str(new_status), last_error, now_ms],
            )?;
        }

        let updated = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Bulk-aborts remaining unstarted `'pending'` journal rows and inserts `'aborted'` rows for
    /// deferred resumable candidates in **one atomic fenced SQLite transaction**
    /// (`docs/specs/state.md` §7.4, Invariant I12).
    ///
    /// - Verifies `(job_id, owner_id, fencing_token)` and that `run_id` is still active and owned
    ///   by `lease` exactly once inside `BEGIN IMMEDIATE` (returning [`StateError::LeaseLost`]
    ///   without mutating SQLite if superseded).
    /// - When `op_ids` is `None`, updates **all** remaining `'pending'` rows in `run_id` owned by
    ///   `lease.fencing_token` to `'aborted'` in a single SQL statement.
    /// - When `op_ids` is `Some(ids)`, updates only matching `'pending'` rows in `run_id` owned by
    ///   `lease.fencing_token` using one cached prepared statement inside the same transaction.
    /// - Clears `upload_session_url_enc = NULL` and `session_expires_ms = NULL` on aborted rows,
    ///   preserving all prior-lease `'resumable'` rows and already started/terminal rows untouched
    ///   (Invariant **I4d**).
    /// - Inserts each entry in `deferred_aborted_entries` (requiring `entry.run_id == run_id`,
    ///   `entry.status == JournalStatus::Aborted`, and `upload_session_url_enc == None`) via one
    ///   cached prepared statement in the same transaction.
    /// - Returns the total number of `'pending'` rows updated plus deferred rows inserted.
    pub fn bulk_abort_unstarted_ops(
        &mut self,
        lease: &JobLease,
        run_id: &str,
        op_ids: Option<&[String]>,
        deferred_aborted_entries: &[NewJournalEntry],
        reason: &str,
        now_ms: i64,
    ) -> Result<usize, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        ensure_active_run_for_lease_tx(&tx, run_id, lease)?;

        let mut affected = match op_ids {
            None => tx.execute(
                "UPDATE transfer_journal
                 SET status = 'aborted',
                     upload_session_url_enc = NULL,
                     session_expires_ms = NULL,
                     last_error = ?3,
                     updated_at_ms = ?4
                 WHERE run_id = ?1
                   AND job_id = ?2
                   AND fencing_token = ?5
                   AND status = 'pending'",
                params![run_id, lease.job_id, reason, now_ms, lease.fencing_token],
            )?,
            Some(ids) => {
                let mut count = 0usize;
                if !ids.is_empty() {
                    let mut stmt = tx.prepare_cached(
                        "UPDATE transfer_journal
                         SET status = 'aborted',
                             upload_session_url_enc = NULL,
                             session_expires_ms = NULL,
                             last_error = ?4,
                             updated_at_ms = ?5
                         WHERE run_id = ?1
                           AND job_id = ?2
                           AND op_id = ?3
                           AND fencing_token = ?6
                           AND status = 'pending'",
                    )?;
                    for op_id in ids {
                        count += stmt.execute(params![
                            run_id,
                            lease.job_id,
                            op_id,
                            reason,
                            now_ms,
                            lease.fencing_token,
                        ])?;
                    }
                }
                count
            }
        };

        if !deferred_aborted_entries.is_empty() {
            let mut stmt = tx.prepare_cached(INSERT_JOURNAL_SQL)?;
            for entry in deferred_aborted_entries {
                if entry.run_id != run_id {
                    return Err(StateError::InvalidArgument(format!(
                        "deferred aborted journal entry `{}` run_id (`{}`) does not match target run_id (`{run_id}`)",
                        entry.op_id, entry.run_id
                    )));
                }
                if entry.status != JournalStatus::Aborted {
                    return Err(StateError::InvalidArgument(format!(
                        "deferred aborted journal entry `{}` must have status Aborted, got {:?}",
                        entry.op_id, entry.status
                    )));
                }
                insert_journal_entry_with_stmt(&mut stmt, lease, entry)?;
                affected += 1;
            }
        }

        tx.commit()?;
        Ok(affected)
    }

    /// Atomically marks a journal operation `Done` or `Reconciled` (clearing any encrypted upload
    /// session URL) and applies `baseline_mutations` in the **same fenced SQLite transaction**.
    ///
    /// Enforces the Compound Group Crash-Recovery Rule (`docs/specs/state.md` §7.4): if the
    /// operation belongs to an `action_group_id` and `baseline_mutations` is non-empty, ALL
    /// sibling operations in `(run_id, action_group_id)` MUST already be `Done` or `Reconciled`,
    /// otherwise [`StateError::IncompleteActionGroup`] is returned and the transaction rolls back.
    pub fn complete_journal_op_with_baseline(
        &mut self,
        lease: &JobLease,
        op_id: &str,
        terminal_status: JournalStatus,
        baseline_mutations: &[BaselineMutation],
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        if !matches!(
            terminal_status,
            JournalStatus::Done | JournalStatus::Reconciled
        ) {
            return Err(StateError::InvalidArgument(format!(
                "complete_journal_op_with_baseline requires Done or Reconciled, got {terminal_status:?}"
            )));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let existing = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        if !is_valid_journal_transition(existing.status, terminal_status) {
            return Err(StateError::InvalidJournalTransition {
                op_id: op_id.to_owned(),
                from: existing.status,
                to: terminal_status,
            });
        }
        if terminal_status == JournalStatus::Done && existing.fencing_token != lease.fencing_token {
            return Err(StateError::LeaseLost {
                job_id: lease.job_id.clone(),
                fencing_token: lease.fencing_token,
            });
        }

        if let Some(group_id) = &existing.action_group_id
            && !baseline_mutations.is_empty()
        {
            let incomplete: i64 = tx.query_row(
                "SELECT COUNT(*)
                     FROM transfer_journal
                     WHERE run_id = ?1
                       AND action_group_id = ?2
                       AND op_id != ?3
                       AND status NOT IN ('done', 'reconciled')",
                params![existing.run_id, group_id, op_id],
                |row| row.get(0),
            )?;
            if incomplete > 0 {
                return Err(StateError::IncompleteActionGroup {
                    run_id: existing.run_id,
                    action_group_id: group_id.clone(),
                    incomplete_siblings: i64_to_usize("incomplete_siblings", incomplete)?,
                });
            }
        }

        tx.execute(
            "UPDATE transfer_journal
             SET status = ?2,
                 upload_session_url_enc = NULL,
                 session_expires_ms = NULL,
                 last_error = NULL,
                 updated_at_ms = ?3
             WHERE op_id = ?1",
            params![op_id, journal_status_to_str(terminal_status), now_ms],
        )?;

        apply_baseline_mutations_tx(&tx, &lease.job_id, baseline_mutations)?;

        let updated = load_journal_for_job_tx(&tx, &lease.job_id, op_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Atomically transitions a batch of incomplete compound-group `transfer_journal` rows
    /// (`Aborted` / `Failed` / `Resumable`) and forgets any `baseline_entries` paths whose
    /// target entries were irreversibly deleted under `VersioningPolicy::PermanentDelete`
    /// (`PreReplaceDelete` / `ReplaceSubtree`) before the group failed (`docs/specs/state.md` §7.4).
    ///
    /// Executes in ONE fenced `BEGIN IMMEDIATE` transaction so a crash mid-reconciliation cannot
    /// abort the group without forgetting those irreversibly deleted baseline rows (or vice versa).
    /// Only baseline deletions are permitted — never upserting unverified replacement state.
    pub fn finalize_incomplete_group_reconciliation(
        &mut self,
        lease: &JobLease,
        transitions: &[IncompleteGroupJournalTransition<'_>],
        baseline_deletes: &[RelPath],
        now_ms: i64,
    ) -> Result<(), StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        for tr in transitions {
            apply_incomplete_group_transition_tx(&tx, lease, tr, now_ms)?;
        }

        if !baseline_deletes.is_empty() {
            let delete_mutations: Vec<BaselineMutation> = baseline_deletes
                .iter()
                .cloned()
                .map(BaselineMutation::Delete)
                .collect();
            apply_baseline_mutations_tx(&tx, &lease.job_id, &delete_mutations)?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Finds the latest `'resumable'` upload journal row for `(job_id, rel_path)` using
    /// `idx_journal_resumable`.
    pub fn find_latest_resumable_upload(
        &self,
        job_id: &str,
        rel_path: &RelPath,
    ) -> Result<Option<TransferJournalEntry>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                        fencing_token, rel_path, action_json, status,
                        source_pre_state_json, target_pre_state_json,
                        expected_size, expected_hash_alg, expected_hash_value,
                        upload_session_url_enc, session_expires_ms,
                        bytes_transferred, total_bytes, last_error, updated_at_ms
                 FROM transfer_journal
                 WHERE job_id = ?1 AND status = 'resumable' AND rel_path = ?2
                 ORDER BY fencing_token DESC, updated_at_ms DESC, op_index DESC, op_id DESC
                 LIMIT 1",
                params![job_id, rel_path.as_str()],
                decode_journal_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Cleanly adopts a prior run's `'resumable'` upload into a new `sync_run` in ONE atomic
    /// fenced transaction (`docs/specs/state.md` §7.4):
    ///
    /// 1. Inserts a brand-new `transfer_journal` row in `new_entry.run_id` with
    ///    `resumed_from_op_id = Some(old_op_id)`, stamped with `lease.fencing_token`, storing the
    ///    re-encrypted `upload_session_url_enc`.
    /// 2. Transitions the old row to `'superseded'` and clears `old.upload_session_url_enc = NULL`
    ///    without mutating the old run's `fencing_token` or `sync_runs` summary.
    pub fn adopt_resumable_upload(
        &mut self,
        lease: &JobLease,
        old_op_id: &str,
        new_entry: &NewJournalEntry,
        now_ms: i64,
    ) -> Result<TransferJournalEntry, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let old = load_journal_for_job_tx(&tx, &lease.job_id, old_op_id)?;
        validate_resumable_adoption(&old, new_entry, now_ms)?;
        ensure_active_run_for_lease_tx(&tx, &new_entry.run_id, lease)?;

        let mut adopted_entry = new_entry.clone();
        adopted_entry.resumed_from_op_id = Some(old_op_id.to_owned());
        insert_journal_entry_tx(&tx, lease, &adopted_entry)?;

        tx.execute(
            "UPDATE transfer_journal
             SET status = 'superseded',
                 upload_session_url_enc = NULL,
                 session_expires_ms = NULL,
                 updated_at_ms = ?2
             WHERE op_id = ?1",
            params![old_op_id, now_ms],
        )?;

        let created = load_journal_for_job_tx(&tx, &lease.job_id, &adopted_entry.op_id)?;
        tx.commit()?;
        Ok(created)
    }

    // -------------------------------------------------------------------------
    // Run Audit Events (`run_audit_events`)
    // -------------------------------------------------------------------------

    /// Persists audit events for `run_id` under an active [`JobLease`].
    ///
    /// When `include_unchanged` is `false` (the default), events with
    /// [`DecisionReason::UnchangedBothSides`] are omitted from `run_audit_events` and counted in
    /// [`AuditInsertStats::omitted_unchanged`] (while `sync_runs.unchanged_count` holds the
    /// aggregate total).
    pub fn record_audit_events(
        &mut self,
        lease: &JobLease,
        run_id: &str,
        events: &[NewAuditEvent],
        include_unchanged: bool,
    ) -> Result<AuditInsertStats, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;
        ensure_active_run_for_lease_tx(&tx, run_id, lease)?;

        let mut stats = AuditInsertStats::default();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO run_audit_events (
                    run_id, seq, rel_path, decision_reason, action_summary,
                    outcome, detail_json, timestamp_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;

            for event in events {
                if !include_unchanged && event.decision_reason == DecisionReason::UnchangedBothSides
                {
                    stats.omitted_unchanged += 1;
                    continue;
                }
                if let Some(ref detail) = event.detail_json {
                    validate_json_str("detail_json", detail)?;
                }

                let seq_i64 = u64_to_i64("seq", event.seq)?;
                let reason_json = serde_json::to_string(&event.decision_reason)?;
                stmt.execute(params![
                    run_id,
                    seq_i64,
                    event.rel_path.as_str(),
                    reason_json,
                    event.action_summary,
                    audit_outcome_to_str(event.outcome),
                    event.detail_json,
                    event.timestamp_ms,
                ])?;
                stats.inserted += 1;
            }
        }

        tx.commit()?;
        Ok(stats)
    }

    /// Default audit writer that omits [`DecisionReason::UnchangedBothSides`] rows.
    pub fn record_audit_events_default(
        &mut self,
        lease: &JobLease,
        run_id: &str,
        events: &[NewAuditEvent],
    ) -> Result<AuditInsertStats, StateError> {
        self.record_audit_events(lease, run_id, events, false)
    }

    /// Lists persisted `run_audit_events` for `run_id`, optionally filtered by [`AuditOutcome`],
    /// ordered by `seq ASC`.
    pub fn list_audit_events(
        &self,
        run_id: &str,
        outcome_filter: Option<AuditOutcome>,
    ) -> Result<Vec<RunAuditEvent>, StateError> {
        let mut events = Vec::new();
        if let Some(outcome) = outcome_filter {
            let mut stmt = self.conn.prepare(
                "SELECT run_id, seq, rel_path, decision_reason, action_summary,
                        outcome, detail_json, timestamp_ms
                 FROM run_audit_events
                 WHERE run_id = ?1 AND outcome = ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map(
                params![run_id, audit_outcome_to_str(outcome)],
                decode_audit_event_row,
            )?;
            for row in rows {
                events.push(row??);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT run_id, seq, rel_path, decision_reason, action_summary,
                        outcome, detail_json, timestamp_ms
                 FROM run_audit_events
                 WHERE run_id = ?1
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([run_id], decode_audit_event_row)?;
            for row in rows {
                events.push(row??);
            }
        }
        Ok(events)
    }

    /// Lists unresolved `Conflict` audit events from the most recent non-restore `sync_runs`
    /// record for `job_id`.
    pub fn list_latest_run_conflicts(
        &self,
        job_id: &str,
    ) -> Result<Vec<RunAuditEvent>, StateError> {
        let latest_run_id: Option<String> = self
            .conn
            .query_row(
                "SELECT run_id
                 FROM sync_runs
                 WHERE job_id = ?1 AND run_id NOT LIKE 'restore-%'
                 ORDER BY fencing_token DESC, started_at_ms DESC, run_id DESC
                 LIMIT 1",
                [job_id],
                |row| row.get(0),
            )
            .optional()?;

        match latest_run_id {
            Some(run_id) => self.list_audit_events(&run_id, Some(AuditOutcome::Conflict)),
            None => Ok(Vec::new()),
        }
    }

    // -------------------------------------------------------------------------
    // Version Snapshot Restore History (`version_restores`)
    // -------------------------------------------------------------------------

    /// Persists a terminal version snapshot restore audit row in `version_restores` inside a
    /// `BEGIN IMMEDIATE` transaction with **I12** lease fencing:
    /// - When `lease` is `Some(active_lease)`, validates `record.job_id == active_lease.job_id`
    ///   and verifies the active fencing lease via `job_locks`, failing closed with
    ///   [`StateError::LeaseLost`] without mutating SQLite if the lease was superseded or released.
    /// - When `lease` is `None`, verifies that no active foreign SQLite lease is currently held
    ///   for `record.job_id`, failing closed with [`StateError::JobLocked`] without mutating
    ///   SQLite if locked.
    pub fn record_version_restore(
        &mut self,
        lease: Option<&JobLease>,
        record: &NewVersionRestore,
    ) -> Result<VersionRestoreRecord, StateError> {
        validate_new_version_restore(lease, record)?;

        let bytes_written_i64 = u64_to_i64("bytes_written", record.bytes_written)?;
        let overwritten_i64 = i64::from(record.overwritten);
        let (verified_hash_alg, verified_hash_value) = match &record.verified_hash {
            Some(h) => (Some(hash_alg_to_str(h.alg)), Some(h.value.as_str())),
            None => (None, None),
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_restore_write_access_tx(
            &tx,
            lease,
            &record.job_id,
            record.journal_run_id.as_deref(),
        )?;

        tx.execute(
            "INSERT INTO version_restores (
                restore_id, job_id, side, version_folder,
                source_run_id, source_op_id, source_timestamp_ms,
                source_rel_path, dest_rel_path, status,
                overwritten, preserved_existing_path, bytes_written,
                verified_hash_alg, verified_hash_value,
                journal_run_id, started_at_ms, finished_at_ms, error_summary
             ) VALUES (
                ?1, ?2, ?3, ?4,
                ?5, ?6, ?7,
                ?8, ?9, ?10,
                ?11, ?12, ?13,
                ?14, ?15,
                ?16, ?17, ?18, ?19
             )",
            params![
                record.restore_id,
                record.job_id,
                side_to_str(record.side),
                record.version_folder,
                record.source_run_id,
                record.source_op_id,
                record.source_timestamp_ms,
                record.source_rel_path.as_str(),
                record.dest_rel_path.as_str(),
                record.status.as_str(),
                overwritten_i64,
                record.preserved_existing_path.as_ref().map(RelPath::as_str),
                bytes_written_i64,
                verified_hash_alg,
                verified_hash_value,
                record.journal_run_id,
                record.started_at_ms,
                record.finished_at_ms,
                record.error_summary,
            ],
        )?;

        tx.commit()?;
        self.restrict_sidecars_if_file_backed()?;

        Ok(VersionRestoreRecord {
            restore_id: record.restore_id.clone(),
            job_id: record.job_id.clone(),
            side: record.side,
            version_folder: record.version_folder.clone(),
            source_run_id: record.source_run_id.clone(),
            source_op_id: record.source_op_id.clone(),
            source_timestamp_ms: record.source_timestamp_ms,
            source_rel_path: record.source_rel_path.clone(),
            dest_rel_path: record.dest_rel_path.clone(),
            status: record.status,
            overwritten: record.overwritten,
            preserved_existing_path: record.preserved_existing_path.clone(),
            bytes_written: record.bytes_written,
            verified_hash: record.verified_hash.clone(),
            journal_run_id: record.journal_run_id.clone(),
            started_at_ms: record.started_at_ms,
            finished_at_ms: record.finished_at_ms,
            error_summary: record.error_summary.clone(),
        })
    }

    /// Loads a single persisted `version_restores` record by its UUID primary key `restore_id`.
    pub fn get_version_restore(
        &self,
        restore_id: &str,
    ) -> Result<Option<VersionRestoreRecord>, StateError> {
        let row = self
            .conn
            .query_row(
                "SELECT restore_id, job_id, side, version_folder,
                        source_run_id, source_op_id, source_timestamp_ms,
                        source_rel_path, dest_rel_path, status,
                        overwritten, preserved_existing_path, bytes_written,
                        verified_hash_alg, verified_hash_value,
                        journal_run_id, started_at_ms, finished_at_ms, error_summary
                 FROM version_restores
                 WHERE restore_id = ?1",
                [restore_id],
                decode_version_restore_row,
            )
            .optional()?;
        row.transpose()
    }

    /// Lists persisted `version_restores` records for `job_id` ordered newest-first
    /// (`started_at_ms DESC, finished_at_ms DESC, restore_id DESC`), filtered by optional
    /// `side`, `path` (matching `source_rel_path` or `dest_rel_path` equal to or strictly
    /// descending from `path`), `status`, and `limit` (`>= 1`).
    pub fn list_version_restores(
        &self,
        job_id: &str,
        filter: &VersionRestoreFilter,
    ) -> Result<Vec<VersionRestoreRecord>, StateError> {
        if let Some(limit) = filter.limit
            && limit == 0
        {
            return Err(StateError::InvalidArgument(
                "version restore filter limit must be >= 1".to_owned(),
            ));
        }

        let side_param: Option<&str> = filter.side.map(side_to_str);
        let status_param: Option<&str> = filter.status.map(RestoreStatus::as_str);
        let path_exact: Option<&str> = filter.path.as_ref().map(RelPath::as_str);
        let path_prefix: Option<String> = filter.path.as_ref().map(|p| format!("{}/", p.as_str()));
        let limit_i64: Option<i64> = filter.limit.map(|n| usize_to_i64("limit", n)).transpose()?;

        let mut records = Vec::new();
        if let Some(limit_val) = limit_i64 {
            let mut stmt = self.conn.prepare(
                "SELECT restore_id, job_id, side, version_folder,
                        source_run_id, source_op_id, source_timestamp_ms,
                        source_rel_path, dest_rel_path, status,
                        overwritten, preserved_existing_path, bytes_written,
                        verified_hash_alg, verified_hash_value,
                        journal_run_id, started_at_ms, finished_at_ms, error_summary
                 FROM version_restores
                 WHERE job_id = ?1
                   AND (?2 IS NULL OR side = ?2)
                   AND (?3 IS NULL OR status = ?3)
                   AND (
                       ?4 IS NULL
                       OR source_rel_path = ?4
                       OR substr(source_rel_path, 1, length(?5)) = ?5
                       OR dest_rel_path = ?4
                       OR substr(dest_rel_path, 1, length(?5)) = ?5
                   )
                 ORDER BY started_at_ms DESC, finished_at_ms DESC, restore_id DESC
                 LIMIT ?6",
            )?;
            let rows = stmt.query_map(
                params![
                    job_id,
                    side_param,
                    status_param,
                    path_exact,
                    path_prefix.as_deref(),
                    limit_val,
                ],
                decode_version_restore_row,
            )?;
            for row in rows {
                records.push(row??);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT restore_id, job_id, side, version_folder,
                        source_run_id, source_op_id, source_timestamp_ms,
                        source_rel_path, dest_rel_path, status,
                        overwritten, preserved_existing_path, bytes_written,
                        verified_hash_alg, verified_hash_value,
                        journal_run_id, started_at_ms, finished_at_ms, error_summary
                 FROM version_restores
                 WHERE job_id = ?1
                   AND (?2 IS NULL OR side = ?2)
                   AND (?3 IS NULL OR status = ?3)
                   AND (
                       ?4 IS NULL
                       OR source_rel_path = ?4
                       OR substr(source_rel_path, 1, length(?5)) = ?5
                       OR dest_rel_path = ?4
                       OR substr(dest_rel_path, 1, length(?5)) = ?5
                   )
                 ORDER BY started_at_ms DESC, finished_at_ms DESC, restore_id DESC",
            )?;
            let rows = stmt.query_map(
                params![
                    job_id,
                    side_param,
                    status_param,
                    path_exact,
                    path_prefix.as_deref(),
                ],
                decode_version_restore_row,
            )?;
            for row in rows {
                records.push(row??);
            }
        }
        Ok(records)
    }

    /// Returns the total number of persisted `version_restores` rows for `job_id`.
    pub fn count_version_restores(&self, job_id: &str) -> Result<usize, StateError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM version_restores WHERE job_id = ?1",
            [job_id],
            |row| row.get(0),
        )?;
        i64_to_usize("version_restores.count", count)
    }

    // -------------------------------------------------------------------------
    // Retention & Maintenance Pruning
    // -------------------------------------------------------------------------

    /// Prunes historical terminal `sync_runs` (cascading their `transfer_journal` and
    /// `run_audit_events` rows) and historical `version_restores` rows exceeding
    /// `policy.retention_days` or `policy.max_runs`.
    ///
    /// **Safety Guarantee (`docs/SPEC.md` §13):** NEVER prunes active runs (`planned`,
    /// `reconciling`, `running`), ANY run that still contains a `pending`, `in_progress`,
    /// `reconcile_required`, or `resumable` `transfer_journal` row, or ANY `version_restores`
    /// row whose `journal_run_id` still has a non-terminal `transfer_journal` row.
    pub fn prune_history(
        &mut self,
        lease: &JobLease,
        policy: &RetentionPolicy,
        now_ms: i64,
    ) -> Result<PruneStats, StateError> {
        let retention_ms = i64::from(policy.retention_days).saturating_mul(MS_PER_DAY);
        let cutoff_ms = now_ms.saturating_sub(retention_ms);
        let max_runs_i64 = usize_to_i64("max_runs", policy.max_runs)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_lease_tx(&tx, lease)?;

        let runs_deleted = tx.execute(
            "DELETE FROM sync_runs
             WHERE job_id = ?1
               AND status IN ('completed', 'aborted', 'failed')
               AND NOT EXISTS (
                   SELECT 1 FROM transfer_journal tj
                   WHERE tj.run_id = sync_runs.run_id
                     AND tj.status IN ('pending', 'in_progress', 'reconcile_required', 'resumable')
               )
               AND (
                   COALESCE(finished_at_ms, started_at_ms) < ?2
                   OR run_id NOT IN (
                       SELECT sr2.run_id
                       FROM sync_runs sr2
                       WHERE sr2.job_id = ?1
                         AND sr2.status IN ('completed', 'aborted', 'failed')
                       ORDER BY sr2.fencing_token DESC, sr2.started_at_ms DESC, sr2.run_id DESC
                       LIMIT ?3
                   )
               )",
            params![lease.job_id, cutoff_ms, max_runs_i64],
        )?;

        let restores_deleted = tx.execute(
            "DELETE FROM version_restores
             WHERE job_id = ?1
               AND (
                   journal_run_id IS NULL
                   OR NOT EXISTS (
                       SELECT 1 FROM transfer_journal tj
                       WHERE tj.run_id = version_restores.journal_run_id
                         AND tj.status IN ('pending', 'in_progress', 'reconcile_required', 'resumable')
                   )
               )
               AND (
                   finished_at_ms < ?2
                   OR restore_id NOT IN (
                       SELECT vr2.restore_id
                       FROM version_restores vr2
                       WHERE vr2.job_id = ?1
                       ORDER BY vr2.started_at_ms DESC, vr2.finished_at_ms DESC, vr2.restore_id DESC
                       LIMIT ?3
                   )
               )",
            params![lease.job_id, cutoff_ms, max_runs_i64],
        )?;

        tx.commit()?;
        Ok(PruneStats {
            runs_deleted,
            restores_deleted,
        })
    }

    fn restrict_sidecars_if_file_backed(&self) -> Result<(), StateError> {
        if let Some(ref path) = self.db_path {
            restrict_sqlite_sidecars(path)?;
        }
        Ok(())
    }
}

// =============================================================================
// Internal Transaction & Row-Decoding Helpers
// =============================================================================

fn verify_lease_tx(tx: &Transaction<'_>, lease: &JobLease) -> Result<(), StateError> {
    let active: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM job_locks
             WHERE job_id = ?1 AND owner_id = ?2 AND fencing_token = ?3",
            params![lease.job_id, lease.owner_id, lease.fencing_token],
            |row| row.get(0),
        )
        .optional()?;
    if active.is_none() {
        return Err(StateError::LeaseLost {
            job_id: lease.job_id.clone(),
            fencing_token: lease.fencing_token,
        });
    }
    Ok(())
}

/// Returns `true` when `record` holds an active `owner_id` whose lease TTL has expired relative
/// to `now_ms`. Missing timestamps on an active lease are treated as expired (corrupted orphan).
#[must_use]
pub fn is_lease_expired(record: &JobLockRecord, now_ms: i64) -> bool {
    if record.owner_id.is_none() {
        return false;
    }
    let last_beat = match (record.heartbeat_at_ms, record.acquired_at_ms) {
        (Some(hb), Some(acq)) => hb.max(acq),
        (Some(hb), None) => hb,
        (None, Some(acq)) => acq,
        (None, None) => return true,
    };
    let ttl = record.lease_ttl_ms.max(0);
    now_ms.saturating_sub(last_beat) >= ttl
}

fn max_fencing_token_for_job_tx(tx: &Transaction<'_>, job_id: &str) -> Result<i64, StateError> {
    let mut max_seen: i64 = 0;
    for (table, bad_query, max_query) in [
        (
            "job_locks",
            "SELECT 1 FROM job_locks WHERE job_id = ?1 AND (typeof(fencing_token) != 'integer' OR fencing_token < 0) LIMIT 1",
            "SELECT COALESCE(MAX(fencing_token), 0) FROM job_locks WHERE job_id = ?1",
        ),
        (
            "sync_runs",
            "SELECT 1 FROM sync_runs WHERE job_id = ?1 AND (typeof(fencing_token) != 'integer' OR fencing_token < 0) LIMIT 1",
            "SELECT COALESCE(MAX(fencing_token), 0) FROM sync_runs WHERE job_id = ?1",
        ),
        (
            "transfer_journal",
            "SELECT 1 FROM transfer_journal WHERE job_id = ?1 AND (typeof(fencing_token) != 'integer' OR fencing_token < 0) LIMIT 1",
            "SELECT COALESCE(MAX(fencing_token), 0) FROM transfer_journal WHERE job_id = ?1",
        ),
    ] {
        let has_corrupt: Option<i64> = tx
            .query_row(bad_query, [job_id], |row| row.get(0))
            .optional()?;
        if has_corrupt.is_some() {
            return Err(StateError::CorruptData(format!(
                "invalid fencing_token in `{table}` for job `{job_id}` (must be a non-negative integer)"
            )));
        }
        let table_max: i64 = tx.query_row(max_query, [job_id], |row| row.get(0))?;
        max_seen = max_seen.max(table_max);
    }
    Ok(max_seen)
}

fn ensure_job_not_locked_tx(tx: &Transaction<'_>, job_id: &str) -> Result<(), StateError> {
    let active_owner: Option<String> = tx
        .query_row(
            "SELECT owner_id FROM job_locks WHERE job_id = ?1 AND owner_id IS NOT NULL",
            [job_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(owner_id) = active_owner {
        return Err(StateError::JobLocked {
            job_id: job_id.to_owned(),
            owner_id,
        });
    }
    Ok(())
}

fn ensure_active_run_for_lease_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    lease: &JobLease,
) -> Result<(), StateError> {
    let row: Option<(i64, String)> = tx
        .query_row(
            "SELECT fencing_token, status FROM sync_runs WHERE run_id = ?1 AND job_id = ?2",
            params![run_id, lease.job_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((run_fencing_token, status_str)) = row else {
        return Err(StateError::RunNotFound(run_id.to_owned()));
    };
    if run_fencing_token != lease.fencing_token {
        return Err(StateError::LeaseLost {
            job_id: lease.job_id.clone(),
            fencing_token: lease.fencing_token,
        });
    }
    let status = RunStatus::from_db_str(&status_str)?;
    if status.is_terminal() {
        return Err(StateError::InvalidArgument(format!(
            "sync run `{run_id}` is already in terminal status `{status_str}`"
        )));
    }
    Ok(())
}

fn upsert_endpoint_cursor_tx(
    tx: &Transaction<'_>,
    cursor: &EndpointCursor,
) -> Result<(), StateError> {
    tx.execute(
        "INSERT INTO endpoint_cursors (
            job_id, side, delta_cursor, root_item_id, root_fingerprint, last_full_scan_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(job_id, side) DO UPDATE SET
             delta_cursor = excluded.delta_cursor,
             root_item_id = excluded.root_item_id,
             root_fingerprint = excluded.root_fingerprint,
             last_full_scan_ms = excluded.last_full_scan_ms",
        params![
            cursor.job_id,
            side_to_str(cursor.side),
            cursor.delta_cursor,
            cursor.root_item_id,
            cursor.root_fingerprint,
            cursor.last_full_scan_ms,
        ],
    )?;
    Ok(())
}

fn apply_baseline_mutations_tx(
    tx: &Transaction<'_>,
    job_id: &str,
    mutations: &[BaselineMutation],
) -> Result<(), StateError> {
    for mutation in mutations {
        match mutation {
            BaselineMutation::Upsert(entry) => {
                if let Some(hash) = &entry.hash {
                    hash.validate()?;
                }
                if entry.kind == EntryKind::Symlink && entry.symlink_target.is_none() {
                    return Err(StateError::InvalidArgument(format!(
                        "symlink baseline entry `{}` requires symlink_target",
                        entry.path
                    )));
                }
                if entry.kind != EntryKind::Symlink && entry.symlink_target.is_some() {
                    return Err(StateError::InvalidArgument(format!(
                        "non-symlink baseline entry `{}` must not carry symlink_target",
                        entry.path
                    )));
                }
                let size_i64 = u64_to_i64("size_bytes", entry.size)?;
                let (hash_alg, hash_value) = match &entry.hash {
                    Some(h) => (Some(hash_alg_to_str(h.alg)), Some(h.value.as_str())),
                    None => (None, None),
                };
                tx.execute(
                    "INSERT INTO baseline_entries (
                        job_id, rel_path, kind, size_bytes,
                        left_file_id, right_file_id,
                        left_mtime_ms, right_mtime_ms,
                        left_etag, right_etag, left_ctag, right_ctag,
                        hash_alg, hash_value, symlink_target, synced_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                     ON CONFLICT(job_id, rel_path) DO UPDATE SET
                         kind = excluded.kind,
                         size_bytes = excluded.size_bytes,
                         left_file_id = excluded.left_file_id,
                         right_file_id = excluded.right_file_id,
                         left_mtime_ms = excluded.left_mtime_ms,
                         right_mtime_ms = excluded.right_mtime_ms,
                         left_etag = excluded.left_etag,
                         right_etag = excluded.right_etag,
                         left_ctag = excluded.left_ctag,
                         right_ctag = excluded.right_ctag,
                         hash_alg = excluded.hash_alg,
                         hash_value = excluded.hash_value,
                         symlink_target = excluded.symlink_target,
                         synced_at_ms = excluded.synced_at_ms",
                    params![
                        job_id,
                        entry.path.as_str(),
                        entry_kind_to_str(entry.kind),
                        size_i64,
                        entry.left_file_id,
                        entry.right_file_id,
                        entry.left_mtime_ms,
                        entry.right_mtime_ms,
                        entry.left_etag,
                        entry.right_etag,
                        entry.left_ctag,
                        entry.right_ctag,
                        hash_alg,
                        hash_value,
                        entry.symlink_target,
                        entry.synced_at_ms,
                    ],
                )?;
            }
            BaselineMutation::Delete(path) => {
                tx.execute(
                    "DELETE FROM baseline_entries WHERE job_id = ?1 AND rel_path = ?2",
                    params![job_id, path.as_str()],
                )?;
            }
            BaselineMutation::RefreshFileIds {
                path,
                left_file_id,
                right_file_id,
                synced_at_ms,
            } => {
                tx.execute(
                    "UPDATE baseline_entries
                     SET left_file_id = ?3, right_file_id = ?4, synced_at_ms = ?5
                     WHERE job_id = ?1 AND rel_path = ?2",
                    params![
                        job_id,
                        path.as_str(),
                        left_file_id,
                        right_file_id,
                        synced_at_ms
                    ],
                )?;
            }
        }
    }
    Ok(())
}

fn source_pre_states_compatible_for_adoption(
    old_src: &ExpectedEntryState,
    new_src: &ExpectedEntryState,
) -> bool {
    if !old_src.exists
        || old_src.exists != new_src.exists
        || old_src.kind != new_src.kind
        || old_src.size != new_src.size
        || old_src.mtime_ms != new_src.mtime_ms
        || old_src.file_id != new_src.file_id
        || old_src.etag != new_src.etag
        || old_src.ctag != new_src.ctag
    {
        return false;
    }
    match (&old_src.expected_hash, &new_src.expected_hash) {
        (Some(old_h), Some(new_h)) => old_h == new_h,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn validate_resumable_adoption(
    old: &TransferJournalEntry,
    new_entry: &NewJournalEntry,
    now_ms: i64,
) -> Result<(), StateError> {
    let err = |reason: String| StateError::InvalidResumableAdoption {
        op_id: old.op_id.clone(),
        reason,
    };

    if old.status != JournalStatus::Resumable {
        return Err(err(format!(
            "expected prior status Resumable, found {:?}",
            old.status
        )));
    }
    if old.session_expires_ms.is_none_or(|exp| exp <= now_ms) {
        return Err(err(format!(
            "prior upload session is missing or expired (expires={:?}, now_ms={now_ms})",
            old.session_expires_ms
        )));
    }
    if new_entry.run_id == old.run_id {
        return Err(err(
            "adopted upload must belong to a new sync_run".to_owned()
        ));
    }
    if new_entry.rel_path != old.rel_path {
        return Err(err(format!(
            "path mismatch: old `{}`, new `{}`",
            old.rel_path, new_entry.rel_path
        )));
    }
    let copy_dir = |action: &Action| match action {
        Action::Copy { from, to, .. } => Some((*from, *to)),
        _ => None,
    };
    if copy_dir(&old.action).is_none() || copy_dir(&old.action) != copy_dir(&new_entry.action) {
        return Err(err(
            "adopted upload must be a Copy action with matching (from, to) direction".to_owned(),
        ));
    }
    match (&old.source_pre_state, &new_entry.source_pre_state) {
        (Some(old_src), Some(new_src))
            if source_pre_states_compatible_for_adoption(old_src, new_src) => {}
        _ => {
            return Err(err(
                "adopted upload requires matching existing source_pre_state on both prior and new entries"
                    .to_owned(),
            ));
        }
    }
    if !matches!(
        new_entry.status,
        JournalStatus::Pending | JournalStatus::InProgress
    ) {
        return Err(err(format!(
            "adopted journal entry must start in Pending or InProgress, got {:?}",
            new_entry.status
        )));
    }
    let Some(new_enc) = new_entry
        .upload_session_url_enc
        .as_deref()
        .filter(|b| !b.is_empty())
    else {
        return Err(err(
            "adopted journal entry requires non-empty re-encrypted upload_session_url_enc"
                .to_owned(),
        ));
    };
    if old.upload_session_url_enc.as_deref() == Some(new_enc) {
        return Err(err(
            "adopted upload_session_url_enc must be re-encrypted with fresh nonce and new run/op AAD"
                .to_owned(),
        ));
    }
    if new_entry.session_expires_ms.is_none_or(|exp| exp <= now_ms) {
        return Err(err(format!(
            "adopted session_expires_ms ({:?}) must be in the future (now_ms={now_ms})",
            new_entry.session_expires_ms
        )));
    }
    if let Some(ref linked) = new_entry.resumed_from_op_id
        && linked != &old.op_id
    {
        return Err(err(format!(
            "new_entry.resumed_from_op_id `{linked}` does not match old_op_id `{}`",
            old.op_id
        )));
    }
    Ok(())
}

fn apply_incomplete_group_transition_tx(
    tx: &Transaction<'_>,
    lease: &JobLease,
    tr: &IncompleteGroupJournalTransition<'_>,
    now_ms: i64,
) -> Result<(), StateError> {
    match *tr {
        IncompleteGroupJournalTransition::Terminal {
            op_id,
            status,
            last_error,
        } => {
            if !matches!(status, JournalStatus::Aborted | JournalStatus::Failed) {
                return Err(StateError::InvalidArgument(format!(
                    "finalize_incomplete_group_reconciliation terminal transition requires Aborted or Failed, got {status:?}"
                )));
            }
            let existing = load_journal_for_job_tx(tx, &lease.job_id, op_id)?;
            if !is_valid_journal_transition(existing.status, status) {
                return Err(StateError::InvalidJournalTransition {
                    op_id: op_id.to_owned(),
                    from: existing.status,
                    to: status,
                });
            }
            if existing.status == JournalStatus::InProgress
                && existing.fencing_token != lease.fencing_token
            {
                return Err(StateError::LeaseLost {
                    job_id: lease.job_id.clone(),
                    fencing_token: lease.fencing_token,
                });
            }
            tx.execute(
                "UPDATE transfer_journal
                 SET status = ?2,
                     upload_session_url_enc = NULL,
                     session_expires_ms = NULL,
                     last_error = ?3,
                     updated_at_ms = ?4
                 WHERE op_id = ?1",
                params![op_id, journal_status_to_str(status), last_error, now_ms],
            )?;
            Ok(())
        }
        IncompleteGroupJournalTransition::Resumable {
            op_id,
            session_expires_ms,
            bytes_transferred,
            last_error,
        } => {
            if session_expires_ms <= now_ms {
                return Err(StateError::InvalidArgument(format!(
                    "resumable session_expires_ms ({session_expires_ms}) must be > now_ms ({now_ms})"
                )));
            }
            let existing = load_journal_for_job_tx(tx, &lease.job_id, op_id)?;
            if !is_valid_journal_transition(existing.status, JournalStatus::Resumable) {
                return Err(StateError::InvalidJournalTransition {
                    op_id: op_id.to_owned(),
                    from: existing.status,
                    to: JournalStatus::Resumable,
                });
            }
            if existing.status == JournalStatus::InProgress
                && existing.fencing_token != lease.fencing_token
            {
                return Err(StateError::LeaseLost {
                    job_id: lease.job_id.clone(),
                    fencing_token: lease.fencing_token,
                });
            }
            let Some(enc) = existing.upload_session_url_enc.as_deref() else {
                return Err(StateError::InvalidArgument(format!(
                    "resumable journal op `{op_id}` requires non-empty upload_session_url_enc"
                )));
            };
            if enc.is_empty() {
                return Err(StateError::InvalidArgument(format!(
                    "resumable journal op `{op_id}` requires non-empty upload_session_url_enc"
                )));
            }
            let bytes_i64 = u64_to_i64("bytes_transferred", bytes_transferred)?;
            tx.execute(
                "UPDATE transfer_journal
                 SET status = 'resumable',
                     session_expires_ms = ?2,
                     bytes_transferred = ?3,
                     last_error = ?4,
                     updated_at_ms = ?5
                 WHERE op_id = ?1",
                params![op_id, session_expires_ms, bytes_i64, last_error, now_ms],
            )?;
            Ok(())
        }
    }
}

fn validate_new_journal_entry(entry: &NewJournalEntry) -> Result<(), StateError> {
    validate_non_empty("op_id", &entry.op_id)?;
    if let Some(ref group_id) = entry.action_group_id {
        validate_non_empty("action_group_id", group_id)?;
    }
    if let Some(ref resumed_from) = entry.resumed_from_op_id {
        validate_non_empty("resumed_from_op_id", resumed_from)?;
    }
    if &entry.rel_path != entry.action.primary_path() {
        return Err(StateError::InvalidArgument(format!(
            "journal entry `{}` rel_path (`{}`) does not match action primary_path (`{}`)",
            entry.op_id,
            entry.rel_path,
            entry.action.primary_path()
        )));
    }
    if entry.action_group_id.as_deref() != entry.action.action_group_id() {
        return Err(StateError::InvalidArgument(format!(
            "journal entry `{}` action_group_id ({:?}) does not match action's action_group_id ({:?})",
            entry.op_id,
            entry.action_group_id,
            entry.action.action_group_id()
        )));
    }
    if is_terminal_journal_status(entry.status) && entry.upload_session_url_enc.is_some() {
        return Err(StateError::InvalidArgument(format!(
            "terminal journal entry `{}` must not carry upload_session_url_enc",
            entry.op_id
        )));
    }
    if let Some(enc) = &entry.upload_session_url_enc
        && enc.is_empty()
    {
        return Err(StateError::InvalidArgument(format!(
            "journal entry `{}` upload_session_url_enc must not be empty when Some",
            entry.op_id
        )));
    }
    if entry.status == JournalStatus::Resumable
        && (entry
            .upload_session_url_enc
            .as_deref()
            .is_none_or(<[u8]>::is_empty)
            || entry.session_expires_ms.is_none())
    {
        return Err(StateError::InvalidArgument(format!(
            "resumable journal entry `{}` requires non-empty upload_session_url_enc and session_expires_ms",
            entry.op_id
        )));
    }
    if let Some(hash) = &entry.expected_hash {
        hash.validate()?;
    }
    Ok(())
}

const INSERT_JOURNAL_SQL: &str = "INSERT INTO transfer_journal (
    run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
    fencing_token, rel_path, action_json, status,
    source_pre_state_json, target_pre_state_json,
    expected_size, expected_hash_alg, expected_hash_value,
    upload_session_url_enc, session_expires_ms,
    bytes_transferred, total_bytes, last_error, updated_at_ms
 ) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6,
    ?7, ?8, ?9, ?10,
    ?11, ?12,
    ?13, ?14, ?15,
    ?16, ?17,
    ?18, ?19, ?20, ?21
 )";

fn insert_journal_entry_tx(
    tx: &Transaction<'_>,
    lease: &JobLease,
    entry: &NewJournalEntry,
) -> Result<(), StateError> {
    let mut stmt = tx.prepare_cached(INSERT_JOURNAL_SQL)?;
    insert_journal_entry_with_stmt(&mut stmt, lease, entry)
}

fn insert_journal_entry_with_stmt(
    stmt: &mut rusqlite::CachedStatement<'_>,
    lease: &JobLease,
    entry: &NewJournalEntry,
) -> Result<(), StateError> {
    validate_new_journal_entry(entry)?;

    let op_index_i64 = u64_to_i64("op_index", entry.op_index)?;
    let expected_size_i64 = entry
        .expected_size
        .map(|s| u64_to_i64("expected_size", s))
        .transpose()?;
    let bytes_transferred_i64 = u64_to_i64("bytes_transferred", entry.bytes_transferred)?;
    let total_bytes_i64 = u64_to_i64("total_bytes", entry.total_bytes)?;

    let action_json = serde_json::to_string(&entry.action)?;
    let source_pre_state_json = entry
        .source_pre_state
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let target_pre_state_json = entry
        .target_pre_state
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let (expected_hash_alg, expected_hash_value) = match &entry.expected_hash {
        Some(h) => (Some(hash_alg_to_str(h.alg)), Some(h.value.as_str())),
        None => (None, None),
    };

    stmt.execute(params![
        entry.run_id,
        lease.job_id,
        op_index_i64,
        entry.op_id,
        entry.action_group_id,
        entry.resumed_from_op_id,
        lease.fencing_token,
        entry.rel_path.as_str(),
        action_json,
        journal_status_to_str(entry.status),
        source_pre_state_json,
        target_pre_state_json,
        expected_size_i64,
        expected_hash_alg,
        expected_hash_value,
        entry.upload_session_url_enc.as_deref(),
        entry.session_expires_ms,
        bytes_transferred_i64,
        total_bytes_i64,
        entry.last_error,
        entry.updated_at_ms,
    ])?;

    Ok(())
}

fn load_journal_for_job_tx(
    tx: &Transaction<'_>,
    job_id: &str,
    op_id: &str,
) -> Result<TransferJournalEntry, StateError> {
    let row = tx
        .query_row(
            "SELECT run_id, job_id, op_index, op_id, action_group_id, resumed_from_op_id,
                    fencing_token, rel_path, action_json, status,
                    source_pre_state_json, target_pre_state_json,
                    expected_size, expected_hash_alg, expected_hash_value,
                    upload_session_url_enc, session_expires_ms,
                    bytes_transferred, total_bytes, last_error, updated_at_ms
             FROM transfer_journal
             WHERE op_id = ?1 AND job_id = ?2",
            params![op_id, job_id],
            decode_journal_row,
        )
        .optional()?;
    match row {
        Some(res) => res,
        None => Err(StateError::JournalEntryNotFound(op_id.to_owned())),
    }
}

fn decode_job_row(row: &Row<'_>) -> rusqlite::Result<Result<JobRecord, StateError>> {
    let job_id: String = row.get(0)?;
    let name: String = row.get(1)?;
    let mode_str: String = row.get(2)?;
    let compare_str: String = row.get(3)?;
    let conflict_str: String = row.get(4)?;
    let symlink_str: String = row.get(5)?;
    let verify_str: String = row.get(6)?;
    let left_endpoint_json: String = row.get(7)?;
    let right_endpoint_json: String = row.get(8)?;
    let filter_rules_json: String = row.get(9)?;
    let versioning_json: String = row.get(10)?;
    let safety_json: String = row.get(11)?;
    let created_at_ms: i64 = row.get(12)?;
    let updated_at_ms: i64 = row.get(13)?;

    Ok((|| -> Result<JobRecord, StateError> {
        let filters: FilterRules = serde_json::from_str(&filter_rules_json)?;
        let versioning: VersioningPolicy = serde_json::from_str(&versioning_json)?;
        let safety: SafetyPolicy = serde_json::from_str(&safety_json)?;
        let config = JobConfig {
            mode: sync_mode_from_str(&mode_str)?,
            compare_method: compare_method_from_str(&compare_str)?,
            conflict_policy: conflict_policy_from_str(&conflict_str)?,
            symlink_policy: symlink_policy_from_str(&symlink_str)?,
            verify_policy: verify_policy_from_str(&verify_str)?,
            versioning,
            safety,
            filters,
        };
        config.validate()?;
        Ok(JobRecord {
            job_id,
            name,
            config,
            left_endpoint_json,
            right_endpoint_json,
            created_at_ms,
            updated_at_ms,
        })
    })())
}

fn decode_cursor_row(row: &Row<'_>) -> rusqlite::Result<Result<EndpointCursor, StateError>> {
    let job_id: String = row.get(0)?;
    let side_str: String = row.get(1)?;
    let delta_cursor: Option<String> = row.get(2)?;
    let root_item_id: Option<String> = row.get(3)?;
    let root_fingerprint: Option<String> = row.get(4)?;
    let last_full_scan_ms: Option<i64> = row.get(5)?;

    Ok((|| -> Result<EndpointCursor, StateError> {
        Ok(EndpointCursor {
            job_id,
            side: side_from_str(&side_str)?,
            delta_cursor,
            root_item_id,
            root_fingerprint,
            last_full_scan_ms,
        })
    })())
}

fn decode_remote_item_row(row: &Row<'_>) -> rusqlite::Result<Result<RemoteItemRecord, StateError>> {
    let job_id: String = row.get(0)?;
    let side_str: String = row.get(1)?;
    let item_id: String = row.get(2)?;
    let parent_id: Option<String> = row.get(3)?;
    let name: String = row.get(4)?;
    let rel_path_raw: Option<String> = row.get(5)?;
    let entry_json: String = row.get(6)?;

    Ok((|| -> Result<RemoteItemRecord, StateError> {
        let rel_path = rel_path_raw.map(RelPath::new).transpose()?;
        let metadata: RemoteItemMetadata = serde_json::from_str(&entry_json)?;
        if let Some(ref hash) = metadata.hash {
            hash.validate()?;
        }
        Ok(RemoteItemRecord {
            job_id,
            side: side_from_str(&side_str)?,
            item_id,
            parent_id,
            name,
            rel_path,
            metadata,
        })
    })())
}

#[allow(clippy::similar_names)]
fn decode_baseline_row(row: &Row<'_>) -> rusqlite::Result<Result<BaselineEntry, StateError>> {
    let rel_path_raw: String = row.get(0)?;
    let kind_str: String = row.get(1)?;
    let size_i64: i64 = row.get(2)?;
    let left_file_id: Option<String> = row.get(3)?;
    let right_file_id: Option<String> = row.get(4)?;
    let left_mtime_ms: i64 = row.get(5)?;
    let right_mtime_ms: i64 = row.get(6)?;
    let left_etag: Option<String> = row.get(7)?;
    let right_etag: Option<String> = row.get(8)?;
    let left_ctag: Option<String> = row.get(9)?;
    let right_ctag: Option<String> = row.get(10)?;
    let hash_alg_raw: Option<String> = row.get(11)?;
    let hash_val_raw: Option<String> = row.get(12)?;
    let symlink_target: Option<String> = row.get(13)?;
    let synced_at_ms: i64 = row.get(14)?;

    Ok((|| -> Result<BaselineEntry, StateError> {
        let path = RelPath::new(rel_path_raw)?;
        let kind = entry_kind_from_str(&kind_str)?;
        if (kind == EntryKind::Symlink) != symlink_target.is_some() {
            return Err(StateError::CorruptData(format!(
                "baseline_entries `{path}` kind ({kind:?}) disagrees with symlink_target presence ({})",
                symlink_target.is_some()
            )));
        }
        let size = i64_to_u64("size_bytes", size_i64)?;
        let hash = decode_optional_hash(hash_alg_raw, hash_val_raw)?;
        Ok(BaselineEntry {
            path,
            kind,
            size,
            left_file_id,
            right_file_id,
            left_mtime_ms,
            right_mtime_ms,
            left_etag,
            right_etag,
            left_ctag,
            right_ctag,
            hash,
            symlink_target,
            synced_at_ms,
        })
    })())
}

fn decode_sync_run_row(row: &Row<'_>) -> rusqlite::Result<Result<SyncRun, StateError>> {
    let run_id: String = row.get(0)?;
    let job_id: String = row.get(1)?;
    let fencing_token: i64 = row.get(2)?;
    let started_at_ms: i64 = row.get(3)?;
    let finished_at_ms: Option<i64> = row.get(4)?;
    let status_str: String = row.get(5)?;
    let unchanged_count: i64 = row.get(6)?;
    let files_copied: i64 = row.get(7)?;
    let files_moved: i64 = row.get(8)?;
    let files_deleted: i64 = row.get(9)?;
    let conflicts_count: i64 = row.get(10)?;
    let bytes_transferred: i64 = row.get(11)?;
    let error_summary: Option<String> = row.get(12)?;

    Ok((|| -> Result<SyncRun, StateError> {
        Ok(SyncRun {
            run_id,
            job_id,
            fencing_token,
            started_at_ms,
            finished_at_ms,
            status: RunStatus::from_db_str(&status_str)?,
            counters: SyncRunCounters {
                unchanged_count: i64_to_u64("unchanged_count", unchanged_count)?,
                files_copied: i64_to_u64("files_copied", files_copied)?,
                files_moved: i64_to_u64("files_moved", files_moved)?,
                files_deleted: i64_to_u64("files_deleted", files_deleted)?,
                conflicts_count: i64_to_u64("conflicts_count", conflicts_count)?,
                bytes_transferred: i64_to_u64("bytes_transferred", bytes_transferred)?,
            },
            error_summary,
        })
    })())
}

fn decode_journal_row(row: &Row<'_>) -> rusqlite::Result<Result<TransferJournalEntry, StateError>> {
    let run_id: String = row.get(0)?;
    let job_id: String = row.get(1)?;
    let op_index_i64: i64 = row.get(2)?;
    let op_id: String = row.get(3)?;
    let action_group_id: Option<String> = row.get(4)?;
    let resumed_from_op_id: Option<String> = row.get(5)?;
    let fencing_token: i64 = row.get(6)?;
    let rel_path_raw: String = row.get(7)?;
    let action_json: String = row.get(8)?;
    let status_str: String = row.get(9)?;
    let source_pre_state_json: Option<String> = row.get(10)?;
    let target_pre_state_json: Option<String> = row.get(11)?;
    let expected_size_i64: Option<i64> = row.get(12)?;
    let expected_hash_alg_raw: Option<String> = row.get(13)?;
    let expected_hash_val_raw: Option<String> = row.get(14)?;
    let upload_session_url_enc: Option<Vec<u8>> = row.get(15)?;
    let session_expires_ms: Option<i64> = row.get(16)?;
    let bytes_transferred_i64: i64 = row.get(17)?;
    let total_bytes_i64: i64 = row.get(18)?;
    let last_error: Option<String> = row.get(19)?;
    let updated_at_ms: i64 = row.get(20)?;

    Ok((|| -> Result<TransferJournalEntry, StateError> {
        let op_index = i64_to_u64("op_index", op_index_i64)?;
        let rel_path = RelPath::new(rel_path_raw)?;
        let action: Action = serde_json::from_str(&action_json)?;
        let status = journal_status_from_str(&status_str)?;
        let source_pre_state: Option<ExpectedEntryState> = source_pre_state_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        let target_pre_state: Option<ExpectedEntryState> = target_pre_state_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        let expected_size = expected_size_i64
            .map(|s| i64_to_u64("expected_size", s))
            .transpose()?;
        let expected_hash = decode_optional_hash(expected_hash_alg_raw, expected_hash_val_raw)?;
        let bytes_transferred = i64_to_u64("bytes_transferred", bytes_transferred_i64)?;
        let total_bytes = i64_to_u64("total_bytes", total_bytes_i64)?;

        Ok(TransferJournalEntry {
            run_id,
            job_id,
            op_index,
            op_id,
            action_group_id,
            resumed_from_op_id,
            fencing_token,
            rel_path,
            action,
            status,
            source_pre_state,
            target_pre_state,
            expected_size,
            expected_hash,
            upload_session_url_enc,
            session_expires_ms,
            bytes_transferred,
            total_bytes,
            last_error,
            updated_at_ms,
        })
    })())
}

fn decode_audit_event_row(row: &Row<'_>) -> rusqlite::Result<Result<RunAuditEvent, StateError>> {
    let run_id: String = row.get(0)?;
    let seq_i64: i64 = row.get(1)?;
    let rel_path_raw: String = row.get(2)?;
    let decision_reason_raw: String = row.get(3)?;
    let action_summary: Option<String> = row.get(4)?;
    let outcome_str: String = row.get(5)?;
    let detail_json: Option<String> = row.get(6)?;
    let timestamp_ms: i64 = row.get(7)?;

    Ok((|| -> Result<RunAuditEvent, StateError> {
        let seq = i64_to_u64("seq", seq_i64)?;
        let rel_path = RelPath::new(rel_path_raw)?;
        let decision_reason: DecisionReason = serde_json::from_str(&decision_reason_raw)?;
        let outcome = audit_outcome_from_str(&outcome_str)?;
        Ok(RunAuditEvent {
            run_id,
            seq,
            rel_path,
            decision_reason,
            action_summary,
            outcome,
            detail_json,
            timestamp_ms,
        })
    })())
}

fn validate_new_version_restore(
    lease: Option<&JobLease>,
    record: &NewVersionRestore,
) -> Result<(), StateError> {
    validate_non_empty("restore_id", &record.restore_id)?;
    validate_non_empty("job_id", &record.job_id)?;
    validate_non_empty("version_folder", &record.version_folder)?;
    validate_non_empty("source_run_id", &record.source_run_id)?;
    validate_non_empty("source_op_id", &record.source_op_id)?;
    if let Some(ref hash) = record.verified_hash {
        hash.validate()?;
    }
    if let Some(ref journal_run_id) = record.journal_run_id {
        validate_non_empty("journal_run_id", journal_run_id)?;
    }
    if let Some(active_lease) = lease
        && record.job_id != active_lease.job_id
    {
        return Err(StateError::InvalidArgument(format!(
            "version restore job_id `{}` does not match lease.job_id `{}`",
            record.job_id, active_lease.job_id
        )));
    }
    Ok(())
}

fn verify_restore_write_access_tx(
    tx: &Transaction<'_>,
    lease: Option<&JobLease>,
    job_id: &str,
    journal_run_id: Option<&str>,
) -> Result<(), StateError> {
    if let Some(active_lease) = lease {
        verify_lease_tx(tx, active_lease)?;
    } else {
        ensure_job_not_locked_tx(tx, job_id)?;
        let job_exists: Option<i64> = tx
            .query_row("SELECT 1 FROM jobs WHERE job_id = ?1", [job_id], |row| {
                row.get(0)
            })
            .optional()?;
        if job_exists.is_none() {
            return Err(StateError::JobNotFound(job_id.to_owned()));
        }
    }

    if let Some(run_id) = journal_run_id {
        let run_job_id: Option<String> = tx
            .query_row(
                "SELECT job_id FROM sync_runs WHERE run_id = ?1",
                [run_id],
                |row| row.get(0),
            )
            .optional()?;
        match run_job_id {
            None => return Err(StateError::RunNotFound(run_id.to_owned())),
            Some(ref actual_job_id) if actual_job_id != job_id => {
                return Err(StateError::InvalidArgument(format!(
                    "journal_run_id `{run_id}` belongs to job `{actual_job_id}`, not `{job_id}`"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn decode_version_restore_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<VersionRestoreRecord, StateError>> {
    let restore_id: String = row.get(0)?;
    let job_id: String = row.get(1)?;
    let side_str: String = row.get(2)?;
    let version_folder: String = row.get(3)?;
    let source_run_id: String = row.get(4)?;
    let source_op_id: String = row.get(5)?;
    let source_timestamp_ms: i64 = row.get(6)?;
    let source_rel_path_raw: String = row.get(7)?;
    let dest_rel_path_raw: String = row.get(8)?;
    let status_str: String = row.get(9)?;
    let overwritten_i64: i64 = row.get(10)?;
    let preserved_existing_path_raw: Option<String> = row.get(11)?;
    let bytes_written_i64: i64 = row.get(12)?;
    let verified_hash_alg_raw: Option<String> = row.get(13)?;
    let verified_hash_val_raw: Option<String> = row.get(14)?;
    let journal_run_id: Option<String> = row.get(15)?;
    let started_at_ms: i64 = row.get(16)?;
    let finished_at_ms: i64 = row.get(17)?;
    let error_summary: Option<String> = row.get(18)?;

    Ok((|| -> Result<VersionRestoreRecord, StateError> {
        let side = side_from_str(&side_str)?;
        let source_rel_path = RelPath::new(source_rel_path_raw)?;
        let dest_rel_path = RelPath::new(dest_rel_path_raw)?;
        let status = RestoreStatus::from_db_str(&status_str)?;
        let overwritten = match overwritten_i64 {
            0 => false,
            1 => true,
            other => {
                return Err(StateError::CorruptData(format!(
                    "invalid version_restores.overwritten value: {other}"
                )));
            }
        };
        let preserved_existing_path = preserved_existing_path_raw.map(RelPath::new).transpose()?;
        let bytes_written = i64_to_u64("bytes_written", bytes_written_i64)?;
        let verified_hash = decode_optional_hash(verified_hash_alg_raw, verified_hash_val_raw)?;

        Ok(VersionRestoreRecord {
            restore_id,
            job_id,
            side,
            version_folder,
            source_run_id,
            source_op_id,
            source_timestamp_ms,
            source_rel_path,
            dest_rel_path,
            status,
            overwritten,
            preserved_existing_path,
            bytes_written,
            verified_hash,
            journal_run_id,
            started_at_ms,
            finished_at_ms,
            error_summary,
        })
    })())
}

fn decode_optional_hash(
    alg_raw: Option<String>,
    val_raw: Option<String>,
) -> Result<Option<ContentHash>, StateError> {
    match (alg_raw, val_raw) {
        (None, None) => Ok(None),
        (Some(alg_s), Some(val)) => {
            let alg = hash_alg_from_str(&alg_s)?;
            Ok(Some(ContentHash::new(alg, val)?))
        }
        (alg, val) => Err(StateError::CorruptData(format!(
            "partial content hash columns: alg={alg:?}, value_present={}",
            val.is_some()
        ))),
    }
}

fn validate_non_empty(field: &'static str, value: &str) -> Result<(), StateError> {
    if value.trim().is_empty() {
        return Err(StateError::InvalidArgument(format!(
            "`{field}` must not be empty"
        )));
    }
    Ok(())
}

fn validate_json_str(field: &'static str, value: &str) -> Result<(), StateError> {
    serde_json::from_str::<serde_json::Value>(value).map_err(|err| {
        StateError::InvalidArgument(format!("`{field}` is not valid JSON: {err}"))
    })?;
    Ok(())
}

fn u64_to_i64(field: &'static str, value: u64) -> Result<i64, StateError> {
    i64::try_from(value).map_err(|_| StateError::ValueOutOfRange {
        field,
        value: value.to_string(),
    })
}

fn usize_to_i64(field: &'static str, value: usize) -> Result<i64, StateError> {
    i64::try_from(value).map_err(|_| StateError::ValueOutOfRange {
        field,
        value: value.to_string(),
    })
}

fn i64_to_u64(field: &'static str, value: i64) -> Result<u64, StateError> {
    u64::try_from(value)
        .map_err(|_| StateError::CorruptData(format!("negative integer in `{field}`: {value}")))
}

fn i64_to_usize(field: &'static str, value: i64) -> Result<usize, StateError> {
    usize::try_from(value).map_err(|_| {
        StateError::CorruptData(format!("integer out of usize range in `{field}`: {value}"))
    })
}

fn current_unix_ms() -> i64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}
