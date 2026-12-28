# SumSync Spec — SQLite State, OS+Fencing Locks, Migrations & Crash Recovery (`sumsync-state`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.4.0, §7)  
> **Scope & Context:** Depends on `sumsync-model`; see [`model.md`](model.md), [`runner.md`](runner.md), & [`security.md`](security.md)

---

## 7. SQLite State, OS+Fencing Locks, Migrations & Crash Recovery (`sumsync-state`)

Enable on every connection:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### 7.1 Schema Versioning & Safe Migrations
- Track schema version via `PRAGMA user_version` + `schema_migrations` (`CURRENT_SCHEMA_VERSION = 2`).
- **Downgrade Guard:** Refuse to open DB when `user_version > CURRENT_SCHEMA_VERSION` (`StateError::NewerSchemaVersion`).
- **Pre-Migration Online Backup:** Before migrating `v -> v+1` on a pre-existing database (`v >= 1`, e.g. `v1 -> v2`), copy DB via SQLite online backup API to `state.db.bak.v<v>`, then apply forward migration inside a single `BEGIN IMMEDIATE` transaction.

### 7.2 Complete SQLite Schema (`v2`)

```sql
CREATE TABLE schema_migrations (
    version             INTEGER PRIMARY KEY,
    app_version         TEXT NOT NULL,
    applied_at_ms       INTEGER NOT NULL
);

CREATE TABLE jobs (
    job_id              TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    mode                TEXT NOT NULL,            -- 'two_way' | 'mirror' | 'update'
    compare_method      TEXT NOT NULL,
    conflict_policy     TEXT NOT NULL,
    symlink_policy      TEXT NOT NULL,
    verify_policy       TEXT NOT NULL,
    left_endpoint_json  TEXT NOT NULL,            -- Non-secret config ONLY (references keyring account_id)
    right_endpoint_json TEXT NOT NULL,
    filter_rules_json   TEXT NOT NULL,
    versioning_json     TEXT NOT NULL,
    safety_json         TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL
);

-- Monotonic fencing-token lease paired with mandatory OS exclusive file lock (`locks/<job_id>.lock`)
-- Row is retained on unlock (owner_id = NULL) so `fencing_token` NEVER resets or decreases.
CREATE TABLE job_locks (
    job_id              TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL DEFAULT 0,
    owner_id            TEXT,                     -- NULL when unlocked; "<hostname>:<pid>:<uuid>" when held
    acquired_at_ms      INTEGER,
    heartbeat_at_ms     INTEGER,
    lease_ttl_ms        INTEGER NOT NULL DEFAULT 30000
);

CREATE TABLE endpoint_cursors (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    delta_cursor        TEXT,                     -- OneDrive @odata.deltaLink
    root_item_id        TEXT,                     -- Canonical remote root item_id for top-down RelPath reconstruction
    root_fingerprint    TEXT,                     -- Detects swapped USB drive / remounted share
    last_full_scan_ms   INTEGER,
    PRIMARY KEY (job_id, side)
);

-- Maintained by `sumsync-runner` via `sumsync-state` (never touched directly by `sumsync-onedrive`)
CREATE TABLE remote_item_index (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                TEXT NOT NULL,            -- 'left' | 'right'
    item_id             TEXT NOT NULL,
    parent_id           TEXT,
    name                TEXT NOT NULL,
    rel_path            TEXT,                     -- NULL for out-of-scope ancestor chains tracked above root_item_id
    entry_json          TEXT NOT NULL,
    PRIMARY KEY (job_id, side, item_id)
);
CREATE INDEX idx_remote_item_path ON remote_item_index(job_id, side, rel_path);

-- Canonical 3-way sync baseline (updated ATOMICALLY per completed & verified action or action_group)
CREATE TABLE baseline_entries (
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    rel_path            TEXT NOT NULL,
    kind                TEXT NOT NULL,            -- 'file' | 'directory' | 'symlink'
    size_bytes          INTEGER NOT NULL,
    left_file_id        TEXT,
    right_file_id       TEXT,
    left_mtime_ms       INTEGER NOT NULL,
    right_mtime_ms      INTEGER NOT NULL,
    left_etag           TEXT,
    right_etag          TEXT,
    left_ctag           TEXT,
    right_ctag          TEXT,
    hash_alg            TEXT,
    hash_value          TEXT,
    symlink_target      TEXT,                     -- Populated when kind == 'symlink'
    synced_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (job_id, rel_path)
);

CREATE TABLE sync_runs (
    run_id              TEXT PRIMARY KEY,
    job_id              TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    fencing_token       INTEGER NOT NULL,
    started_at_ms       INTEGER NOT NULL,
    finished_at_ms      INTEGER,
    status              TEXT NOT NULL,            -- 'planned' | 'reconciling' | 'running' | 'completed' | 'aborted' | 'failed'
    unchanged_count     INTEGER NOT NULL DEFAULT 0,
    files_copied        INTEGER NOT NULL DEFAULT 0,
    files_moved         INTEGER NOT NULL DEFAULT 0,
    files_deleted       INTEGER NOT NULL DEFAULT 0,
    conflicts_count     INTEGER NOT NULL DEFAULT 0,
    bytes_transferred   INTEGER NOT NULL DEFAULT 0,
    error_summary       TEXT
);

-- Two-phase intent journal closing the FS/Cloud-vs-SQLite dual-write crash window
CREATE TABLE transfer_journal (
    run_id                  TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    op_index                INTEGER NOT NULL,
    op_id                   TEXT NOT NULL UNIQUE, -- UUID for deterministic temp & version naming
    action_group_id         TEXT,                 -- Links compound steps (e.g. ReplaceSubtree + Copy); baseline commits on group completion
    resumed_from_op_id      TEXT,                 -- Links adopted OneDrive upload session back to prior run's op_id without mutating old run
    fencing_token           INTEGER NOT NULL,
    rel_path                TEXT NOT NULL,
    action_json             TEXT NOT NULL,
    status                  TEXT NOT NULL,        -- 'pending' | 'in_progress' | 'reconcile_required' | 'resumable' | 'superseded' | 'reconciled' | 'done' | 'failed' | 'aborted'
    source_pre_state_json   TEXT,
    target_pre_state_json   TEXT,
    expected_size           INTEGER,
    expected_hash_alg       TEXT,
    expected_hash_value     TEXT,
    upload_session_url_enc  BLOB,                 -- AEAD envelope (Section 9.3); cleared on terminal status
    session_expires_ms      INTEGER,              -- Refreshed on EVERY chunk checkpoint from Graph expirationDateTime
    bytes_transferred       INTEGER NOT NULL DEFAULT 0,
    total_bytes             INTEGER NOT NULL DEFAULT 0,
    last_error              TEXT,
    updated_at_ms           INTEGER NOT NULL,
    PRIMARY KEY (run_id, op_index)
);
CREATE INDEX idx_journal_resumable ON transfer_journal(job_id, status, rel_path);
CREATE INDEX idx_journal_group ON transfer_journal(run_id, action_group_id);

-- By default, persists ONLY non-UnchangedBothSides and non-plain-ExcludedBySystemRule
-- decisions (unless verbose diagnostics requested); unchanged totals are recorded in
-- `sync_runs.unchanged_count`.
CREATE TABLE run_audit_events (
    run_id              TEXT NOT NULL REFERENCES sync_runs(run_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    rel_path            TEXT NOT NULL,
    decision_reason     TEXT NOT NULL,
    action_summary      TEXT,
    outcome             TEXT NOT NULL,            -- 'planned' | 'executed' | 'skipped' | 'conflict' | 'blocked' | 'failed'
    detail_json         TEXT,
    timestamp_ms        INTEGER NOT NULL,
    PRIMARY KEY (run_id, seq)
);

-- Added in schema v2 (Issue #189): auditable history of version snapshot restores.
-- Kept strictly isolated from `baseline_entries`, `sync_runs` (latest_run), and `conflicts list`.
CREATE TABLE version_restores (
    restore_id              TEXT PRIMARY KEY,     -- UUID
    job_id                  TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    side                    TEXT NOT NULL CHECK (side IN ('left', 'right')),
    version_folder          TEXT NOT NULL,
    source_run_id           TEXT NOT NULL,
    source_op_id            TEXT NOT NULL,
    source_timestamp_ms     INTEGER NOT NULL,
    source_rel_path         TEXT NOT NULL,        -- Canonical NFC RelPath
    dest_rel_path           TEXT NOT NULL,        -- Canonical NFC RelPath (equals source_rel_path unless --to)
    status                  TEXT NOT NULL CHECK (status IN ('completed', 'aborted', 'failed')),
    overwritten             INTEGER NOT NULL CHECK (overwritten IN (0, 1)),
    preserved_existing_path TEXT,                 -- Nullable path inside version_folder when preserved and kept
    bytes_written           INTEGER NOT NULL DEFAULT 0 CHECK (bytes_written >= 0),
    verified_hash_alg       TEXT CHECK (verified_hash_alg IS NULL OR verified_hash_alg IN ('blake3', 'quick_xor', 'sha256')),
    verified_hash_value     TEXT,
    journal_run_id          TEXT REFERENCES sync_runs(run_id) ON DELETE SET NULL,
    started_at_ms           INTEGER NOT NULL,
    finished_at_ms          INTEGER NOT NULL,
    error_summary           TEXT,                 -- Sanitized, secret-free summary when status != 'completed'
    CHECK ((verified_hash_alg IS NULL) = (verified_hash_value IS NULL))
);
CREATE INDEX idx_version_restores_job_recent
    ON version_restores(job_id, started_at_ms DESC, finished_at_ms DESC, restore_id DESC);
CREATE INDEX idx_version_restores_journal_run
    ON version_restores(journal_run_id)
    WHERE journal_run_id IS NOT NULL;
```

#### `version_restores` Fencing & Retention Rules
- **I12 Lease Fencing (`StateStore::record_version_restore`):** Executes inside `BEGIN IMMEDIATE`. When called with an active `JobLease` (vacating `--overwrite` restore), verifies `(job_id, owner_id, fencing_token)` via `job_locks` and refuses with `StateError::LeaseLost` without mutating SQLite if superseded; when called without a lease (non-vacating restore under Layer-1 `OsJobLock`), verifies `job_locks.owner_id IS NULL` and refuses with `StateError::JobLocked` without mutating SQLite if a foreign lease is active.
- **Maintenance Pruning (`StateStore::prune_history`):** Uses the same `RetentionPolicy` (default 90 days / 200 records per job) to prune old `version_restores` rows (returning `PruneStats { runs_deleted, restores_deleted }`), while **never** pruning a row whose `journal_run_id` still references a `sync_runs` row with any non-terminal `transfer_journal` row (`pending`, `in_progress`, `reconcile_required`, `resumable`). Pruning an eligible terminal `sync_runs` row clears `version_restores.journal_run_id` to `NULL` via `ON DELETE SET NULL`.

### 7.3 Two-Layer Mutual Exclusion: OS Exclusive Process Lock + Monotonic `fencing_token`
To eliminate the single-host split-brain race where a paused Process A resumes after its SQLite lease expires while Process B is running:
1. **Layer 1 — Kernel-Enforced OS Exclusive Lock (Acquired FIRST):**
   - Derive `<canonical_db_dir>/locks/<job_id>.lock` from the canonicalized `state.db` directory (`0600` on Unix; protected owner-only DACL on Windows) and acquire a non-blocking exclusive OS lock:
     - **Linux / macOS:** `flock(LOCK_EX | LOCK_NB)`
     - **Windows:** `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`
   - Hold the open file descriptor for the **entire duration** of the run. If another local process tries to run the same job while Process A is alive (even if Process A is paused by the OS scheduler or stalled on I/O), the kernel rejects Process B immediately with `RunnerError::JobAlreadyRunning`. If Process A crashes (`SIGKILL` / power loss), the OS kernel automatically releases the lock!
2. **Layer 2 — SQLite `job_locks` Lease + Monotonic `fencing_token` (Acquired SECOND):**
   - Once Layer 1's OS exclusive lock is held, any existing non-`NULL` `owner_id` in `job_locks` belongs to a dead local process and is **immediately superseded** (no waiting `lease_ttl_ms`): inside `BEGIN IMMEDIATE`, compute `max_seen = MAX(job_locks.fencing_token, MAX(sync_runs.fencing_token), MAX(transfer_journal.fencing_token))` for `job_id` (so a missing `job_locks` row can NEVER reset `fencing_token` behind existing run/journal history), reject non-integer or negative tokens (`StateError::CorruptData`), explicitly reject `max_seen == i64::MAX` (`StateError::ValueOutOfRange`), and issue `fencing_token = max_seen + 1` with `owner_id`, `acquired_at_ms`, `heartbeat_at_ms`.
   - Heartbeat runs off the Tokio worker thread via `spawn_blocking` bounded by `tokio::time::timeout` to the remaining lease TTL every `lease_ttl_ms / 3` (10s); failure, timeout, join error, or scheduling stall `elapsed >= lease_ttl_ms` (even if the DB call returns `Ok(())`) cancels all internal worker tasks immediately via `CancellationToken` (`RunnerError::LeaseLost`).
   - Every SQLite write verifies `(job_id, owner_id, fencing_token)` inside `BEGIN IMMEDIATE` (protecting against stale internal tasks or simulated lease takeover).
   - **Stale Lease Recovery (`clear_stale_lease`):** While holding Layer 1's `OsJobLock` (proving no local sync process is alive), administrative commands (`job delete --yes --force`, or `job delete` / `job update` once `lease_ttl_ms` has expired) may clear an orphaned `owner_id` (`owner_id = NULL`, `acquired_at_ms = NULL`, `heartbeat_at_ms = NULL`) while **preserving `fencing_token`** for monotonicity (**I12**).
3. **Release Order:** Clear `job_locks.owner_id = NULL` (preserving `fencing_token`) -> drop OS file lock.
4. **Scope Honesty:** Local OS lock + local SQLite `fencing_token` guarantees single-host split-brain exclusion. Running the same job concurrently from *multiple independent machines* against a shared remote is explicitly unsupported in the single-host core (`v0.1`–`v0.5`) and would require distributed lock coordination or server-side fencing tokens.

### 7.4 Transfer Journal Lifecycle, Startup Reconciliation, Compound Groups & Clean Resumable Handoff

#### Journal Status States
| Status | Meaning |
|---|---|
| `pending` | Planned, not yet started |
| `in_progress` | Actively executing under current `fencing_token` |
| `reconcile_required` | Set on startup for crashed `in_progress` ops or on uncertain-outcome endpoint errors (`Transient`, `Throttled`, ambiguous I/O) awaiting endpoint inspection |
| `resumable` | Interrupted chunked upload with valid, unexpired `upload_session_url_enc` available to be adopted |
| `superseded` | Prior run's `resumable` row cleanly adopted (or replaced) by a newer `sync_run` (old run history stays immutable!) |
| `reconciled` | Verified committed on endpoint during Startup Reconciliation; baseline updated |
| `done` | Completed and verified normally; baseline updated |
| `failed` | Terminal error; not auto-resumed |
| `aborted` | Rolled back / temp files cleaned; will be re-planned fresh if still needed |

#### Bulk Fenced Cancellation Abort (`bulk_abort_unstarted_ops`)
- When cooperative cancellation fires during execution, `StateStore::bulk_abort_unstarted_ops(lease, run_id, op_ids, deferred_aborted_entries, reason, now_ms)` verifies `(job_id, owner_id, fencing_token)` and that `run_id` is still active and owned by `lease` **once** inside `BEGIN IMMEDIATE` (aborting with `StateError::LeaseLost` without mutating SQLite if superseded — **I12**).
- In that single atomic SQLite transaction (avoiding thousands of per-op `PRAGMA synchronous = FULL` fsyncs on large plans), it transitions all remaining unstarted `'pending'` rows in `(run_id, job_id, fencing_token)` (or the caller-specified `op_ids` subset) to `'aborted'` (clearing `upload_session_url_enc` and `session_expires_ms`), and inserts any `deferred_aborted_entries` (validated as `Aborted` for `run_id` without upload session envelopes) via a single cached prepared statement.
- Prior-lease `'resumable'` rows and already started/terminal rows are never touched or overwritten (**I4d**).

#### Dual-Write Pre-Commit Hash Persistence & Uncertain Outcome Transitions
- During `Copy` execution, `PreCommitHook` persists the computed source content hash onto the active `in_progress` `transfer_journal` row via fenced `StateStore::set_journal_expected_hash` strictly **before** target atomic commit (under `StreamHash` / `VerifyReadBack`). This ensures Case A recovery can verify exact committed bytes on target and reconstruct the source side of `baseline_entries` from `source_pre_state` even if the source file is modified or deleted after a crash (**I3**).
- Uncertain-outcome endpoint errors (`StorageError::Transient`, `StorageError::Throttled`, ambiguous I/O), non-`LeaseLost` `StateError` failures after endpoint mutation (e.g. `SQLITE_BUSY` / `SQLITE_FULL` during `checkpoint_upload_progress` or `complete_journal_op_with_baseline`), and any failed `best_effort_restore_victim` (where a victim was moved into `.sumsync-versions` and not confirmed restored) transition the active `in_progress` row directly to `reconcile_required` (preserving `expected_hash`, `upload_session_url_enc`, and `session_expires_ms`) rather than guessing `aborted` or `failed`.
- On `!preserves_mtime` endpoints, `exec_move` persists any known baseline content hash onto the active `in_progress` `transfer_journal` row via `set_journal_expected_hash` before moving, enabling Case A verification when server-side move resets `mtime_ms`.

#### Startup Reconciliation Decision Matrix (Pre-Scan Recovery)
On job startup (under OS lock + `fencing_token`), any interrupted `in_progress` rows from prior leases are transitioned to `reconcile_required` and resolved together with any previously marked `reconcile_required` rows and incomplete compound groups before scanning:

- **Pre-step — Stranded `.sumsync.swap.*` / `.sumsync.case.*` Recovery:** Execute strictly before `cleanup_temp_files` or fresh scanning. Match stranded swap/case staging paths against `reconcile_required` `Move` rows and incomplete swap groups (including groups where evacuation Leg 1 completed `done` before a crash prevented Leg 2 `pending` from starting):
  - For a `reconcile_required` move whose staging path exists, if destination is absent and the staging entry matches `expected_source` (ignoring move-rotated `etag`), complete the intended rename and advance to **Case A** (for standalone/final-step moves);
  - Otherwise (destination already exists, move cannot complete safely, or the move belongs to an incomplete compound group with un-landed follow-up steps), roll back the staging entry no-clobber (`ExpectedEntryState::absent()`) to its original path when the original slot is vacant and fall into **Case B** (for an incomplete swap group whose Leg 1 completed `done` and original slot is already occupied by another completed swap leg, complete `swap -> dest` no-clobber if `dest` is vacant and matches `expected_source`);
  - If neither destination nor original slot is vacant, leave the staging entry untouched (never clobbering) and emit a recovery audit event;
  - Generic `cleanup_temp_files` MUST NEVER delete `.sumsync.swap.*` or `.sumsync.case.*`.

| Outcome | Applies When | Recovery Action |
|---|---|---|
| **Case A — Committed on Target** | Target matches expected post-state (`expected_size` + `expected_hash` for `Copy`, destination matches `expected_source` & source absent for `Move` — on `!preserves_mtime` endpoints relaxing exact `mtime_ms` equality in favor of verified content hash, and for half-completed non-atomic file moves where `src_now == expected_source` and `dst_now` matches `src_now` by `Blake3` hash, conditionally deleting `src_now` before committing — target absent for `Delete`, dir/symlink present for `CreateDir`/`CreateSymlink`) | Mark row `reconciled`, clear `upload_session_url_enc = NULL`, clean op-scoped temp files, and update `baseline_entries` (using `source_pre_state` for the source side so post-crash source edits/deletions are never lost; or commit full `action_group_id` in one atomic transaction once the final step of the group is verified). |
| **Case B — Uncommitted / External Edit** | (1) Target still matches `target_pre_state`, target slot is vacant with a versioned victim at `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>`, or `.sumsync.tmp.<job8>.<op_id>` remains; OR (2) on an atomic endpoint (`supports_atomic_rename == true`), target matches NEITHER `target_pre_state` NOR expected post-state (external concurrent edit during crash). | For (1): restore any versioned victim no-clobber (`ExpectedEntryState::absent()`) when the target slot is vacant (and on endpoints whose move rotates server-assigned metadata such as `!preserves_mtime`, `etag`, `ctag`, or `file_id`, Startup Reconciliation — **never** incomplete transfers during execution, preserving **I4a** — refreshes ONLY the restored side's metadata fields on an existing `baseline_entries` row, strictly requiring a verified `baseline.hash` match for `EntryKind::File` and failing closed when `baseline.hash` is `None` or mismatches, requiring `baseline.symlink_target == restored.symlink_target` for `EntryKind::Symlink`, and re-verifying the fenced lease — leaving `size`, `hash`, and the opposite side untouched so **I3** produces zero false conflicts), clean `.sumsync.tmp.<job8>.<op_id>` (unless preserving a valid unexpired `upload_session_url_enc` as `resumable`), mark `aborted` (or `resumable`), and otherwise leave `baseline_entries` untouched. For (2): do NOT mutate target or baseline (and do NOT clobber target with any versioned victim); clean temp file, mark `aborted`, and let the next fresh scan surface a normal conflict. |
| **Case C — Non-Atomic Overwrite Interrupted Mid-Write** | `!supports_atomic_rename` AND an overwriting `Copy` crashed mid-write leaving target matching NEITHER `target_pre_state` NOR expected post-state. | If versioning copy exists at `<version_root>/<ts>_<run_id>/<op_id>/<rel_path>`: **preserve** any unrecognized live target (`v2` partial or concurrent external write `v3`) by moving it no-clobber into a collision-free slot `<version_root>/<ts>_case-c-<uuid>/<op_id>/<rel_path>` (never deleting it!), emit an `AuditOutcome::Conflict` recovery audit event (`startup_reconciliation:case_c_preserved_target`), and restore the backup back to `rel_path` (with Startup Reconciliation — **never** incomplete transfers, **I4a** — refreshing ONLY the restored side's endpoint-assigned metadata fields on an existing `baseline_entries` row, strictly requiring verified `baseline.hash` match for `EntryKind::File` and failing closed if `None`/mismatch, `baseline.symlink_target == restored.symlink_target` for `EntryKind::Symlink`, and fenced lease verification, never altering `size`, `hash`, or the opposite side), clean temp files, mark `aborted`, and otherwise keep `baseline_entries` untouched so the next fresh plan retries cleanly with zero data loss and zero false conflicts (**I2**/**I3**). If `PermanentDelete` + `allow_non_atomic_overwrite = true` (no backup exists): do NOT mutate target, mark `failed`, keep `baseline_entries` untouched, and emit an explicit recovery audit event rather than guessing which version won. |

#### Compound Group (`action_group_id`) Crash-Recovery Rule
- When operations belong to an `action_group_id` (e.g., `ReplaceSubtree + Copy/CreateSymlink`, `PreReplaceDelete + Create/Copy`, `KeepBothRename`, grouped 2-step `case_only` rename + overwrite, or swap cycles including directory swaps):
  1. Each step writes its own `transfer_journal` row sharing `action_group_id`.
  2. `baseline_entries` for the group MUST NOT be updated until the **final step** of the group completes and passes verification — then all baseline deletions and upserts for the group commit in **one atomic SQLite transaction**.
  3. If a crash happens mid-group: Startup Reconciliation inspects the whole group. If all steps up to and including the final step are verified landed (**Case A**), it commits the entire group's baseline mutations in one atomic SQLite transaction. Otherwise (**Case B**), it aborts incomplete steps, keeps `baseline_entries` intact (except forgetting ONLY old target paths irreversibly deleted without a backup — either under `VersioningPolicy::PermanentDelete` by an already-executed `PreReplaceDelete` or `ReplaceSubtree` pre-step, or empty directories deleted directly under `!supports_dir_move` `ReplaceSubtree` fallback — when confirmed absent on `target_side` after restore, committed atomically with aborting the group so the next fresh scan never misclassifies SumSync's own pre-replace delete as a concurrent target deletion / `ModifyDelete` false conflict or silently deletes the replacement under `PreferLeft`/`PreferRight`, upholding **I2**/**I3** — never upserting unverified replacement state), restores any versioned victims no-clobber when the target slot is vacant (e.g. `ReplaceSubtree` / `PreReplaceDelete` backups from `<version_root>/<ts>_<run_id>/<op_id>/...`, keeping backups safe in `.sumsync-versions` if the slot is no longer vacant and never falling through from `supports_dir_move == true` to leaf restoration), and rolls back completed pre-steps no-clobber where safe (removing newly created empty `CreateDir` directories deepest-first, rolling back `KeepBothRename` loser moves when the original slot is vacant and conflict copy has not reached the winner, grouped `case_only` moves when target still holds unchanged `expected_source`, and stranded swap evacuations) so the next fresh scan converges with zero data loss and zero false conflicts (**I3**).

#### Clean Resumable Upload Adoption Across Runs
- Expired `resumable` rows (`now_ms >= session_expires_ms`) are aborted cleanly (`upload_session_url_enc = NULL`) during Startup Reconciliation.
- When a new `sync_run` (`new_run_id`, `new_fencing_token`) executes a planned `Copy` for `(job_id, rel_path)`, it checks for the latest `status = 'resumable'` row for `(job_id, rel_path)` lazily right before starting that operation (so cancelling an earlier op never destroys a valid `resumable` session for a later planned file):
  - **If direction `(from, to)` and `source_pre_state` match current source AND `now_ms < session_expires_ms`:**
    1. Decrypt `upload_session_url_enc` (using old row's full Section 9.3 AAD: `version || key_id || job_id || old_run_id || old_op_id`), and on live cloud endpoints (`v0.3+`) verify via `GET uploadUrl` -> `nextExpectedRanges`.
    2. Create a **brand-new** `transfer_journal` row in `new_run_id` (`new_op_id`, `new_fencing_token`, **`resumed_from_op_id = old_op_id`**), re-encrypting the session URL under the new row's Section 9.3 AAD (`version || key_id || job_id || new_run_id || new_op_id`).
    3. Mark the old row `status = 'superseded'` and clear `old.upload_session_url_enc = NULL` in the same SQLite transaction (never mutating the old run's `fencing_token` or run summary!).
    4. Resume uploading chunks from `bytes_transferred`, hashing prefix `[0..bytes_transferred)` + remaining stream for full-file verification and updating `session_expires_ms` and `bytes_transferred` on the **new** row at every chunk checkpoint!
  - **If expired, `HTTP 404`, source changed, unseal failed, or no longer in plan (on non-cancelled runs):** best-effort `DELETE uploadUrl` (when supported), clear `upload_session_url_enc = NULL`, and mark the old row `'aborted'`.

### 7.5 `BaselineEntry` Consistency & Update Rules
`baseline_entries` represents ONLY the **last verified, mutually consistent state** across both sides:
- **Updated ONLY on:** verified `Copy`/`Move`/`CreateDir`/`CreateSymlink`, completed `action_group_id` (`ReplaceSubtree + Copy`), `RecordBaselineOnly`, completed `Delete`, `ForgetBaseline`, `RefreshFileIdOnly` (updates `file_id` only), **Startup Reconciliation** victim-restore metadata refresh (never during incomplete transfers / `best_effort_restore_victim`, preserving **I4a** — updates ONLY the restored side's `mtime_ms`/`file_id`/`etag`/`ctag` after verifying `kind`, `size`, verified `baseline.hash` match for `EntryKind::File` failing closed when `None` or mismatched, `baseline.symlink_target == restored.symlink_target` for `EntryKind::Symlink`, and fenced lease validity **I12**, without altering `size`, `hash`, or the opposite side), or Startup Reconciliation forgetting old baseline rows whose target entries were irreversibly deleted under `VersioningPolicy::PermanentDelete` by an interrupted `PreReplaceDelete`/`ReplaceSubtree` pre-step (delete-only; never upserting unverified state).
- **NEVER updated on:** unresolved `Conflict`, failed `VerifyPolicy`, `SkippedConcurrentModification`, incomplete `action_group_id` upserts, partial transfer, `PlanIssue` block, or single-side unpropagated mutation.
