# SumSync Spec — CLI Surface (`sumsync-cli`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.4.0, §11)  
> **Scope & Context:** Headless, automation-ready CLI frontend; see [`../SPEC.md`](../SPEC.md) & [`runner.md`](runner.md)

---

## 11. CLI Surface (`sumsync-cli`)

```bash
# Create, list, inspect, update, and safely delete local sync jobs
# (Mirror requires explicit --confirm-mirror-destructive in scripts)
sumsync job create "Home-Backup" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/backup/Docs \
  --exclude "**/node_modules/**" --exclude "**/.git/**" \
  --versioning trash:30d
sumsync job list
sumsync job show "Home-Backup"
sumsync job update "Home-Backup" --exclude "**/node_modules/**" --exclude "**/*.tmp" --max-delete-count 100
sumsync job delete "Home-Backup" [--yes] [--force] [--json]

# Dry-run diff preview (default safe workflow; supports --json)
sumsync plan "Home-Backup" [--concurrency <N>] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--progress <auto|bar|plain|never>]
sumsync plan "Home-Backup" --json

# Execute planned sync (--force-delete-override and --confirm-empty-root are interactive-only and forbidden with --non-interactive or non-TTY stdin)
sumsync sync "Home-Backup" [--concurrency <N>] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--progress <auto|bar|plain|never>]

# Inspect audit trail, conflicts, and version snapshots (v0.2+)
sumsync audit <run-id> --json
sumsync conflicts list "Home-Backup" [--run-id <run-id>] [--json]
sumsync conflicts resolve "Home-Backup" <path> --choose <left|right|keep-both|newer> [--concurrency <N>] [--non-interactive] [--force-delete-override] [--json]
sumsync conflicts resolve "Home-Backup" --all --choose <left|right|keep-both|newer> [--concurrency <N>] [--non-interactive] [--force-delete-override] [--json]
sumsync versions list "Home-Backup" [--side <left|right>] [--path <rel-path>] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <PATH>] [--keyfile <PATH>] [--json]
sumsync versions restore "Home-Backup" <rel-path> [--side <left|right>] [--run-id <run-id>] [--op-id <op-id>] [--to <dest-rel-path>] [--overwrite] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <PATH>] [--keyfile <PATH>] [--json]
sumsync versions history "Home-Backup" [--side <left|right>] [--path <rel-path>] [--status <completed|aborted|failed>] [--limit <N>] [--json]
sumsync versions history "Home-Backup" --restore-id <restore-id> [--json]

# Authenticate Microsoft account (v0.3+: PKCE or --device-code)
sumsync auth login onedrive --name home
sumsync auth login onedrive --name work --tenant <tenant-id> --client-id <optional-byo-id>
sumsync auth login onedrive --name server --device-code
sumsync auth status [--name <name>] [--provider onedrive] [--json]
sumsync auth logout onedrive --name home [--json]

# Manage NAS/cloud remote profiles (SFTP, WebDAV, S3, SMB2/3; secrets via hidden prompt or piped stdin only)
sumsync remote add sftp --name home-nas --host nas.local --user backup --key ~/.ssh/id_ed25519 [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>]
sumsync remote add webdav --name nextcloud --url https://cloud.example.com/remote.php/dav/files/alice --user alice --password-stdin [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>]
sumsync remote add s3 --name archive --bucket my-bucket --region us-east-1 --access-key-id <id> --secret-stdin [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>]
sumsync remote add smb --name home-nas --host nas.local --share data --user backup --password-stdin [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>]
sumsync remote list [--protocol sftp|webdav|s3|smb] [--json]
sumsync remote show home-nas [--json]
sumsync remote test home-nas [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--json]
sumsync remote remove home-nas [--force] [--json]

# Unattended scheduled runs (invoke via systemd timers, cron, launchd, or Windows Task Scheduler)
sumsync sync "Home-Backup" --non-interactive --json
```

> **Exclude Glob Semantics:** `--exclude "**/node_modules/**"` excludes the directory `node_modules` at any depth **and its entire subtree** — the bare directory itself is never created on the target endpoint, even when empty (the directory-only derived match documented in `docs/specs/model.md` §3.3). File-level semantics are unchanged: a plain *file* is only excluded when it literally matches the pattern.

### 11.1 Safe Job Deletion (`sumsync job delete`)

```bash
sumsync job delete <job> [--yes] [--force] [--json]
```

- **Target Resolution:** Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `plan`, and `sync`). Fails with `JobNotFound` if no matching job exists without creating a lock file.
- **Metadata-Only Guarantee:** Deletes **only** the `jobs` row and its cascaded SQLite state (`job_locks`, `endpoint_cursors`, `remote_item_index`, `baseline_entries`, `sync_runs`, `transfer_journal`, `run_audit_events`, `version_restores`). It MUST NEVER modify or delete files on Left/Right endpoints or `.sumsync-versions` snapshots.
- **Mutual Exclusion & Lock Cleanup (never bypassed by `--force`):**
  1. Acquires the Layer-1 kernel-enforced OS exclusive lock (`<canonical_db_dir>/locks/<job_id>.lock`) **before** inspecting recovery state, prompting, or deleting. Fails immediately with `RunnerError::JobAlreadyRunning` if another process holds the OS lock.
  2. Re-verifies the job row exists under the OS lock and checks `job_locks.owner_id`: fails cleanly with `StateError::JobLocked` if an unexpired SQLite lease is held without `--force`. While holding the OS lock (proving no local sync process is alive), an expired stale lease (or any orphaned SQLite lease when `--force` is passed) is cleared safely via `StateStore::clear_stale_lease` (preserving `fencing_token` monotonicity) right before `StateStore::delete_job` commits, preventing permanent wedging when a local root disappears after a crash.
  3. Only after `StateStore::delete_job` commits successfully, releases and closes the OS lock handle and removes `locks/<job_id>.lock` (ignoring `NotFound`). On refusal or error, the lock file is released without unlinking.
- **Crash-Recovery Guard (`--force`):**
  - Inspects `transfer_journal` for unfinished recovery rows in statuses `in_progress`, `reconcile_required`, or `resumable`.
  - If any exist and `--force` is NOT passed, refuses deletion with an actionable diagnostic warning stating the per-status counts, warning that deletion discards recovery state for potentially stranded `.sumsync.swap.*` / `.sumsync.case.*` files or resumable upload sessions, and recommending `sumsync sync <job>` to reconcile or `--force` to discard recovery state.
- **Confirmation Guard (`--yes`):**
  - Unless `--yes` is passed, requires interactive TTY confirmation (`yes`), clearly stating that deletion permanently wipes the job's 3-way baseline and audit history while leaving endpoint files and `.sumsync-versions` snapshots untouched (and calling out discarded recovery rows if `--force` is active).
  - Fails closed when stdin is not a TTY and `--yes` is omitted (never bypassed by `--force`).
  - Interrupt signals (`SIGINT`/`SIGTERM`) cancel the interactive prompt cooperatively, releasing the OS lock cleanly without deleting the job or unlinking the lock file.
- **Structured Output (`--json`):** Emits a `JobDeleteReport` JSON object containing `job_id`, `job_name`, `deleted`, `endpoint_files_touched` (`false`), `baseline_entries_removed`, `sync_runs_removed`, `version_restores_removed`, `discarded_recovery_entries`, `forced`, and `lock_file_removed`.

### 11.2 Safe Job Updates (`sumsync job update`)

```bash
sumsync job update <job> [options] [--json]
```

- **Target Resolution & Patch Semantics:**
  - Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `job delete`, `plan`, and `sync`). Fails with `JobNotFound` without creating a lock file if no matching job exists.
  - Applies **patch semantics**: only explicitly provided flags are updated; all unspecified policy, safety, and filter fields retain their persisted values.
  - Rejects no-op invocations where no mutable update flag is supplied before opening the state store or acquiring locks.
- **Allowed Mutable Fields:**
  - **Rename:** `--name <new-name>` (non-empty; unique-name validation enforced).
  - **Sync Policies:** `--mode <two-way|mirror|update>`, `--compare <hash-if-available|time-and-size|content-hash-always>`, `--conflict <mark-for-review|keep-both-rename|prefer-left|prefer-right|prefer-newer-mtime>`, `--symlink <skip|follow|preserve-if-supported>`, `--verify <stream-hash|verify-read-back|size-only>`, `--versioning <trash:<N>d|trash:<folder>:<N>d|permanent|recycle-bin>`.
  - **Safety Policy:** `--max-delete-count <COUNT>`, `--max-delete-percent <PERCENT>` (percent breaker enforced only when the baseline has >= 20 entries; see `docs/specs/engine.md` §6.6), `--no-delete-limits` (conflicts with `--max-delete-count` / `--max-delete-percent`), `--allow-unattended-deletes` / `--no-allow-unattended-deletes`, and `--allow-non-atomic-overwrite` / `--no-allow-non-atomic-overwrite`.
  - **Filter Rules:** `--include <GLOB>` (repeatable; replaces current include list) / `--clear-includes`, `--exclude <GLOB>` (repeatable; replaces current exclude list) / `--clear-excludes`, `--min-size <BYTES>` / `--clear-min-size`, and `--max-size <BYTES>` / `--clear-max-size`. Updating filters post-baseline preserves existing `baseline_entries`; excluded entries remain protected under `ExcludedByUserFilter` (`docs/SPEC.md` §13).
- **Safety Guards:**
  - **Immutable Endpoints:** `--left` and `--right` endpoints MUST NOT be accepted or modified by `sumsync job update`. Changing endpoint roots while retaining `baseline_entries` / `endpoint_cursors` would corrupt 3-way diff semantics; users must create a new job instead.
  - **Mutual Exclusion:**
    1. Acquires the Layer-1 kernel-enforced OS exclusive lock (`<canonical_db_dir>/locks/<job_id>.lock`) **before** checking active leases, prompting, or updating. Fails immediately with `RunnerError::JobAlreadyRunning` if another process holds the OS lock.
    2. Re-reads the job row under the OS lock and checks `job_locks.owner_id`: fails cleanly with `StateError::JobLocked` if an unexpired SQLite lease is held (also enforced atomically inside `StateStore::update_job`). While holding the OS lock (proving no local sync process is alive), an expired stale lease left behind by a crash is cleared safely via `StateStore::clear_stale_lease` (preserving `fencing_token` monotonicity) right before `StateStore::update_job` commits.
    3. Releases the OS lock handle on completion without unlinking the lock file (unless the job row was confirmed absent under the lock).
  - **Pre-Write Validation:** Validates `--versioning`, non-empty `--name`, duplicate target name, and `JobConfig::validate()` (glob compilation, size range `min_size <= max_size`, delete percentage `0.0..=100.0`, versioning folder/retention) **before** prompting or persisting.
  - **Destructive Mode Confirmation:** Switching `--mode` from `two-way` or `update` to `mirror` MUST enforce the same confirmation guard as `sumsync job create`: pass `--confirm-mirror-destructive` in non-interactive/scripted usage (or when `--non-interactive` is set, which fails closed without prompting), or confirm interactively on a TTY (`yes`, cooperatively cancellable via `SIGINT`/`SIGTERM`). Updates on a job already in `mirror` mode do not re-prompt.
- **Structured Output (`--json`):** Emits the updated `JobShowReport` JSON object (same schema as `sumsync job create --json` and `sumsync job show --json`), reflecting the persisted `JobRecord`, endpoint URIs, `baseline_entries`, and `latest_run`.

### 11.3 Conflict Inspection & Targeted Resolution (`sumsync conflicts list` / `resolve`)

```bash
sumsync conflicts list <job> [--run-id <run-id>] [--json]
sumsync conflicts resolve <job> <path> --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
sumsync conflicts resolve <job> --all --choose <left|right|keep-both|newer> [--non-interactive] [--force-delete-override] [--json]
```

#### Listing Unresolved Conflicts (`sumsync conflicts list`)

- **Target Resolution (Read-Only):** Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `plan`, and `sync`). Fails with `RunnerError::JobNotFound` without acquiring write locks or creating lock files if no matching job exists.
- **Run Selection & Ownership Validation:**
  - When `--run-id <run-id>` is omitted, reads `AuditOutcome::Conflict` rows from the most recent `sync_runs` record for `<job>` (ordered by `fencing_token DESC, started_at_ms DESC, run_id DESC`). If the job has no persisted runs yet, returns an empty conflict list cleanly with `run_id: null` and `run: null`.
  - When `--run-id <run-id>` is provided, validates that `<run-id>` exists (`RunnerError::RunNotFound`) AND belongs to `<job>` (`RunnerError::RunJobMismatch`), then reads its `AuditOutcome::Conflict` rows from `run_audit_events`.
- **Human-Readable & Structured Output (`--json`):**
  - Human-readable text displays the job identity, target run metadata, conflict count, and for each conflict: relative path, conflict kind/reason, and both sides' metadata (`kind`, `size`, `mtime_ms`, `hash`, `symlink_target`, or `(absent)`).
  - `--json` emits a `ConflictListOutcome` JSON object containing:
    - `job_id`: string
    - `job_name`: string
    - `run_id`: string or `null`
    - `run`: persisted `SyncRun` object or `null`
    - `conflicts`: array of `ListedConflict` objects (`seq`, `path`, `kind`, `reason`, `left`, `right`, `timestamp_ms`)

#### Targeted & Bulk Resolution (`sumsync conflicts resolve`)

- **Upfront Argument & Flag Validation (before opening locks or touching endpoints):**
  - Exactly one target selector MUST be supplied: either `<path>` OR `--all`. Passing both `<path>` and `--all`, or passing neither, is rejected as a usage error.
  - `--choose <left|right|keep-both|newer>` is required and maps to `PreferLeft`, `PreferRight`, `KeepBothRename`, and `PreferNewerMtime` respectively.
  - `<path>` is validated and NFC-normalized via `RelPath::new` (rejecting empty paths, leading/trailing `/`, `.`/`..` traversal segments, and NUL bytes).
  - `--force-delete-override` is interactive-only and MUST be rejected when combined with `--non-interactive` or non-TTY stdin (`effective_non_interactive = args.non_interactive || !io::stdin().is_terminal()`). `sync` and `plan` enforce the same non-TTY detection, defaulting unattended runs to `allow_unattended_deletes: false` and rejecting interactive-only `--force-delete-override` / `--confirm-empty-root` (**I8**, §6.6).
- **Two-Layer Locking, Startup Reconciliation & Live Conflict Verification:**
  1. Resolves `<job>` by unique name first, then `job_id`.
  2. Acquires full two-layer mutual exclusion (Layer-1 kernel-enforced `OsJobLock` + Layer-2 monotonic SQLite `fencing_token` lease + heartbeat; fails immediately with `RunnerError::JobAlreadyRunning` if locked, and aborts with `RunnerError::LeaseLost` if the lease is superseded).
  3. Runs full Startup Reconciliation (`reconcile_startup_state`) strictly under lock before scanning.
  4. Performs a fresh endpoint scan + bounded two-pass hash comparison under lock using `ConflictPolicy::MarkForReview` to discover the live set of active conflicts.
  5. Evaluates `SafetyViolation::PossibleUnmountedRoot` on the live scan before declaring zero conflicts (Invariant **I8**).
  6. For `<path>`: verifies `<path>` is currently in conflict on live endpoints. If already resolved or absent, fails closed with `RunnerError::ConflictNotFound` without overwriting the latest run's conflict history (if Startup Reconciliation emitted recovery audit events, those events plus the live conflicts are persisted on an `aborted` run before returning `ConflictNotFound`).
  7. For `--all`: if zero live conflicts exist, records a clean `completed` run with `conflicts_count = 0` and exits `0`.
- **Scoped Execution, Compound Groups & Preserving Sibling Conflicts / Ties:**
  - Plans and executes **only** the actions needed to resolve the selected conflict(s) under `--choose`, while evaluating full snapshots so occupied paths, post-plan case collisions (Invariant **I6**), unreadable/excluded subtree barriers (Invariant **I10**), and empty-root detection remain exact.
  - Includes required ancestor `CreateDir` ops (e.g., recreating deleted parent directories when restoring a `ModifyDelete` file), compound `action_group_id` steps (`ReplaceSubtree + Copy`, `PreReplaceDelete + CreateDir`, `KeepBothRename`), and descendant actions (e.g., `TypeMismatch` `File <-> Dir` or `DeleteModifySubtree` resolution).
  - Skips heuristic rename pairing (Step 3) so unrelated non-conflict files are never moved or mutated, and preserves valid prior `resumable` upload sessions for paths outside the selected conflict scope.
  - **Equal-Mtime Tie Preservation (`--choose newer`):** When `|left.mtime_ms - right.mtime_ms| <= mtime_tolerance_ms` (or for `ModifyDelete` / `DeleteModifySubtree` where one side has no mtime), NEVER silently picks a winner; leaves both sides and baseline untouched, records the conflict under `unresolved_selected_paths` and `remaining_conflicts`, and keeps it visible in `run_audit_events`.
  - **Unidirectional `Mirror` Mode Safety:** Because `Mirror` jobs never mutate `Left`, resolving a `Mirror` `DeleteModifySubtree` conflict (caused by an excluded or unreadable descendant vetoing `ReplaceSubtree`) with `--choose right`, `--choose keep-both`, or `--choose newer` preserves the conflict and its nested directories untouched without deleting on `Right` or mutating `Left`; `--choose left` on an individual non-excluded child deletes that child on `Right` (subject to versioning and safety guardrails) while preserving the root's excluded/unreadable veto.
  - **Sibling Conflict & Failure Visibility:** Every unselected unresolved conflict — plus any selected conflict that remained unresolved (equal-mtime tie, blocking `PlanIssue`, `SafetyBlocked`, concurrent modification skip, cancellation, or execution failure) — remains untouched on endpoints and is recorded as `AuditOutcome::Conflict` in `run_audit_events` for the new run so subsequent `sumsync conflicts list` calls continue to surface it accurately.
  - **Safety Circuit Breakers & Versioning:** Enforces standard `SafetyPolicy` guardrails (`max_delete_count`, `max_delete_percent`, `block_if_root_empty`, `allow_unattended_deletes`, `allow_non_atomic_overwrite`, interactive-only `--force-delete-override`) scoped to the selected resolution's planned deletes, collision-free versioning before destructive ops, two-sided TOCTOU guards, post-copy verification, and post-run retention cleanup on clean completion.
- **Structured Output (`--json`) & Exit Status:**
  - `--json` emits a `ConflictResolveOutcome` JSON object containing:
    - `job_id`, `job_name`, `selection` (`{"path": "..."}` or `"all"`), `choice` (`"left" | "right" | "keep_both" | "newer"`)
    - `selected_conflicts`: array of matched conflict `RelPath`s
    - `resolved_paths`: array of selected conflict `RelPath`s resolved in this run
    - `unresolved_selected_paths`: array of selected conflict `RelPath`s preserved unresolved
    - `remaining_conflicts`: array of all remaining `Conflict` objects (with both sides' metadata)
    - `run`: persisted `SyncRun` record
    - `plan`: scoped `DiffPlan`
    - `actions_executed`, `actions_skipped_concurrent`, `actions_failed`, `versions_pruned`, `history_runs_pruned`
  - Exits `0` when the run finishes with `status = completed` (including clean equal-mtime tie preservation under `--choose newer` and zero-conflict `--all` runs); exits non-zero on invalid flags, `JobNotFound`, `ConflictNotFound`, `JobAlreadyRunning`, `LeaseLost`, `SafetyBlocked`, cancellation, or `failed`/`aborted` runs.

### 11.4 Version Snapshot Inspection, Atomic Restore & Restore History (`sumsync versions list` / `restore` / `history`)

```bash
sumsync versions list <job> [--side <left|right>] [--path <rel-path>] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <PATH>] [--keyfile <PATH>] [--json]
sumsync versions restore <job> <rel-path> [--side <left|right>] [--run-id <run-id>] [--op-id <op-id>] [--to <dest-rel-path>] [--overwrite] [--connect-timeout <SECS>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <PATH>] [--keyfile <PATH>] [--json]
sumsync versions history <job> [--side <left|right>] [--path <rel-path>] [--status <completed|aborted|failed>] [--limit <N>] [--json]
sumsync versions history <job> --restore-id <restore-id> [--json]
```

- **Version Root Resolution:**
  - Uses `folder_name` when the job's `versioning` policy is `MoveToTrashFolder { folder_name, .. }`.
  - Falls back to `DEFAULT_VERSIONS_FOLDER` (`.sumsync-versions`) when the job's current policy is `OsRecycleBin` or `PermanentDelete`, allowing inspection and safe restore/overwrite of historical `.sumsync-versions` snapshots without risking silent data loss.
- **Full Local, Remote & OneDrive Endpoint Support:**
  - Works uniformly across Local (`local://`), OneDrive (`onedrive://`), and NAS/Cloud (`sftp://`, `smb://`, `s3://`, `webdav://`) endpoints, including mixed Local ↔ Remote / OneDrive and Remote ↔ Remote jobs.
  - Pure Local ↔ Local jobs (and mixed jobs restricted via `--side <local-side>`) stay on the fast local path and NEVER open the OS keyring, encrypted vault, or account/remote registries.
  - When any scanned side is remote or OneDrive, endpoints are constructed with `SymlinkPolicy::Skip` (strict no-follow regardless of the job's sync symlink policy) and routed through `list_endpoint_versions` / `restore_endpoint_version`, honoring `--connect-timeout`, `--request-timeout`, `--max-retries`, `--vault`, and `--keyfile` plus cooperative `SIGINT`/`SIGTERM` cancellation.

#### Listing Version Snapshots (`sumsync versions list`)

- **Target Resolution (Read-Only):** Resolves `<job>` by unique job name first, then by `job_id` (consistent with `job show`, `conflicts list`, `plan`, and `sync`). Fails with `RunnerError::JobNotFound` without acquiring write locks or creating lock files if no matching job exists.
- **Argument & Filter Semantics:**
  - `--side <left|right>` limits scanning to a single endpoint side (the opposite endpoint does not need to be mounted or reachable). When omitted, scans both endpoints.
  - `--path <rel-path>` is validated and NFC-normalized upfront via `RelPath::new` (rejecting empty paths, leading/trailing `/`, empty segments, `.`/`..` traversal segments, and NUL bytes). Matches snapshots whose canonical `rel_path` equals `<rel-path>` OR is a strict segment-boundary descendant of `<rel-path>` (`rel_path.is_descendant_of(&filter)`).
- **Scoped Traversal, Canonical-Root & Symlink Containment:**
  - On remote and OneDrive endpoints, walks **only** `<version_folder>` via `StorageEndpoint::stat` + `StorageEndpoint::list_dir` with cooperative cancellation (zero full-root `scan(None)` calls, supporting delta-capable OneDrive endpoints and large remote trees cleanly).
  - On local endpoints, canonicalizes each scanned endpoint root (`StorageError::RootUnavailable` if the endpoint root itself is missing/unmounted).
  - If `<version_folder>` does not exist, returns zero snapshots for that side cleanly.
  - If `<version_folder>` is a symlink/Windows reparse point or resolves outside the canonical root, fails closed with `StorageError::PermissionDenied`.
  - Walks `<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` strictly without following symlinks or reparse points:
    - Skips non-matching bucket names, symlink/reparse-point `<run_bucket>` or `<op_id>` entries, and any directory escaping the version root.
    - Never descends into symlinked entries inside `<op_id>/`; reports them as `kind = "symlink"` (`size = 0`) without dereferencing their target.
    - Reports regular files (`kind = "file"`, byte `size`) and empty leaf directories (`kind = "directory"`, `size = 0`); omits non-empty intermediate container directories created to hold nested files.
    - Fails closed with `StorageError::Permanent` if multiple raw siblings normalize to the same NFC `RelPath` within a directory, and `StorageError::PermissionDenied` on unreadable directories.
- **Deterministic Newest-First Ordering:**
  - Orders snapshots newest-first by:
    1. Bucket UTC timestamp `timestamp_ms` DESC (`YYYY-MM-DD_HH-MM-SS`, exact calendar date validation)
    2. Persisted `sync_runs.started_at_ms` DESC (clamped to `[timestamp_ms, timestamp_ms + 999]` when a run row exists for `<job>`)
    3. Persisted `sync_runs.fencing_token` DESC (`Some` before `None` for same-millisecond disambiguation across runs)
    4. Persisted `transfer_journal.op_index` DESC (for multi-op runs within the same second)
    5. Deterministic tie-breakers: `run_id` DESC, `op_id` DESC, `side` (`left` before `right`), `rel_path` ASC.
- **Human-Readable & Structured Output (`--json`):**
  - Human-readable output displays job identity, scanned version folder, snapshot count, and a table with `timestamp`, `side`, `kind`, `size`, `run_id`, `op_id`, and `rel_path`.
  - `--json` emits a `VersionListOutcome` JSON object containing:
    - `job_id`: string
    - `job_name`: string
    - `version_folder`: string
    - `side_filter`: `"left" | "right" | null`
    - `path_filter`: string or `null`
    - `snapshots`: array of `VersionSnapshot` objects (`timestamp`, `timestamp_ms`, `run_id`, `op_id`, `side`, `rel_path`, `kind`, `size`, `mtime_ms`)

#### Atomic Snapshot Restore (`sumsync versions restore`)

- **Upfront Argument & Containment Validation (before acquiring locks or touching endpoints):**
  - `<rel-path>` and optional `--to <dest-rel-path>` are validated and NFC-normalized via `RelPath::new` (rejecting empty paths, leading/trailing `/`, empty segments, `.`/`..` traversal segments, and NUL bytes).
  - Optional `--run-id` and `--op-id` are validated as non-empty single path segments (rejecting `.`, `..`, `/`, `\`, and NUL bytes).
  - Rejects destination paths targeting `<version_folder>`, `.sumsync-versions`, or reserved temp prefixes (`.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*`), including case-folded aliases on case-insensitive endpoints.
- **Mutual Exclusion & Baseline Isolation:**
  1. Resolves `<job>` by unique job name first, then by `job_id` (fails with `RunnerError::JobNotFound` without creating lock files).
  2. Acquires the Layer-1 kernel-enforced `OsJobLock` (`<canonical_db_dir>/locks/<job_id>.lock`) before scanning or modifying endpoints (`RunnerError::JobAlreadyRunning` if held).
  3. Re-reads the job row under the OS lock and verifies `job_locks.owner_id IS NULL` (`StateError::JobLocked` if an active SQLite lease is held; re-verified immediately before endpoint mutations and target commit).
  4. Releases the OS lock handle cleanly on completion or error without unlinking the lock file (unless the job row was confirmed absent under the lock).
  - **Baseline Isolation:** Restoring a version snapshot modifies ONLY the target endpoint (and preserves any overwritten file in `<version_folder>`); it MUST NOT mutate SQLite `baseline_entries` or `sync_runs` so the next `sumsync plan` / `sumsync sync` propagates or flags conflicts cleanly via 3-way diff.
- **Deterministic Selection & Ambiguity Guards:**
  - Matches snapshots whose exact canonical `rel_path` equals `<rel-path>`, filtered by optional `--side`, `--run-id`, and `--op-id` across Local, OneDrive, and remote endpoints (via scoped `<version_folder>` traversal).
  - Fails closed with `RunnerError::VersionNotFound` when zero snapshots match.
  - **Cross-Side Ambiguity:** When `--side` is omitted and matching snapshots exist on BOTH `left` and `right`, fails closed with `RunnerError::AmbiguousVersionSide` requesting explicit `--side left` or `--side right`.
  - **Within-Side Selection:**
    - When `--run-id` is specified without `--op-id` and multiple `op_id`s match on the target side, fails closed with `RunnerError::AmbiguousVersionSelection` requesting `--op-id`.
    - When `--op-id` is specified without `--run-id` and multiple `run_id`s match on the target side, fails closed with `RunnerError::AmbiguousVersionSelection` requesting `--run-id`.
    - When both `--run-id` and `--op-id` are specified and multiple buckets still match, fails closed with `RunnerError::AmbiguousVersionSelection`.
    - When neither `--run-id` nor `--op-id` is specified, selects the newest snapshot if it sits in a strictly newer timestamp second than the runner-up, OR if all candidates tied at the newest second are tracked in `sync_runs` (and `transfer_journal` when sharing a `run_id`) with a strictly greater `(clamped_started_at_ms, fencing_token, op_index)`; otherwise fails closed with `RunnerError::AmbiguousVersionSelection` requesting `--run-id` / `--op-id`.
  - Fails closed with `RunnerError::UnsupportedSnapshotKind` if the selected snapshot is not a regular file (`EntryKind::Symlink` or `EntryKind::Directory`).
- **Containment & Case-Aliasing Guards:**
  - Opens the target endpoint with `SymlinkPolicy::Skip` (strict no-follow) and calls `probe_root()` (validating root availability and dynamic case-sensitivity / atomicity probing).
  - Rejects symlink/junction ancestors along both source snapshot and destination paths (`StorageError::PermissionDenied`), non-directory destination ancestors, and overwriting a symlink sitting directly at the destination path.
  - On case-insensitive endpoints (`!capabilities.is_case_sensitive()`), rejects case-aliasing collisions at any ancestor segment or the destination leaf (different exact NFC name folding identically under `capabilities.case_folding`) both with and without `--overwrite`, inspecting only the relevant ancestor/target parent directories via `list_root_dir` / `list_dir` (zero full-root `scan(None)` calls).
- **No-Clobber, Safe `--overwrite`, & Rollback:**
  - Without `--overwrite`: fails closed with `RunnerError::DestinationExists` if an entry already exists at destination (`<rel-path>` or `--to <dest-rel-path>`).
  - With `--overwrite`: if an entry (regular file, or directory when `supports_dir_move`) exists at destination, FIRST moves it via `move_entry_if_unchanged` into a fresh collision-free version slot `<version_folder>/<YYYY-MM-DD_HH-MM-SS>_restore-<uuid>/<restore_op_id>/<dest-rel-path>`.
  - If the subsequent read or atomic restore write fails (I/O drop, `VerificationMismatch`, mid-read snapshot mutation, cancellation, or precondition failure), cleans up the temp file and rolls back the preserved destination atomically no-clobber (`ExpectedEntryState::absent()`) back to `<dest-rel-path>` (removing the empty rollback backup directories on success, or keeping the backup safely inside `<version_folder>` if a concurrent entry appeared at `<dest-rel-path>`).
- **Atomic, Read-Back-Verified Write & Non-Destructive History:**
  - Restores the file via `StorageEndpoint::write_stream` with `expected_target = Some(&ExpectedEntryState::absent())` (`O_EXCL` temp + `rename_noreplace`), `VerifyPolicy::VerifyReadBack`, and a `PreCommitHook` verifying source snapshot stability (`size`, `mtime_ms`, `file_id`, `etag`, `ctag`) and absence of an active SQLite lease strictly before atomic rename.
  - Keeps the original snapshot intact in `<version_folder>` (`original_snapshot_intact: true`).
- **Structured Output (`--json`) & Exit Status:**
  - Human-readable output includes `restore_id`, snapshot provenance, destination path, bytes written, verified read-back hash, preserved backup path (when `--overwrite` replaced an entry), and non-destructive history confirmation.
  - `--json` emits a `VersionRestoreOutcome` JSON object containing:
    - `restore_id`: UUID string persisted in SQLite `version_restores`
    - `job_id`: string
    - `job_name`: string
    - `version_folder`: string
    - `side`: `"left" | "right"`
    - `snapshot`: restored `VersionSnapshot` object
    - `restored_to`: canonical destination `RelPath`
    - `bytes_written`: integer
    - `verified_hash`: `ContentHash` object or `null`
    - `overwritten`: boolean
    - `preserved_existing_path`: relative path inside `<version_folder>` or `null`
    - `original_snapshot_intact`: boolean (`true`)
  - Exits `0` on successful verified restore; exits non-zero on invalid flags/paths, `JobNotFound`, `VersionNotFound`, `AmbiguousVersionSide`, `AmbiguousVersionSelection`, `DestinationExists`, `UnsupportedSnapshotKind`, `JobAlreadyRunning`, `JobLocked`, containment/case-aliasing rejection, cancellation, or storage/verification failure.

#### Inspecting Snapshot Restore History (`sumsync versions history`)

- **Offline, Strictly Read-Only Operation:** Resolves `<job>` by unique job name first, then by `job_id` strictly against SQLite (`state.db`), without acquiring locks, creating lock files, opening storage endpoints (works even when local, remote, or OneDrive endpoints are unmounted or unreachable), or touching OS keyrings / secret vaults.
- **List Filters & Validation:**
  - `--side <left|right>` restricts results to one side.
  - `--path <rel-path>` is validated and NFC-normalized upfront via `RelPath::new` and matches records where either `source_rel_path` or `dest_rel_path` equals `<rel-path>` or is a strict segment-boundary descendant.
  - `--status <completed|aborted|failed>` filters by terminal restore status.
  - `--limit <N>` (optional, validated `>= 1`) caps returned records newest-first (`started_at_ms DESC, finished_at_ms DESC, restore_id DESC`).
- **Single-Record Detail Mode (`--restore-id <restore-id>`):**
  - Mutually exclusive with list-only filters (`--side`, `--path`, `--status`, `--limit`).
  - Validates that the restore record exists (`RunnerError::RestoreNotFound`) and belongs to `<job>` (`RunnerError::RestoreJobMismatch`), consistent with `conflicts list --run-id`.
  - In human-readable mode, renders a full vertical key-value detail view displaying every persisted field (`restore_id`, `job`, `status`, `side`, `version_folder`, `source_rel_path`, `source_run_id`, `source_op_id`, `source_timestamp_ms`, `dest_rel_path`, `overwritten`, `preserved_existing_path`, `bytes_written`, full `verified_hash`, `journal_run_id`, `started_at_ms`, `finished_at_ms`, and `error_summary`).
- **Default Table & Structured Output (`--json`):**
  - Default human-readable output displays job identity, active filters, record count, and a concise table (`timestamp`, `status`, `side`, `overwritten`, `bytes`, `source_run_id`, `restore_id`, and `source_rel_path` / `dest_rel_path`).
  - `--json` emits a uniform `VersionRestoreHistoryOutcome` JSON object containing `job_id`, `job_name`, `side_filter`, `path_filter`, `status_filter`, `limit`, `restore_id_filter`, and `restores` (array of `VersionRestoreRecord` objects).

### 11.5 OneDrive Authentication (`sumsync auth login` / `logout` / `status`)

```bash
sumsync auth login onedrive [--name <name>] [--tenant <tenant>] [--client-id <client-id>] [--device-code] [--no-browser] [--timeout-secs <secs>] [--authority-url <url>] [--vault <path>] [--keyfile <path>] [--json]
sumsync auth logout onedrive [--name <name>] [--vault <path>] [--keyfile <path>] [--json]
sumsync auth status [--name <name>] [--provider <provider>] [--vault <path>] [--keyfile <path>] [--json]
```

- **Flow Selection:**
  - Desktop environments default to **OAuth 2.0 Authorization Code + PKCE (`S256`)** with a single-shot loopback listener (`http://127.0.0.1:<ephemeral_port>/callback`), strict constant-time `state` validation, and bounded callback timeout (`--timeout-secs`, default 300s).
  - Passing `--device-code`, OR running in a headless environment (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY` on any OS, or Linux/Unix without `DISPLAY` or `WAYLAND_DISPLAY`), automatically selects **OAuth 2.0 Device Code Flow** (`POST /{tenant}/oauth2/v2.0/devicecode`), displaying `verification_uri` + `user_code` on `stderr` and polling while honoring `interval`, `authorization_pending`, `slow_down` (`+5s`), and `expired_token`.
- **Least-Privilege Scopes & Authority Flexibility:**
  - Defaults to Personal OneDrive (`--tenant consumers`, SUMsoft multi-tenant App ID) requesting ONLY `offline_access` and `Files.ReadWrite` (rejecting `.All` scopes on `consumers`).
  - Supports `--tenant common`, `--tenant organizations`, explicit Entra tenant IDs/domains, and BYO `--client-id` (`SUMSYNC_ONEDRIVE_CLIENT_ID`).
- **Secret Store & Non-Secret Registry Split:**
  - Refresh tokens are persisted exclusively in the active `SecretStore` under `sumsync:onedrive:refresh_token:v1:<name>`: `EncryptedFileSecretStore` (`vault.ssv`) when `--keyfile`, `$SUMSYNC_KEYFILE`, or `$CREDENTIALS_DIRECTORY/sumsync-vault-key` is configured, or `OsKeyringSecretStore` otherwise.
  - Only non-secret account metadata (`name`, `provider`, `tenant`, `client_id`, `authority_url`, `scopes`, `secret_backend`, `last_authenticated_at_ms`, `access_token_expires_at_ms`) is persisted atomically in owner-only `<state_dir>/accounts.json` — ZERO tokens ever appear in `accounts.json`, SQLite job tables, stdout, stderr, or logs.
- **Actionable Diagnostics:** Distinguishes `AADSTS65001` / `consent_required` (missing consent -> tenant admin approval or BYO `--client-id`/`--tenant`), `AADSTS50105` (user not assigned to enterprise app -> ask IT admin for assignment), and `invalid_grant` (expired/revoked grant -> re-login via `sumsync auth login onedrive`).

### 11.6 OneDrive Personal Job Wiring (`onedrive://` URIs, `plan`, `sync`, `conflicts resolve`)

```bash
# Create a Local <-> OneDrive Personal job targeting drive root or a subfolder
sumsync job create "Cloud-Docs" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right onedrive://home/Docs \
  --versioning trash:30d

# Preview dry-run plan and execute sync (pass --vault / --keyfile on headless vault setups)
sumsync plan "Cloud-Docs" [--concurrency <N>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <path>] [--keyfile <path>] [--json]
sumsync sync "Cloud-Docs" [--dry-run] [--concurrency <N>] [--request-timeout <SECS>] [--max-retries <COUNT>] [--vault <path>] [--keyfile <path>] [--json]
sumsync conflicts resolve "Cloud-Docs" --all --choose keep-both [--concurrency <N>] [--vault <path>] [--keyfile <path>] [--json]
```

- **Endpoint URI Grammar (`EndpointConfig::OneDrive`):**
  - `onedrive://<account>` (or `onedrive://<account>/`) targets the drive root (`/me/drive/root`) for authenticated account `<account>`.
  - `onedrive://<account>/<subfolder/path>` targets a validated, NFC-normalized subfolder root inside the drive (`root_path`), validated upfront against OneDrive path/filename rules (`docs/specs/onedrive.md` §5.2) during `sumsync job create`.
  - Only non-secret metadata (`{"kind":"onedrive","account":"<name>","root_path":"..."}`) is persisted in `jobs.{left,right}_endpoint_json` — ZERO tokens or credentials are ever stored in SQLite job rows.
- **Credential Resolution & AEAD Upload Session Encryption:**
  - Pure Local <-> Local jobs never open the OS keyring or encrypted vault.
  - Jobs with any `onedrive://` endpoint resolve `<account>` from `<state_dir>/accounts.json` and open the active `SecretStore` (`--keyfile` / `$SUMSYNC_KEYFILE` / systemd `$CREDENTIALS_DIRECTORY/sumsync-vault-key` -> `EncryptedFileSecretStore`, otherwise `OsKeyringSecretStore`), failing closed with an actionable `sumsync auth login onedrive --name <account>` hint if the account is not configured.
  - `sumsync sync` and `sumsync conflicts resolve` automatically load (or initialize and persist) the §9.3 `UploadSessionCipher` keyring in the active `SecretStore` so `transfer_journal.upload_session_url_enc` is always AEAD-encrypted at chunk checkpoints and seamlessly adopted across crashes/restarts.
  - Optional `SUMSYNC_ONEDRIVE_GRAPH_URL` overrides the Microsoft Graph base URL (defaults to `https://graph.microsoft.com/v1.0`) for hermetic local/CI testing against a mocked Graph server; validated to require `https://` or loopback-only `http://` (`127.0.0.1` / `localhost` / `::1`) with no query parameters, fragments, or embedded credentials.

### 11.7 Run Durations & Per-Phase Timings (`sumsync plan` / `sumsync sync`)

After `sumsync plan`, `sumsync sync`, and `sumsync sync --dry-run` (which delegates to the plan path), the CLI reports the total monotonic run duration and per-phase timings so large jobs can be quantified, compared across runs, and profiled (which phase dominates: reconcile vs. scan vs. plan vs. execute) — including from unattended/scheduled run logs. `sumsync conflicts resolve` is out of scope.

- **Scope & Public API Boundary:** Timing collection, formatting, and the JSON DTOs live entirely inside `apps/sumsync-cli`. Timings are derived solely from the `ExecutionEvent` stream plus a CLI-side monotonic observer; `sumsync-runner` (`SyncOutcome`, `PlanOutcome`) and `sumsync-state` (SQLite schema) carry no timing data. In-progress scan heartbeats (`ScanProgress.in_progress == true`, `docs/specs/runner.md` §8.6) are ignored by the phase tracker.
- **Monotonic Clock Only:** All durations are measured with `std::time::Instant` — never wall-clock `SystemTime` / `started_at_ms` differences — so NTP steps, manual clock adjustments, or DST transitions can never produce negative or skewed durations. `Duration::as_millis()` is converted via `u64::try_from(...).unwrap_or(u64::MAX)`.
- **Tracker Start Point:** The phase tracker starts right after CLI argument validation and job resolution, so usage errors and `JobNotFound` errors never emit spurious timing lines or `[aborted]` footers.
- **Per-Side Left/Right Scan Durations Are Intentionally Out of Scope:** The runner scans both endpoints concurrently via `tokio::try_join!` and emits both final (`in_progress == false`) `ExecutionEvent::ScanProgress` events (`Left`, then `Right`) back-to-back *after* both scans finish, so a CLI-only observer cannot attribute separate Left vs. Right durations. The `scan` phase therefore reports the **combined parallel scan phase** (probe_root + concurrent Left/Right scan + delta merge).
- **Phase Boundaries (measured intervals over the `ExecutionEvent` stream):**

  | Field | Commands | Measured Interval (monotonic `Instant`) |
  |---|---|---|
  | `reconcile_ms` | `sync` | `ReconciliationStarted` -> `ReconciliationCompleted` (omitted / `None` when no reconciliation runs) |
  | `scan_ms` | `plan`, `sync` | End of `ReconciliationCompleted` (else `LockAcquired` for `sync`, or command start for `plan`) -> second `ScanProgress` event |
  | `plan_ms` | `plan`, `sync` | Second `ScanProgress` event -> `PlanReady` (pure 3-way diff + two-pass `compute_hash` loop) |
  | `execute_ms` | `sync` | `PlanReady` -> `RunFinished` / return from `sync_job_with_endpoints` (omitted / `None` when blocked at the safety gate or aborted before execution began) |
  | `duration_ms` | `plan`, `sync` | Total monotonic elapsed time from run start to completion or error termination |

- **Human-Readable Duration Formatting:** Compact, at-most-two-unit, **truncating** rules (never rounding, so `59.9s` stays `59s` instead of carrying to `60s`):

  | Range | Format | Examples |
  |---|---|---|
  | `< 1s` (`0 ..= 999 ms`) | `{ms}ms` | `0ms`, `850ms`, `999ms` |
  | `1s .. < 60s` (`1_000 ..= 59_999 ms`) | `{s}s` | `1s`, `42s`, `59s` |
  | `1m .. < 1h` (`60 ..= 3_599 s`) | `{m}m {s:02}s` | `1m 00s`, `2m 10s`, `59m 59s` |
  | `1h .. < 1d` (`3_600 ..= 86_399 s`) | `{h}h {m:02}m` | `1h 00m`, `1h 03m`, `23h 59m` |
  | `>= 1d` (`>= 86_400 s`) | `{d}d {h:02}h` | `1d 00h`, `1d 01h`, `2d 05h` |

- **Live Progress (`--progress <auto|bar|plain|never>`, issue #149; `plan`, `sync`, `sync --dry-run`):**
  - Everything is written to `stderr`. `--json` overrides `--progress`: no progress, status, or event lines are written.
  - `auto` (default) selects `bar` when `stderr` is a terminal, `--non-interactive` is not set, and `TERM` is not `dumb`; otherwise `plain`. An explicit `bar` is honored on a `dumb` terminal but still degrades to `plain` when `stderr` is not a terminal or `--non-interactive` is set, so redirected output never contains `\r` or ANSI sequences. Non-TTY `stdin` alone does not affect the mode.
  - `bar`: one status line redrawn in place (at most every 200 ms, plus after each permanent line) using only `\r` and space padding (no ANSI). It fits in the width of the `stderr` terminal minus one column, queried on every redraw so resizing is followed (fallback: `$COLUMNS`, then 80; non-ASCII characters count as two cells): a sync status that is too long is compacted to `sync done/total pct|bytes/total|X op/s|Y MiB/s|ETA <dur>|K active <pct> <file name>` (no spaces inside values), shortening the file name from the left. The operation percentage is shown only while it leaves room for the file name. From 80 columns up, the phase, counts, bytes, both rates, ETA and active count are kept even if the file name and percentages have to be omitted; if they still do not fit, `K active` shortens to `Kact`, `wait <dur>` to `w<dur>`, and both byte values are shown in the total's unit. Narrower lines keep room for the file name and omit the bytes, then the operation rate, then the byte rate; anything still too long is truncated. It is erased before every permanent line (including warnings, errors, and the interrupt message), before the final summary, and on error exit.
  - When the displayed operation has moved no bytes for 3 s, its part gains a ticking `waiting <dur>` (`wait <dur>` when compacted, replacing the percentage if both do not fit). Unlike other durations, `<dur>` here always includes seconds (`1h 00m 05s`; hours are not folded into days). Bytes are counted as they are read from the source, so they may run ahead of the network by the backend's upload buffer (for example one OneDrive upload chunk, 10 MiB by default), which is then sent while the count stands still.
  - `plain`: no status line; a `[progress] <status>` line every 10 s, and a final `[progress] sync ...` aggregate when an executed run with at least one action finishes.
  - `never`: no status or routine lines; only lease-loss, concurrent-modification, verification-failure, operation-failure, safety-blocked, and cancellation-draining lines (plus the usual errors and `[aborted]` footer). The `stdout` summary is unaffected.
  - Status text per phase: `reconcile | N pending ops | <elapsed>`, `scan | Left N, Right M entries | <elapsed>` (heartbeat counts are raw and indicative), `plan | comparing N + M entries | <elapsed>`, and `sync done/total (pct) | bytes/total bytes | X ops/s Y MiB/s | ETA <dur> | K active: <file pct> <path>`. The byte part is omitted when the plan copies no bytes; the active part names the most recently active operation. While a resumed upload's already-sent prefix is re-read, that part shows `hashing <pct>`, until the first new bytes; the prefix then counts toward bytes done but never toward the byte rate.
  - Rates are smoothed so that workers finishing in batches do not make them oscillate. `ops/s` is measured from one completion group (completions within 1 s) to another over about the last 60 s, keeping at least the last few groups when they are further apart; silence longer than twice the longest recent gap lowers it. The byte rate is the average over about the last 20 s.
  - The estimate has two durations: the time the remaining operations need beside their bytes, and `remaining bytes / bandwidth`. Each operation belongs to one class: a *bulk* file is one of at least 1 MiB, everything else (including operations without a known size) is *small*. A bulk transfer is *in flight* while it is not re-hashing a resumed prefix (nor waiting from then until its first new bytes), including while it sits at 100% awaiting commit or single-shot/final-part upload completion; it is *streaming* while `bytes_transferred < total_bytes`, and *at 100%* while awaiting completion after reaching `total_bytes`.
    - *Streaming bandwidth* counts only bytes sent for bulk files (bytes a retried stream sends again included), over the time a bulk transfer is streaming; bytes are booked together with the time since the previous ones. Reports less than 1 s apart form a *burst* that is booked as one with the wait before it (a chunked upload reports a whole chunk at once, then nothing while it is sent). A *gap* is the time between bursts (at least 1 s). Continuous streaming is booked every 5 s, but only once it has brought more than 25% over the bytes streamed between the last two gaps (or no gap is remembered), so that a slowly read chunk stays with its upload wait. Gaps are forgotten only once streaming has been continuous for as long as the longest one. A burst still arriving after a wait is left out of the estimate until it is as large as those previous bytes, has lasted as long as the longest recent gap (at least 1 s), 1 s passes without a report, or a bandwidth is known already and including the burst lowers it no further than the stall alone would. The first burst of a file (also of a resumed one) that starts while no other bulk transfer is streaming has no measured wait and may be a chunk read at disk speed: it is left out of the estimate until it has lasted 1 s, and is never counted if it ends sooner. Beside another streaming bulk transfer it does count, because uploads running side by side share the combined throughput. Known limitation: one short extra upload beside a slow chunked one therefore makes the ETA too low for a few chunks.
    - *End-to-end bulk bandwidth* counts the newly transferred bytes of successfully completed bulk files (`total_bytes − resumed_offset` on `ActionCompleted`; resumed prefixes, failed, skipped, and cancelled operations are excluded) over each file's fair-share active bulk time (while `K` active non-hashing bulk transfers are still within their silence cap, each accrues `elapsed / K`, including pre-100% and post-100% upload waits with excess silence beyond `max(20 s, 1.5 × longest recent gap)` capped out of both elapsed accrual and the divisor so hung workers cannot inflate healthy workers' rates), smoothed over about 20 s. Same-timestamp completions are folded together as one sample so concurrent completions scale identically. A completed operation's post-100% wait of at least 1 s (capped to `max(20 s, 1.5 × longest recent gap)`) is remembered as a normal gap so subsequent files' upload waits are not treated as stalls. Failed, skipped, and cancelled operations drop their accumulated bulk time so their silence is never charged to concurrent or later work.
    - For `remaining bytes / bandwidth`, end-to-end bulk bandwidth is used when no streaming bandwidth is known yet (e.g., single-shot buffered uploads whose `< 1 s` local reads were dropped) or when at least 10% of recent bulk time (smoothed over about 20 s) had a bulk transfer awaiting completion at 100%; otherwise streaming bandwidth is used (preserving fast adaptation to slowdowns during continuous streaming).
    - Streaming silence (tracked only while a bulk transfer is streaming, and zeroed otherwise) and per-operation pre-100% / post-100% silence (tracked separately per active bulk operation, reset when byte progress advances or when returning to `ResumeHashProgress`, and dropped when the operation ends) never leak into each other. Gaps of up to 20 s, or up to 1.5 times the longest of the last four gaps, count in full, so regular chunked progress and completed buffered uploads are measured correctly; of a longer stall only that much counts. While a silence exceeds 1.5 times the longest recent gap, it lowers the selected bandwidth estimate by at most 20 s worth. A silence is dropped when its transfer ends (completed, failed, skipped, cancelled, or back to re-hashing), so it is never charged to later work.
  - *Overhead* time is all time not spent on bulk transfers alone (small files, non-bulk commits, idling; not re-hashing, and not post-100% bulk commit/upload waits when no small operation is running). While small operations have completed within the last 20 s and their rate is known (1 s after the first of them), the first duration is remaining operations / the rate of small completions over overhead time, and the bulk files expected among the remaining operations are left out: their number is derived from the remaining bytes and the mean finished size of each class, but is at most the bulk share of the finished operations. Otherwise it is `remaining operations / ops/s × overhead share`, the share of overhead time in the span `ops/s` is measured over (zero below 0.5 s of overhead), so an earlier phase ages out; without a bandwidth estimate or remaining bytes the share is 1. `overlap` is the share of overhead time, over about its last 20 s, with a bulk transfer in flight too.
  - `ETA = longer duration + (1 − overlap) × shorter duration`, so work done in sequence adds up and work done side by side does not; it is an estimate. An unknown duration counts as zero: until a bulk transfer has been observed, `ETA` follows the operation count alone and therefore starts optimistic. It is `--` while both durations are unknown.
  - Completed, failed, and concurrently-skipped operations count as done; operations never started (cancellation, failed `action_group_id` prerequisite) do not. Bytes reflect data read from the source, so server-side commit and verification may continue at 100%.
  - `bar` and `plain` replace the per-operation `[op #N] completed <path>` lines with the aggregate indicator; failed operations print `[error] op #N failed: <path>`. `conflicts resolve` has no progress indicator and keeps its per-operation lines.
  - Control characters in permanent and status text (other than newline/tab in permanent lines) are replaced with `?`. Progress output carries only counts, sizes, and relative paths, never credentials or URLs.
  - Rendering never alters execution: events are aggregated in memory and terminal writes are rate-limited (except discrete event lines).
- **stderr Progress Lines (only when not `--json`; `sumsync plan` is now wired to the progress observer for both human-readable and `--json` runs):**
  - `[lock] acquired job=... fencing_token=...`, `[scan] Left: N entries`, `[scan] Right: N entries` keep their existing clean format. Per issue #103, a side whose user `FilterRules` exclude entries (`ExecutionEvent::ScanProgress.entries_excluded > 0`, `docs/specs/runner.md` §8.6) gains a trailing ` (N excluded by filters)` parenthetical — e.g. `[scan] Left: 421141 entries (420814 excluded by filters)` — while sides with zero exclusions keep the unchanged `[scan] Right: 325 entries` format (no extra noise). Plain integer formatting: never locale commas.
  - `[scan] complete (<dur>)` prints once both parallel scans finish (before any Pass-2 hashing starts).
  - When reconciliation ran, `[reconcile] done ...` gains a trailing `(<dur>)`.
  - `[plan] actions=... conflicts=... issues=... safety_violations=... (<dur>)` gains the plan-phase duration.
  - `[done] run=... status=... copied=... moved=... deleted=... conflicts=... duration=<total> (<phase breakdown>)` gains the total duration and the phases that ran (e.g. `(scan 1m 52s, plan 400ms, execute 200ms)`; `reconcile <dur>, ` is included when reconciliation ran).
  - On cooperative cancellation while active workers are in flight, `[cancel] Waiting for 1 in-flight operation to finish...` / `[cancel] Waiting for N in-flight operation(s) to finish...` prints on `stderr` (derived from `ExecutionEvent::CancellationDraining { in_flight }`, never printed to `stdout` and suppressed in `--json` mode). In-flight workers that exit via cooperative cancellation emit `ExecutionEvent::ActionCancelled`, removing them from `ProgressState.active` without advancing `done_ops` so the status line's active count matches `CancellationDraining { in_flight }`.
  - **Two-Stage Interrupt Handling (`SIGINT`/`SIGTERM` on Unix, `Ctrl+C` on Windows):** The first interrupt signal triggers cooperative cancellation via `CancellationToken` and prints `Received interrupt signal; cancelling gracefully... (press Ctrl+C again to force exit)` on `stderr`. A second interrupt signal while draining prints `Received second interrupt signal; forcing immediate exit.` on `stderr`, flushes `stderr`, and exits immediately with status code `130` (safe because Startup Reconciliation recovers cleanly on the next run per **I3**).
- **stdout Final Summary (only when not `--json`):**
  - `sumsync sync`: the existing `Sync '<job>' finished: run_id=... status=... fencing_token=...` line gains `duration=<dur>`, followed by a `  timings: reconcile=<dur> scan=<dur> plan=<dur> execute=<dur>` line (`=`-joined, space-separated; phases that did not run are omitted; the counters line is unchanged).
  - `sumsync plan` / `sumsync sync --dry-run`: the header line gains ` [duration=<dur>]:` before the colon (`Dry-Run Plan for '<job>' (<job_id>, mode=<mode>) [duration=1m 52s]:`), followed by a concise scan summary line `  Scanned: Left 421141 (420814 excluded by filters), Right 325` (issue #103 — the `(N excluded by filters)` parenthetical is omitted on any side with zero exclusions, e.g. `  Scanned: Left 325, Right 7`), then the intact `Summary: ...` line format, then a `  Timings: scan=<dur> plan=<dur>` line.
- **Failed, Cancelled, and Safety-Blocked Runs:**
  - When `sync_job_with_endpoints` returns `Ok(outcome)` with `status != Completed`, the summary (including `duration` and `timings`) is rendered before the CLI exits non-zero with `RunUnsuccessful`.
  - When `plan_job_with_endpoints` or `sync_job_with_endpoints` returns `Err(err)` (e.g. `SafetyBlocked`, `Cancelled`, `LeaseLost`, `StorageError`), human-readable mode prints an elapsed-time footer `[aborted] elapsed=<dur> (<phases that completed>)` to `stderr` before propagating the error (same space-separated breakdown style as `[done]`, e.g. `[aborted] elapsed=2s (scan 1m 52s, plan 400ms)`), so the user still sees how long the run ran before terminating. `execute <dur>` is omitted from the footer when the run was blocked at the safety gate or aborted before execution began.
- **Machine-Readable `--json` Output (additive, backwards-compatible CLI DTOs):**
  - `sumsync plan --json` / `sumsync sync --dry-run --json` (`PlanReport`): adds `duration_ms: u64` and `timings` (`PhaseTimings` with `reconcile_ms`, `scan_ms`, `plan_ms`, `execute_ms` — each an optional `u64` omitted when the phase did not run), plus the additive `scan` object (issue #103) carrying the runner's per-side `PlanOutcome::{left,right}_scan_counts` verbatim: `"scan": { "left": { "entries_scanned": 421141, "entries_excluded": 420814 }, "right": { "entries_scanned": 325, "entries_excluded": 0 } }` (`entries_excluded <= entries_scanned` always; `docs/specs/runner.md` §8.6). All existing top-level keys (`job_id`, `job_name`, `mode`, `dry_run`, `summary`, `plan`) remain unchanged.
  - `sumsync sync --json` (`SyncReport`): wraps the runner's `SyncOutcome` verbatim via `#[serde(flatten)]` — preserving every existing top-level key (`run`, `plan`, `actions_executed`, `actions_skipped_concurrent`, `actions_failed`, `versions_pruned`, `history_runs_pruned`) — and appends `duration_ms` and `timings`.
  - In `--json` mode, `stdout` remains strictly valid JSON and `stderr` stays free of progress lines and timing footers (timing collection is still active so the additive fields are populated).

### 11.8 Remote NAS/Cloud Profile Management (`sumsync remote`)

```bash
# Configure non-secret profiles + store secrets via interactive hidden prompt or piped stdin
sumsync remote add sftp   --name <name> --host <host> [--port 22] --user <user> [--base-path <path>] [--key <path> [--passphrase-stdin] | --agent | --password-stdin] [--accept-new-host-key] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add webdav --name <name> --url <https://...> [--user <user>] [--base-path <path>] [--allow-insecure-http] [--password-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add s3     --name <name> --bucket <bucket> --region <region> [--endpoint <https://...>] [--base-prefix <prefix>] --access-key-id <id> [--path-style] [--allow-insecure-http] [--secret-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add smb    --name <name> --host <host> [--port 445] --share <share> --user <user> [--domain <domain>] [--base-path <path>] [--require-encryption] [--no-require-signing] [--password-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]

# Inspect, verify metadata/secret availability, and delete profiles
sumsync remote list   [--protocol <sftp|webdav|s3|smb>] [--json]
sumsync remote show   <name> [--json]
sumsync remote test   <name> [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote remove <name> [--force] [--vault <path>] [--keyfile <path>] [--json]
```

The normative contract (URI grammar, `remotes.json` wire format, per-protocol non-secret fields, versioned `SecretStore` keys `sumsync:remote:<proto>:<field>:v1:<name>`, and `remote test` behavior) lives in [`remote.md`](remote.md) §8.2; `sumsync-cli` implements it with these guarantees:

- **Connect Timeout (`--connect-timeout <SECS>`):** Validated fail-closed to `1..=600` seconds (rejecting `0` and values `> 600`) both at CLI parse/command time and when loading `remotes.json`. Persisted as optional `connect_timeout_secs` in `remotes.json` (omitted when unset for backward compatibility with existing profiles), displayed in `sumsync remote show` (human output shows `{secs}s` or `30s (default)`; `--json` preserves all existing fields plus `connect_timeout_secs` when set and `effective_connect_timeout_secs`), and overridable per invocation on `remote test`, `plan`, and `sync` with precedence CLI `--connect-timeout` > profile `connect_timeout_secs` > `30 s` default (`DEFAULT_CONNECT_TIMEOUT_MS`). Remote endpoints built for other commands (e.g., `conflicts resolve`) also apply the profile's `connect_timeout_secs` (or `30 s` default).

- **Zero CLI-Argument Secrets:** plain `--password <value>` / `--secret <value>` arguments do not exist (clap rejects them). Secrets are read ONLY from an interactive hidden TTY prompt (`rpassword`, prompt written to `stderr` so `--json` stdout stays strictly valid JSON) or `--password-stdin` / `--secret-stdin` / `--passphrase-stdin` piped stdin (exactly one trailing newline stripped; empty secrets fail closed; piped input is zeroized end-to-end via `Zeroizing` before moving into `SecretString`). Required secrets (S3 secret access key, SMB password, WebDAV password whenever `--user` is set — `--password-stdin` requires `--user` on `remote add webdav` so a stored password can never be orphaned — and encrypted SFTP `--key` passphrases) prompt hidden on an interactive TTY even without the flag, and fail closed with a usage hint in non-interactive runs — a secretless profile is never silently created. `sumsync remote add sftp` requires exactly one auth method (`--key` | `--agent` | `--password-stdin`); agent auth and unencrypted `--key` files store no secret (`--passphrase-stdin` is rejected for unencrypted keys). `remote test` / `remote remove` fail closed when the resolved `SecretStore` backend mismatches the recorded one, and skip `SecretStore` access entirely for secretless auth modes (headless-safe).
- **Owner-Only Registry Writes & Locking:** `remotes.json` read-modify-write sequences (`insert_remote`, `remove_remote`, and `finalize_remote_add`'s duplicate check + secret write + insert) are serialized by an exclusive OS lockfile (`<state_dir>/remotes.lock`). Profile names are unique across protocols; duplicates fail closed under the lock without overwriting or deleting an existing profile's secret. If inserting into `remotes.json` fails after writing a secret, `finalize_remote_add` performs a compensating `delete_secret` rollback. Writes use `create_new_owner_only_file_handle` + rename (`0600` Unix / protected owner-only DACL Windows, `docs/specs/security.md` §9.4), `fsync` the parent `state_dir` after rename on Unix, reject symlink/junction/reparse `state_dir` directories, and open `remotes.json` with `O_NOFOLLOW` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` + handle verification (Windows) to eliminate `lstat` -> read TOCTOU windows. `accounts.json` stays 100% backward-compatible (remote commands never touch it).
- **Job Wiring Validation:** `sumsync job create` parses `sftp://<profile>[/<root>]`, `webdav://...`, `s3://...`, and `smb://...` URIs (rejecting embedded `user:pass@` credentials, traversal segments, queries/fragments, and invalid profile names — never echoing credentials in errors) and validates BEFORE persisting the job row that `<profile>` exists in `remotes.json` AND its registered protocol matches the URI scheme. Only non-secret `{"kind":"sftp|webdav|s3|smb","profile":"...","root_path":"..."}` metadata is stored in `jobs.{left,right}_endpoint_json` — ZERO secrets in SQLite.
- **Executable Remote Backends:** All four remote protocols (`sftp://`, `webdav://`, `s3://`, and `smb://`) are executable across `job create`, `plan`, `sync`, `conflicts resolve`, and `remote test`, probing root reachability and dynamic capabilities with zero secrets in output.
- **No Internal Roadmap References in User-Facing Text:** `--help` text, error/status messages, and JSON `message` fields MUST describe current behavior and MUST NOT mention internal milestones (such as `Step 8d` or `v0.4`) or describe shipped backends as unavailable. Enforced by `help_text_has_no_internal_roadmap_references` and `runtime_messages_have_no_internal_roadmap_references` in `apps/sumsync-cli/src/cli.rs`.
- **Safe Removal:** `sumsync remote remove <name>` deletes all protocol secrets for the profile from the active `SecretStore` FIRST (fail-closed: the registry is only touched after every secret is deleted), then atomically removes the profile record; it fails closed while any existing job references the profile unless `--force` is passed (the `--force` report lists the referencing jobs).



