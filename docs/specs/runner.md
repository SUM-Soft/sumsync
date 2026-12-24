# SumSync Spec — Execution Safety, Atomicity & Verification (`sumsync-runner`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.4.0, §8)  
> **Scope & Context:** Orchestrates `model`, `engine`, `state`, `storage`; see [`state.md`](state.md) & [`storage.md`](storage.md)

---

## 8. Execution Safety, Atomicity & Verification (`sumsync-runner`)

### 8.1 Backend Atomicity Matrix

| Backend | Atomic Write Mechanism | Capability Flag | Failure / Non-Atomic Fallback |
|---|---|---|---|
| **Local (POSIX)** | Write `.sumsync.tmp.<job8>.<op_id>` -> `sync_all` -> `set_mtime` -> `sync_all` -> `rename` -> `fsync(parent)` | `supports_atomic_rename = true` | Orphan `.sumsync.tmp.*` cleaned on startup |
| **Local (Windows)** | Write `.sumsync.tmp.<job8>.<op_id>` -> `sync_all` -> `set_mtime` -> `sync_all` -> `MoveFileExW` | `supports_atomic_rename = true` | Sharing violation leaves target untouched; returns retryable `TargetLocked` |
| **OneDrive** | Upload session atomic on final chunk (`If-Match` on `createUploadSession`) | `supports_atomic_rename = true` | Expired session restarts cleanly; `QuickXorHash` verified post-upload |
| **S3** | `PutObject` / Multipart `CompleteMultipartUpload` natively atomic | `supports_atomic_rename = true` | Abort incomplete multipart uploads on failure |
| **SMB2/3** | Write `.sumsync.tmp.<job8>.<op_id>` -> `FileRenameInformation(ReplaceIfExists)` | `supports_atomic_rename = true` | Falls back to versioning-before-overwrite if server rejects atomic replace |
| **SFTP** | Write `.sumsync.tmp.<job8>.<op_id>` -> `posix-rename@openssh.com` when advertised | Dynamic (probed) | If unsupported: `supports_atomic_rename = false`; requires versioning or explicit `allow_non_atomic_overwrite` + Case C recovery |
| **WebDAV** | `PUT` temp + `MOVE Overwrite: T` when supported | Dynamic (probed) | Same non-atomic guard + Case C recovery |

### 8.2 Two-Sided Optimistic Concurrency (TOCTOU Guards)
1. **Source Stability Guard:** Snapshot source before `read_stream`; compute streaming hash while reading; immediately after EOF (and before target rename or sending OneDrive's buffered final chunk), `before_commit` re-stats Source (`size`, `mtime_ms`, `file_id`, `etag`, `ctag`). If mutated mid-read -> abort commit, clean temp / `DELETE uploadUrl`, emit `ExecutionEvent::SkippedConcurrentModification`. For `CreateSymlink`, `run_create_symlink_io` re-stats the source symlink before versioning/creating on the target (skipping if retargeted, replaced, or deleted) and again after creation before committing baseline.
2. **Target Conditional Guard:** Pass `ExpectedEntryState` into `write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, and `create_symlink`. Cloud endpoints pass documented `If-Match`; local endpoints perform pre-check (plus optional `expected_hash` populated for volatile-`file_id` / `ContentHashAlways` targets when a scanned or matching-baseline hash is available) + versioning-before-destructive-ops.

### 8.3 Post-Copy Content Verification (`VerifyPolicy`)
- **`StreamHash` (default):** Compute streaming `Blake3` (integrity hash on local/streaming copies) or `QuickXor` (provider checksum for OneDrive), assert `bytes_written == expected_size`, verify target hash when returned by endpoint, and record verified hash in baseline.
- **`VerifyReadBack`:** For local/temp-based endpoints, `write_stream` re-reads `.sumsync.tmp.<job8>.<op_id>` from disk and verifies `Blake3` hash against the exact source hash returned by `before_commit` **BEFORE** atomic rename! For remote endpoints, calls `compute_hash` on target before committing baseline.
- **`SizeOnly` (explicit opt-in):** Asserts `bytes_written == expected_size` without target-side hash verification. When paired with `CompareMethod::ContentHashAlways`, the runner still computes the common streaming source hash while transferring so `baseline_entries.hash` is populated and immediate re-planning stays idempotent (**I1**).

### 8.4 Collision-Free Versioning, Restore & Retention Safety
- **Pre-Reconciliation Capability Probing:** `sync` and `conflicts resolve` call `probe_root()` on both endpoints strictly before Startup Reconciliation reads endpoint capabilities (`supports_atomic_rename`, `case_folding`, etc.) and reuse the probed `RootInfo` during planning, ensuring dynamic server/volume capabilities govern Case B(2) vs. Case C recovery on fresh CLI restarts.
- When `VersioningPolicy::MoveToTrashFolder` is active, `Delete`, overwriting `Copy`, `PreReplaceDelete`, and `ReplaceSubtree` FIRST move the existing victim (file or entire directory subtree) to:
  ```text
  <version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>
  ```
- **`ReplaceSubtree` Descendant Guard (I2/I11):** When `supports_dir_move == true` and `MoveToTrashFolder` is active, `exec_replace_subtree` validates every planned descendant and confirms no unscanned children exist under `path` (via `StorageEndpoint::list_dir`, or `enumerate_subtree_by_id` on delta-capable endpoints, falling back to `scan(None)` expecting `ScanResult::Full` on non-delta endpoints; if none can enumerate live children, it falls back to leaf-by-leaf versioning + non-recursive `rmdir`) strictly before moving the directory into `.sumsync-versions`, returning `SkippedConcurrent` whenever any descendant was edited, removed, or added after scan.
- **No-Vacant-Target & Journaled `versions restore --overwrite` (I2/I3):** On atomic endpoints (`supports_atomic_rename == true`), overwriting an existing regular file copies the live file into the collision-free restore backup slot (no-clobber, read-back verified) and atomically overwrites `dest_path` with `expected_target = existing` — never vacating `dest_path`, so a hard crash mid-restore cannot trigger deletion propagation on the next `sync`. Vacating overwrites (existing `EntryKind::Directory` or `!supports_atomic_rename` endpoints) acquire a fenced SQLite lease and persist an `in_progress` `transfer_journal` record (`run_id` prefixed `restore-`, `op_id = backup_op_id`) before moving `dest_path` into the backup slot; failed rollbacks leave the row in `reconcile_required`, and Startup Reconciliation restores the victim no-clobber on the next `sync` without mutating or deleting `baseline_entries`.
- **Hardened Retention Cleanup (I2/I3/I12):** Retention cleanup runs ONLY after a sync finishes with status `'completed'` and zero errors. `prune_local_version_root` NFC-normalizes `folder_name`, wraps `local_root` and derived version paths with `LocalEndpoint::to_extended_path` (supporting Windows `>260`-char roots), checks `fs::symlink_metadata(&extended_root)` to reject symlink/reparse/non-directory `local_root` strictly **before** `fs::canonicalize` (and verifies physical root identity against the anchored `LocalEndpoint`), removes expired buckets via `LocalEndpoint::remove_dir_tree_nofollow` (iterative `dirfd`/`O_NOFOLLOW`/`unlinkat` on Unix; non-reparse + `GetFinalPathNameByHandleW` containment on Windows), skips any bucket whose `run_id` belongs to a non-terminal `transfer_journal` row (`pending`, `in_progress`, `reconcile_required`, `resumable`) or the current `run_id`, and checks lease validity + cancellation between bucket removals.

### 8.5 Bounded Concurrent Stage Execution
- Independent operations within a stage execute concurrently up to a bounded concurrency limit (`SyncOptions::max_concurrency`, default `4`, validated `>= 1`), strictly preserving:
  1. **5-stage barrier ordering:** Stage 1 (`PreReplaceDelete` & grouped `ReplaceSubtree + Copy/CreateSymlink`) runs sequentially before Stage 2; Stage 2 completes before Stage 3; Stage 3 before Stage 4; Stage 4 before Stage 5; Stage 5 before Stage 6 metadata-only baseline actions.
  2. **Stage 2 topological & `Move` safety:** Standalone `CreateDir` operations on a side execute concurrently across independent parents/subtrees via a parent-completion DAG (ensuring every parent completes before its children start), while `Move` operations and grouped (`action_group_id`) operations run sequentially as barriers preserving swap-cycle evacuation and `eTag` transitions.
  3. **Stage 3 & Stage 4 transfer/delete parallelism:** Independent `Copy` / `CreateSymlink` (Stage 3) and file/symlink `Delete` (Stage 4) operations execute concurrently up to `max_concurrency` while never running two operations sharing the same path/case-folded path or `action_group_id` simultaneously.
  4. **Stage 5 deepest-first directory delete DAG:** Independent empty directory `Delete` operations run concurrently via a child-completion DAG (ensuring every descendant directory delete finishes before its parent `rmdir` runs).
  5. **SQLite & memory discipline:** Workers never hold `StateStore` locks across endpoint I/O; snapshot updates, journal completions, `action_group_id` atomic baseline commits, and audit sequencing run on the coordinator as workers finish. At most `max_concurrency` operations are active at once, keeping chunk buffers bounded (`<= 10 MiB` per worker).
  6. **Lease fencing & cooperative cancellation (I12):** `run_under_lease` and `run_conflict_resolution_under_lease` reload the persisted `JobRecord` (including `SafetyPolicy` and filters) immediately after acquiring `FencedJobLock` so any concurrent `job update` before lock acquisition is strictly enforced — and fail closed with `RunnerError::ConfigChanged` if any endpoint-baked setting (`symlink_policy`, `versioning.trash_folder_name()`, or `{left,right}_endpoint_json`) drifted relative to the pre-lock `JobRecord`. Heartbeats execute off-thread (`spawn_blocking`) bounded by `tokio::time::timeout` to the remaining lease TTL, self-fencing immediately on timeout, join error, or scheduling stall `elapsed >= lease_ttl_ms` even when the DB call returns `Ok(())`. On `LeaseLost`, in-flight workers are aborted and drained immediately without emitting `ActionCompleted` or mutating SQLite; on cooperative cancellation, no new operations are dispatched, `ExecutionEvent::CancellationDraining { in_flight }` is emitted immediately as active in-flight workers drain (stopping promptly at safe cancellation points: pre-mutation checks, retry/throttle backoff sleeps, concurrency waits, chunk boundaries, and cancel-aware remote HTTP requests on `OneDriveEndpoint`/`WebDavEndpoint`/`SmbEndpoint` while preserving valid unexpired `resumable` sessions per **I4d**, executing post-cancel victim restore/swap rollback/temp cleanup inside `sumsync_storage::with_uncancellable_cleanup` and short-timeout cleanup `DELETE`s per **I3**, never skipping SMB `attempt == 0`, and leaving operations whose `PreCommitHook` already approved commit in `reconcile_required` per **I3/I4**), and all remaining unstarted `'pending'` and deferred resumable ops across the current and subsequent batches are aborted in **one single atomic fenced SQLite transaction** via `StateStore::bulk_abort_unstarted_ops`.

### 8.6 Formal Execution Event Stream (`ExecutionEvent`)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvent {
    LockAcquired { job_id: String, fencing_token: i64 },
    LeaseLost { job_id: String, fencing_token: i64 },
    ReconciliationStarted { interrupted_run_id: String, pending_ops: usize },
    ReconciliationCompleted { reconciled: usize, resumable: usize, aborted: usize, failed: usize },
    ScanProgress { side: Side, entries_scanned: usize, #[serde(default)] entries_excluded: usize, #[serde(default)] in_progress: bool },
    PlanReady { actions: usize, conflicts: usize, issues: usize, safety_violations: usize, #[serde(default)] total_bytes: u64 },
    ActionStarted { op_index: usize, op_id: String, path: RelPath },
    TransferProgress { op_id: String, path: RelPath, bytes_transferred: u64, total_bytes: u64 },
    ResumeHashProgress { op_id: String, path: RelPath, bytes_hashed: u64, resume_offset: u64, total_bytes: u64 },
    ActionCompleted { op_index: usize, op_id: String, path: RelPath },
    ActionFailed { op_index: usize, op_id: String, path: RelPath },
    SkippedConcurrentModification { op_id: String, side: Side, path: RelPath },
    VerificationFailed { op_id: String, path: RelPath, reason: String },
    SafetyBlocked { violations: Vec<SafetyViolation> },
    CancellationDraining { in_flight: usize },
    RunFinished { run_id: String, status: String, files_copied: usize, files_moved: usize, files_deleted: usize, conflicts: usize },
}
```

- **Scan heartbeats (issue #149):** while the two planning scans run, the runner emits one `ScanProgress { in_progress: true }` per side every 500 ms. Its `entries_scanned` is the raw discovered-entry count from `ScanOptions::discovered` (`docs/specs/storage.md` §4.3) — indicative only, possibly including system-excluded entries — and `entries_excluded` is `0`. Exactly one `in_progress: false` event per side follows once both scans finish; every rule below applies to those final events only. The heartbeat polls the scan future in place, so errors and cancellation behave as before.
- `PlanReady.total_bytes` is the sum of the scanned source sizes of all `Copy` actions on regular files (`0` for legacy payloads). `TransferProgress` is emitted at least every 256 KiB read from the source, when source data arrives 500 ms or more after the previous event, and at end of stream.
- `ResumeHashProgress` is emitted while an adopted upload's prefix `[0..resume_offset)` is re-read to rebuild the content hash: at the same 256 KiB / 500 ms cadence and once when the offset is reached. These bytes are not transferred; consumers must not count them as throughput.
- `ActionFailed` is emitted after a dispatched operation is journaled and audited as failed (or `reconcile_required`) because of an error; the reason is not carried on the event. Cancelled and never-started operations emit neither `ActionCompleted` nor `ActionFailed`.
- `ScanProgress.entries_scanned` counts only **planner-visible** entries: paths matching a hard system exclusion (`.sumsync-versions` / configured trash folder, or reserved `.sumsync.tmp.*` / `.sumsync.case.*` / `.sumsync.swap.*` prefixes — `docs/specs/engine.md` §6.1) are never counted, so SumSync's own snapshots and temp artifacts cannot inflate the scan counts shown by the CLI. User include/exclude filters do NOT remove observed entries from the count: excluded files in traversed directories are legitimately scanned, and an excluded directory is reported as its bare entry (§8.7), which remains load-bearing for **I2/I10** ancestor-preservation barriers and `ExcludedByUserFilter` baseline protection.
- `ScanProgress.entries_excluded` (issue #103) reports the **subset of planner-visible entries on that side excluded by the user's `FilterRules`**, evaluated per side by the single canonical ancestor-aware helper `CompiledFilterRules::is_user_excluded` (`docs/specs/model.md` §3.3) shared with `sumsync-engine` Step 0 so reporting never drifts from planning. An entry counts as user-excluded when any of the following holds:
  1. **Ancestor-directory exclusion:** any ancestor `anc` of the entry path satisfies `evaluate_path(&anc, EntryKind::Directory) == ExcludedByUserFilter` (so bare-directory excludes like `--exclude "**/vendor"` without trailing `/**` count `vendor/child.txt` as excluded, and `/**`-suffixed excludes cover the whole subtree per issue #88).
  2. **Self path/glob exclusion:** `evaluate_path(path, entry.kind) == ExcludedByUserFilter` (covers `exclude_globs`, directory-derived `/**` excludes, and `include_globs` on non-directory entries; directories remain included under include-only jobs so nested matching files stay reachable).
  3. **Per-side file size bounds:** `entry.kind == EntryKind::File && !matches_size(entry.size)` — size bounds apply strictly to `EntryKind::File`, never `Directory` or `Symlink` (`docs/specs/engine.md` §6.1.3).
- **Invariant:** `entries_excluded <= entries_scanned` (in-scope entries = `entries_scanned - entries_excluded`). Hard system exclusions are never counted in either count.
- **Explicit boundaries:**
  - `SymlinkPolicy::Skip` is a symlink policy, **not** a user `FilterRules` exclusion: symlinks skipped by policy are not counted in `entries_excluded` unless they also fail path/glob rules.
  - `ScanProgress` is computed per side prior to cross-side diffing: a `File` outside `min_size`/`max_size` on side `S` counts in `entries_excluded` for side `S` even if the opposite side passes size bounds and later emits `PlanIssueKind::SizeFilterBoundaryConflict`.
  - `#[serde(default)]` on `entries_excluded` preserves JSON deserialization compatibility for event payloads written before the field existed.
  - **Excluded-subtree pruning (issue #104, §8.7):** runner-driven scans do not traverse user-excluded directories, so a pruned directory contributes exactly `1` to `entries_scanned` and `1` to `entries_excluded` (its bare directory entry) and its un-traversed descendants contribute to neither. `entries_scanned` and `entries_excluded` keep reflecting the snapshot entries observed and `entries_excluded <= entries_scanned` keeps holding.
- The per-side counts are computed exactly once in `run_two_pass_planning` as a serializable `ScanCounts { entries_scanned, entries_excluded }` struct and exposed on `PlanOutcome` as `left_scan_counts` / `right_scan_counts`, so `sumsync-cli` can render the `plan` / `sync --dry-run` summaries (`docs/specs/cli.md` §11.7) without recompiling filters or re-walking snapshots.

### 8.7 Scan Pruning of Excluded Directory Subtrees (issue #104)

Every planning scan the runner drives — `plan_endpoints`, the fenced `sync` / `conflicts resolve` path, and the read-only `plan` path — passes `ScanOptions { prune_rules: Some(compiled_filters) }` to `StorageEndpoint::scan_with_options` (`docs/specs/storage.md` §4.3). Pruning is **on by default** with no CLI flag: the rules are the job's own `CompiledFilterRules`, the very instance handed to `sumsync-engine`, so scanner and planner cannot disagree, and `sumsync-engine` fails closed if they ever do (`docs/specs/engine.md` §6.1.5).

1. **Full scans (`ScanResult::Full`)** are pruned by the endpoint. Endpoints that do not override `scan_with_options` return unpruned snapshots, which plan identically.
2. **Delta feeds (`ScanResult::Delta`) — index complete, snapshot pruned.** The runner applies the same `classify_directory_prune` contract while reconstructing the `EndpointSnapshot` from `remote_item_index` (`PreparedDeltaMerge::finalize_pruned`), shallowest-first so a directory is classified before its descendants:
   - `remote_item_index` and `endpoint_cursors.delta_cursor` are **never** affected by pruning. Every item keeps its reconstructed `rel_path`, and `enumerate_subtree_by_id` still backfills folders moved into an excluded directory. Incremental `/delta` does not re-send unchanged items, so dropping excluded items from the index would leave a silent blind spot once the user removes the exclude (`sumsync job update`) or moves a folder out of the excluded directory remotely — until the next `HTTP 410` reset. With a complete index, the next run sees those items immediately.
   - Only snapshot materialization stops below `PruneUserExcluded` / `PruneSystemExcluded` directories (bare directory entry, plus `pruned_excluded_dirs` for user excludes), bounding snapshot RAM and planning time.
   - `ScanIssue`s the endpoint itself reported in the batch (e.g. an unreadable-directory barrier from `enumerate_subtree_by_id`) are kept even when they lie inside a pruned directory: they mean the *index* is incomplete, so the cursor must not advance (**I10**). NFC collisions and unrepresentable item names (`ScanIssue::InvalidLocalPath`) found during snapshot reconstruction inside a pruned directory are not reported, matching full scans; such items simply stay out of scope (`rel_path == None`) in the index.
3. **Scans that stay unpruned.** Version-root enumeration (`sumsync versions list/restore`, retention) and Startup Reconciliation's live-descendant listing call plain `scan(cursor)`: they must see `.sumsync-versions` contents and every live entry.
4. **`sumsync baseline prune-excluded`** (§13) operates purely on SQLite `baseline_entries` plus `CompiledFilterRules` and needs no endpoint scan, so it is unaffected.

