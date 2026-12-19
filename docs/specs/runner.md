# SumSync Spec — Execution Safety, Atomicity & Verification (`sumsync-runner`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §8)  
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
1. **Source Stability Guard:** Snapshot source before `read_stream`; compute streaming hash while reading; immediately after EOF (and before target rename or sending OneDrive's buffered final chunk), `before_commit` re-stats Source (`size`, `mtime_ms`, `etag`). If mutated mid-read -> abort commit, clean temp / `DELETE uploadUrl`, emit `ExecutionEvent::SkippedConcurrentModification`.
2. **Target Conditional Guard:** Pass `ExpectedEntryState` into `write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, and `create_symlink`. Cloud endpoints pass documented `If-Match`; local endpoints perform pre-check + versioning-before-destructive-ops.

### 8.3 Post-Copy Content Verification (`VerifyPolicy`)
- **`StreamHash` (default):** Compute streaming `Blake3` (integrity hash on local/streaming copies) or `QuickXor` (provider checksum for OneDrive), assert `bytes_written == expected_size`, verify target hash when returned by endpoint, and record verified hash in baseline.
- **`VerifyReadBack`:** For local/temp-based endpoints, `write_stream` re-reads `.sumsync.tmp.<job8>.<op_id>` from disk and verifies `Blake3` hash against the exact source hash returned by `before_commit` **BEFORE** atomic rename! For remote endpoints, calls `compute_hash` on target before committing baseline.
- **`SizeOnly` (explicit opt-in):** Asserts `bytes_written == expected_size` without target-side hash verification. When paired with `CompareMethod::ContentHashAlways`, the runner still computes the common streaming source hash while transferring so `baseline_entries.hash` is populated and immediate re-planning stays idempotent (**I1**).

### 8.4 Collision-Free Versioning Before Destructive Operations
- When `VersioningPolicy::MoveToTrashFolder` is active, `Delete`, overwriting `Copy`, `PreReplaceDelete`, and `ReplaceSubtree` FIRST move the existing victim (file or entire directory subtree) to:
  ```text
  <version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>
  ```
- Retention cleanup runs ONLY after a sync finishes with status `'completed'` and zero errors.

### 8.5 Bounded Concurrent Stage Execution
- Independent operations within a stage execute concurrently up to a bounded concurrency limit (`SyncOptions::max_concurrency`, default `4`, validated `>= 1`), strictly preserving:
  1. **5-stage barrier ordering:** Stage 1 (`PreReplaceDelete` & grouped `ReplaceSubtree + Copy/CreateSymlink`) runs sequentially before Stage 2; Stage 2 completes before Stage 3; Stage 3 before Stage 4; Stage 4 before Stage 5; Stage 5 before Stage 6 metadata-only baseline actions.
  2. **Stage 2 topological & `Move` safety:** Standalone `CreateDir` operations on a side execute concurrently across independent parents/subtrees via a parent-completion DAG (ensuring every parent completes before its children start), while `Move` operations and grouped (`action_group_id`) operations run sequentially as barriers preserving swap-cycle evacuation and `eTag` transitions.
  3. **Stage 3 & Stage 4 transfer/delete parallelism:** Independent `Copy` / `CreateSymlink` (Stage 3) and file/symlink `Delete` (Stage 4) operations execute concurrently up to `max_concurrency` while never running two operations sharing the same path/case-folded path or `action_group_id` simultaneously.
  4. **Stage 5 deepest-first directory delete DAG:** Independent empty directory `Delete` operations run concurrently via a child-completion DAG (ensuring every descendant directory delete finishes before its parent `rmdir` runs).
  5. **SQLite & memory discipline:** Workers never hold `StateStore` locks across endpoint I/O; snapshot updates, journal completions, `action_group_id` atomic baseline commits, and audit sequencing run on the coordinator as workers finish. At most `max_concurrency` operations are active at once, keeping chunk buffers bounded (`<= 10 MiB` per worker).
  6. **Lease fencing & cooperative cancellation (I12):** On `LeaseLost`, in-flight workers are aborted and drained immediately without emitting `ActionCompleted` or mutating SQLite; on cooperative cancellation, no new operations are dispatched while in-flight workers clean up temp files / preserve valid unexpired `resumable` sessions before remaining pending ops are marked `aborted`.

### 8.6 Formal Execution Event Stream (`ExecutionEvent`)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEvent {
    LockAcquired { job_id: String, fencing_token: i64 },
    LeaseLost { job_id: String, fencing_token: i64 },
    ReconciliationStarted { interrupted_run_id: String, pending_ops: usize },
    ReconciliationCompleted { reconciled: usize, resumable: usize, aborted: usize, failed: usize },
    ScanProgress { side: Side, entries_scanned: usize, #[serde(default)] entries_excluded: usize },
    PlanReady { actions: usize, conflicts: usize, issues: usize, safety_violations: usize },
    ActionStarted { op_index: usize, op_id: String, path: RelPath },
    TransferProgress { op_id: String, path: RelPath, bytes_transferred: u64, total_bytes: u64 },
    ActionCompleted { op_index: usize, op_id: String, path: RelPath },
    SkippedConcurrentModification { op_id: String, side: Side, path: RelPath },
    VerificationFailed { op_id: String, path: RelPath, reason: String },
    SafetyBlocked { violations: Vec<SafetyViolation> },
    RunFinished { run_id: String, status: String, files_copied: usize, files_moved: usize, files_deleted: usize, conflicts: usize },
}
```

- `ScanProgress.entries_scanned` counts only **planner-visible** entries: paths matching a hard system exclusion (`.sumsync-versions` / configured trash folder, or reserved `.sumsync.tmp.*` / `.sumsync.case.*` / `.sumsync.swap.*` prefixes — `docs/specs/engine.md` §6.1) are never counted, so SumSync's own snapshots and temp artifacts cannot inflate the scan counts shown by the CLI. User include/exclude filters do NOT remove entries from the count (those entries are legitimately scanned and remain load-bearing for **I2/I10** ancestor-preservation barriers and `ExcludedByUserFilter` baseline protection).
- `ScanProgress.entries_excluded` (issue #103) reports the **subset of planner-visible entries on that side excluded by the user's `FilterRules`**, evaluated per side by the single canonical ancestor-aware helper `CompiledFilterRules::is_user_excluded` (`docs/specs/model.md` §3.3) shared with `sumsync-engine` Step 0 so reporting never drifts from planning. An entry counts as user-excluded when any of the following holds:
  1. **Ancestor-directory exclusion:** any ancestor `anc` of the entry path satisfies `evaluate_path(&anc, EntryKind::Directory) == ExcludedByUserFilter` (so bare-directory excludes like `--exclude "**/vendor"` without trailing `/**` count `vendor/child.txt` as excluded, and `/**`-suffixed excludes cover the whole subtree per issue #88).
  2. **Self path/glob exclusion:** `evaluate_path(path, entry.kind) == ExcludedByUserFilter` (covers `exclude_globs`, directory-derived `/**` excludes, and `include_globs` on non-directory entries; directories remain included under include-only jobs so nested matching files stay reachable).
  3. **Per-side file size bounds:** `entry.kind == EntryKind::File && !matches_size(entry.size)` — size bounds apply strictly to `EntryKind::File`, never `Directory` or `Symlink` (`docs/specs/engine.md` §6.1.3).
- **Invariant:** `entries_excluded <= entries_scanned` (in-scope entries = `entries_scanned - entries_excluded`). Hard system exclusions are never counted in either count.
- **Explicit boundaries:**
  - `SymlinkPolicy::Skip` is a symlink policy, **not** a user `FilterRules` exclusion: symlinks skipped by policy are not counted in `entries_excluded` unless they also fail path/glob rules.
  - `ScanProgress` is computed per side prior to cross-side diffing: a `File` outside `min_size`/`max_size` on side `S` counts in `entries_excluded` for side `S` even if the opposite side passes size bounds and later emits `PlanIssueKind::SizeFilterBoundaryConflict`.
  - `#[serde(default)]` on `entries_excluded` preserves JSON deserialization compatibility for event payloads written before the field existed.
  - **Compatibility with #104 (excluded-subtree pruning):** when traversal of user-excluded directory subtrees is later replaced by an opaque marker entry instead of descending, `entries_scanned` and `entries_excluded` continue to reflect the snapshot entries observed and `entries_excluded <= entries_scanned` keeps holding.
- The per-side counts are computed exactly once in `run_two_pass_planning` as a serializable `ScanCounts { entries_scanned, entries_excluded }` struct and exposed on `PlanOutcome` as `left_scan_counts` / `right_scan_counts`, so `sumsync-cli` can render the `plan` / `sync --dry-run` summaries (`docs/specs/cli.md` §11.7) without recompiling filters or re-walking snapshots.

