# SumSync Spec — Pure 3-Way Diff Engine (`sumsync-engine`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §6)  
> **Scope & Context:** Depends ONLY on `sumsync-model` — zero I/O; see [`model.md`](model.md)

---

## 6. Pure 3-Way Diff Engine (`sumsync-engine`)

`sumsync-engine` performs **ZERO I/O**. Given `(LeftSnapshot, RightSnapshot, BaselineMap, LeftCaps, RightCaps, JobConfig, plan_now_ms, unattended)`, it deterministically produces a [`DiffPlan`] with actions, hash requests, conflicts, structured [`PlanIssue`]s, [`SafetyViolation`]s, and complete per-path [`PathDecision`] records.

### 6.1 Step 0 — Pre-Filtering, System Exclusions, Unreadable Subtrees & Size Boundaries
1. **Hard System Exclusions (non-overridable):** `.sumsync-versions` (or configured trash folder name), `.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*` (including job-scoped `<job8>.<op_id>` variants). Plain `ExcludedBySystemRule` `PathDecision` rows for these paths (they never carry actions, conflicts, or issues) are omitted from `DiffPlan.decisions` — and therefore from `sumsync plan --json` and `run_audit_events` — unless `PlanOptions::verbose_decisions` is requested, mirroring `UnchangedBothSides` (`docs/SPEC.md` §13 Memory & Scale Budgets).
2. **Unreadable Subtree Barriers (`ScanIssue::PermissionDenied`):**
   - If either side reports `PermissionDenied { path, is_directory: true, .. }`, register `path` as an unreadable subtree barrier.
   - Every path equal to `path` OR satisfying `p.is_descendant_of(path)` across Left, Right, and Baseline is blocked (`DecisionReason::BlockedByUnreadableAncestor` + `PlanIssue { kind: SubtreeScanIncomplete, scope: Subtree, can_be_overridden: false }`).
   - Baseline descendants inside an unreadable directory MUST NEVER be classified as `Deleted` and MUST NEVER generate `Delete` actions on the opposite side.
3. **User `FilterRules` & Cross-Side Size Boundary Protection:**
   - Glob rules (`include_globs`, `exclude_globs`) are path-based and identical on both sides; newly excluded baseline items emit `NoOp(DecisionReason::ExcludedByUserFilter)` (never `Delete`).
   - **Canonical Ancestor-Aware Evaluation (issue #103):** Step 0's per-path glob filtering and `sumsync-runner`'s per-side scan-count reporting (`docs/specs/runner.md` §8.6) share the single canonical helper `CompiledFilterRules::is_user_excluded` (`docs/specs/model.md` §3.3): ancestor-directory exclusion (any ancestor evaluated as `EntryKind::Directory` yielding `ExcludedByUserFilter` excludes the whole subtree) plus self path/glob rules. `sumsync-engine` invokes the helper with `size: None` because size bounds are evaluated jointly across sides below (§6.1.3), not per side. This is a reporting/refactoring guarantee only — Step 0 planning behavior is unchanged: excluded entries the scan reports continue protecting ancestors (**I2/I10**) under `ExcludedByUserFilter` (with scan pruning, rule 5, that is the bare excluded directory entry).
   - **Directory-Aware `/**` Excludes (issue #88):** exclude patterns ending in `/**` (e.g. `**/node_modules/**`) also match the bare directory itself via the model's directory-only derived set (`docs/specs/model.md` §3.3 Filter Compilation Rule), so an empty excluded directory is `ExcludedByUserFilter` in Step 0 and never receives `CreateDir` on the target side. Ancestor-based subtree exclusion therefore fires for the excluded directory itself, and post-baseline additions of such patterns keep protecting existing baseline directories and descendants under `ExcludedByUserFilter` (never `Delete`).
   - **Size Bounds (`min_size` / `max_size`) Cross-Side Rule:** Because a file can have different sizes on Left and Right (or grow past `max_size` after being in baseline), size filtering is evaluated **jointly across Left, Right, and Baseline** (only sides where the entry is present **as a `File`** participate; a `Directory`/`Symlink` occupying the path on some side neither passes nor forces a conflict):
     - If a file fails `min_size`/`max_size` on ALL present sides (and Baseline if present) -> `NoOp(DecisionReason::ExcludedByUserFilter)`.
     - If a file passes size bounds on one side (or Baseline) and fails on the other side solely because its size crossed `min_size`/`max_size` -> **DO NOT** treat the out-of-range side as absent/deleted! Emit `NoOp(DecisionReason::ExcludedBySizeBoundaryMismatch)` + `PlanIssue { kind: SizeFilterBoundaryConflict, scope: Path, can_be_overridden: false }` so growing a file past `max_size` can never cause deletion on the other side.
4. **Symlink Pre-Handling:**
   - `SymlinkPolicy::Skip`: ignore `EntryKind::Symlink` with `DecisionReason::SymlinkSkippedByPolicy`.
   - `SymlinkPolicy::Follow`: endpoints already dereferenced symlinks into `File`/`Directory` during scan.
   - `SymlinkPolicy::PreserveIfSupported`: if either side has `!caps.supports_symlinks`, emit `PlanIssue { kind: UnsupportedSymlink, scope: Path, can_be_overridden: false }`.
5. **Pruned User-Excluded Directories (`EndpointSnapshot::pruned_excluded_dirs`, issue #104):** Scans driven by `sumsync-runner` do not traverse user-excluded directories (`docs/specs/storage.md` §4.3); each such directory arrives as a bare `EntryKind::Directory` entry in `entries` plus a record in `pruned_excluded_dirs`, with no descendants.
   - **Why the bare entry is enough:** the directory itself is `ExcludedByUserFilter` (rule 3), so it survives on its side and keeps every safety pass intact exactly as its descendants would have: non-empty ancestor preservation and the `ReplaceSubtree` veto (§6.4), the directory-move veto (§6.5), the post-plan case-collision check and the empty-root sentinel (§6.6). Baseline descendants need no live scan data — they are excluded by ancestor matching and resolve to `NoOp(DecisionReason::ExcludedByUserFilter)`, never `Delete`. Planning on pruned snapshots therefore yields the same `actions`, `hash_requests`, `conflicts`, `issues`, and `safety_violations` as planning on full snapshots, with the two intentional differences listed below.
   - **Fail-closed mismatch barrier:** a pruned directory hides its descendants, which is only safe while the planner also excludes that whole subtree. For every `p` in `snapshot(side).pruned_excluded_dirs` that is not hard system-excluded, Step 0 requires that `entries[p]` exists with `kind == Directory` **and** `is_user_excluded(p, EntryKind::Directory, None)` holds (ancestor-aware, so a pruned directory nested below another excluded directory is accepted). Otherwise — e.g. the caller scanned and planned with different filters — `p` is registered as an unreadable subtree barrier exactly like rule 2 (`DecisionReason::BlockedByUnreadableAncestor` + `PlanIssueKind::SubtreeScanIncomplete` for `p` and every descendant across Left, Right, and Baseline), so hidden descendants are never classified as `Deleted`.
   - **Intentional difference 1 — scan issues inside excluded subtrees:** `ScanIssue`s raised *inside* a pruned directory (unreadable entries, NFC collisions, invalid names) are no longer observed and no longer produce blocking `PlanIssue`s. Scan issues on the pruned directory itself, its siblings, and its ancestors are unaffected (**I10**).
   - **Intentional difference 2 — `--verbose` decisions:** `PlanOptions::verbose_decisions` emits `ExcludedByUserFilter` for the pruned directory and for baselined descendants, but not for un-traversed, unbaselined descendants.

### 6.2 Strict Comparison Semantics (`compare_entries` -> `CompareOutcome`)
Given `C_L`, `C_R`, `mtime_tolerance_ms = max(C_L.mtime_granularity_ms, C_R.mtime_granularity_ms)`, and `common_alg = C_L.common_hash_algorithm(C_R)`:
1. **Vs-Baseline Change Detection vs. Two-Entry Content Comparison:**
   - **Against `Baseline` under `HashIfAvailable` / `TimeAndSize`:** If `entry.kind == baseline.kind`, `entry.size == baseline.size`, `|entry.mtime_ms - baseline_side.mtime_ms| <= tol`, `entry.file_id == baseline_side.file_id`, `entry.etag == baseline_side.etag`, and `entry.ctag == baseline_side.ctag` (and no pre-fetched hash contradicts `baseline.hash`), fast-path to `Unchanged` **without** re-hashing unchanged local disks (also preventing spurious re-copies in `Mirror`/`Update` on endpoints with `preserves_mtime = false` where `left_mtime_ms` and `right_mtime_ms` legitimately differ, upholding **I1**). If `file_id` changed (editor churn) or any metadata differs, fall through to content comparison (`NeedsCommonHash` when `common_alg.is_some()` under `HashIfAvailable`). Under `ContentHashAlways`, always require a matching content hash even against `Baseline`.
2. **Two-Entry Comparison (`compare_entries(a, b)`):**
   - `a.kind != b.kind` -> `Different`.
   - `Directory` vs `Directory` -> `Equal`.
   - `Symlink` vs `Symlink` -> `Equal` iff `a.symlink_target == b.symlink_target`, else `Different`.
   - `File` vs `File`:
     - `a.size != b.size` -> `Different`.
     - **`ContentHashAlways` (Strict — NEVER falls back to mtime):**
       - Same `HashAlgorithm` on both -> `Equal` iff `a.hash == b.hash`, else `Different`.
       - Missing or mismatched `HashAlgorithm` -> `NeedsCommonHash { target_alg }` if `common_alg == Some(target_alg)`, else `UnknownHashUnavailable` (`PlanIssue::HashUnavailable`).
     - **`HashIfAvailable` (Balanced Default — NEVER silently falls back when a common hash exists):**
       1. Both have hashes with the **same** `HashAlgorithm` -> `Equal` iff `a.hash == b.hash`, else `Different`.
       2. Else if `common_alg == Some(target_alg)` -> `NeedsCommonHash { target_alg }` (covers both-`None`, one-`None`, and mismatched algorithms whenever a common hash can be computed).
       3. Else (`common_alg.is_none()`, e.g., SFTP/SMB ↔ OneDrive) -> if `same_side_ctag_allowed` and both carry matching `Some(ctag)` -> `Equal`; else `Equal` iff `|a.mtime_ms - b.mtime_ms| <= tol`, else `Different`.
     - **`TimeAndSize` (Fast Opt-In):**
       - If `same_side_ctag_allowed` and both carry matching `Some(ctag)` -> `Equal`; else `Equal` iff `|a.mtime_ms - b.mtime_ms| <= tol`, else `Different`.
- **Two-Pass Pure Hashing Loop (in `sumsync-runner`):** If Pass 1 returns non-empty `DiffPlan.hash_requests`, runner computes requested hashes via `endpoint.compute_hash`, populates `FileEntry.hash`, and re-runs `plan()` (Pass 2).
- **Editor `file_id` Churn Rule:** If a side matches baseline as `Equal` even with a new `file_id`, classify `Unchanged` and emit `Action::RefreshFileIdOnly` (`DecisionReason::UnchangedFileIdRefreshed`).
- **Missing `cTag` Rule:** A missing `ctag` (`None`) NEVER implies `Equal`.

### 6.3 Step 1 — Exhaustive Per-Path Classification & Transition Matrix

For every non-excluded, non-blocked `path` in `Union(Left, Right, Baseline)`:

| Side Present? | Baseline Present? | `compare_entries` vs Baseline | `kind == baseline.kind`? | Side State (`Change`) |
|---|---|---|---|---|
| No | No | — | — | `Absent` |
| Yes | No | — | — | `Created` |
| No | Yes | — | — | `Deleted` |
| Yes | Yes | `Equal` | Yes | `Unchanged` |
| Yes | Yes | `Different` | Yes | `Modified` |
| Yes | Yes | `Different` | No | `TypeChanged` |
| Yes | Yes | `NeedsCommonHash` / `UnknownHashUnavailable` | Yes | `PendingHash` / `Unknown` |

#### Table 6.3a — `TwoWay` Mode when `Baseline == Absent`
| Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|
| `Created` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Absent` | `Created` | `Copy` / `CreateDir` / `CreateSymlink` (`Right -> Left`) |
| `Created` | `Created` (`L.kind != R.kind`) | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Created` | `Created` (`Equal`) | `RecordBaselineOnly` |
| `Created` | `Created` (`Different`, same kind) | **Conflict (`BothCreatedDifferent`)** -> apply `ConflictPolicy` |
| `Created` | `Created` (`NeedsCommonHash` / `Unknown`) | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### Table 6.3b — `TwoWay` Mode when `Baseline == Present`
| Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|
| `Unchanged` | `Unchanged` | `NoOp` (or `RefreshFileIdOnly` if `file_id` churned) |
| `Modified` | `Unchanged` | `Copy` / `CreateSymlink` (`Left -> Right`) |
| `Unchanged` | `Modified` | `Copy` / `CreateSymlink` (`Right -> Left`) |
| `TypeChanged` | `Unchanged` | Compound grouped replacement (`action_group_id`): `File -> Dir` uses `Delete(pre_replace=true)` + `CreateDir`; **`Dir -> File` uses `Action::ReplaceSubtree` + `Copy`** |
| `Unchanged` | `TypeChanged` | Mirror of above (`Right -> Left`) |
| `Deleted` | `Unchanged` | `Delete { side: Right }` |
| `Unchanged` | `Deleted` | `Delete { side: Left }` |
| `Deleted` | `Deleted` | `ForgetBaseline` |
| `Modified` | `Modified` (`Equal`) | `RecordBaselineOnly` |
| `Modified` | `Modified` (`Different`) | **Conflict (`BothModified`)** -> apply `ConflictPolicy` |
| `TypeChanged` | `TypeChanged` (same kind & `Equal`) | `RecordBaselineOnly` |
| `TypeChanged` | `TypeChanged` (different kind or content) | **Conflict (`TypeMismatch` or `BothModified`)** -> apply `ConflictPolicy` |
| `TypeChanged` | `Modified` | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Modified` | `TypeChanged` | **Conflict (`TypeMismatch`)** -> apply `ConflictPolicy` |
| `Modified` / `TypeChanged` | `Deleted` | **Conflict (`ModifyDelete { modified_side: Left }`)** -> apply `ConflictPolicy` |
| `Deleted` | `Modified` / `TypeChanged` | **Conflict (`ModifyDelete { modified_side: Right }`)** -> apply `ConflictPolicy` |
| Either `PendingHash` / `Unknown`, OR `L` vs `R` (`Modified`/`TypeChanged`) returns `NeedsCommonHash` / `UnknownHashUnavailable` | Any | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### Table 6.3c — `Mirror` & `Update` Modes (`Left -> Right`, Ignoring `Baseline` for Deletions)
| Mode | Left (`L`) | Right (`R`) | Planned Action |
|---|---|---|---|
| `Mirror` | `Present` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Mirror` | `Present` | `Present` (`Equal`) | `RecordBaselineOnly` (or `NoOp` if baseline already matches) |
| `Mirror` | `Present` | `Present` (`Different`, same kind) | `Copy` / `CreateSymlink` (`Left -> Right`) |
| `Mirror` | `Present` | `Present` (`L.kind != R.kind`) | Compound grouped replacement (`Delete(pre_replace=true)` + `CreateDir`, or `ReplaceSubtree` + `Copy`) |
| `Mirror` | `Absent` | `Present` | `Delete { side: Right }` (creating a `Mirror` job requires explicit `--confirm-mirror-destructive` / interactive prompt) |
| `Update` | `Present` | `Absent` | `Copy` / `CreateDir` / `CreateSymlink` (`Left -> Right`) |
| `Update` | `Present` | `Present` (`Equal`) | `RecordBaselineOnly` (records `Baseline` only when `Left` and `Right` converge identically) |
| `Update` | `Present` | `Present` (`Different`, `L.kind != R.kind`) | Emit `PlanIssue::UpdateTypeConflict` (no mutation) |
| `Update` | `File` | `File` (`Different`, `L.mtime_ms > R.mtime_ms + tol`) | `Copy` (`Left -> Right`) |
| `Update` | `File` | `File` (`Different`, `R.mtime_ms >= L.mtime_ms - tol`) | `NoOp` (`DecisionReason::UpdateSkippedDestructive` — never overwrites newer or ambiguous `Right` in `Update` mode) |
| `Update` | `Absent` | `Present` | `NoOp` (`DecisionReason::UpdateSkippedDestructive` — NEVER emits `Delete` or `ReplaceSubtree`) |
| `Mirror` / `Update` | `Present` | `Present` (`NeedsCommonHash` / `Unknown`) | Emit `hash_requests` / `PlanIssue::HashUnavailable` (no mutation) |

#### `ConflictPolicy` Resolution Rules
- `MarkForReview` (default): emit `Conflict`, no mutating action, block ancestor deletion via Step 2. Manual resolution via `sumsync conflicts resolve` (`plan_conflict_resolution`) evaluates full snapshots for occupied-path, case-collision, unreadable/excluded barrier, and empty-root checks while scoping mutating actions strictly to the selected conflict(s) (including required ancestor `CreateDir` ops, compound `action_group_id` steps, descendant ops, and explicit `DeleteModifySubtree` resolution), skipping Step 3 heuristic rename promotion, and executing immediately under the job lock with TOCTOU guards and direct `baseline_entries` updates.
- `KeepBothRename`:
  - **Loser selection:** the side with strictly older `mtime_ms` (`< other.mtime_ms - tol`), breaking ties deterministically by selecting `Right` as loser.
  - **`ModifyDelete`:** preserve and re-propagate the modified side (no rename needed).
  - **Filename generation:** `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext` using deterministic UTC `plan_now_ms`. For dotfiles (e.g. `.gitignore`), keep the full name as stem (`".gitignore (conflict ...)"` — never an empty stem with a leading space). Disambiguate existing path collisions with `-2`, `-3`, etc., and truncate `stem` to fit `max_component_len` / `max_path_len` (or fall back to `MarkForReview` + `InvalidRemoteName` if truncation cannot yield a valid name).
  - **`TypeMismatch`:** if the loser is a `Directory`, rename the directory only when `supports_dir_move == true`, otherwise fall back to `MarkForReview`.
  - **Pruned descendants under a path-length limit (issue #104):** renaming a loser directory moves everything inside it, including the un-scanned contents of pruned user-excluded directories (§6.1.5), which Step 4 cannot validate against `max_path_len`. If the loser side has `max_path_len.is_some()` and any descendant of the loser directory is in that side's `pruned_excluded_dirs`, veto the directory rename and fall back to `MarkForReview`. Endpoints without a path-length limit are unaffected.
- `PreferLeft` / `PreferRight`: winner replaces loser (grouped `ReplaceSubtree` if replacing a directory).
- `PreferNewerMtime`: higher `mtime_ms` wins; ties within `mtime_tolerance_ms` AND `ModifyDelete` conflicts (where the deleted side has no `mtime_ms`) fall back safely to `MarkForReview`.

### 6.4 Step 2 — Ancestor / Descendant & Compound Subtree Replacement Pass
1. **Preserve Non-Empty Ancestors:** Cancel `Delete { side: T, path: dir, kind: Directory }` whenever ANY descendant `d` survives on `T` (due to `Copy -> T`, `NoOp`, `Conflict`, `BlockedByUnreadableAncestor`, or `ExcludedByUserFilter`).
2. **Compound `Directory -> File` (`ReplaceSubtree`) Grouping:**
   - When `target_side` has a `Directory` at `p` (with baseline/scanned descendants) and `p` is being replaced by a `File` (or `Symlink`):
     - Verify NO descendant of `p` on `target_side` has an unresolved `Conflict`, independent edit (in `TwoWay`), or `BlockedByUnreadableAncestor` — if any does, convert to `ConflictKind::DeleteModifySubtree` / `TypeMismatch` instead of replacing!
     - Otherwise, absorb all individual descendant `Delete` actions into a single **`Action::ReplaceSubtree { target_side, path: p, descendants_deepest_first, replacement_kind, action_group_id }`** followed by **`Action::Copy { ..., path: p, action_group_id: Some(gid) }`** (suppressing separate Stage 4/5 deletes for those descendants).

### 6.5 Step 3 — Strict Move & Rename Detection Pass
1. **Case-Only Rename (`T.capabilities().is_case_only_rename(&old_path, &new_path)`):** Matched via `file_id` (or exact single-path correspondence on case-insensitive source) -> `Action::Move { case_only: true, .. }`. Covers **both files and directories** (e.g., `docs/` -> `Docs/`), updating all descendant `baseline_entries` paths atomically upon completion and exempting them from false `CaseCollision`. *(On NTFS/OneDrive `UnicodeSimple`, `Straße.txt -> STRASSE.txt` is a normal rename, NOT `case_only`.)*
2. **File Move/Rename:**
   - **Primary (Deterministic):** `S_current[new_path].file_id == Baseline[old_path].file_id_on(S)` (`Some`), `compare_entries(S_current[new_path], Baseline[old_path]) == Equal` (and `T[old_path]` is `Unchanged`), AND `T.supports_server_side_move`. If the file was **both renamed and modified**, do NOT promote to a standalone `Move` (which would lose edits); either degrade to `Copy + Delete` or emit a grouped `Move` + `Copy` under one `action_group_id`.
   - **Secondary (Strict Fallback when `file_id` unavailable):** ONLY when `kind == File`, `size > 0`, BOTH have matching `ContentHash` of the **same** `HashAlgorithm`, match is strictly **1-to-1 unique** across all unmatched deletes/creates, AND `T.supports_server_side_move`.
3. **Directory Move/Rename (with Independent-Edit Veto):**
   - Eligible ONLY when `T.supports_dir_move`, `old_dir`/`new_dir` match by primary `file_id`, AND every descendant of `old_dir` on `T` has **zero independent edits/creates/deletes/type-changes on `T`**, zero conflicts/blockers, and zero excluded/unreadable siblings inside `old_dir`. Otherwise veto atomic dir move and degrade to `CreateDir(new_dir)` + per-file `Move` for unchanged siblings.
4. **Replaced-Subtree Exclusion:** Never promote a `Move` whose source lies inside a directory scheduled for `ReplaceSubtree` (degrade to `Copy`).

### 6.6 Step 4 — Pre-Flight Validation & Safety Guardrails
1. **Scan Issues Propagation:** Every `ScanIssue` maps to a blocking `PlanIssue` (entire subtree for directory `PermissionDenied`).
2. **Post-Plan Case-Collision Check (`O(N)` Single-Pass Grouping):** If `!T.capabilities().is_case_sensitive()`, compute `T.capabilities().case_fold(&path)` **once per post-plan surviving path** and group into a map `key -> Vec<RelPath>` (never pairwise `O(N^2)` comparisons, keeping 500k-entry plans fast). Any key containing two or more distinct surviving paths flags all colliding paths with `PlanIssue { kind: CaseCollision, scope: Path, can_be_overridden: false }`.
3. **Filename & Path Validity Check:** Validate all target paths against `T.capabilities()` (forbidden chars, control chars, leading space, trailing space/dot, Windows reserved names incl. with extensions, OneDrive `~$` prefix, `_vti_` substring anywhere, SharePoint root `forms`, `max_component_len`, and full decoded path `<= max_path_len` in UTF-16 code units for Windows/OneDrive/SMB/FAT32 endpoints or UTF-8 bytes for byte-limited endpoints such as S3/WebDAV).
4. **Non-Atomic Overwrite Safety Check:** If `!T.supports_atomic_rename` AND an action overwrites an existing file AND `VersioningPolicy::PermanentDelete` is active AND `!safety.allow_non_atomic_overwrite`, emit `PlanIssue { kind: NonAtomicOverwriteBlocked, scope: Path, can_be_overridden: true, override_requirement: ExplicitPolicyConfig { field: "safety.allow_non_atomic_overwrite" } }`.
5. **Empty-Root Sentinel:** `SafetyViolation::PossibleUnmountedRoot`.
6. **Delete Threshold Circuit Breaker:** `SafetyViolation::DeleteThresholdExceeded`. The `max_delete_count` breaker is unconditional. The `max_delete_percent` breaker is enforced **only when `baseline_count >= 20`** — a fixed small-sample floor that suppresses percentage false-positives on tiny baselines (e.g. 3 deletes of 5 entries = 60%); when `baseline_count < 20`, only `max_delete_count` applies.
7. **Unattended Delete Guard:** `SafetyViolation::UnattendedDeletesDisabled`.

#### Formal Semantics of `--force-delete-override`
- Strictly an **interactive, single-run CLI override** that overrides **ONLY** `SafetyViolation::DeleteThresholdExceeded`.
- **Forbidden** in unattended (`--non-interactive`) runs (CLI MUST reject combining `--non-interactive` with `--force-delete-override`).
- **NEVER** overrides `SafetyViolation::PossibleUnmountedRoot` (requires separate explicit `--confirm-empty-root`) and **NEVER** overrides any `PlanIssue` with `can_be_overridden == false`.

### 6.7 Step 5 — Mandatory 5-Stage Dependency-Safe Action Ordering
1. **`PreReplaceDelete` & Grouped `ReplaceSubtree + Copy`** — removes/versions conflicting `EntryKind` entries (`File/Symlink -> Dir` pre-deletes), and executes grouped `ReplaceSubtree + Copy` (`Dir -> File/Symlink`, sharing `action_group_id`) consecutively. *(Safe because Step 3 forbids moves out of replaced subtrees.)*
2. **Dependency-Resolved `CreateDir` & `Move`** — evacuates any `Move` whose `from` path collides with a planned `CreateDir` target (or participates in swap cycles `A <-> B`) to `.sumsync.swap.<job8>.<op_id>`, executes `CreateDir` shallowest-first, then completes `Move`s topologically (`case_only: true` on `!supports_case_only_rename` uses 2-step `.sumsync.case.<job8>.<op_id>`).
   - **Planner-level swap-cycle evacuation:** the pure planner (`sumsync-engine`) pre-computes this evacuation at plan time. Any `Move` participating in an exact-path or case-fold **swap cycle** on its target side (detected as a directed cycle in the "`evacuating move` must fully execute before `destination-colliding move`" dependency graph) is emitted as two `Move` legs sharing one `action_group_id` — `from -> .sumsync.swap.<scope>.<op_id>` then `<temp> -> to` — where `<scope>` is a deterministic per-plan identifier (8 hex chars derived from `plan_now_ms`) and `<op_id>` is the planner's sequential operation id (the runner may re-scope the temp name at execution time; the `.sumsync.swap.` prefix keeps it system-excluded). Evacuation legs are ordinary renames (`case_only: false`, `expected_target: absent`); the completion leg carries the original move's overwrite precondition.
3. **`Copy` & `CreateSymlink`** — non-grouped transfers, parallelized within endpoint concurrency limit.
4. **`Delete` (Files & Symlinks)** — moves victim to version folder first when versioning enabled.
5. **`Delete` (Directories)** — deepest path first, non-recursive (`rmdir` semantics).
