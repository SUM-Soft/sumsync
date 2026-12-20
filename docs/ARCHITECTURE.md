# SumSync Architecture & Safety Guarantees

This document provides a concise overview of the engineering architecture, crate boundaries, crash-recovery design, and mandatory verification invariants of **SumSync**.

For the full normative specification (domain types, 3-way diff matrices, `StorageEndpoint` contract, OneDrive Graph rules, SQLite schema, and acceptance criteria), start at the specification index [SPEC.md](SPEC.md) and its modular subsystem specs under [`docs/specs/`](specs/).

---

## 1. Execution Pipeline

SumSync strictly separates locking/reconciliation, scanning, pure diff planning, safety gating, and journaled execution:

```text
[0. Lock, Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
    (OS Lock + Recovery)            (Async I/O)            (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
```

1. **Lock, Fence & Reconcile (`sumsync-state` + `sumsync-runner`):** Acquires a kernel-enforced exclusive OS file lock (`flock` / `LockFileEx`) first, then advances a monotonic `fencing_token` in SQLite `job_locks` and runs Startup Reconciliation for any interrupted prior run before scanning.
2. **Scan (`sumsync-storage` / remote backends):** Produces `EndpointSnapshot` values (or pathless `DeltaBatch` streams merged into `remote_item_index` by `sumsync-runner`) containing NFC-normalized `RelPath` entries and non-fatal `ScanIssue` records (`NormalizationCollision`, directory `PermissionDenied` subtree barriers).
3. **Pure 3-Way Planner (`sumsync-engine`):** Zero-I/O pure Rust function producing a `DiffPlan` (actions, hash requests, conflicts, structured `PlanIssue`s, `SafetyViolation`s, `unchanged_count`, and per-path `DecisionReason` audit trail).
4. **Safety & Preview Gate:** Evaluates post-plan case collisions, cross-OS/OneDrive filename & UTF-16 path-length validity, non-atomic overwrite guards, empty-root sentinels, delete-threshold circuit breakers, and unattended-delete policies before any mutation occurs.
5. **Journaled Executor (`sumsync-runner`):** Executes actions in strict 5-stage dependency-safe order (`PreReplaceDelete` & grouped `ReplaceSubtree + Copy` → dependency-resolved `CreateDir` & `Move` → `Copy` & `CreateSymlink` → `Delete` files/symlinks → `Delete` directories) with conditional target preconditions (`ExpectedEntryState`), `PreCommitHook` source stability checks, streaming/read-back verification, collision-free versioning, and atomic per-action/per-group SQLite baseline commits.

---

## 2. Crate Workspace & Strict Dependency DAG

```text
sumsync/
├── Cargo.toml                 # Workspace root (edition = "2024", MSRV >= 1.89)
├── crates/
│   ├── sumsync-model/         # Pure domain types, RelPath, policies, capabilities, DiffPlan, audit (ZERO I/O)
│   ├── sumsync-engine/        # Pure 3-way diff planner, rename/ancestor/subtree passes, guards (ZERO I/O)
│   ├── sumsync-storage/       # StorageEndpoint conditional trait, SecretStore, MemoryEndpoint, LocalEndpoint
│   ├── sumsync-state/         # SQLite WAL (synchronous = FULL), migrations, fencing locks, baseline, journal
│   ├── sumsync-runner/        # OS lock, reconciliation, delta merge, fenced executor, TOCTOU, versioning
│   ├── sumsync-onedrive/      # Pure-Rust Microsoft Graph client (PKCE/Device Code, /delta, QuickXorHash)
│   └── sumsync-remote/        # Pure-Rust SMB2/3, SFTP (russh-sftp), S3 & WebDAV (OpenDAL)
└── apps/
    └── sumsync-cli/           # Headless, automation-ready CLI (`sumsync` binary)
```

### Dependency Rules
- `sumsync-model`: `serde`, `thiserror`, `unicode-normalization`, `icu_casemap` (ICU4X full Unicode case folding, `no_std`, zero I/O), `globset` only — **no** async runtime, **no** `std::fs`, **no** I/O.
- `sumsync-engine`: `sumsync-model` only — zero I/O, deterministic pure logic.
- `sumsync-onedrive` & `sumsync-remote`: depend on `sumsync-model` and `sumsync-storage` only (NEVER `sumsync-state`).

---

## 3. Core Safety Mechanisms

### 3.1 Normalized Relative Paths (`RelPath`)
- Always `/` separated, never empty, never leading/trailing `/`, never `.` or `..` or NUL bytes.
- Unicode normalized to **NFC** on construction and deserialization; `LocalEndpoint` explicitly detects NFC/NFD & canonical-equivalent sibling collisions (`ScanIssue::NormalizationCollision`) on both POSIX and Windows NTFS instead of silently overwriting entries, and resolves NFC `RelPath` back to raw on-disk OS names via a sparse `raw != NFC` exception map + parent-directory NFC-equivalent fallback (with exact-name anti-aliasing verification on case-insensitive volumes, `PreconditionFailed` on unexpected NFD targets or stale `file_id`, and fail-closed refusal on `>1` NFC-equivalent siblings) so NFD files and directories can be read, copied/overwritten, moved, and deleted cleanly without `NotFound` or duplicate NFC+NFD siblings.
- Endpoint-configured Unicode case folding (`EndpointCapabilities::case_fold` / `is_case_only_rename`, with `case_folding: CaseFoldingMode` as the single source of truth via `is_case_sensitive()`): `None` on `ext4`, 1-to-1 `UnicodeSimple` (`C+S`) on known 1-to-1 endpoints (Windows NTFS / FAT32 / OneDrive) so distinct German names like `Maße.txt` / `Masse.txt` do not trigger false `CaseCollision` errors, and conservative `UnicodeFull` (`C+F`) on macOS APFS (`macos_apfs()`) and remote endpoints with server-dependent filesystems (SMB NAS, SFTP, WebDAV; `probe_root` may dynamically probe case sensitivity when writable and falls back to `UnicodeFull` if unavailable). Powered by compile-time shared ICU4X (`icu_casemap`, NFC-normalized), computed once per path (`O(N)` grouping) during post-plan checks, with exhaustive Unicode scalar + `proptest` monotonicity verification and a cross-FS one-sided soundness harness in CI covering real Windows NTFS (`windows-latest`), dynamic `FAT32`/`exFAT` VHDs (`windows-latest`), pure-Rust historical legacy-NTFS `$UpCase` tables (Windows XP/Vista/7 on all platforms), and case-insensitive macOS APFS (`macos-latest`).

### 3.2 Pure 3-Way Diff Planning
- Supports **`TwoWay`**, **`Mirror`** (with mandatory destructive-direction confirmation on job creation), and **`Update`** (strictly additive, never deletes).
- **Balanced Default Comparison (`HashIfAvailable`):** Uses matching-algorithm content hashes whenever available (fast-pathing unchanged entries against `Baseline` to avoid unnecessary local disk hashing), with explicit distinction between cryptographic integrity hashes (`Blake3`, `Sha256`) and non-cryptographic provider checksums (`QuickXorHash`). Incompatible hash algorithms and `ContentHashAlways` never silently fall back to mtime.
- **Compound Type Transitions:** `File -> Dir` uses `PreReplaceDelete` before `CreateDir`; `Dir -> File` uses grouped `ReplaceSubtree + Copy` (`action_group_id`) moving the entire old directory subtree into `.sumsync-versions` before copying the replacement file.
- **Unreadable Subtree Barriers & Size Boundaries:** A `PermissionDenied` error on a directory blocks that directory and **all descendants**; cross-side `min_size`/`max_size` mismatches emit `SizeFilterBoundaryConflict` rather than deleting files.
- **Strict Move / Rename Detection:** Deterministic `file_id` matching requiring unchanged content (`compare_entries == Equal`) so rename+edit never loses edits; hash-only 1-to-1 unique fallback when `file_id` is unavailable; atomic directory moves are vetoed whenever any descendant was independently modified on the target side.

### 3.3 Split-Brain Prevention, Crash Recovery & Verification
- **Two-Layer Single-Host Mutual Exclusion:** Kernel-enforced OS exclusive lock (`flock`/`LockFileEx`) acquired before SQLite's monotonic `fencing_token` lease (`job_locks`), eliminating single-host pause/lease-expiry split-brain.
- **SQLite Durability:** `WAL` mode with `PRAGMA synchronous = FULL`, `foreign_keys = ON`, transactional `user_version` migrations with pre-migration online backups, and downgrade guards.
- **Write-Ahead Intent + Startup Reconciliation:** 9-state `transfer_journal` (`pending`, `in_progress`, `reconcile_required`, `resumable`, `superseded`, `reconciled`, `done`, `failed`, `aborted`) with `action_group_id` atomic group commits, stranded `.sumsync.swap.*`/`.case.*` recovery, Cases A/B/C reconciliation, and clean `resumable` upload adoption into a new run via `resumed_from_op_id` (encrypted with AEAD `ChaCha20-Poly1305` + header-authenticated AAD).
- **Two-Sided TOCTOU & Content Verification:** `PreCommitHook` verifies source stability after EOF and strictly before target commit/rename (and before sending OneDrive's buffered final chunk); conditional target operations take `ExpectedEntryState` (`RENAME_NOREPLACE` / documented `If-Match`); `VerifyReadBack` verifies `.sumsync.tmp.<job8>.<op_id>` before atomic rename.
- **Collision-Free Versioning:** Overwritten/deleted files and replaced subtrees are moved to `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` before destructive ops.

---

## 4. Mandatory Verification Invariants (`I1–I12`)

Every change to the core crates is continuously verified via deterministic `MemoryEndpoint` chaos property tests (`proptest`) plus real Linux (`ext4`) and Windows (`NTFS`) integration suites:

| # | Invariant | Guarantee |
|---|---|---|
| **I1** | **Idempotency** | Immediately re-planning after a clean sync with zero unresolved conflicts produces **0 actions**. |
| **I2** | **No Unintended / Silent Data Loss** | Excluding explicitly authorized deletions (`Mirror` + `PermanentDelete`, or `TwoWay` delete of an unmodified baseline entry), any file modified on side `S` since baseline retains its exact bytes after sync (at `rel_path`, conflict-renamed, or in `.sumsync-versions`). |
| **I3** | **Crash, Dual-Write & Compound-Group Convergence** | Mid-op crashes, dual-write crashes, and mid-`action_group_id` crashes reconcile cleanly on restart to the exact state and baseline of an uninterrupted run with zero temp remnants. |
| **I4** | **Mid-Stream Drop & Atomicity-Aware Safety** | Interrupted transfers never advance baseline; atomic backends never corrupt targets; non-atomic backends preserve originals via versioning (or require explicit opt-in) with clean Case C recovery; `resumable` sessions adopt cleanly via `resumed_from_op_id`. |
| **I5** | **Rename Efficiency & Ambiguity Safety** | Stable `file_id` renames of unchanged entries produce zero-byte `Move` ops; ambiguous duplicates and folders with modified target descendants never trigger unsafe renames. |
| **I6** | **Cross-OS Case Safety** | Syncing case-colliding names (`Readme.md`/`readme.md`, `Café.txt`/`CAFÉ.txt`) from `ext4` to case-insensitive targets emits `PlanIssueKind::CaseCollision` and refuses to overwrite, while distinct 1-to-1 names (`Straße.txt`/`STRASSE.txt`, `Maße.txt`/`Masse.txt`) do NOT trigger false collisions on NTFS/OneDrive (`UnicodeSimple`). Verified with exhaustive Unicode scalar + `proptest` monotonicity checks and cross-FS one-sided soundness tests (`real_fs_collision ==> model_collision`) across Windows NTFS, dynamic `FAT32`/`exFAT` VHDs (`windows-latest` CI), pure-Rust historical legacy-NTFS `$UpCase` tables (Windows XP/Vista/7), and case-insensitive macOS APFS (`macos-latest` CI). |
| **I7** | **FAT32 Granularity & Hash Strictness** | 2s mtime rounding never triggers re-sync loops; mismatched hash algorithms never silently report `Equal`. |
| **I8** | **Unmounted Root Circuit Breaker** | Empty root vs. non-empty baseline triggers `SafetyViolation::PossibleUnmountedRoot` with **0 deletes**. |
| **I9** | **QuickXorHash Conformance** | Pure-Rust `QuickXorHash` matches Microsoft's official reference test vectors across edge and streaming inputs. |
| **I10** | **Ancestor/Descendant & Unreadable-Dir Subtree Safety** | Directory delete vs. child create/modify, or `PermissionDenied` on a directory, never deletes protected descendants. |
| **I11** | **Type Conflict, Case-Only Rename & NFC Collision Safety** | Both `File -> Dir` and `Dir -> File` (`ReplaceSubtree` + `action_group_id`), case-only renames on case-insensitive targets, and POSIX NFC/NFD collisions never break ordering or lose data. |
| **I12** | **Source Mid-Read Mutation & Split-Brain Lock Exclusion** | Mid-read source edits abort target commit cleanly; live processes are mutually excluded by OS exclusive locks, and stale `fencing_token` tasks abort with `LeaseLost` before mutating state. |
