# SumSync — Technical Architecture & Specification (`SPEC.md` v0.4.0)

> **Version:** 0.4.0 (Pure-Rust NAS & Cloud Backends, Endpoint-Driven Case Folding & Single-Source Capabilities)  
> **Brand:** SUMsoft Solutions (`sumsoftsolutions.com`)  
> **Scope:** `v0.1` Local CLI Core -> `v0.2` Hardening & Crash Recovery -> `v0.3` OneDrive Personal -> `v0.4` NAS & Cloud Backends (SMB/SFTP/S3/WebDAV) -> `v0.5` OneDrive Business/SharePoint  
> **Core Principle:** **Zero silent data loss.** All sync planning is pure, deterministic, auditable, previewable, and protected by safety guardrails before any I/O occurs.

---

## Modular Specification Index

To keep specifications maintainable as SumSync grows across `v0.1`–`v0.5`, normative subsystem contracts live under [`docs/specs/`](specs/) while this file retains the global constraints (§1–§2), mandatory invariants (§10), roadmap & engineering rules (§12), and acceptance criteria (§13). Contributors and AI agents working on a single crate only need to read this index plus the relevant subsystem spec(s):

| Section | Crate / Domain | Normative Spec File |
|---|---|---|
| **§1–§2** | Design Philosophy, Workspace Layout & Strict DAG | This file (below) |
| **§3** | Core Domain Model (`sumsync-model`) | [`specs/model.md`](specs/model.md) |
| **§4** | Storage Abstraction (`sumsync-storage`) | [`specs/storage.md`](specs/storage.md) |
| **§5** | OneDrive Graph API Backend (`sumsync-onedrive`) | [`specs/onedrive.md`](specs/onedrive.md) |
| **§6** | Pure 3-Way Diff Engine (`sumsync-engine`) | [`specs/engine.md`](specs/engine.md) |
| **§7** | SQLite State, Locks, Migrations & Crash Recovery (`sumsync-state`) | [`specs/state.md`](specs/state.md) |
| **§8** | Execution Safety, Atomicity & Verification (`sumsync-runner`) | [`specs/runner.md`](specs/runner.md) |
| **§9** | Security & Secrets Model | [`specs/security.md`](specs/security.md) |
| **§10** | Verification & `proptest` Invariants (**I1–I12**) | This file (below) |
| **§11** | CLI Surface (`sumsync-cli`) | [`specs/cli.md`](specs/cli.md) |
| **§12–§13** | Phased Roadmap, Engineering Rules & Acceptance Criteria | This file (below) |
| **Step 8 (`v0.4`)** | NAS & Cloud Backends (`sumsync-remote`) | [`specs/remote.md`](specs/remote.md) |

---

## 1. Design Philosophy & Hard Constraints

1. **100% Native Rust Core:** No Go (`librclone`), no external C/Go system runtime dependencies (`libsmbclient`, `libssh2`, OpenSSL). Use `rustls`, pure-Rust protocol clients, and `rusqlite` with `bundled` (which compiles the embedded SQLite amalgamation directly, requiring no system SQLite library; note that cross-compiling to `musl`/Android still requires a C cross-compiler such as `zig cc` or Android NDK) so cross-compilation to Linux (`gnu`/`musl`), Windows, macOS, Android, and iOS stays clean.
2. **Pure Core, Thin I/O Shell:** Reconciliation, scanning, diff planning, safety gating, execution, and state persistence are strictly decoupled:
   ```text
   [0. Lock, Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
       (OS Lock + Recovery)            (Async I/O)            (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
   ```
3. **Linux First-Class:** Headless, automation-ready CLI runs 100% of the core engine—no display server required, designed for unattended scheduling via `systemd` timers, `cron`, `launchd`, or Windows Task Scheduler (any frontend or background service stays a thin shell over the same crates).
4. **Cross-OS Correctness:** Explicit handling of case-sensitivity (`ext4` vs `NTFS`/OneDrive), case-only renames, timestamp granularity (`FAT32` 2s vs `NTFS`/`ext4`), Unicode normalization (`NFC` + NFC collision detection), full Unicode case folding (`icu_casemap`), Windows long paths (`\\?\`) and reserved device names, symlink containment, and OneDrive filename/path-length rules.
5. **Safe-by-Default Execution:** Dry-run planning (`sumsync plan`) is the default workflow. Unattended/automated runs NEVER perform destructive actions when any `SafetyViolation` or blocking `PlanIssue` exists, or when unattended deletes are not explicitly enabled.
6. **Simulation-Verified:** Every sync invariant (**I1–I12**) is continuously verified via deterministic in-memory chaos simulation (`MemoryEndpoint` + `proptest`) on local & simulated endpoints **before** touching real cloud APIs, complemented by real OS integration tests on Linux (`ext4`) and Windows (`NTFS`). *(Property-based testing provides strong empirical assurance across adversarial interleavings, not a formal mathematical proof.)*

---

## 2. Repository Layout, Cargo Workspace & Dependency Rules

### 2.1 Cargo Workspace Layout (`sumsync/`)

```text
sumsync/                             # Public repository (MIT OR Apache-2.0)
├── Cargo.toml                        # Workspace root (edition = "2024", MSRV >= 1.89)
├── LICENSE-MIT
├── LICENSE-APACHE
├── README.md
├── CONTRIBUTING.md
├── docs/
│   ├── ARCHITECTURE.md               # High-level technical architecture & safety guarantees
│   ├── SPEC.md                       # Canonical spec index, DAG, invariants (I1-I12), roadmap
│   └── specs/                        # Modular subsystem specs (model, engine, storage, state, runner, onedrive, cli, remote, security)
├── crates/
│   ├── sumsync-model/                # Pure domain types, RelPath, policies, capabilities, audit (NO I/O)
│   ├── sumsync-engine/               # Pure 3-way planner, rename/ancestor/subtree passes, guards (NO I/O)
│   ├── sumsync-state/                # SQLite WAL (FULL), migrations, fencing locks, baseline, journal, audit
│   ├── sumsync-storage/              # StorageEndpoint trait, MemoryEndpoint (chaos), LocalEndpoint
│   ├── sumsync-runner/               # OS lock, reconciliation, delta merge, concurrent executor, versioning
│   ├── sumsync-onedrive/             # Microsoft Graph API (PKCE + Device Code, /delta, QuickXorHash)
│   └── sumsync-remote/               # Pure-Rust NAS/Cloud: SFTP (russh-sftp), SMB2/3 (smb2), S3/WebDAV (opendal)
└── apps/
    └── sumsync-cli/                  # Headless, automation-ready CLI (`sumsync` binary)
```

### 2.2 Strict Dependency DAG (Enforced by Code Review & CI)
- `sumsync-model` depends ONLY on: `serde`, `thiserror`, `unicode-normalization`, `icu_casemap` (official Unicode Consortium ICU4X full case folding, `no_std`, zero I/O, MSRV 1.89 compatible via Cargo resolver 3), `globset` (**NO** async runtime, **NO** I/O, **NO** `std::fs`).
- `sumsync-engine` depends ONLY on: `sumsync-model` (**NO** `tokio`, **NO** `std::fs`, **NO** network, **NO** SQLite).
- `sumsync-storage` depends on: `sumsync-model`, `tokio`, `blake3`, `bytes`, `async-trait`, `filetime`, `secrecy` (for `ResumeContext`, plus a shared `SecretStore` trait implemented once for keyring + headless Argon2id/keyfile vault access).
- `sumsync-state` depends on: `sumsync-model`, `rusqlite` (`bundled`), `serde_json`.
- `sumsync-runner` depends on: `sumsync-model`, `sumsync-engine`, `sumsync-state`, `sumsync-storage`, `tokio`, `tokio-util` (`CancellationToken`), `blake3`, `uuid`, `tracing`, `fs4` (actively maintained fork of `fs2`; `std::fs::File::try_lock` is now also available on MSRV 1.89), `chacha20poly1305`, `secrecy`, `rand` / `getrandom` (12-byte CSPRNG AEAD nonces).
- `sumsync-onedrive` depends on: `sumsync-model`, `sumsync-storage`, `reqwest` (`rustls-tls`), `secrecy`, `keyring`. *(Does **NOT** depend on `sumsync-state`! Uses the shared `SecretStore` trait.)*
- `sumsync-remote` depends on: `sumsync-model`, `sumsync-storage`, `russh`, `russh-sftp`, `smb2`, `opendal`, `rustls` (`ring`), `secrecy`. *(Step 8a itself depends ONLY on `sumsync-model` + `sumsync-storage` (+ `thiserror`); the shared dynamic case probe is driven through `sumsync-storage`'s raw `CaseProbeOps` trait. Uses the shared `SecretStore` trait; zero OpenSSL/`native-tls`/`aws-lc-sys`.)*

---

## 10. Verification & `proptest` Invariants (Mandatory CI Gate)

Every PR touching `sumsync-model`, `sumsync-engine`, `sumsync-state`, or `sumsync-runner` MUST pass these deterministic `proptest` suites on `MemoryEndpoint`:

| # | Invariant Name | Specification |
|---|---|---|
| **I1** | **Idempotency** | After a successful sync with zero unresolved conflicts, immediately planning a second sync MUST produce **0 actions**. |
| **I2** | **No Unintended / Silent Data Loss** | For any random mutation sequence on Left & Right, excluding explicitly authorized deletions (`Mirror` with `PermanentDelete`, or `TwoWay` delete of an unmodified baseline entry), if a file's content was modified on side `S` since baseline, its exact bytes MUST still exist after sync (at `rel_path`, in a conflict-renamed file, or in `.sumsync-versions`). |
| **I3** | **Crash, Dual-Write & Compound-Group Convergence** | Inject mid-op crashes (`fail_on_op_index(k)`), dual-write crashes (`crash_after_write_before_ack(k)`), and mid-`action_group_id` crashes (`ReplaceSubtree` before `Copy`). Restarting sync MUST reconcile cleanly and converge to the exact same final state & baseline as an uninterrupted run, with zero temp remnants and zero false conflicts. |
| **I4** | **Mid-Stream Drop & Atomicity-Aware Safety** | Inject `fail_after_bytes(n)` mid-transfer: (a) an incomplete transfer MUST NEVER update `baseline_entries` or mark a partial file synced; (b) on atomic endpoints (`supports_atomic_rename == true`), target MUST NOT be partially overwritten or corrupted; (c) on non-atomic endpoints, original target MUST be preserved in `.sumsync-versions` (or destructive overwrite blocked unless `allow_non_atomic_overwrite` opted in) and Case C MUST recover cleanly; (d) `resumable` sessions adopt into a new run via `resumed_from_op_id` cleanly. |
| **I5** | **Rename Efficiency & Ambiguity Safety** | Renaming a file or clean folder of `N` files with stable `file_id` generates zero-byte `Move` ops; ambiguous duplicates without `file_id` and folders with independently modified descendants on target MUST NEVER trigger unsafe renames. |
| **I6** | **Cross-OS Case Safety** | Syncing `linux_ext4` (`Readme.md` + `readme.md`, `Café.txt` + `CAFÉ.txt`) -> `windows_ntfs` / `onedrive_business` emits `PlanIssueKind::CaseCollision` and refuses to overwrite, while distinct 1-to-1 names (`Straße.txt` + `STRASSE.txt`, `Maße.txt` + `Masse.txt`) do NOT emit false `CaseCollision` under `CaseFoldingMode::UnicodeSimple`. Verified via exhaustive Unicode scalar + `proptest` monotonicity checks, a `v0.1` one-sided real Windows NTFS `$UpCase` soundness test (`GetVolumeInformationW == "NTFS"`, `real_ntfs_collision ==> paths_case_collide`, logging safe over-detections) on `windows-latest` CI, plus a `v0.2` cross-FS one-sided soundness harness sharing an NFC-distinct candidate corpus across: (a) dynamic `FAT32` and `exFAT` VHDs created, formatted, mounted, `GetVolumeInformationW`-verified, tested against `fat32_usb` (`UnicodeSimple`, probing `FAT32` with an OEM-unmappable `>8`-char LFN prefix to isolate LFN Unicode case folding from host-codepage 8.3 OEM best-fit short-name aliasing such as CP437 `İ`/`ı` -> `I.TXT`, while probing `exFAT` unprefixed), and dismounted/deleted via `try`/`finally` on `windows-latest` CI (gated via `#[ignore]` + opt-in root env vars so non-admin local `cargo test` runs never require elevation), (b) an auditable pure-Rust historical legacy-NTFS `$UpCase` (Windows XP / Vista / Windows 7 `NTFS 3.1`, Unicode 3.x–5.x) corpus, exhaustive BMP equivalence-class, and multi-segment `proptest` suite running across all platforms with zero binary `.vhd` blobs in Git, and (c) a `macos-latest` case-insensitive APFS soundness test (`statfs` `f_fstypename == "apfs"` + upfront runtime case-insensitivity probe against `macos_apfs` `UnicodeFull`). |
| **I7** | **FAT32 Granularity & Hash Strictness** | 2000ms mtime rounding on `fat32_usb` triggers zero spurious re-sync loops; mismatched hash algorithms (`Blake3` vs `QuickXor`) with equal size+mtime NEVER silently report `Equal`. |
| **I8** | **Unmounted Root Circuit Breaker** | Simulating an unmounted NAS/USB (0 files vs. non-empty baseline) triggers `SafetyViolation::PossibleUnmountedRoot` and performs **0 deletes**. |
| **I9** | **QuickXorHash Conformance** | Pure-Rust `QuickXorHash` matches Microsoft's official reference test vectors (empty, `<20B`, exact `20B`, `>1MiB`, multi-chunk streaming). |
| **I10** | **Ancestor / Descendant & Unreadable-Dir Subtree Safety** | Deleting `dir/` on side `A` while creating/modifying `dir/new.txt` on side `B`, OR `PermissionDenied` on directory `Private/` during scan, MUST NEVER delete `dir/new.txt` or descendants under `Private/`. |
| **I11** | **Type Conflict (`File <-> Dir`), Case-Only Rename & NFC Collision Safety** | Both `File -> Dir` and `Dir -> File` (`ReplaceSubtree` + `action_group_id`), case-only renames on case-insensitive targets, and Linux NFC/NFD collisions never violate ordering, fail mid-run, or lose data. |
| **I12** | **Source Mid-Read Mutation & Split-Brain Lock Exclusion** | (a) Mutating source mid-read aborts target commit without corruption; (b) **Split-Brain Test:** Process A passes `verify_fencing_token` and pauses — Process B MUST be blocked by the OS exclusive file lock while A is alive; if a simulated crash releases the OS lock and Process B advances `fencing_token`, any resumed stale task from A MUST abort with `LeaseLost` before mutating SQLite or endpoints. |

---

## 12. Phased Release Roadmap & Engineering Rules

### 12.1 Staged Release Plan (Verify Local Core Before Cloud)

| Release | Scope | Milestones / Crates | Mandatory Gate |
|---|---|---|---|
| **v0.1** | Local ↔ Local CLI (`TwoWay` / `Mirror` / `Update`), dry-run `plan`, `sync`, `audit` | Steps 1–4 + core Step 5 + local Step 7 | Unit + exhaustive 3-way table tests |
| **v0.2** | Full hardening: OS lock + `fencing_token`, Startup Reconciliation, `ReplaceSubtree` groups, `VerifyReadBack`, migrations, conflict/version CLI | Full Step 5 hardening | **All `proptest` invariants I1–I8, I10–I12 + Linux/Windows real FS integration tests passing** |
| **v0.3** | OneDrive Personal (`PKCE` + Device Code, `/delta`, resumable chunked upload, `QuickXorHash`) | Step 6 (`sumsync-onedrive` Personal) | **I9** + mocked Graph HTTP chaos tests + real dogfooding |
| **v0.4** | NAS & Cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`) | Step 8 (`sumsync-remote`) | Cross-protocol integration tests against real servers |
| **v0.5** | OneDrive for Business & SharePoint Document Libraries (BYO Entra ID, consent & assignment diagnostics) | Step 6 (Business/SharePoint) | Work M365 + SharePoint integration suite & live tenant verification |

### 12.2 Implementation Order (Strict Dependency Order)
1. **Step 1:** Scaffold `sumsync/` Cargo workspace + `sumsync-model` (`RelPath` NFC + `icu_casemap` full Unicode case folding, core types, `HashStrength`, `ExpectedEntryState`, policies with `HashIfAvailable` default, `DiffPlan`/`Action`/`PlanIssue` contracts + full unit tests).
2. **Step 2:** `sumsync-engine` (pure 3-way planner covering Tables 6.3a/6.3b/6.3c, unreadable subtree barriers, size-boundary cross-side protection, strict hash comparison, ancestor/descendant & `ReplaceSubtree` grouping pass, strict file/dir/case-only rename detector, pre-flight case/filename/OneDrive 400-char UTF-16/non-atomic checks, 5-stage dependency-safe ordering + exhaustive table tests).
3. **Step 3:** `sumsync-storage` (`StorageEndpoint` conditional trait incl. `stat`, `create_symlink`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`, `compute_temp_hash`, `enumerate_subtree_by_id`, `MemoryEndpoint` chaos harness, `LocalEndpoint` with atomic writes + dual `sync_all` + parent dir `fsync` + Windows `\\?\` + NFC collision detection + symlink containment).
4. **Step 4:** `sumsync-state` (SQLite WAL + `synchronous = FULL`, `user_version` migrations with online backup + downgrade guard, monotonic `fencing_token` `job_locks`, `baseline_entries` incl. `symlink_target`, `transfer_journal` incl. `action_group_id` & `resumed_from_op_id`, `run_audit_events` + CRUD tests).
5. **Step 5:** `sumsync-runner` (OS exclusive file lock + fenced SQLite lease + heartbeat, Startup Reconciliation Cases A/B/C + compound group recovery + clean `resumable` adoption, DAG-clean delta merge, two-pass hash loop, two-sided TOCTOU, `VerifyPolicy`, collision-free versioning + **all `proptest` invariants I1–I8, I10–I12** + real Linux/Windows OS integration tests).
6. **Step 6:** `sumsync-onedrive` (`QuickXorHash` + **I9**, least-privilege `Files.ReadWrite` PKCE/Device Code + `AADSTS65001`/`AADSTS50105` diagnostics, pure `DeltaBatch` returning last-occurrence deduplicated items, verified Graph `If-Match` matrix, optional `cTag`, AEAD-encrypted resumable 320 KiB chunked upload with per-chunk `session_expires_ms` refresh + final-chunk source guard + post-upload verification + mock HTTP tests).
7. **Step 7:** `sumsync-cli` (`job`, `plan`, `sync`, `audit`, `conflicts`, `versions`, `auth`, `remote` — Local CLI delivered in `v0.1`/`v0.2`, OneDrive commands wired in `v0.3`, remote profile commands wired in `v0.4`; unattended scheduling integrates with `systemd` timers, `cron`, `launchd`, and Windows Task Scheduler via `--non-interactive`).
8. **Step 8:** `sumsync-remote` (`smb2` + `russh-sftp` + `opendal` for NAS & S3/WebDAV backups).

### 12.3 Hard Engineering Rules
1. **Work one crate/milestone at a time** in strict dependency order; verify each milestone before moving to the next.
2. **Never weaken an invariant test (I1–I12)** in Section 10 to make failing code pass — fix the engine, state layer, or runner instead.
3. **Never add I/O, `tokio`, or `std::fs` to `sumsync-model` or `sumsync-engine`.**
4. **Never add `sumsync-state` as a dependency of `sumsync-onedrive`, `sumsync-remote`, or `sumsync-storage`.**
5. **Never log OAuth tokens, refresh tokens, upload session URLs, or SMB/SFTP credentials** (wrap secrets in `secrecy::SecretString`).
6. **Run the full verification suite** (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `cargo test --workspace --locked`, and `bash .github/scripts/check-dag.sh`) before merging changes.
7. **Follow [Conventional Commits v1.0.0](https://www.conventionalcommits.org/)** (`<type>(<optional-scope>): <description>`, e.g. `feat(engine): ...`, `fix(model): ...`, `test(model): ...`, `docs: ...`).

---

## 13. Implementation Readiness & Acceptance Criteria

| Area | Acceptance Criterion (Required Before Shipping Target Release) | Target |
|---|---|---|
| **Concurrent Execution (Split-Brain)** | Kernel-enforced OS exclusive lock (`flock`/`LockFileEx`) acquired before SQLite monotonic `fencing_token` lease; single-host split-brain prevented even across process pause/lease expiry; stale tasks abort with `LeaseLost`, verified by **I12**. | `v0.2` |
| **SQLite Durability & Recovery** | `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;` enforced on all connections; online pre-migration backup (`state.db.bak.v<N>`); downgrade guard rejects `user_version > CURRENT`. | `v0.1` |
| **Plan-to-Sync Drift** | `sumsync plan` is an advisory preview. `sumsync sync` acquires OS lock + fenced lease, runs Startup Reconciliation, performs fresh scan + plan under lock, and uses conditional target ops + source stability guards during execution. | `v0.1` |
| **Conflict Resolution (`MarkForReview`)** | Unresolved conflicts persist in `run_audit_events` with both sides' metadata and remain untouched across runs until resolved via `sumsync conflicts list/resolve` (CLI), interactive clients, or explicit policy override. | `v0.2` |
| **Cooperative Cancellation** | `SIGINT`/`SIGTERM` triggers `CancellationToken`: stops dispatching new ops, aborts in-flight temp writes cleanly, preserves valid `resumable` upload sessions, and releases SQLite lease + OS lock cleanly. | `v0.2` |
| **Filter Changes & Size Boundaries** | Adding an `--exclude` rule never deletes baseline entries (`ExcludedByUserFilter`); size filter boundary mismatches never delete files (`SizeFilterBoundaryConflict`). Explicit `sumsync baseline prune-excluded` clears stale excluded baseline rows. | `v0.1` |
| **Journal & Audit Retention** | Maintenance prunes completed/aborted/superseded `sync_runs`, `transfer_journal`, and `run_audit_events` older than retention policy (default 90 days / 200 runs), NEVER pruning active, `reconcile_required`, or `resumable` rows. | `v0.2` |
| **Versioning Uniqueness & Restore** | Every overwritten/deleted file or replaced subtree is preserved at `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` with zero same-second collisions; `sumsync versions list/restore` restores atomically. | `v0.2` |
| **Memory & Scale Budgets** | Streaming I/O with bounded chunk buffers (<= 10 MiB per worker) and bounded concurrency semaphore; file contents never buffered whole in RAM; remote metadata indexed in SQLite (`remote_item_index`); `run_audit_events` omits `UnchangedBothSides` and plain `ExcludedBySystemRule` rows (SumSync's own `.sumsync-versions` / reserved temp artifacts) by default (summary count stored in `sync_runs.unchanged_count`, and `DiffPlan.decisions` omits unchanged and system-excluded rows unless verbose diagnostics are requested) to keep 500k-entry jobs fast and bounded on disk and RAM. Target baseline: >= 500,000 entries per job. | `v0.2` |
| **Real OS Integration Tests** | Dedicated integration test suites on real **Linux (`ext4`)** and **Windows (`NTFS`)** filesystems (in addition to `MemoryEndpoint` `proptest`), covering atomic `rename`/`MoveFileExW`, sharing violations, Windows `\\?\` long paths, `PermissionDenied` directory barriers, and symlinks. | `v0.2` |
