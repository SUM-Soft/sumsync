# Changelog

All notable changes to **SumSync** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **Linux release binaries now build against a glibc 2.28 baseline** (`cargo-zigbuild` + `x86_64-unknown-linux-gnu.2.28`), removing the weak `GLIBC_2.39` version requirements (`pidfd_spawnp` / `pidfd_getpid`, referenced by Rust std's process-spawn fast path when linked on glibc 2.39) that made the official Linux artifacts print `weak version 'GLIBC_2.39' not found` on Debian 12 (glibc 2.36), Ubuntu 22.04 LTS (glibc 2.35), and RHEL 9 (glibc 2.34). The release workflow now enforces the baseline with a `readelf` maximum-`GLIBC_`-version check and smoke-runs each artifact inside `debian:12` and `ubuntu:22.04` containers asserting zero `stderr` output; the minimum supported Linux/glibc baseline is documented in `README.md` ([#87](https://github.com/SUM-Soft/sumsync/issues/87)).

## [0.3.1] - 2026-12-14

### Fixed

- Deserialized Microsoft Graph `DriveItem.size` and `folder.childCount` as `Option<i64>` in `sumsync-onedrive` so negative folder size counters returned by OneDrive Personal (after moving/deleting files out of a folder) no longer fail `GraphResponse::json` deserialization; directory `size` remains `0`, negative `childCount` falls back to explicit `/children?$top=1` probing, and negative file sizes fail closed with `StorageError::Permanent`.

## [0.3.0] - 2026-12-14

**`v0.3` — OneDrive Personal Backend (`sumsync-onedrive`)** (tracked under [#7](https://github.com/SUM-Soft/sumsync/issues/7)): native pure-Rust **Local ↔ OneDrive Personal** synchronization over Microsoft Graph v1.0 (`rustls-tls`, zero OpenSSL / `native-tls`, strictly DAG-isolated from `sumsync-state`), pure-Rust 160-bit `QuickXorHash` (**I9**), OAuth 2.0 PKCE & headless Device Code auth with OS keyring and encrypted vault support, transactional `/delta` cursors with `remote_item_index` merging, verified Graph `If-Match` preconditions, AEAD-encrypted resumable 320 KiB chunked uploads with final-chunk source mutation guards, full `I1–I12` mocked Graph E2E/invariant coverage, and live Personal OneDrive verification. Always preview changes with `sumsync plan` before running `sumsync sync` on important data.

### Added

- **OneDrive Personal Graph HTTP foundation (`sumsync-onedrive`):** Pure-Rust Microsoft Graph v1.0 client (`reqwest` + `rustls-tls`, zero `sumsync-state` dependency enforced in `.github/scripts/check-dag.sh`) with `User-Agent: ISV|SUMsoft|SumSync/<version>`, default max 4 concurrent requests per endpoint, `429`/`503` `Retry-After` (seconds & HTTP-date) + CSPRNG jitter backoff, same-origin bearer token guard, anti-downgrade redirect policy, secret URL redaction, and full OneDrive filename + 400-UTF-16-code-unit path validation ([#61](https://github.com/SUM-Soft/sumsync/issues/61)).
- **Pure-Rust `QuickXorHash` (Invariant I9, `sumsync-onedrive`):** Streaming 160-bit `QuickXorHash` (`HashStrength::ProviderChecksum`), verified against Microsoft's official reference test vectors (empty `AAAAAAAAAAAAAAAAAAAAAAAAAAA=`, `<20B`, exact `20B`, `160B` period, `>1 MiB`), an independent `u64[3]` reference, and chunking-independence `proptest` suites ([#61](https://github.com/SUM-Soft/sumsync/issues/61)).
- **OAuth 2.0 PKCE + Device Code auth, OS keyring & `sumsync auth` CLI (`sumsync-onedrive` + `sumsync-storage` + `sumsync-cli`):** Desktop Authorization Code + PKCE (`S256`) loopback listener (`127.0.0.1:<ephemeral_port>/callback`) with constant-time `state` validation, headless/SSH Device Code Flow (`--device-code` or automatic when no display is present), least-privilege `offline_access` + `Files.ReadWrite` scopes (default SUMsoft Entra ID client ID with `--client-id` / `--tenant` BYO override), `OsKeyringSecretStore` (Windows Credential Manager, macOS Keychain, pure-Rust Linux Freedesktop Secret Service) alongside the headless encrypted local vault (`vault.ssv`), proactive token refresh with atomic refresh-token rotation, actionable `AADSTS65001` / `AADSTS50105` / `invalid_grant` diagnostics, and `sumsync auth login onedrive` / `logout onedrive` / `status` commands with owner-only non-secret `accounts.json` metadata ([#62](https://github.com/SUM-Soft/sumsync/issues/62)).
- **DAG-clean `/delta` scan & `remote_item_index` merge (`sumsync-onedrive` + `sumsync-runner`):** Full `@odata.nextLink` -> `@odata.deltaLink` pagination on `/drive/root/delta` with keep-last deduplication, `HTTP 410 Gone` (`CursorExpired`) full-reset recovery, recursive `enumerate_subtree_by_id` backfill for moved-in folders, in-memory `remote_item_index` merging and top-down `RelPath` reconstruction with zero SQLite write locks held during HTTP I/O, and single short fenced SQLite commits of index + cursor updates ([#63](https://github.com/SUM-Soft/sumsync/issues/63)).
- **Verified Graph `If-Match` mutation matrix & 0-byte `PUT` carve-out (`sumsync-onedrive`):** Conditional `If-Match: <eTag>` on `PATCH /items/{id}`, `DELETE /items/{id}` (with non-empty directory protection), and `POST .../createUploadSession`; 0-byte `PUT .../content` + `PATCH` mtime carve-out verifying empty `QuickXorHash`; strict `eTag` vs. optional `cTag` semantics (missing `cTag` never treated as unchanged); and streaming `/content` downloads with cross-origin auth/referer stripping ([#64](https://github.com/SUM-Soft/sumsync/issues/64)).
- **Resumable 320 KiB chunked uploads, final-chunk source guard & `QuickXorHash` verification (`sumsync-onedrive`):** Adaptive 320 KiB-aligned chunk sizing (`10 MiB` default, halving down to `1.28 MiB` on throttling/transient errors), per-chunk `session_expires_ms` refresh persisted via `CheckpointCallback`, mid-file `nextExpectedRanges` resume + `416` range recovery, `PreCommitHook` source-stability verification strictly before transmitting the buffered final chunk (`DELETE uploadUrl` on mid-read mutation — Invariant **I12**), and mandatory post-upload `QuickXorHash` verification failing closed with `VerificationMismatch` ([#65](https://github.com/SUM-Soft/sumsync/issues/65)).
- **Local ↔ OneDrive CLI wiring, E2E/invariant suites & live smoke test (`sumsync-runner` + `sumsync-cli` + CI):** Non-secret `onedrive://<account>[/<subfolder>]` URI support across `job create`, `plan`, `sync`, and `conflicts resolve` with `--vault` / `--keyfile` and automatic AEAD `UploadSessionCipher` sealing; in-process `StatefulMockGraphServer` driving Local ↔ OneDrive E2E (`TwoWay`, `Mirror`, `Update`, crash/resume, `410`/`412`/`429`/`503`) and `I1–I12` invariant suites; plus an opt-in `#[ignore]` live Personal OneDrive smoke test (`onedrive_live_smoke`) and manual GitHub Actions workflow ([#66](https://github.com/SUM-Soft/sumsync/issues/66)).

### Changed

- Updated workspace dependencies (`rusqlite` 0.40, `fs4` 1.1, `base64` 0.23, `sha2` 0.11, and minor/patch updates) while preserving Rust MSRV **1.85** (`edition = "2024"`).

### Fixed

- Preserved `offline_access` on OAuth refresh-token exchanges so rotated tokens remain long-lived across refreshes ([#66](https://github.com/SUM-Soft/sumsync/issues/66)).
- Handled optional `/delta` `cTag` hydration cleanly in runner snapshot comparison (`entry_matches_snapshot`) so omitted Graph `cTag` metadata never causes false mismatches ([#66](https://github.com/SUM-Soft/sumsync/issues/66)).
- Hardened `GraphClient::with_sleeper` and `SUMSYNC_ONEDRIVE_GRAPH_URL` validation to accept only `https://` or loopback `http://` endpoints without query parameters, fragments, or embedded credentials ([#66](https://github.com/SUM-Soft/sumsync/issues/66)).
- Checked mtime tolerance accurately in the `sumsync-runner` conflict-resolution `proptest`.

## [0.2.0] - 2026-12-10

> **First Release:** `v0.2.0` is the first full (non-pre-release) release of SumSync, delivering the hardened Local ↔ Local CLI with complete crash recovery. Only SemVer pre-release tags (e.g. `v0.3.0-rc.1`) publish as GitHub pre-releases from now on. OneDrive Personal (`sumsync-onedrive`, [#7](https://github.com/SUM-Soft/sumsync/issues/7)) ships in `v0.3`. Always preview changes with `sumsync plan` before running `sumsync sync` on important data.

**`v0.2` — Hardening & Crash Recovery** (tracked under [#10](https://github.com/SUM-Soft/sumsync/issues/10) and [#11](https://github.com/SUM-Soft/sumsync/issues/11)): full startup crash-recovery reconciliation, `fencing_token` split-brain hardening, collision-free versioning with inspection/restore CLI, AEAD-encrypted resumable upload sessions, Windows DACL hardening, the full `proptest` chaos (`I1–I8, I10–I12`) + real-OS filesystem verification suites, and the 500k-entry memory & scale budget verification harness.

### Added

- **Startup Reconciliation & compound-group recovery (`sumsync-state` + `sumsync-runner`):** Full Case A/B/C startup reconciliation matrix, compound `action_group_id` group recovery, and clean `resumable` upload-session adoption via `resumed_from_op_id` after mid-op and dual-write crashes ([#39](https://github.com/SUM-Soft/sumsync/issues/39)).
- **Split-brain fencing hardening (`sumsync-runner`):** `LeaseMonitor` enforcing a single `LeaseLost` emission, `CancellationToken` self-fencing on lease loss and persistent transient heartbeat errors, and pre-mutation / pre-commit / post-stat lease checks across all endpoint and SQLite writes — the kernel-enforced OS exclusive lock plus the monotonic `fencing_token` prevents split-brain even across process pause or lease expiry (invariant **I12**) ([#38](https://github.com/SUM-Soft/sumsync/issues/38)).
- **Read-back verification (`sumsync-runner`):** End-to-end `VerifyPolicy::VerifyReadBack` with `compute_hash` / streaming read-back fallback, fail-closed verification, unverified-target cleanup with victim restore, and `ExecutionEvent::VerificationFailed` emitted without a baseline commit ([#38](https://github.com/SUM-Soft/sumsync/issues/38)).
- **Cooperative cancellation (`sumsync-runner`):** `SIGINT`/`SIGTERM` stops dispatching new ops, aborts in-flight temp writes cleanly, preserves valid unexpired resumable upload sessions, finalizes `sync_runs` as `Aborted`, and releases the SQLite lease before the OS lock ([#38](https://github.com/SUM-Soft/sumsync/issues/38)).
- **Journal & audit retention (`sumsync-state`):** `prune_history` maintenance after clean runs prunes completed/aborted/superseded `sync_runs`, `transfer_journal`, and `run_audit_events` older than the retention policy (default 90 days / 200 runs, configurable via `SyncOptions::history_retention`), never touching active, `reconcile_required`, or `resumable` rows ([#38](https://github.com/SUM-Soft/sumsync/issues/38)).
- **AEAD upload envelope & headless secret vault (`sumsync-runner`):** Header-authenticated ChaCha20-Poly1305 AEAD resumable upload-session cipher with encrypted upload-session URLs, plus a headless `LoadCredential` keyfile secret vault — secrets never logged or persisted in plaintext ([#40](https://github.com/SUM-Soft/sumsync/issues/40)).
- **Windows DACL hardening (`sumsync-state` + `sumsync-runner`):** Owner-only DACLs on the state DB, lock files, and secret vault, with long-path-safe hardening ([#42](https://github.com/SUM-Soft/sumsync/issues/42)).
- **Conflict inspection & resolution CLI (`sumsync-cli`):** `sumsync conflicts list` / `sumsync conflicts resolve` inspect unresolved `MarkForReview` conflicts from the latest (or a specific `--run-id`) run and resolve them under the OS + SQLite fencing locks ([#41](https://github.com/SUM-Soft/sumsync/issues/41)).
- **Version snapshot CLI (`sumsync-cli`):** `sumsync versions list` / `sumsync versions restore` list preserved `.sumsync-versions` snapshots newest-first and restore them atomically with read-back verification, pre-write re-fencing, and strict no-clobber rollback ([#43](https://github.com/SUM-Soft/sumsync/issues/43)).
- **Job update & delete CLI (`sumsync-cli`):** `sumsync job update` applies patch-semantics policy/filter edits under two-layer lock exclusion (endpoints remain immutable, destructive `Mirror` edits require confirmation), and `sumsync job delete` removes a job and its SQLite metadata without touching endpoint files — guarded by OS lock + lease checks, refused while unfinished recovery rows exist (unless `--force`), with explicit confirmation ([#33](https://github.com/SUM-Soft/sumsync/issues/33), [#32](https://github.com/SUM-Soft/sumsync/issues/32)).
- **`proptest` chaos invariant suites (`sumsync-runner`):** Deterministic `MemoryEndpoint` chaos harness verifying **I1–I4** (idempotency, zero silent data loss, crash/dual-write/compound-group convergence, mid-stream drop atomicity & `Case C` recovery) ([#44](https://github.com/SUM-Soft/sumsync/issues/44)) and an adversarial suite covering **I5–I8, I10–I12** (rename efficiency, cross-OS case safety, FAT32 granularity, unmounted-root circuit breaker, ancestor/subtree safety, type-conflict & case-only rename safety, and the two-process split-brain `LeaseLost` test) ([#45](https://github.com/SUM-Soft/sumsync/issues/45)).
- **Real-filesystem E2E runner suites (`sumsync-runner`):** Full runner + SQLite end-to-end integration tests on real Linux `ext4`, Windows `NTFS`, and macOS `APFS` — atomic `rename`/`MoveFileExW` durability, real two-process `OsJobLock` contention with stale-lease takeover, real symlink policy enforcement, `PermissionDenied` directory barriers, Windows Defender sharing-violation recovery, `\\?\` extended-length paths, and APFS case-insensitivity probing ([#46](https://github.com/SUM-Soft/sumsync/issues/46)).
- **Cross-FS case-folding soundness harness (`sumsync-model` + CI):** Invariant **I6** one-sided soundness (`real_fs_collision(a, b) ==> paths_case_collide(a, b)`) verified against dynamically created/mounted `FAT32` and `exFAT` VHDs on `windows-latest` CI, an auditable pure-Rust historical legacy-NTFS `$UpCase` corpus (Windows XP/7, Unicode 3.x–5.x) running on all platforms, and case-insensitive macOS `APFS` soundness checks ([#47](https://github.com/SUM-Soft/sumsync/issues/47)).
- **Memory & Scale Budgets verification harness (`sumsync-runner` + `sumsync-state` + `sumsync-storage`):** Fast default CI regressions for bounded `<= 10 MiB` streaming chunk buffers (`> 32 MiB` synthetic transfers on `MemoryEndpoint`) and `UnchangedBothSides` omission in `DiffPlan.decisions` / `run_audit_events`, plus opt-in `#[ignore]` 500,000-entry steady-state/incremental scale harnesses for `sumsync-runner` and `sumsync-state` with recorded baseline timings/RSS/DB sizes ([#48](https://github.com/SUM-Soft/sumsync/issues/48), [docs/scale-budget.md](docs/scale-budget.md)).

### Fixed

- Five real bugs uncovered by the **I1–I4** chaos suite and fixed across `sumsync-state`, `sumsync-engine`, and `sumsync-runner` ([#44](https://github.com/SUM-Soft/sumsync/issues/44)): irreversibly deleted baseline rows are now atomically forgotten when an incomplete compound group aborts (no false `ModifyDelete` conflicts or silent deletions of replacements), `CreateDir` journal rows record `target_pre_state` with deepest-first rollback before `Move` rollback, the directory-move restore fast path is gated on endpoint `supports_dir_move` capability, streaming source hashes are computed under `VerifyPolicy::SizeOnly` so `baseline_entries.hash` stays populated, and the `CompareMethod::TimeAndSize` fast path no longer infinite-loops re-copying unchanged files on `preserves_mtime = false` endpoints.
- `sumsync plan` summary now includes baseline updates ([#34](https://github.com/SUM-Soft/sumsync/issues/34)).
- `MemoryEndpoint` O(children) NFC sibling-resolution bottleneck uncovered by the 500k-entry benchmarking (monotonic `has_non_nfc_raw_names` fast path), lifting 500k-entry seeding from non-terminating to ~54,000 entries/s per side ([#48](https://github.com/SUM-Soft/sumsync/issues/48)).

## [0.1.0] - 2026-12-06

> **Pre-release Notice:** `v0.1.0` is the initial Local ↔ Local CLI pre-release of SumSync. Full crash-recovery reconciliation hardening and the `proptest` chaos (`I1–I8, I10–I12`) + real-OS filesystem integration suites ship in `v0.2` via [#10](https://github.com/SUM-Soft/sumsync/issues/10) and [#11](https://github.com/SUM-Soft/sumsync/issues/11). Always preview changes with `sumsync plan` before running `sumsync sync` on important data.

### Added

- **Pure Domain Model (`sumsync-model`):** Zero-I/O core types, NFC-normalized `RelPath`, endpoint-driven Unicode case folding (`icu_casemap` with `UnicodeSimple` / `UnicodeFull`), comparison/conflict/symlink/verify/versioning/safety policies (`HashIfAvailable` default), `DiffPlan`/`Action`/`PlanIssue` contracts, and a real Windows NTFS `$UpCase` soundness test (`I6`).
- **Pure 3-Way Diff Engine (`sumsync-engine`):** Zero-I/O deterministic planner covering `TwoWay`, `Mirror`, and `Update` modes, unreadable subtree barriers, size-boundary protection, strict hash comparison, file/directory/case-only rename detection, ancestor/descendant & `ReplaceSubtree` compound grouping, pre-flight cross-OS case/filename/non-atomic guards, and 5-stage dependency-safe action ordering.
- **Storage Layer (`sumsync-storage`):** Conditional `StorageEndpoint` trait, `SecretStore` trait, raw-name `MemoryEndpoint` chaos harness, and `LocalEndpoint` featuring atomic temp-file writes with dual `sync_all` + parent-directory `fsync`, Windows `\\?\` long-path support, NFC/case collision guards, dynamic macOS APFS case-sensitivity probing, and symlink containment checks.
- **SQLite State Store (`sumsync-state`):** Bundled SQLite with `WAL` + `synchronous = FULL`, `user_version` migrations with pre-migration online backup and downgrade guard, monotonic `fencing_token` job leases, `baseline_entries`, 9-state `transfer_journal`, and `run_audit_events`.
- **Local Sync Runner (`sumsync-runner`):** Two-layer single-host locking (`fs4` OS exclusive lock `flock`/`LockFileEx` acquired before SQLite `fencing_token` lease), fresh root probing and bounded two-pass hash comparison, grouped atomic `action_group_id` baseline commits, `PreCommitHook` source-stability + target precondition guards, `StreamHash` / `VerifyReadBack` / `SizeOnly` verification, collision-free `.sumsync-versions` backups + retention pruning, and structured `ExecutionEvent` streaming.
- **Headless CLI (`sumsync-cli` / `sumsync` binary):**
  - `sumsync job create` / `list` / `show` (requiring explicit `--confirm-mirror-destructive` or interactive confirmation for destructive `Mirror` jobs)
  - `sumsync plan <job> [--json]` (safe dry-run preview)
  - `sumsync sync <job> [--dry-run] [--non-interactive] [--force-delete-override] [--confirm-empty-root] [--json]` (rejecting `--force-delete-override` and `--confirm-empty-root` when combined with `--non-interactive`)
  - `sumsync audit <run-id> [--outcome <filter>] [--json]`
  - Graceful cancellation on `SIGINT`/`SIGTERM`
- **Release Pipeline:** GitHub Actions release workflow (`.github/workflows/release.yml`) building release `sumsync` archives for Linux (`x86_64`), Windows (`x86_64`), and macOS (`aarch64` & `x86_64`) with `SHA256SUMS` and `sumsync --version` smoke checks.

### Known Limitations

- Full startup crash-recovery reconciliation, `fencing_token` split-brain hardening, `sumsync conflicts` / `sumsync versions` CLI commands, and the `proptest` chaos (`I1–I8, I10–I12`) & Linux/Windows real-OS integration suites are scheduled for `v0.2` ([#10](https://github.com/SUM-Soft/sumsync/issues/10), [#11](https://github.com/SUM-Soft/sumsync/issues/11)).
- OneDrive Personal/Business (`sumsync-onedrive`), NAS/Cloud backends (`sumsync-remote`), and `sumsync daemon` mode are scheduled for `v0.3`–`v0.5`.

[Unreleased]: https://github.com/SUM-Soft/sumsync/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/SUM-Soft/sumsync/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/SUM-Soft/sumsync/releases/tag/v0.3.0
[0.2.0]: https://github.com/SUM-Soft/sumsync/releases/tag/v0.2.0
[0.1.0]: https://github.com/SUM-Soft/sumsync/releases/tag/v0.1.0
