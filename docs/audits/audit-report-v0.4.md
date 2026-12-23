# SumSync v0.4 — Adversarial Audit Report (Final Sign-Off — GO)

**Audit plan:** [audit-plan-v0.4.md](audit-plan-v0.4.md)
**Initial audit baseline:** `0b3acc9444b09fc9802edd8c668419920ee41e73` (PR #130)
**Hardening PRs audited:** `#137` (`111bcca`), `#138` (`e57170a`), `#139` (`81b94af`), `#140` (`ee6b413`), `#141` (`8b7c4e8`), `#142` (`97e8df3`), `#144` (`d5ea876`) — closing issues `#131`–`#136` & `#143`
**Pre-release dependency updates verified:** `#145` (`581001d`, 5 minor/patch crates), `#146` (`d8a3581`, `rusqlite 0.44.0`), `#147` (`c6b472a`, `russh-sftp 4.0.0` `SftpHandle` migration — 96+/98- pure handle-type adaptation + `docs/specs/remote.md`)
**Final signed-off RC:** `c6b472a011d1fab312e485883f9acb0595b2ffd9` (`master`, CI Run `51355011192` — all 8 jobs green)
**Production code modified during audit:** None (read-only audit per §1.3 / §10.8).

---

## 1. Executive Summary (Final Sign-Off at `c6b472a`)

| Metric | Initial (`0b3acc9`) | Stage 10 Pass 1 (`508bafe`) | Final Sign-Off (`c6b472a`) |
|:---|---:|---:|---:|
| Original findings **Verified fixed** | 0 / 36 | 28 / 36 | **35 / 36** *(+1 documented Design Limitation `AUD-033` multipart drop/crash)* |
| Open **Critical** vulnerabilities | **8** | 0 | **0** |
| Open **High** vulnerabilities | **19** | 3 (`RES-01`–`03`) | **0** |
| Open **Medium** vulnerabilities | **7** | 4 (`RES-04`–`07`) | **0** |
| Open **Low** vulnerabilities | **2** | 0 | **0** |
| Test gaps **Closed / Partially closed / Open (accepted post-v0.4)** | 0 / 0 / 24 | 16 / 6 / 2 | **16 / 6 / 2** |
| Weakened or improperly `#[ignore]`d safety invariants (`I1`–`I12`) | — | 0 | **0** |

### CI & Live-Server Evidence (`c6b472a011d1fab312e485883f9acb0595b2ffd9`, Run `51355011192`)

| Required CI Job | Status | Notes |
|:---|:---|:---|
| `Format, Clippy, Docs & Strict DAG` | **Success** | Zero warnings (`-D warnings`), strict DAG & pure-Rust TLS verified |
| `Test (ubuntu-latest)` | **Success** | Full workspace suite |
| `Test (windows-latest)` | **Success** | Full workspace suite + `verify-vhd-case-soundness.ps1` (incl. `LocalEndpoint` on real FAT32 & exFAT VHDs) |
| `Test (macos-latest)` | **Success** | Full workspace suite + APFS soundness |
| `MSRV (Rust 1.89.0)` | **Success** | Full `cargo test --workspace --locked` (incl. `rusqlite 0.44.0` & `russh-sftp 4.0.0`) |
| `Remote Docker Integration & E2E (SFTP, WebDAV, S3, SMB2/3)` | **Success** | All 7 suites in `scripts/run-remote-docker-e2e.sh` incl. live OpenSSH on `russh-sftp 4.0.0`, live Samba lock/encryption & 5 `Remote↔Remote` pairs |
| `CI Gate` | **Success** | All required jobs passed |
| `OneDrive Live Smoke Test` | Last green at `81b94af` (Run `51071130690`) | Optional manual re-run on `c6b472a` recommended before tagging |

### Release Gate Verdict (§9)

**GO FOR `v0.4.0` AT `c6b472a011d1fab312e485883f9acb0595b2ffd9`.**

Every §9 Release Gate condition is satisfied:
- **0 open Critical or High vulnerabilities** (all 8 baseline Critical, 19 baseline High, and 3 Stage 10 High residuals `RES-01`–`RES-03` plus 4 Medium residuals `RES-04`–`RES-07` are verified fixed with regression tests in PRs `#137`–`#142` and `#144`).
- Every destructive operation is fenced and verified at the mutation boundary; incomplete scans fail closed; ambiguous remote operations cannot advance the baseline; recovery preserves independently modified data; all 4 wired-in remote backends (SFTP, WebDAV, S3, SMB2/3) and the Step 8a registry/probe/CLI have passed their adversarial matrices; and all remaining test gaps (§5) and design limitations (§6) are explicitly documented and assessed for post-v0.4 follow-up.

---

## 2. Stage 10 Residual Findings (`RES-01` – `RES-07`) — All Verified Fixed in PR #144 (`d5ea8768`)

| Residual ID | Orig. Finding | Severity | Status at `d5ea8768` | Verified Fix & Regression Test Evidence |
|:---|:---|:---|:---|:---|
| `RES-01` | `AUD-025` | High | **Verified fixed** | `crates/sumsync-remote/src/s3/ops.rs:170-275` adds Step 1b `PutObject If-Match: <bogus>` (`409\|412`), best-effort cleanup on `put1` transient error, and requires all 3 checks; tested in `crates/sumsync-remote/tests/s3_endpoint.rs`. |
| `RES-02` | `AUD-016` | High | **Verified fixed** | `crates/sumsync-remote/src/sftp/ops.rs:1195, 1265-1273` re-verifies `verify_ancestors_no_symlink_and_contained` at Phase 6 start and before error-path `remove(temp_remote)`; tested in `crates/sumsync-remote/tests/sftp_endpoint.rs`. |
| `RES-03` | `AUD-018` | High | **Verified fixed** | `crates/sumsync-runner/src/versioning.rs:180-218` + `executor.rs:468-470` checks `symlink_metadata` + `!is_symlink_or_reparse` strictly BEFORE `fs::canonicalize` and verifies anchored `LocalEndpoint::dir_identity_if_real`; tested in `versioning.rs`. |
| `RES-04` | `AUD-001` | Medium | **Verified fixed** | `crates/sumsync-remote/src/sftp/ops.rs:647-656` tracks `readdir_dirs` and returns `Err(StorageError::Transient)` if a directory vanishes between `readdir` and `lstat`; tested in `sftp_endpoint.rs`. |
| `RES-05` | `AUD-015`/`021` | Medium | **Verified fixed** | `webdav/ops.rs:765-858` adds 16B CSPRNG nonce + `If-None-Match: *` to `probe_atomic_move_overwrite` & atomic temp `PUT` + post-hook `stat_wire` when `dest_if_etag` absent; `webdav/probe_ops.rs:54-95` uses bounded `Range` + incremental chunk cap; tested in `webdav_endpoint.rs`. |
| `RES-06` | `AUD-006` | Medium | **Verified fixed** | `crates/sumsync-runner/src/versions.rs:664-745` + `reconcile.rs` + `store.rs` journals vacating Directory/non-atomic `versions restore --overwrite` under a checked fenced lease with `ReconcileRequired` + startup recovery and skips `restore-*` in latest-run/conflict queries; tested in `issue_131_recovery_hardening.rs`. |
| `RES-07` | `AUD-008` | Medium | **Verified fixed** | `crates/sumsync-runner/src/executor.rs:459` + `conflicts.rs` calls `verify_endpoint_baked_config_unchanged(pre_lock_job, &refreshed_job)?` under `FencedJobLock`; tested in `runner_integration.rs`. |

---

## 3. Verification Status of All 36 Original Findings (`AUD-001` – `AUD-036`)

| ID | Orig. Sev | PR / Commit | Stage 10 Status | Key Code & Regression Test Evidence at `508bafe` |
|:---|:---|:---|:---|:---|
| `AUD-001` | Critical | `#139`/`#140`/`#141`/`#144` | **Verified fixed** | Local (`local/mod.rs:823-1294`), SMB (`smb/ops.rs:304-314`), WebDAV (`webdav/ops.rs:923-1077`), SFTP `opendir` & `readdir`→`lstat` (`sftp/ops.rs:510-520,647-656`); all 4 covered by regression tests. |
| `AUD-002` | Critical | `#137` (`111bcca`) | **Verified fixed** | `reconcile.rs:3615-3715` archives unrecognized target to collision-free UUID `case-c-<uuid>` slot + `AuditOutcome::Conflict`; tested `issue_131_recovery_hardening.rs:383,459`. |
| `AUD-003` | High | `#137` (`111bcca`) | **Verified fixed** | `executor.rs:5078-5087` (`is_uncertain_outcome_error` returns `true` for non-`LeaseLost` `RunnerError::State`); tested `issue_131_recovery_hardening.rs:553`. |
| `AUD-004` | High | `#138` (`e57170a`) | **Verified fixed** | `commands.rs:905,959,1103` enforce `!io::stdin().is_terminal()` (zero TTY-bypass env vars); tested `cli_integration.rs:432,2156,3011`. |
| `AUD-005` | High | `#137` (`111bcca`) | **Verified fixed** | `executor.rs:1550-1660,3233,3289,3350` (`unrestored_victim_ops` forces `ReconcileRequired`); tested `issue_131_recovery_hardening.rs:837`. |
| `AUD-006` | High | `#137`/`#144` | **Verified fixed** | Atomic file overwrite (`versions.rs:635-655`) + fenced/journaled vacating Directory/non-atomic restore (`versions.rs:664-745`, `reconcile.rs`, `store.rs`); tested `issue_131_recovery_hardening.rs`. |
| `AUD-007` | High | `#138` (`e57170a`) | **Verified fixed** | `store.rs:379-435,2067-2100` (`MAX` across `job_locks`/`sync_runs`/`transfer_journal`, rejects negative/non-int & `i64::MAX`); tested `state_store.rs:2500`. |
| `AUD-008` | Medium | `#138`/`#144` | **Verified fixed** | `executor.rs:407-459` & `conflicts.rs` reload `JobRecord` and enforce `verify_endpoint_baked_config_unchanged` under `FencedJobLock`; tested `runner_integration.rs`. |
| `AUD-009` | Medium | `#138` (`e57170a`) | **Verified fixed** | `lock.rs:398-560` (`spawn_blocking` + `timeout` + pre/post `elapsed >= ttl` self-fence); tested `lock.rs:661-843`. |
| `AUD-010` | Medium | `#138` (`e57170a`) | **Verified fixed** | `store.rs:514-561`, `commands.rs:491-540,768-837` (requires `OsJobLock`; cannot clear live lease); tested `state_store.rs:2630`, `cli_integration.rs:789,3073`. |
| `AUD-011` | Medium | `#137` (`111bcca`) | **Verified fixed** | `store.rs:1287-1304`, `executor.rs:1029-1076`, `versioning.rs:159-250` (protected `run_id`s, `check_active`, NFC, `to_extended_path`); tested `versioning.rs:416,466`, `issue_131_recovery_hardening.rs:1351`. |
| `AUD-012` | Low | `#138` (`e57170a`) | **Verified fixed** | `common.rs:978-984`; tested `common.rs:1697`, `remote_cli.rs:1505`. |
| `AUD-013` | Critical | `#137` (`111bcca`) | **Verified fixed** | `executor.rs:422` & `conflicts.rs:413` call `try_join!(left.probe_root(), right.probe_root())?` before `reconcile_startup_state` and reuse `RootInfo`; tested `issue_131_recovery_hardening.rs:300,383` & `step_8b..8e`. |
| `AUD-014` | Critical | `#140` (`ee6b413`) | **Verified fixed** | `common.rs:464-621` (16B CSPRNG nonce in filenames + payloads); tested `probe.rs:441-471`, `engine_tests.rs:7406`. |
| `AUD-015` | Critical | `#140`/`#144` | **Verified fixed** | Local (`openat`/`O_EXCL`/`O_NOFOLLOW`), SFTP (`CREATE|EXCLUDE`), SMB (`FileCreate|FILE_OPEN_REPARSE_POINT`), WebDAV (`If-None-Match: *` + bounded `Range`/chunk-capped `probe_read` at `webdav/probe_ops.rs:54-95`); tested `probe.rs`, `webdav_endpoint.rs`. |
| `AUD-016` | Critical | `#140`/`#144` | **Verified fixed** | `verify_ancestors_no_symlink_and_contained` enforced across all SFTP ops including `write_stream` Phase 1, Phase 6 (`sftp/ops.rs:1195`), and error cleanup (`:1265-1273`); tested `sftp_endpoint.rs`. |
| `AUD-017` | Critical | `#139` (`81b94af`) | **Verified fixed** | `local/os.rs:2863-2931` (`retry_windows_lock` calls `reverify()?` before every `attempt > 0` across all 4 Win32 ops); tested `issue_133_local_hardening.rs:536`. |
| `AUD-018` | Critical | `#139`/`#144` | **Verified fixed** (+ Win32 Design limit) | Full Unix `*at`/`OwnedFd` anchoring, `ensure_root_available_verified`, Windows `GetFinalPathNameByHandleW`, and `prune_local_version_root` pre-`canonicalize` symlink + root-identity check (`versioning.rs:180-218`); tested `issue_133_local_hardening.rs`, `versioning.rs`. |
| `AUD-019` | High | `#137` (`111bcca`) | **Verified fixed** | `executor.rs:4719-4769,5109-5280` (`validate_replace_subtree_descendants` + leaf-by-leaf fallback); tested `issue_131_recovery_hardening.rs:1129,1134`. |
| `AUD-020` | High | `#138` (`e57170a`) | **Verified fixed** | `remote_store.rs:291-450`, `commands.rs:1642-1703`, `permissions.rs:162-390`, `win_dacl.rs:551-731` (`remotes.lock`, rollback, Unix parent `fsync`, symlink/junction guards); tested `remote_store.rs:511-601`, `commands.rs:2978`, `remote_cli.rs:1553`. |
| `AUD-021` | High | `#141`/`#144` | **Verified fixed** | Non-atomic `PUT If-None-Match: *`, atomic `MOVE Overwrite: T` RFC 4918 `If:` + nonce-scoped `probe_atomic_move_overwrite` (`webdav/ops.rs:765-858`), atomic temp `If-None-Match: *`, & post-hook `stat_wire` fallback; tested `webdav_endpoint.rs`. |
| `AUD-022` | High | `#141` (`8b7c4e8`) | **Verified fixed** | Panic-free `webdav/propfind.rs:99-769` (`Vec<Propstat>`, optional fields, DTD rejection, 3 proptest harnesses); tested `webdav_endpoint.rs:809-904`. |
| `AUD-023` | High | `#141` (`8b7c4e8`) | **Verified fixed** | `webdav/propfind.rs` strips scheme/authority from absolute `<D:href>`, strict `SelfEntry` match, fails closed on unparseable/out-of-root `<D:href>`; tested `webdav_endpoint.rs:809-904`. |
| `AUD-024` | High | `#137` (`111bcca`) | **Verified fixed** | `reconcile.rs:926-960,1883-1907,3721-3760,4201-4235`, `executor.rs:4298-4317` (Blake3-verified half-move cleanup + `!preserves_mtime` Case A); tested `step_8d_s3_e2e.rs:1002,1107`. |
| `AUD-025` | High | `#141`/`#144` | **Verified fixed** | Signed `x-amz-copy-source-if-match` (`s3/sigv4.rs`) + `probe_s3_conditionals` (`s3/ops.rs:170-275`) verifying all 3 (`PutObject If-None-Match: *`, `PutObject If-Match`, `DeleteObject If-Match`) + `put1` cleanup; tested `s3_endpoint.rs`. |
| `AUD-026` | High | `#141` (`8b7c4e8`) | **Verified fixed** | `s3/list_guard.rs:22-135`, `s3/http.rs:153-243` (missing/empty/repeated token guard); tested `list_guard.rs:274`, `s3_endpoint.rs:1112,1350`. |
| `AUD-027` | High | `#140` (`ee6b413`) | **Verified fixed** | `sftp/ops.rs:1876-1979` propagates root & non-`Eof` errors; tested `sftp_endpoint.rs:2110,2234`. |
| `AUD-028` | High | `#140` (`ee6b413`) | **Verified fixed** | `sftp/connect.rs:117-174` (end-to-end `connect_timeout` + 15s/60s keepalive/inactivity); tested `sftp_endpoint.rs:2140,2212`, `sftp/connect.rs:932-1078`. |
| `AUD-029` | High | `#139` (`81b94af`) | **Verified fixed** | `local/os.rs:2056-2109,2204-2209,2443-2451`, `local/mod.rs:320-387` (fail-closed reparse tag + handle-bound `remove_temp_entry_contained` / `unlinkat`); tested `local/os.rs:3839,3884`, `issue_133_local_hardening.rs:277`. |
| `AUD-030` | High | `#141` (`8b7c4e8`) | **Verified fixed** | `webdav/ops.rs:424-672,1174-1291` (`<= 256 KiB` in-flight streaming + in-loop size guard); tested `crates/sumsync-remote/tests/stream_budget.rs:227-303`. |
| `AUD-031` | High | `#139` (`81b94af`) | **Verified fixed** | `local/os.rs:357-374,2575-2625,2968-2991` (`retry_open_sharing`, `Transient`/`TargetLocked`, `any_readonly`); tested `local/os.rs:3854`, `issue_133_local_hardening.rs:600`, `issue_133_runner_hardening.rs:469`. |
| `AUD-032` | High | `#139` (`81b94af`) | **Verified fixed** | High-precision local `etag` (`mtime_ns`/`ctime_ns`, `LastWriteTime`/`ChangeTime`), `ExpectedEntryState::expected_hash`, `run_create_symlink_io` pre+post re-stat (`issue_133_local_hardening.rs:341,397`, `issue_133_runner_hardening.rs:208,272`). |
| `AUD-033` | Medium | `#141` (`8b7c4e8`) | **Partially fixed** (Design limit) | File+prefix collision (`s3/ops.rs:549`, `s3_endpoint.rs:1152`), post-write ETag check (`s3_endpoint.rs:1177`), >80 GiB part scaling (`s3_endpoint.rs:1383`), WDAV/S3 `read_stream` `416` + `If-Match` (`webdav_endpoint.rs:1027`, `s3_endpoint.rs:1177`) fixed. Unawaited `Drop` abort & crash-abandoned multipart sweep remain documented design limitations. |
| `AUD-034` | Medium | `#140` (`ee6b413`) | **Verified fixed** | Probe cleanup fail-closed (`probe.rs:384`), SFTP `O_EXCL`/broken-session/negative `mtime_ms`/`readdir` handle (`sftp_endpoint.rs:2072`, `sftp/ops.rs:2035`), CLI encrypted key (`remote_cli.rs:1643`), SMB `validate_smb_segment` (`smb_endpoint.rs:728`). |
| `AUD-035` | Medium | `#139` (`81b94af`) | **Verified fixed** | Iterative heap stacks (`issue_133_local_hardening.rs:441`) + warm `DirStamp`-gated `DirCaseSummary` (`local/mod.rs:5448`, `issue_133_local_hardening.rs:886`) preserving I6 soundness. |
| `AUD-036` | Low | `#138` (`e57170a`) | **Verified fixed** | URL `.`/`..`, SFTP `with_version_folder`, `"left"`/`"right"` `endpoint_id`, S3 UTF-8 `max_path_len` + `root_prefix_len`, `Retry-After` capping (`common.rs:1686`, `validate.rs:747`, `commands.rs:3050`). |

---

## 4. Refreshed Stage 8 — Invariant Coverage Matrix (`I1`–`I12` at `508bafe`)

| Inv. | Checks FS + Journal + Baseline? | Survives Crash/Restart? | `Mem` (`proptest`) | `Local` | `OneDrive` | `SFTP` | `WebDAV` | `S3` | `SMB` | `Remote↔Remote` | Post-v0.4 Notes |
|:---|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **I1** | Yes | Yes | Prop | Yes | Prop | Mock + live | Mock + live | Mock + live | Mock + live | Mock + live (5 pairs) | Confirmed (no remote `proptest`) |
| **I2** | Yes | Yes (fresh restarts) | Prop | Yes | Prop | Mock + live | Mock + live | Mock + live | Mock + live | Mock + live (5 pairs) | Confirmed (`AUD-013`/`002` closed) |
| **I3** | Yes | Yes (fresh unprobed restarts across all 4 remotes + R↔R) | Prop | Yes | Yes | Mock fresh + CRASH-01 + live | Mock fresh + Case C + live orphan | Mock fresh + move-500/clk + MP-drop | Mock fresh + live Case C | Mock fresh (`WebDAV↔S3`) | Strong; live R↔R crash injection mock-only |
| **I4** | Yes | Yes (fresh restarts) | Prop | Yes (33 MiB + VHD) | Yes (`OD-01`–`07`) | Mock + live NA + CRASH-01 | Mock (33 MiB + Case C) + live | Mock (412/MP-abort/drop) + live MP | Mock + live Case C | Mock mid-stream drop (`S3↔WebDAV`) | Strong; live R↔R drop mock-only |
| **I5** | FS + counters + baseline | N/A | Prop | Yes | Yes | Mock (file/dir + veto) | Mock (file/dir + veto) | Mock (file/dir + veto) | Mock (file/dir + veto) | None | Closed on all 4 `Local↔Remote`; post-v0.4 on R↔R |
| **I6** | FS + `PlanIssue` | N/A | Prop | Win/Lin/Mac/VHD (`LocalEndpoint`) | Yes | Mock + live | Mock (CS/CI + nonce) | Mock + live (CS) | Mock + live (`cs`/`ci`) | Mock (`WebDAV↔SMB`) | Strong (`AUD-014` closed) |
| **I7** | FS + plan + baseline | N/A | Prop | Yes (incl. VHD 2s) | Yes | Mock (`HashUnavail` + .5s) | Mock (`HashUnavail` + .5s) | Mock (`HashUnavail` + .5s) | Mock (`HashUnavail` + .5s) | None | Closed on all 4 `Local↔Remote`; post-v0.4 on R↔R |
| **I8** | FS + baseline + err | N/A | Prop | Yes | Yes | `RootUnavail` + empty root | `RootUnavail` + empty root | `RootUnavail` + empty root | `RootUnavail` + empty root | Mock empty root (`WebDAV↔S3`) | Closed across all endpoints |
| **I9** | FS + hash + baseline | N/A | — | — | Prop | — | — | — | — | — | Confirmed (OneDrive-specific) |
| **I10** | FS + baseline + issues | N/A | Prop | Yes (`SCAN-01/02/03`) | Yes | Mock `I10a`/`b` + live `I10b` sync | Mock `I10a`/`b` + live `I10b` sync | Mock `I10a`/`b` (403 prefix) | Mock `I10a`/`b` + live `I10b` sync | Mock `I10a` (`WebDAV↔S3`) | Closed across all backends (incl. SFTP `readdir`→`lstat`) |
| **I11** | FS + order + baseline | Yes (Mem/OD/S3 mock) | Prop | Yes | Yes | Mock + live (`F↔D`, case-only) | Mock (`F↔D`, case-only, NFC) | Mock + live (`F↔D`, case-only, NFC) | Mock + live (`F↔D`, case-only, NFC) | Mock + live (`File→Dir`) | Live WDAV `F↔D` & R↔R `Dir→File` post-v0.4 |
| **I12** | Yes (FS + lease + journal) | Yes | Prop | Yes | Yes | Mock `I12a`+`I12b` + live hook | Mock `I12a`+`I12b` + live hook | Mock `I12a`+`I12b` + live hook | Mock `I12a`+`I12b` + live hook/lock | Mock `I12a` hook + `I12b` lease | Closed across all 4 remotes + R↔R |

---

## 5. Status of Original 24 Test Gaps (at `508bafe`)

- **Closed (16):** `#1 LOCK-01`, `#4 CRASH-05`, `#5 OD-01/02/03/06/07`, `#6 TOCTOU-01/03/04`, `#7 SCAN-02`, `#8 SCAN-04`, `#11 §3.4`, `#13 R8A-01/02`, `#15 R8A-05`, `#16 SFTP-01`, `#17 SFTP-02`, `#18 SFTP-03`, `#19 WDAV-02`, `#20 S3-02/03`, `#21 SMB-01/02`, `#22 XP-01`.
- **Partially closed — core risk verified, narrow post-v0.4 remainder (6):**
  - `#2 LOCK-03`: blocking heartbeat & scheduling stall closed (`lock.rs`); real `SQLITE_BUSY`/`SQLITE_FULL` inside live `spawn_heartbeat` remains post-v0.4.
  - `#3 LOCK-04`: stale-lease unwedging closed (`state_store.rs`, `cli_integration.rs`); crash-between-OS-lock-and-lease / `Drop` injection remains post-v0.4.
  - `#9 HASH-06/07`: interrupted `compute_hash`/`read_stream` closed (`local_endpoint.rs`); concurrent mid-read mutation inside `compute_hash` remains post-v0.4.
  - `#12 §3.5`: `SQLITE_BUSY` timeout, read-only DB, raw header corruption, & corrupt `baseline_entries` closed (`state_store.rs`); `SQLITE_FULL`, `SQLITE_IOERR`, WAL checkpoint block, and restored snapshot remain post-v0.4.
  - `#14 R8A-04/07`: secret rollback, `Retry-After` capping, & WebDAV 412 single-attempt closed; failure between `delete_secret` and `remove_remote` remains post-v0.4.
  - `#23 Stage 9`: `LocalEndpoint` on real FAT32/exFAT VHDs & 33 MiB `LocalEndpoint`/`WebDavEndpoint` `stream_budget` closed; true >4 GiB disk I/O & SFTP/S3/SMB 33 MiB `stream_budget` remain post-v0.4.
- **Still open — accepted post-v0.4 gaps (2):**
  - `#10 VER-01/07`: racing concurrent version operations & `ENOSPC` specifically during `.sumsync-versions` snapshot creation (mitigated by `AUD-005` recovery fix).
  - `#24 Stage 9 (Scale & CI)`: 500k `scale_budget` tests remain `#[ignore]` / `MemoryEndpoint`-only / not in CI (no RSS assert); no 32-bit CI job; no real-FS Unix `rename_noreplace` fallback test.

---

## 6. Documented Design Limitations (Accepted for v0.4)

1. Single-host fencing scope & storage commit micro-window (`LOCK-02`).
2. `versions restore` relies on Layer-1 `OsJobLock` + point-in-time `owner_id IS NULL` (`LOCK-02`/`VER-01`).
3. Restored older `state.db` snapshot has no external epoch/generation guard (`LOCK-05`/`§3.5`).
4. No `PRAGMA quick_check` on `StateStore::open` and passive SQLite auto-checkpoint (`§3.5`).
5. OneDrive `If-Match` under `PermanentDelete` protects `createUploadSession` only (`OD-05`).
6. Metadata-only `source_stable_across_read` on coarse-mtime FAT32/exFAT (`TOCTOU-01`) and `HashIfAvailable` baseline fast-path (`HASH-01`).
7. At-rest version snapshot bit-rot undetected (`VER-05`) and pure age-based retention (`§3.2`).
8. `job update` can alter versioning config while unfinished journal rows exist (`VER-03`).
9. Empty-baseline Mirror / excluded-only mountpoint bypasses `PossibleUnmountedRoot`; Mirror confirmation is CLI-only (`§3.4`).
10. `VerifyPolicy::SizeOnly` Case A cannot distinguish equal-size external creates (`CRASH-01`).
11. SFTP v3 protocol lacks `O_NOFOLLOW`/conditional atomic `rename-if-matches`; Win32 `MoveFileExW`/`CreateDirectoryW`/`RemoveDirectoryW` retain a documented microsecond path-swap window (`docs/specs/storage.md:282`).
12. S3 crash-abandoned multipart uploads are not swept by `cleanup_temp_files` (bucket lifecycle rule recommended) and `MultipartAbortGuard::drop` uses an unawaited abort spawn on cancellation (`S3-03`).
13. SMB `smb2 0.35` (MSRV 1.89) unconditionally signs non-guest sessions & omits `SMB2_GLOBAL_CAP_ENCRYPTION` (`docs/specs/remote.md` §8.4.4, verified fail-closed on live Samba `[enc]` share); Samba resolves Unix symlinks server-side in `QUERY_DIRECTORY` (`SMB-02`).
14. CLI `versions list`/`restore` are local-only (`UnsupportedEndpoint` on remote & OneDrive sides) (`XP-01`).
15. Linux `ext4` (`chattr +F`) / `zfs` case-insensitive datasets not dynamically probed; Unix `rename_noreplace` falls back to `lstat`+`rename` on unsupported mounts; Windows `sync_dir` is a no-op; FAT32 `max_file_size` (`4 GiB - 1`) not enforced pre-flight (Stage 9).
16. Sparse files are inflated densely on target (Stage 9).
