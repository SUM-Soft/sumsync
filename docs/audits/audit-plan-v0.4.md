# SumSync — Adversarial Audit Plan
## Zero Silent Data Loss

**Target:** SumSync v0.4 release candidate — engine sections (§1–§4, §6) apply to code unchanged since `v0.3.3`; remote-backend sections (§5) apply to `sumsync-remote` Steps 8a–8f as they land.
**Audit baseline (pinned commits):**

| Component | Baseline |
|---|---|
| Engine (locking, journal, planner, scanner, OneDrive) | Tag `v0.3.3` — `13cc1ccb89d0c59457e331d811b2c2e6126f60b6` (unchanged through Step 8a merge) |
| Step 8a scaffold (merged, PR #121) | `19ae5fe5139f05c1e74c73eaa0c4200b69e62cc0` |
| Step 8b SFTP backend (merged, PR #122) | `11e580f6264f5fa4be87285f204ebd15de3ca951` |
| Step 8c WebDAV backend (merged, PR #126) | `e04d585384210a770538294620e631665cf19ad7` |
| Step 8d S3 backend (merged, PR #128) | `0e6b6f152add90d9907217f4314f7bebd772a712` |
| Step 8e SMB2/3 backend (merged, PR #129) | `5db51d50e360d1e9ab1a4b11e26d31566008e368` |
| Step 8f Cross-protocol E2E & Docker CI (merged, PR #130) | `0b3acc9444b09fc9802edd8c668419920ee41e73` |
| v0.4 Hardening PRs #137–#142, #144 (closing #131–#136, #143) | `111bcca`, `e57170a`, `81b94af`, `ee6b413`, `8b7c4e8`, `97e8df3`, `d5ea876` |
| Pre-release dependency updates (#145–#147, incl. `rusqlite 0.44`, `russh-sftp 4.0`) | `581001d`, `d8a3581`, `c6b472a` |
| v0.4 release candidate (final signed-off RC) | `c6b472a011d1fab312e485883f9acb0595b2ffd9` |

**Audit type:** Adversarial code review, fault injection, property-based testing, integration testing
**Primary objective:** Identify any execution path that can cause silent data loss, overwrite uncommitted user data, incorrectly advance the synchronization baseline, or report success when the resulting state is uncertain.

**Scope notes:**

- Single-host scope applies through `v1.0` (see `docs/SPEC.md` §10 I12 & §13): remote backends are single-host clients; multi-host distributed fencing is out of scope and must not be claimed as protected.
- Each Step 8b–8e backend must pass its own adversarial matrix (§5.2–§5.5) before it is wired into jobs; auditing is per-step, not deferred to the end of v0.4.
- The v0.4 mandatory gate is: cross-protocol integration tests against real servers **plus** this plan's release gate (§9).

---

## 1. Audit Rules

### 1.1 Core principle

The audit must assume that:

- Any process can crash at any instruction boundary.
- Any filesystem operation can fail, return partial results, or behave differently across platforms.
- Network connections can fail before, during, or after a remote operation.
- A remote operation may succeed even when the client never receives its response.
- Another process or user can modify source or target files at any time.
- Local persistent state can be stale, incomplete, corrupted, or inconsistent with the remote endpoint.
- Multiple SumSync instances may attempt to operate on the same job.
- Clocks can move backwards or forwards.
- Filesystem metadata is not necessarily a reliable representation of file content.

Never assume that an operation either completely succeeded or completely failed.

### 1.2 Required classification

Every finding must be classified as:

- **Confirmed vulnerability:** A reproducible path can cause data loss, corruption, or unsafe state advancement.
- **Confirmed correctness:** Source code and tests demonstrate the expected protection.
- **Test gap:** The implementation appears correct, but the relevant failure scenario is not tested.
- **Design limitation:** The behavior is intentionally constrained or cannot be guaranteed by the endpoint.
- **Unverified:** Insufficient evidence to reach a conclusion.

Do not classify a mechanism as safe merely because a corresponding function or test exists.

### 1.3 Evidence requirements

For every finding, provide:

1. Exact source file and function.
2. Relevant code path and state transitions.
3. Preconditions required to trigger the scenario.
4. Failure or race sequence.
5. Expected behavior.
6. Actual behavior.
7. Whether the behavior is reproducible.
8. Existing tests covering the scenario.
9. Recommended fix.
10. A regression test that would prevent recurrence.

Do not modify production code during the initial audit. First establish findings and reproduce them.

---

## 2. P0 — Critical Data Integrity Checks

### 2.1 Job locking, fencing and split-brain prevention

**Objective:** Prove that two processes can never perform conflicting mutations under the same job without the current fencing authority.

Inspect:

- OS-level lock acquisition.
- SQLite lease acquisition.
- Monotonic fencing token generation.
- Heartbeat implementation.
- Lease expiry and renewal.
- Cancellation propagation after lease loss.
- Release ordering.
- All code paths performing endpoint mutations.
- All journal and baseline write paths.

#### Adversarial scenarios

**LOCK-01 — Simultaneous startup**

Start two SumSync processes against the same job at exactly the same time.

Expected:
- Exactly one process acquires the OS lock.
- The second process cannot enter the mutation phase.
- No duplicate baseline or journal operations occur.

**LOCK-02 — Process suspension**

1. Start process A.
2. Pause A long enough for its lease to expire.
3. Start process B.
4. Let B acquire the job.
5. Resume A.

Expected:
- A detects that its fencing token is stale.
- A cannot execute further endpoint mutations.
- A cannot commit journal or baseline changes.
- A cannot overwrite B's state.

**LOCK-03 — Heartbeat failure**

Simulate:
- SQLite unavailable.
- Heartbeat timeout.
- Database lock contention.
- Disk full during heartbeat.
- Process scheduling delays.

Expected:
- Lease loss is treated as a safety failure.
- The process does not continue with unprotected destructive operations.

**LOCK-04 — Failure between OS lock and SQLite lease**

Inject a crash:
- After OS lock acquisition but before lease creation.
- After lease creation but before the process enters the execution phase.
- During lease release.

Expected:
- No persistent stale ownership that permanently blocks recovery.
- No period in which a process can mutate without a valid lease.

**LOCK-05 — Fencing token exhaustion or corruption**

Test:
- Maximum integer value.
- Invalid token in SQLite.
- Missing lease record.
- Restored database snapshot containing an old token.

Expected:
- No token reuse or silent fallback to an unsafe default.

#### Acceptance criteria

- Every mutation path is protected by a current fencing authority.
- A stale process cannot commit state or continue destructive operations.
- Lease uncertainty always fails closed.
- The OS lock and database lease cannot diverge into an unsafe ownership state.

---

### 2.2 Crash consistency and journal recovery

**Objective:** Prove that every crash point leads to either a safe completed operation or a recoverable, explicitly uncertain state.

Inspect:
- Journal state machine.
- Allowed and forbidden transitions.
- Startup reconciliation.
- Compound operation groups.
- Operation adoption.
- `reconcile_required`, `resumable`, `superseded` and terminal states.
- Baseline advancement.
- Idempotency of recovery.

#### Required crash-injection matrix

For every operation type, inject a crash:

1. Before journal creation.
2. After journal creation.
3. Before endpoint mutation.
4. During endpoint mutation.
5. After endpoint mutation but before response.
6. After response but before journal update.
7. After journal update but before verification.
8. After verification but before baseline commit.
9. During baseline commit.
10. Immediately after baseline commit.

Operation types:
- Create file.
- Overwrite file.
- Delete file.
- Create directory.
- Rename/move file.
- Rename/move directory.
- Version snapshot.
- Version restore.
- Remote upload.
- Remote download.

#### Recovery scenarios

**CRASH-01 — Remote success, local timeout**

The remote endpoint completes a write, but the client receives a timeout.

Expected:
- Recovery reconciles actual remote state.
- It does not blindly repeat the operation.
- It does not overwrite a newer remote version.

**CRASH-02 — Local success, journal failure**

The target mutation succeeds but SQLite fails before recording completion.

Expected:
- Recovery identifies the existing target state.
- No duplicate destructive action occurs.

**CRASH-03 — Journal success, baseline failure**

The operation is verified, but baseline advancement fails.

Expected:
- Recovery can safely repeat reconciliation.
- The baseline cannot advance without the required verification.

**CRASH-04 — Crash during compound operation**

For operations consisting of multiple filesystem or remote mutations, crash after every individual step.

Expected:
- Partial operations are represented explicitly.
- Recovery does not assume atomicity where none exists.
- Incomplete groups cannot be reported as successfully committed.

**CRASH-05 — Repeated recovery**

Run recovery multiple times against the same partially completed state.

Expected:
- Recovery is idempotent.
- Repeated runs do not create duplicate versions, overwrite files, or change the final result.

#### Acceptance criteria

- No crash point produces an unexplained successful state.
- Ambiguous outcomes remain explicitly unresolved until reconciled.
- Baseline advancement requires verified completion.
- Recovery is deterministic and idempotent.

---

### 2.3 OneDrive upload-session adversarial testing

**Objective:** Verify that interrupted and concurrent uploads cannot silently overwrite newer data or corrupt file content.

Inspect:
- `createUploadSession`.
- `If-Match` handling.
- Fragment upload.
- `nextExpectedRanges`.
- `expirationDateTime`.
- HTTP 416 and 412 handling.
- Session URL storage and encryption.
- Source mutation checks.
- Final fragment and completion logic.
- QuickXorHash verification.

#### Required scenarios

**OD-01 — Server accepted fragment, response lost**

1. Upload a fragment.
2. Simulate server acceptance.
3. Drop the response.
4. Restart SumSync.

Expected:
- Resume state is retrieved from Microsoft Graph.
- Server offset is authoritative.
- Previously accepted data is not blindly uploaded again.

**OD-02 — Server offset differs from local checkpoint**

Test both:
- Server offset is ahead of local offset.
- Server offset is behind local offset.

Expected:
- Ahead: safely reconcile and continue where supported.
- Behind: do not silently assume that the local checkpoint is valid; explicitly reconcile or abort.

**OD-03 — Upload session expired**

Expire the upload session between fragments.

Expected:
- The expired session is not reused.
- Previously transferred fragments are not assumed to exist in a new session.
- A new session is created only after reconciling target state and source identity.

**OD-04 — Source file changes during upload**

Modify the source:
- Before upload starts.
- During an intermediate fragment.
- Between intermediate and final fragment.
- Immediately before final commit.

Expected:
- The source mutation guard detects the change.
- The final content is not committed as though it represented the original source.
- The operation is marked for reconciliation or retry.

**OD-05 — Target file changes during upload**

Modify the remote target from another client after the upload session has been created.

Expected:
- SumSync does not silently overwrite the independent modification.
- The final outcome is explicitly reconciled or rejected.
- Verify the actual protection available from the Graph upload-session API; do not assume `If-Match` protects every fragment.

**OD-06 — Duplicate final fragment**

Simulate a timeout after the server accepted the final fragment.

Expected:
- Recovery discovers whether the file was committed.
- No unnecessary replacement or duplicate version is created.

**OD-07 — Malformed Graph response**

Test:
- Missing `nextExpectedRanges`.
- Empty ranges.
- Multiple ranges.
- Invalid offsets.
- Negative values.
- Unexpected HTTP status.
- Malformed `expirationDateTime`.

Expected:
- No invalid offset is trusted.
- The operation fails safely.

**OD-08 — Upload URL secret exposure**

Inspect:
- Logs.
- Error messages.
- Tracing.
- Debug output.
- Journal serialization.
- Crash reports.

Expected:
- Pre-authenticated upload URLs and their query parameters are never exposed in plaintext logs or diagnostic output.

#### Acceptance criteria

- Resume always reconciles against remote session state.
- Source content is verified before final commit.
- Concurrent target modifications cannot be silently destroyed.
- Session expiry and ambiguous completion are handled explicitly.
- Sensitive session URLs remain protected.

---

### 2.4 TOCTOU and concurrent filesystem modification

**Objective:** Prove that the source and target cannot change between validation and destructive action without detection.

Inspect:
- Source pre-commit checks.
- Target expected-state checks.
- File identity and metadata comparison.
- Open file handle usage.
- Rename and delete implementations.
- Symlink handling.
- Directory traversal.

#### Required scenarios

**TOCTOU-01 — Source changes after scan**

1. Scan source.
2. Modify source before execution.
3. Execute planned copy.

Expected:
- The stale plan is not blindly executed.
- Source identity/content is revalidated.

**TOCTOU-02 — Target changes after planning**

1. Scan target.
2. Create a plan.
3. Modify target independently.
4. Execute the old plan.

Expected:
- Expected target state validation detects the change.
- No unconditional overwrite or deletion occurs.

**TOCTOU-03 — File replaced with another file**

Replace a file with another file having:
- Same name.
- Same size.
- Same modification time.

Expected:
- Identity/content validation prevents false equivalence where required.

**TOCTOU-04 — Symlink substitution**

Replace a scanned directory or file with a symlink before execution.

Expected:
- The operation cannot escape the configured root.
- Symlink targets are not followed unexpectedly.

**TOCTOU-05 — Parent directory replacement**

Replace an ancestor directory between path validation and mutation.

Expected:
- Operations remain confined to the intended endpoint root.

**TOCTOU-06 — Case and Unicode collisions**

Test:
- NFC versus NFD.
- Case-folding collisions.
- Unicode full case-folding.
- Trailing spaces and dots on Windows.
- Reserved Windows names.
- Different endpoint case-sensitivity rules.

Expected:
- No two distinct logical entries silently resolve to the same physical path.
- Collision handling is explicit and blocking where necessary.

#### Acceptance criteria

- Every destructive operation validates the relevant expected state.
- Path traversal outside the endpoint root is impossible.
- Unicode and case normalization cannot silently merge independent files.

---

### 2.5 Permission errors and incomplete scans

**Objective:** Ensure that incomplete visibility is never interpreted as proof of absence.

Inspect:
- Local scanner.
- Remote scanner.
- Error classification.
- Subtree barriers.
- Planner deletion logic.
- Delta cursor handling.

#### Required scenarios

**SCAN-01 — Permission denied on directory**

Make a directory inaccessible after a successful previous run.

Expected:
- Its subtree is marked uncertain.
- No corresponding remote deletions are planned.

**SCAN-02 — Permission denied on individual file**

Expected:
- The file is not interpreted as missing.
- Its previous baseline entry is not silently discarded.

**SCAN-03 — Directory disappears during scan**

Delete or rename a directory while the scanner traverses it.

Expected:
- The scan reports an inconsistent or incomplete result.
- The planner does not infer a mass deletion.

**SCAN-04 — Partial remote listing**

Return:
- First page successfully.
- Second page with an error.
- Missing continuation token.
- Repeated continuation token.
- Duplicate entries across pages.

Expected:
- Incomplete pagination cannot produce a complete-scan deletion plan.

**SCAN-05 — OneDrive delta cursor invalidation**

Simulate HTTP 410, invalid cursor and cursor reset.

Expected:
- Full resynchronization is performed safely.
- An incomplete reset cannot cause mass deletion.
- The previous baseline is retained until a valid new scan is available.

**SCAN-06 — Excluded directory with included descendants or sentinel**

Verify that pruning excluded subtrees cannot bypass:
- Sentinel protections.
- Ancestor protections.
- Required remote item index entries.
- Correct deletion semantics.

#### Acceptance criteria

- Incomplete scans never authorize destructive synchronization.
- Permission errors preserve uncertainty.
- Delta reset cannot turn missing information into deletion instructions.

---

## 3. P1 — Additional Integrity Checks

### 3.1 Hash and content verification

Test every supported combination of:

- Hash algorithm.
- Endpoint capabilities.
- Compare method.
- File size.
- Empty file.
- Large file.
- Interrupted read.
- Hash mismatch.
- Unsupported hash.

Scenarios:

**HASH-01:** Same size and timestamp, different content.

**HASH-02:** Different timestamps, identical content.

**HASH-03:** Remote hash unavailable.

**HASH-04:** Hash algorithm differs between endpoints.

**HASH-05:** ContentHashAlways with unsupported endpoint.

**HASH-06:** Hash calculation interrupted midway.

**HASH-07:** File changes during hash calculation.

Expected:
- No incompatible hash comparison.
- No silent fallback from mandatory content verification to metadata comparison.
- Hash errors cannot produce an `Unchanged` decision.

### 3.2 Versioning and restore

Inspect version naming, snapshot creation, restore and cleanup.

Scenarios:

**VER-01:** Two concurrent version operations for the same path.

**VER-02:** Crash after original file is moved but before replacement.

**VER-03:** Crash after version snapshot but before journal completion.

**VER-04:** Restore when the current target has changed independently.

**VER-05:** Restore when the requested version is missing or corrupted.

**VER-06:** Version name collision.

**VER-07:** Disk full during snapshot creation.

Expected:
- Existing versions are never overwritten.
- Restore cannot destroy an independently modified current file without explicit authorization.
- Incomplete snapshots are not treated as valid versions.
- Version cleanup cannot remove the only recoverable copy.

### 3.3 Rename and directory move semantics

Test:
- Rename with independently changed descendants.
- Rename with missing descendants.
- Rename across endpoint boundaries.
- Rename during concurrent modifications.
- Rename followed by crash.
- Rename with case-only changes.
- Rename with Unicode normalization differences.

Expected:
- A directory rename is not treated as a simple atomic rename when descendants have independently changed.
- No unrelated descendant is lost.
- Ambiguous moves require reconciliation.

### 3.4 Safety limits

Verify:
- `max_delete_count`.
- `max_delete_percent`.
- `block_if_root_empty`.
- `allow_unattended_deletes`.
- Mirror confirmation.
- Empty source.
- Empty target.
- Sudden mass deletion.
- Baseline missing or corrupted.

Expected:
- All configured safety limits are enforced at execution time, not just during planning.
- A stale or modified plan cannot bypass the limits.
- Unattended destructive operations fail closed when authorization is absent.

### 3.5 SQLite durability and database corruption

Test:
- Disk full.
- I/O error.
- Database locked.
- WAL checkpoint failure.
- Process crash during transaction.
- Database corruption.
- Invalid migration.
- Downgrade attempt.
- Restored older database snapshot.

Expected:
- SQLite errors never become apparent successful synchronization.
- Baseline and journal remain transactionally consistent.
- Recovery does not silently recreate missing state and proceed with destructive operations.
- Migration failure cannot leave a partially upgraded database.

---

## 4. P1 — Cross-Platform and Endpoint Testing

Test on:
- Linux.
- Windows.
- macOS, if supported.

Filesystem cases:
- NTFS case-insensitive behavior.
- Linux case-sensitive behavior.
- macOS filesystem normalization behavior.
- Long paths.
- Unicode filenames.
- Invalid/reserved filenames.
- Open file handles.
- Locked files.
- Atomic rename limitations.
- Symlinks and junctions.
- Sparse files.
- Files larger than 4 GiB.
- Very large directory trees.

Remote endpoint cases:
- Slow response.
- Rate limiting.
- HTTP 429.
- HTTP 5xx.
- Connection reset.
- DNS failure.
- TLS failure.
- Partial read/write.
- Remote object changed during transfer.
- Remote endpoint temporarily unavailable.

Expected:
- Platform differences are handled explicitly.
- Unsupported semantics are reported, not silently approximated.
- Remote uncertainty never authorizes destructive fallback behavior.

---

## 5. P0 — v0.4 Remote Backends (Steps 8a–8f)

**Objective:** Prove that each remote backend and the Step 8a registry/CLI surface cannot silently lose or overwrite user data under the same adversarial assumptions as §1.1. Audit each step against its pinned merge SHA as it lands; do not batch all backends into a single end-of-release audit.

Inspect (Step 8a, merged `19ae5fe`):

- `crates/sumsync-remote/src/common.rs` — profile name validation (`validate_profile_name`), zero-credential URI parsing (`parse_remote_uri`), sibling NFC normalization (`normalize_sibling_names`), system-entry skipping (`is_system_scan_entry`), failure classification (`classify_remote_failure`, `RetryPolicy::bounded_defaults`), versioned secret keys (`remote_secret_key`).
- `apps/sumsync-cli/src/remote_store.rs` — owner-only `remotes.json` registry (`load_remotes`, `insert_remote`, `remove_remote`, `remotes_registry_path`).
- `crates/sumsync-storage/src/probe.rs` — `CaseProbeOps` trait and dynamic two-file case probing over raw root operations.
- `crates/sumsync-runner/src/endpoint_config.rs` — `EndpointConfig::{Sftp, WebDav, S3, Smb}` profile references.
- `sumsync remote add|list|show|test|remove` CLI lifecycle and secret handling.

### Step 8a scenarios — registry, probe, and CLI

**R8A-01 — Registry write atomicity**

Crash during `remotes.json` write (before rename, after rename); concurrent `remote add` from two CLI processes; partially written or corrupted JSON on load.

Expected:
- Registry updates are atomic; no truncated or half-merged registry is ever loaded.
- A corrupted registry fails closed with an actionable error; it is never silently recreated empty and treated as authoritative.

**R8A-02 — File permissions and privilege inheritance**

Expected:
- `remotes.json` is `0600` on Unix and owner-only DACL-protected on Windows, enforced at creation and preserved across updates.
- Secret material never leaks into the registry file, backups, or temp files left by atomic writes.

**R8A-03 — Secret exposure across the CLI surface**

Test `add`, `list`, `show`, `test`, `remove` in both human and `--json` modes, plus error paths:

Expected:
- Secret values are never echoed to stdout, stderr, logs, tracing, or error messages; presence checks never read out secret values.
- Profile metadata in `remotes.json` contains zero credentials; URIs with embedded credentials are rejected before use.

**R8A-04 — Secret backend mismatch and deletion ordering**

Expected:
- A recorded `secret_backend` that cannot be opened, or mismatches the active backend, fails `remote test` closed.
- `remote remove` deletes secrets before removing the registry entry; the `--force` job-reference guard cannot be bypassed, and a failed removal never leaves an orphaned secret or a dangling profile reference.

**R8A-05 — Case-probe writes at the endpoint root**

`CaseProbeOps` probing creates and removes two files at the endpoint root with guaranteed cleanup. Inject:

- Crash between probe-file creation and cleanup.
- Probe target replaced by a symlink or another file between write and delete.
- Concurrent sync job operating on the same root during probing.
- `CaseFoldingMode::UnicodeFull` fallback path.

Expected:
- Probe residue cannot be mistaken for user data or consumed by the planner.
- Cleanup failures fail closed and are reported; probing never mutates or deletes non-probe files.
- Probing on a root with independent concurrent modifications cannot corrupt either side.

**R8A-06 — Name, URI, and normalization guards**

Expected:
- Profile names exceeding bounds, traversal-like names, and reserved system paths in `root_path` are rejected.
- Sibling NFC collisions are detected (`ScanIssue::NormalizationCollision`) and all colliding siblings are omitted; the collision check is order-invariant.
- `remote test` never probes a protocol backend that does not exist yet (Step 8a interim contract: `backend_implemented: false`, secret presence only).

**R8A-07 — Retry policy bounds**

Expected:
- `RetryPolicy::bounded_defaults` and `Retry-After` handling are bounded (`MAX_RETRY_AFTER_CAP`); no unbounded retry loops, no retry on classifications marked non-retryable.

### SFTP backend (Step 8b — `russh` + `russh-sftp`)

**SFTP-01 — Host key verification**

Expected:
- Unknown `known_hosts` entries fail closed; a changed host key (MITM signal) aborts the operation and is never accepted with a warning-only path.
- `KnownHostsPolicy` variants are enforced as documented; policy choices never silently downgrade verification.

**SFTP-02 — Auth failure modes**

Test key, agent, and password auth (including passphrase-protected keys), unreachable agent, and wrong credentials mid-session.

Expected:
- Auth failures are explicit; no partial-transfer fallback after authentication loss.

**SFTP-03 — Transfer interruption and partial state**

Inject connection reset, timeout, and process crash mid-transfer.

Expected:
- Recovery reconciles actual remote state; no blind re-upload that overwrites a newer remote version (same contract as CRASH-01).

### WebDAV backend (Step 8c — `opendal` + `rustls`)

**WDAV-01 — MOVE / overwrite atomicity**

Probe whether the server honors atomic overwrite semantics; exercise the non-atomic recovery path (Case C) when it does not.

Expected:
- Atomicity is probed per server, never assumed; non-atomic servers route through explicit reconciliation, not optimistic overwrite.

**WDAV-02 — Case sensitivity and locking**

Expected:
- Dynamic case probing matches the actual server namespace; `423 Locked` / `412 Precondition Failed` responses fail closed and are reconciled, never retried into overwrite.

**WDAV-03 — Pagination and listing completeness**

Expected:
- Incomplete or failed `PROPFIND` pagination cannot produce deletion instructions (same contract as SCAN-04).

### S3 backend (Step 8d — `opendal`, MinIO/Garage)

**S3-01 — Non-atomic rename**

S3 has no atomic rename; a rename is copy + delete. Inject crash between copy and delete, and duplicate execution of the pair.

Expected:
- The two-step rename is represented explicitly in the journal; partial state is never reported as committed; recovery completes or reconciles the pair without data loss.

**S3-02 — Conditional PutObject**

Verify the actual conditional-write protection offered by the target store (MinIO/Garage/versioned buckets differ).

Expected:
- Protection is probed, not assumed; if conditional writes are unavailable, the endpoint capability set reflects that and overwrite semantics are explicit.

**S3-03 — Multipart upload ambiguity**

Test abort, crash after accepting parts, stale uploads, and concurrent multipart sessions to the same key.

Expected:
- Abandoned multipart state cannot be mistaken for committed content; completion is verified against actual object state.

**S3-04 — Virtual directories and consistency**

Expected:
- Empty-directory semantics are explicit (object stores do not materialize empty dirs); list-after-write consistency is not assumed stronger than the target store provides.
- ETag values are never treated as content hashes where the algorithm does not match (multipart ETags are not MD5 of content); hash decisions follow §3.1 rules.

### SMB backend (Step 8e — `smb2`)

**SMB-01 — Rename atomicity and sharing violations**

Expected:
- `FileRenameInformation` atomicity is used only where the dialect/server supports it; `TargetLocked` sharing violations fail closed — no forced close of another process's handle, no retry storm.

**SMB-02 — Dialect and namespace behavior**

Expected:
- SMB2 vs SMB3 negotiation differences are handled explicitly; case-insensitive namespace collisions block rather than merge (same contract as TOCTOU-06).

### Cross-protocol (Step 8f)

**XP-01 — Endpoint-pair semantics (extends P9)**

For every supported pair (Local ↔ Remote, Remote ↔ Remote):

Expected:
- Case-folding and Unicode normalization rules are taken from each endpoint's probed capabilities, never from the client's host OS.
- Capability mismatches (hash algorithms, atomic rename, directory semantics) produce explicit `PlanIssue`s or documented fallbacks — never silent approximation.
- The I1–I12 invariant suite (Step 8f) runs against each pair with the same crash/restart and fault-injection rigor as §6.

### Acceptance criteria

- Every Step 8b–8e backend passes its matrix (§5.2–§5.5) before being wired into jobs.
- No remote backend can execute destructive operations without the same fencing, verification, and reconciliation guarantees as local and OneDrive paths.
- Registry and secret handling (Step 8a) leak nothing and fail closed on every corruption path.

---

## 6. P0 — Property-Based and Invariant Testing

Audit all existing I1–I12 tests.

For each invariant, document:

1. Formal statement.
2. Relevant implementation functions.
3. Test implementation.
4. Generated input space.
5. Failure cases included.
6. Failure cases excluded.
7. Whether the test checks final filesystem state, journal state and baseline state.
8. Whether the invariant survives crash/restart.

### Required testing approach

Use:
- `proptest` for generated operation sequences.
- Deterministic seeded tests for reproducibility.
- Fault injection at filesystem and endpoint abstraction boundaries.
- Crash/restart testing.
- Small-state exhaustive exploration where practical.

### Required property

For every generated sequence of operations:

**P1 — No silent data loss**

A user-visible file must never disappear without an explicitly authorized and successfully completed deletion.

**P2 — No false success**

An operation with an uncertain outcome must never be reported as successfully committed.

**P3 — Baseline consistency**

The baseline must never describe a state that was not successfully verified.

**P4 — Recovery idempotency**

Running recovery repeatedly must not introduce additional changes.

**P5 — Fencing**

A stale process must never commit a mutation or state update.

**P6 — No accidental overwrite**

A target independently modified after planning must not be overwritten without successful expected-state validation.

**P7 — No unsafe deletion from incomplete scans**

Missing visibility must not be interpreted as evidence of deletion.

**P8 — Version preservation**

A version snapshot must not overwrite an existing version or destroy the only recoverable copy.

**P9 — Endpoint consistency**

The resulting state must respect the documented semantics of each endpoint, including case sensitivity and Unicode normalization.

**P10 — Deterministic reconciliation**

Given identical observed endpoint states and journal state, recovery must produce the same safe decision.

**P11 — Hash integrity**

A successful content-verified operation must have matching source and target content according to the selected compatible algorithm.

**P12 — Safety limits**

No execution path can bypass configured destructive-operation limits.

Note: These are audit-level properties. Map them to the project's actual I1–I12 definitions rather than assuming the numbering is identical. P1–P12 apply to every endpoint pair, including Local ↔ Remote and Remote ↔ Remote (Step 8f); per-endpoint semantic differences are covered by XP-01 in §5.6.

---

## 7. Fault Injection Infrastructure

If current abstractions do not support this, propose test-only wrappers without changing production semantics.

Recommended components:

### FaultInjectingFilesystem

Ability to inject:
- Failure before operation.
- Failure after operation.
- Partial write.
- Partial read.
- Delayed response.
- Permission denied.
- Disk full.
- File replacement.
- Directory disappearance.
- Crash after N operations.

### FaultInjectingRemoteEndpoint

Ability to simulate:
- Remote success with lost response.
- Remote failure before mutation.
- Remote failure after mutation.
- Partial upload.
- Stale metadata.
- Concurrent modification.
- HTTP 412, 416, 429 and 5xx.
- Expired upload session.
- Incomplete pagination.

### CrashController

Ability to terminate the process at deterministic checkpoints and restart it against the same persistent state.

### Test observability

Every test should capture:
- Initial source tree.
- Initial target tree.
- Initial baseline.
- Initial journal.
- Operation sequence.
- Injected failure.
- Final source tree.
- Final target tree.
- Final baseline.
- Final journal.

Use content hashes to compare actual file contents, not only filenames, sizes or timestamps.

---

## 8. Audit Execution Order

Recommended order:

| Stage | Scope | Deliverable |
|---|---|---|
| 1 | Locking and fencing | Race-condition report |
| 2 | Journal and crash recovery | Crash-point matrix |
| 3 | OneDrive uploads | Upload-session failure matrix |
| 4 | TOCTOU and filesystem safety | Mutation-race report |
| 5 | Incomplete scans and deletion safety | Deletion-safety report |
| 6 | Versioning and restore | Recovery-integrity report |
| 7 | Hashing and endpoint compatibility | Hash correctness report |
| 8 | I1–I12 property tests | Invariant coverage matrix |
| 9 | Cross-platform tests | Platform compatibility report |
| 10 | Full regression | Final audit report |

**v0.4 stages (run per-step as each backend lands, against its pinned merge SHA):**

| Stage | Scope | Deliverable |
|---|---|---|
| 11 | Step 8a registry, probe, and CLI (`19ae5fe`) | Registry & secret-hygiene report (R8A-01…07) |
| 12 | SFTP backend (Step 8b) | SFTP failure matrix (SFTP-01…03) |
| 13 | WebDAV backend (Step 8c) | WebDAV failure matrix (WDAV-01…03) |
| 14 | S3 backend (Step 8d) | S3 failure matrix (S3-01…04) |
| 15 | SMB backend (Step 8e) | SMB failure matrix (SMB-01…02) |
| 16 | Cross-protocol E2E & I1–I12 per pair (Step 8f) | Endpoint-pair semantics report (XP-01) |

Do not start by running the entire test suite and treating a green result as proof. First identify the safety-critical execution paths and construct adversarial scenarios for them.

---

## 9. Final Audit Report Format

The audit report must contain:

### Executive summary
- Number of confirmed vulnerabilities.
- Number of test gaps.
- Number of unverified guarantees.
- Critical data-loss risks.
- Release recommendation.

### Findings

For each finding:

| Field | Description |
|---|---|
| ID | Unique identifier, e.g. AUD-001 |
| Severity | Critical / High / Medium / Low |
| Component | Affected crate or subsystem |
| Scenario | Exact failure sequence |
| Evidence | Source and test references |
| Reproduction | Test name or reproduction steps |
| Impact | Potential data-loss consequences |
| Recommendation | Concrete remediation |
| Regression test | Required test |

### Release gate

A release must not be considered safe for general use if:

- Any confirmed Critical or High data-loss vulnerability remains open.
- Any destructive operation can execute without valid fencing.
- An incomplete scan can trigger mass deletion.
- An ambiguous remote operation can advance the baseline.
- Recovery can silently overwrite independently modified data.
- The invariant suite does not cover the claimed guarantees.
- Any wired-in remote backend (Step 8b–8e) has not passed its own adversarial matrix (§5.2–§5.5) against its pinned merge SHA.
- Secret or profile-registry handling leaks credentials or fails open on corruption (§5.1).

A test gap is not automatically a vulnerability, but it must be explicitly documented and assessed before release.

---

## 10. Instructions to the Auditor / AI Coding Agent

Perform this audit against the actual repository source, not only README, SPEC.md or CHANGELOG.

1. Inspect the implementation before proposing fixes.
2. Trace complete call chains from planning through execution, persistence and recovery.
3. Verify that every claimed protection is enforced at the actual mutation boundary.
4. Distinguish source-level evidence from test coverage.
5. Do not invent function names, guarantees or test results.
6. Do not claim tests passed unless they were actually executed.
7. Do not weaken safety checks to make tests pass.
8. Do not change production code during the initial audit.
9. If a potential vulnerability is found, create a minimal deterministic reproduction.
10. Recommend the smallest robust fix and a regression test.
11. Preserve the project's architecture and native Rust constraints.
12. Never trade data safety for performance or convenience.

**Final question for every audited operation:**

> If the process crashes, the network disappears, another user modifies the file, and the local state becomes stale at the worst possible moment, can SumSync still prove that it has not silently lost or overwritten user data?

If the answer is not demonstrably yes, the operation must be treated as requiring further investigation.
