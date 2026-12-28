# SumSync Spec — OneDrive Graph API Backend (`sumsync-onedrive`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.4.0, §5)  
> **Scope & Context:** Depends on `sumsync-model`, `sumsync-storage` (never `sumsync-state`); see [`storage.md`](storage.md) & [`security.md`](security.md)

---

## 5. OneDrive Graph API Backend (`sumsync-onedrive`)

Designed for **Personal OneDrive** (`v0.3`), **OneDrive for Business (M365)**, and **SharePoint Document Libraries** (`v0.5`). Strictly depends on `sumsync-model` and `sumsync-storage` (NEVER `sumsync-state`).

### 5.1 Authentication, Least-Privilege Scopes & Enterprise Diagnostics
- **OAuth 2.0 Flows:**
  1. **Authorization Code + PKCE** (`http://127.0.0.1:<ephemeral_port>/callback` on desktop; custom URI scheme on mobile).
  2. **Device Code Flow** (`POST /oauth2/v2.0/devicecode`) for headless Linux servers/SSH CLI.
- **Tenant & Client Flexibility:** Default SUMsoft verified multi-tenant App ID (`common` / `consumers` / `organizations`); user-overridable `--client-id` + `--tenant` (BYO Entra ID app).
- **Least-Privilege Delegated Scopes:**
  - Personal AND single-user Work/School OneDrive: `offline_access`, **`Files.ReadWrite`** (least-privilege Graph delegated scope — do NOT request `.All` by default!).
  - SharePoint Document Libraries / cross-drive access (explicit opt-in): `Files.ReadWrite.All` and/or `Sites.ReadWrite.All` as required by the chosen site API.
- **Actionable Enterprise Auth Diagnostics (Distinguished Accurately):**
  - **`AADSTS65001` / `consent_required`:** Missing user or tenant administrator consent -> instruct user to request tenant admin approval or use BYO `--client-id` / `--tenant`.
  - **`AADSTS50105`:** User is not assigned to the enterprise application (when *Assignment required* is enabled in Entra ID) -> instruct user to ask their IT admin to assign their user/group to the application.

### 5.2 Graph API Mechanics, Verified Preconditions & Delta Separation
- **Base URL:** `https://graph.microsoft.com/v1.0`
- **Documented `If-Match` Precondition Matrix (Microsoft Graph v1.0):**

| Graph Operation | Documented `If-Match` Support | SumSync Policy |
|---|---|---|
| `POST .../createUploadSession` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when overwriting an existing non-empty item, and set `item.fileSystemInfo.lastModifiedDateTime` directly in the session payload. |
| `PATCH /items/{id}` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when patching `lastModifiedDateTime` or moving/renaming. |
| `DELETE /items/{id}` | **Yes** (`412 Precondition Failed`) | Always pass `If-Match: <eTag>` when deleting an existing item. |
| Simple `PUT .../content` (`<= 4 MiB` / `0 B`) | **Not documented as guaranteed conditional** | **0-byte carve-out:** Microsoft Graph rejects 0-byte `createUploadSession` (`400 Bad Request`), so 0-byte files MUST use `PUT .../content` (`Content-Length: 0`, verifying empty `QuickXorHash == "AAAAAAAAAAAAAAAAAAAAAAAAAAA="`) followed by `PATCH /items/{id}` for `lastModifiedDateTime` (capturing the refreshed `eTag`). For non-empty overwrites, use `createUploadSession` with `If-Match`. |

- **`eTag` vs. `cTag` Reality:**
  - **`eTag`:** Changes on *any* metadata or content update. Used strictly for documented `If-Match` preconditions; **NEVER** treated as a content hash.
  - **`cTag` is optional metadata:** Not returned for folders, and **OneDrive for Business `/delta` feeds may omit `cTag`** for created/modified items. Missing `cTag` MUST NEVER be interpreted as "unchanged"; if `cTag` is required, fetch fresh metadata via `stat()`.
- **DAG-Clean `/delta` Responsibility Split:**
  1. **`sumsync-onedrive::scan(cursor)`** uses `/drive/root/delta` on Personal OneDrive (or drive/folder delta on Business/SharePoint), fetches all `@odata.nextLink` pages up to `@odata.deltaLink`, deduplicates repeated `item_id` entries keeping the **last** occurrence in the feed, and returns `ScanResult::Delta(DeltaBatch)` with `is_full_reset: cursor.is_none()` (zero SQLite calls!).
  2. **`sumsync-runner`** loads current `remote_item_index` from `sumsync-state` (wiping it first when `batch.is_full_reset`), merges `DeltaBatch` in memory (tracking out-of-scope ancestor chains so folder moves into/out of a subfolder sync root are detected accurately without long-lived SQLite write transactions during HTTP I/O), reconstructs `RelPath` top-down from `root_item_id`, treats items whose parent chain no longer reaches `root_item_id` as deleted from scope, and calls `endpoint.enumerate_subtree_by_id(item_id)` for any newly moved-in folder whose children were omitted by Graph `/delta`.
  3. **`sumsync-runner`** commits the updated `remote_item_index` and `endpoint_cursors.delta_cursor` in **one short SQLite transaction**.
  4. On `HTTP 410 Gone` (`resyncRequired`): `sumsync-onedrive` returns `StorageError::CursorExpired`; runner clears the cursor and calls `scan(None)` (`is_full_reset = true`), rebuilding `remote_item_index`.
  5. **Scan pruning never touches the index (issue #104):** `sumsync-onedrive` does not override `scan_with_options`, so `DeltaBatch` feeds are always complete. User-excluded and system-excluded subtrees are pruned only from the `EndpointSnapshot` the runner reconstructs, while `remote_item_index` keeps every item (`docs/specs/runner.md` §8.7) — removing an exclude later therefore sees previously excluded remote items on the next run without waiting for a full reset.
- **Temp Cleanup:** `OneDriveEndpoint::cleanup_temp_file` is an O(1) no-op returning `Ok(false)` because OneDrive uses Graph upload sessions and never stages `.sumsync.tmp.*` data files (`cleanup_temp_files` remains unsupported).
- **Non-Recursive Directory Listing (`list_dir` / `list_root_dir`):** `OneDriveEndpoint::list_dir` resolves `path` case-sensitively via `lookup_path` (returning `Ok(None)` for absent, non-directory, or case-aliasing paths) and paginates `GET /items/{id}/children` (or `/root/children` / subfolder root `/items/{root_id}/children` in `list_root_dir`), deduplicating repeated `item_id` entries across pages and failing closed with `StorageError::Permanent` on distinct-item NFC normalization collisions and `StorageError::PermissionDenied` on `401`/`403` — enabling scoped `.sumsync-versions` listing and case-aliasing restore checks without calling full-root `/delta` scans.
- **Uploads, Source Guard, Expiry Refresh & Verification:**
  - Chunk size MUST be a multiple of **320 KiB** (default `32 * 320 KiB = 10 MiB`; adaptive down to `4 * 320 KiB = 1.28 MiB`).
  - **Refresh `session_expires_ms` on EVERY chunk checkpoint:** Microsoft Graph extends upload session expiration after each accepted fragment and returns an updated `expirationDateTime`; persist the refreshed `session_expires_ms` in `transfer_journal` on every checkpoint callback!
  - **Closing the Final-Chunk Source Mutation Window:** Compute streaming `QuickXorHash` across chunks. Buffer the **final chunk** in memory FIRST, then invoke `before_commit` (which re-checks `source.stat(&path)` on `size`, `mtime_ms`, `etag`) BEFORE transmitting the final chunk. If source mutated at any point up to EOF: do NOT transmit the final chunk; call `DELETE uploadUrl` and emit `SkippedConcurrentModification`.
  - **Post-Upload Verification & SharePoint `v0.5` Caveat:** Assert Graph's returned `file.hashes.quickXorHash` equals the computed `QuickXorHash` (**Provider Checksum** — non-cryptographic; never presented as cryptographic integrity proof). On mismatch, return `StorageError::VerificationMismatch` and do NOT advance baseline. *(Note for `v0.5` SharePoint Document Libraries: SharePoint Office property promotion can rewrite `.docx`/`.xlsx`/`.pptx` bytes server-side immediately after upload; `v0.5` will record the post-promotion server metadata/hash explicitly rather than false-failing `VerificationMismatch`.)*
- **Native `QuickXorHash` in Pure Rust:** 160-bit pure-Rust implementation verified against Microsoft's official test vectors (Invariant **I9**).
- **Throttling, Timeouts & Compliance:** `User-Agent: ISV|SUMsoft|SumSync/<version>`; strictly honor `429`/`503` `Retry-After` + jitter; default max 4 concurrent Graph requests per endpoint; share `429`/`503` backoff windows across concurrent workers on the same `GraphClient` so sibling requests pause cleanly instead of amplifying Graph throttling. `GraphClientConfig.max_retries` defaults to `5` (`DEFAULT_MAX_RETRIES`, overridable via `GraphClientConfig::with_max_retries` / `OneDriveEndpointConfig::with_max_retries` and CLI `--max-retries <COUNT>` in `0..=20` on `sumsync plan` / `sumsync sync`, where `0` executes a single attempt with zero retries while non-retryable errors remain strictly non-retried regardless of `max_retries`). `GraphClientConfig.request_timeout` defaults to `60 s` (`DEFAULT_REQUEST_TIMEOUT`, fail-closed `> 0`, overridable via CLI `--request-timeout <SECS>` in `1..=3600 s` on `sumsync plan` / `sumsync sync`) — applied as whole-request `.timeout()` on buffered JSON metadata calls and per-read idle `.read_timeout()` (NEVER whole-request `.timeout()`) on streaming transfers so active multi-minute transfers never abort prematurely.
- **In-Endpoint Folder-ID Cache (`create_dir_all` / cross-dir `move`):** Cache resolved/created `(parent_id, segment) -> item_id` mappings (seeded from `probe_root()`, `scan()` `/delta`, and `create_dir_all()`, invalidated on `delete`, `move`, full-reset `scan()`, and stale `404`/precondition responses) so nested directory creation skips already-resolved ancestor segments, and override `create_dir_all_with_entry` to return the created/resolved `FileEntry` without an extra `stat()` roundtrip.
- **Complete OneDrive Filename & Path Validation Rules:**
  - Forbidden chars: `" * : < > ? / \ |` and control chars `0x00..0x1F`.
  - Forbidden leading/trailing whitespace, trailing `.`, prefix `~$` (Office temp lock files).
  - Forbidden reserved names (exact or stem before first `.`): `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, `.lock`, `desktop.ini` (plus root-level `forms` folder on SharePoint).
  - Forbidden substring **`_vti_`** anywhere in any path component.
  - **400-Character Full Decoded Path Limit (UTF-16 Code Units):** Validated without off-by-one when `root_prefix_len == 0`:
    `let full_len = if caps.root_prefix_len == 0 { utf16_len(rel_path) } else { caps.root_prefix_len + 1 + utf16_len(rel_path) }; full_len <= 400`.
