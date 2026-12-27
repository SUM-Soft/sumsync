# SumSync Spec — NAS & Cloud Backends (`sumsync-remote`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (`SPEC.md` v0.4.0, Step 8 / `v0.4`)  
> **Scope & Context:** Depends on `sumsync-model` and `sumsync-storage` (NEVER `sumsync-state`); see [`storage.md`](storage.md), [`runner.md`](runner.md), [`security.md`](security.md), and [`cli.md`](cli.md)

---

## Status

Normative specification for **`v0.4` (Step 8)** covering pure-Rust NAS & cloud storage backends: **`SFTP`**, **`WebDAV`**, **`S3`**, and **`SMB2/3`**.

---

## 8.1 Architecture, Strict DAG & Verified Pure-Rust Crate Matrix

1. **Strict Dependency Isolation (Enforced by `.github/scripts/check-dag.sh`):**
   - `crates/sumsync-remote` depends ONLY on `sumsync-model` and `sumsync-storage` within the workspace — **NEVER** `sumsync-state`, `sumsync-engine`, `sumsync-runner`, or `sumsync-onedrive`.
   - `.github/scripts/check-dag.sh` MUST enforce:
     - `check_no_state_dep "sumsync-remote" "true"`
     - `check_workspace_dep_allowlist "sumsync-remote" "sumsync-remote|sumsync-model|sumsync-storage" ...`
     - `check_pure_rust_tls "sumsync-remote"` (rejecting `openssl-sys`, `native-tls`, `tokio-native-tls`, `hyper-tls`) PLUS zero `aws-lc-sys`, `libssh2-sys`, or `pavao` (`libsmbclient`) C dependencies.
2. **Verified Pure-Rust Crate & MSRV 1.89 Matrix:**
   Verified together with `edition = "2024"` / Cargo resolver 3 (`rust-version = "1.89"`) with zero higher-MSRV transitive crates and zero C/OpenSSL/`aws-lc-sys` dependencies:

| Protocol | Crate(s) | MSRV 1.89 Baseline | Required Feature Hygiene |
|---|---|---|---|
| **SFTP** | `russh` + `russh-sftp` | `russh 0.67` + `russh-sftp 4.0` | `russh`: `default-features = false, features = ["ring", "cipher-aes-cbc", "cipher-aes-ctr", "cipher-aes-gcm", "kex-dh", "kex-ecdh", "kex-mlkem", "kex-mlkem-nistp", "key-ecdsa", "key-mldsa", "key-rsa", "key-encryption", "hash-sha1"]` (pure-Rust `ring` backend, zero `aws-lc-rs`/CMake, patches all `russh < 0.65.1` / `rsa` / `pageant` / `russh-cryptovec` / `libcrux-sha3` security advisories, and avoids `russh 0.56`–`0.63` RustCrypto RC breakage) |
| **S3 & WebDAV** | `opendal` + `rustls` | `opendal 0.57` + `rustls 0.23` | `opendal`: `default-features = false, features = ["reqwest-rustls-no-provider-tls", "executors-tokio", "services-s3", "services-webdav"]` paired with `rustls` `ring` provider (avoids `aws-lc-rs`) |
| **SMB2/3** | `smb2` | `smb2 0.35` (`0.35.0`) | Default `tokio` feature; 100% pure Rust (`rust-version = "1.87"`) with zero OpenSSL/SSPI dependencies |

*(Note: workspace MSRV was raised from `1.85` to `1.89` to adopt `russh 0.66+` and clear all `russh`/`rsa`/`pageant`/`russh-cryptovec`/`libcrux-sha3` Dependabot security advisories while keeping zero C/OpenSSL/`aws-lc-sys` dependencies.)*

3. **Crate Module Layout (`crates/sumsync-remote/src/`):**
   - `lib.rs` — public exports, `#![forbid(unsafe_code)]`, crate-level error/config re-exports.
   - `common.rs` — profile name & URI validation, dynamic case-sensitivity & atomicity probing helpers, NFC/raw path normalization & collision detection, system-folder filtering, bounded retry/timeout helpers.
   - `sftp.rs` — `SftpEndpoint` (`StorageEndpoint`), `known_hosts` verifier, pooled/reconnecting SFTP channel.
   - `webdav.rs` — `WebDavEndpoint` (`StorageEndpoint`) over `opendal` `services-webdav`.
   - `s3.rs` — `S3Endpoint` (`StorageEndpoint`) over `opendal` `services-s3`.
   - `smb.rs` — `SmbEndpoint` (`StorageEndpoint`) over `smb2`.

---

## 8.2 Endpoint URI Grammar, Non-Secret Profiles & Credential Storage

### 8.2.1 Zero-Secret URI Grammar & `EndpointConfig`

Per [`security.md`](security.md) §9.1, **ZERO credentials, passwords, access keys, or host secrets may ever appear in endpoint URIs, CLI flags persisted into jobs, or SQLite `jobs.{left,right}_endpoint_json` rows.**

- **URI Grammar (`sumsync job create --left/--right`):**
  - `sftp://<profile>[/<root_path>]` -> `EndpointConfig::Sftp { profile, root_path }`
  - `webdav://<profile>[/<root_path>]` -> `EndpointConfig::WebDav { profile, root_path }`
  - `s3://<profile>[/<root_path>]` -> `EndpointConfig::S3 { profile, root_path }`
  - `smb://<profile>[/<root_path>]` -> `EndpointConfig::Smb { profile, root_path }`
- **Strict Validation (Fail Closed):**
  - `<profile>` MUST be a non-empty identifier matching `[A-Za-z0-9._-]{1,64}` (no `@`, `:`, `/`, `\`, whitespace, query `?`, or fragment `#`). Any URI containing embedded credentials (e.g. `sftp://user:pass@host/...`) MUST be rejected upfront with an actionable hint pointing to `sumsync remote add`.
  - `<root_path>` (optional) is validated and NFC-normalized via `RelPath::new` (rejecting `.`, `..`, NUL, empty segments, and reserved system paths).
  - `sumsync job create` validates that `<profile>` exists in `<state_dir>/remotes.json` AND matches the URI scheme's protocol before persisting the job row.

### 8.2.2 Non-Secret Profile Registry (`<state_dir>/remotes.json`)

Non-secret connection metadata is stored atomically in owner-only `<state_dir>/remotes.json` (`0600` on Unix; protected owner-only DACL on Windows, using the same `create_new_owner_only_file_handle` + atomic rename pattern as `accounts.json`, plus parent-dir `fsync` on Unix), serialized by an exclusive OS lockfile (`<state_dir>/remotes.lock`) around read-modify-write sequences and duplicate-name checks (with compensating `delete_secret` rollback on registry write failure). `state_dir` rejects symlinks/junctions/reparse points, and `remotes.json` is opened without following symlinks/reparse points (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` + handle verification). `accounts.json` (OAuth accounts) stays 100% backward-compatible. `validate_remote_base_path` rejects reserved SumSync system segments (`.sumsync-versions`, `.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*`), and `validate_remote_endpoint_url` rejects `.`/`..` traversal segments.

```json
{
  "version": 1,
  "remotes": [
    {
      "name": "home-nas",
      "protocol": "sftp",
      "secret_backend": "os-keyring",
      "created_at_ms": 1766000000000,
      "connect_timeout_secs": 30,
      "config": {
        "host": "nas.local",
        "port": 22,
        "username": "backup",
        "base_path": "/volume1/sync",
        "auth_method": "key_file",
        "private_key_path": "/home/user/.ssh/id_ed25519",
        "known_hosts_policy": "strict"
      }
    }
  ]
}
```

Per-protocol non-secret fields:

| Protocol | Non-Secret Fields in `remotes.json` | Secret Keys in `SecretStore` (NEVER in JSON/SQLite/logs) |
|---|---|---|
| **SFTP** | `host`, `port` (default `22`), `username`, `base_path`, `auth_method` (`key_file` \| `ssh_agent` \| `password`), `private_key_path` (path only), `known_hosts_policy` (`strict` default \| `accept_new`), `known_hosts_path` (optional; defaults to `<state_dir>/known_hosts`) | `sumsync:remote:sftp:password:v1:<name>` (when `password`), `sumsync:remote:sftp:key_passphrase:v1:<name>` (optional encrypted key passphrase) |
| **WebDAV** | `endpoint_url` (`https://` required by default; loopback `http://` or explicit `--allow-insecure-http` for LAN/CI), `username` (optional for anonymous/tokenless test endpoints), `base_path`, `allow_insecure_http` (`bool`, default `false`) | `sumsync:remote:webdav:password:v1:<name>` |
| **S3** | `endpoint_url` (optional for AWS; required for MinIO/R2/B2/Garage/Hetzner), `region`, `bucket`, `base_prefix` (optional), `access_key_id` (non-secret identifier), `path_style` (`bool`, default `false` for AWS / auto or opt-in for S3-compatible), `allow_insecure_http` (`bool`, default `false`) | `sumsync:remote:s3:secret_access_key:v1:<name>` |
| **SMB2/3** | `host`, `port` (default `445`), `share`, `domain` (optional), `username`, `base_path`, `require_encryption` (`bool`, default `false`), `require_signing` (`bool`, default `true`) | `sumsync:remote:smb:password:v1:<name>` |

All secrets are wrapped in `secrecy::SecretString` in memory, persisted exclusively via the active `SecretStore` (`OsKeyringSecretStore` on desktop or `EncryptedFileSecretStore` via `--keyfile` / `$SUMSYNC_KEYFILE` / `$CREDENTIALS_DIRECTORY/sumsync-vault-key` on headless systems), and NEVER echoed to stdout, stderr, logs, or error strings.

Each profile record also accepts an optional non-secret `connect_timeout_secs: Option<u64>` field (omitted when using the `30 s` default for full backward compatibility with existing `remotes.json` files). When present, `connect_timeout_secs` is fail-closed validated to `1..=600` seconds both on CLI input and when loading `remotes.json`.

### 8.2.3 CLI Surface (`sumsync remote`)

```bash
# Configure non-secret profile + store secret via interactive hidden prompt or --password-stdin / --secret-stdin
sumsync remote add sftp   --name <name> --host <host> [--port 22] --user <user> [--base-path <path>] [--key <path> [--passphrase-stdin] | --agent | --password-stdin] [--accept-new-host-key] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add webdav --name <name> --url <https://...> [--user <user>] [--base-path <path>] [--allow-insecure-http] [--password-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add s3     --name <name> --bucket <bucket> --region <region> [--endpoint <https://...>] [--base-prefix <prefix>] --access-key-id <id> [--path-style] [--allow-insecure-http] [--secret-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote add smb    --name <name> --host <host> [--port 445] --share <share> --user <user> [--domain <domain>] [--base-path <path>] [--require-encryption] [--no-require-signing] [--password-stdin] [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]

# Inspect, connectivity/capability probe, and delete profiles
sumsync remote list   [--protocol <sftp|webdav|s3|smb>] [--json]
sumsync remote show   <name> [--json]
sumsync remote test   <name> [--connect-timeout <secs>] [--vault <path>] [--keyfile <path>] [--json]
sumsync remote remove <name> [--vault <path>] [--keyfile <path>] [--json]
```

- **Connect Timeout (`--connect-timeout <SECS>`):** Optional fail-closed integer bound `1..=600` seconds (rejecting `0` and values `> 600`). Configured per-profile via `sumsync remote add ... --connect-timeout <SECS>` (persisted as `connect_timeout_secs` in `remotes.json`, surfaced by `sumsync remote show` along with `effective_connect_timeout_secs`), and overridable per invocation on `sumsync remote test`, `sumsync plan`, and `sumsync sync` (precedence: CLI `--connect-timeout` > profile `connect_timeout_secs` > `30 s` default `DEFAULT_CONNECT_TIMEOUT_MS`).

- **No CLI-Argument Secrets:** Passwords and secret keys MUST NEVER be accepted as plain `--password <value>` CLI arguments (which leak via `ps` / shell history). Accept them ONLY via interactive hidden TTY prompt or `--password-stdin` / `--secret-stdin` (piped stdin for automation).
- **Required Secrets at Add Time:** S3 profiles ALWAYS require a secret access key and SMB profiles ALWAYS require a password; WebDAV profiles require a password when `--user` is set, and `--password-stdin` REQUIRES `--user` on `remote add webdav` (a stored password without a username would be orphaned, because `remote test` / `remote remove` secret handling keys off `--user`; anonymous/tokenless endpoints store none). When the applicable `--password-stdin` / `--secret-stdin` flag is absent, an interactive TTY still prompts hidden, while non-interactive runs fail closed with an actionable usage hint (a secretless profile is never silently created). `sumsync remote add sftp` derives its auth method from exactly one of `--key` / `--agent` / `--password-stdin`. Agent auth and unencrypted `--key` files store no secret in `SecretStore` (and `--passphrase-stdin` is rejected for unencrypted keys); encrypted `--key` files require a passphrase via hidden prompt or `--passphrase-stdin` (validated against the key at add time, stored under `sumsync:remote:sftp:key_passphrase:v1:<name>`, checked by `remote test`, and deleted by `remote remove`). The hidden prompt is written to `stderr` (never `stdout`, which stays strictly JSON in `--json` mode) and read without echo; piped secrets are zeroized (`Zeroizing`) end-to-end and moved into `SecretString`.
- **Secret Backend Binding:** A profile records the `SecretStore` backend that holds its secrets at add time (`os-keyring` or `encrypted-vault`). `remote test` / `remote remove` fail closed with an unlock hint when the resolved backend does not match the recorded one (e.g. verifying/removing an `encrypted-vault` profile without `--keyfile` would otherwise query — and orphan secrets in — the wrong backend). Secretless auth modes (SFTP `--key`/`--agent`, anonymous WebDAV) skip `SecretStore` access entirely (headless-safe).
- **Profile-Name Uniqueness:** Profile names are unique across ALL protocols in `remotes.json` (so `remote show/test/remove <name>` stays unambiguous); `remote add <protocol> --name <name>` fails closed when any profile with that name already exists (remove it first or choose a different name).
- **`sumsync remote test <name>` (all remote backends — SFTP, WebDAV, S3, and SMB2/3):** Opens the endpoint, runs `probe_root()`, and reports `backend_implemented: true`, root reachability, probed `CaseFoldingMode`, probed `supports_atomic_rename`, `preserves_mtime`, `supports_server_side_move`, `supports_dir_move`, and `supports_symlinks` (with zero secrets in output). When the profile is missing, the `SecretStore` cannot be opened or its backend mismatches, a required secret is absent, or the endpoint is unreachable/unauthorized, fails closed with a non-zero exit and an actionable hint.
- **`sumsync remote remove <name>`:** Deletes secrets from the active `SecretStore` and atomically removes the profile from `remotes.json` (fails closed if any existing job references `<name>`, unless `--force` is passed).

---

## 8.3 Cross-Protocol Safety Contracts

Every backend in `sumsync-remote` MUST satisfy all contracts below so invariants **I1–I8, I10–I12** hold identically for Local ↔ Remote and Remote ↔ Remote jobs:

### 8.3.1 Dynamic Case-Sensitivity Probing (`probe_root`)

- **S3:** Always `CaseFoldingMode::None` (`supports_case_only_rename: true`) — S3 keys are strictly byte/UTF-8 case-sensitive; no write probe is needed.
- **SFTP, WebDAV, SMB2/3 (Server-Dependent Filesystems):**
  1. Start conservatively from `CaseFoldingMode::UnicodeFull` (`supports_case_only_rename: false`).
  2. During `probe_root()`, if the remote root is writable, execute the shared two-file case probe using a per-invocation CSPRNG `<nonce>` (16 random bytes, hex-encoded) and job-scoped reserved temp names inside the root so concurrent `sumsync plan` / `sumsync remote test` runs never collide or spoof each other:
     - `.sumsync.tmp.<job8>.caseprobe-<nonce>-a` (marker content `"a:<nonce>"`)
     - `.sumsync.tmp.<job8>.caseprobe-<nonce>-A` (marker content `"A:<nonce>"`)
     Each probe file is created **exclusively and without following symlinks/reparse points** (`O_CREAT | O_EXCL | O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` on Local, `lstat` + `CREATE | EXCLUDE` on SFTP, `If-None-Match: *` on WebDAV, `FILE_CREATE` + `FILE_OPEN_REPARSE_POINT` on SMB).
  3. Re-read `.sumsync.tmp.<job8>.caseprobe-<nonce>-a` without following symlinks/reparse points (bounded by `CASE_PROBE_MAX_BYTES`) and verify existence of both entries as regular files:
     - If `.sumsync.tmp.<job8>.caseprobe-<nonce>-a` still contains `"a:<nonce>"` verbatim AND both entries exist distinctly -> narrow runtime capabilities to `CaseFoldingMode::None`, `supports_case_only_rename = true`.
     - If creation collided, entries aliased, or content did not match `"a:<nonce>"` -> retain `CaseFoldingMode::UnicodeFull`, `supports_case_only_rename = false`.
  4. **Mandatory identity-checked cleanup:** Always attempt to remove both probe files in a `finally`-style cleanup block before returning from `probe_root()`, even on error, after verifying each target is a regular non-symlink file (and passing strong `If-Match` on WebDAV when available). Cleanup failures are collected/reported and **fail closed** to `CaseFoldingMode::UnicodeFull`. Reported warnings go to `stderr`, or to the process-wide sink installed with `sumsync_remote::set_warning_sink` so a front end can clear its transient status line first (`docs/specs/cli.md`, "Live Progress").
  5. **Fail-safe fallback:** On RNG failure, read-only mounts, permission denials, symlink traps, cleanup failures, or any probe I/O error, retain `CaseFoldingMode::UnicodeFull` (`supports_case_only_rename: false`) so post-plan `CaseCollision` checks remain strictly sound (**I6**).

### 8.3.2 Dynamic Atomicity Probing (`supports_atomic_rename`)

| Backend | Initial Value | Dynamic Probe / Behavior | Non-Atomic Fallback (**I4**) |
|---|---|---|---|
| **S3** | `true` | During writable `probe_root()`, probe a CSPRNG nonce-scoped `.sumsync.tmp.<job8>.condprobe-<nonce>` key for `PutObject If-None-Match: *` (`412`/`409` on overwrite), `PutObject If-Match` (`412`/`409` on mismatched ETag), AND `DeleteObject If-Match` (`412`/`409` on mismatched ETag), with guaranteed cleanup (including best-effort cleanup if the initial `PutObject` fails transiently); downgrade to `false` if any check is ignored or fails | When `false`, planner requires versioning or `allow_non_atomic_overwrite` + Case C recovery |
| **SMB2/3** | `true` | `.sumsync.tmp.<job8>.<op_id>` -> `FileRenameInformation(ReplaceIfExists)`; downgrade to `false` if probe/server rejects atomic replace | Planner requires versioning or `allow_non_atomic_overwrite` + Case C recovery |
| **SFTP** | `false` | Inspect SFTP v3 server extensions during handshake: set `true` ONLY when `posix-rename@openssh.com` is advertised | When `false`, planner requires versioning or `allow_non_atomic_overwrite` + Case C recovery |
| **WebDAV** | `false` | During writable `probe_root()`, create two temp probe files and issue `MOVE` with `Overwrite: T`: set `true` ONLY if server enforces RFC 4918 §10.4 tagged-list `If: <dst-uri> (["<bogus>"])` (`412` when a strong ETag is exposed), atomically replaces destination (`204 No Content`/`201 Created`), and destination contains source marker | When `false`, planner requires versioning or `allow_non_atomic_overwrite` + Case C recovery |

### 8.3.3 Scan Correctness, NFC Collisions & System-Folder Skipping

- **NFC Normalization & Collisions:** Normalize every scanned path segment to Unicode NFC (`RelPath::new`). If two sibling entries in the same directory normalize to the same NFC `RelPath`, emit `ScanIssue::NormalizationCollision` and omit **both** colliding entries from `EndpointSnapshot.entries` (never guessing between colliding siblings).
- **Unreadable / Vanished Subtree Barriers (**I10**):** If listing a subdirectory returns permission denied, emit `ScanIssue::PermissionDenied { path, is_directory: true, .. }` (discarding any partial `readdir` entries from that directory, and closing the handle before returning on root `PermissionDenied`) and continue scanning sibling directories without deleting protected descendants. If a previously-observed subdirectory vanishes mid-scan (`NoSuchFile` / `Ok(None)`, including between SFTP `readdir` reporting `FileType::Dir` and `lstat`), abort the scan with `StorageError::Transient` rather than treating it as an empty directory.
- **System Exclusion Skipping (Consistency with `LocalEndpoint` & #90):** Skip traversing the configured `<version_folder>` (default `.sumsync-versions`) and omit reserved temp prefixes (`.sumsync.tmp.*`, `.sumsync.case.*`, `.sumsync.swap.*`) during `scan()` so snapshot files never inflate `ScanProgress.entries_scanned` or scan runtime.
- **Root Availability (**I8**):** Unreachable hosts, DNS/TLS/auth failures, or missing remote root directories/shares/buckets MUST return `StorageError::RootUnavailable` or `StorageError::PermissionDenied` — NEVER an empty `EndpointSnapshot`.

### 8.3.4 Two-Sided TOCTOU, Verification & Temp Hygiene

- **Streaming & Memory Budget:** Stream uploads and downloads in bounded chunks (`<= 8 MiB` per worker; `<= 10 MiB` §13 cap); NEVER buffer whole files in RAM.
  - **SFTP:** `SftpEndpoint` pipelines up to `SFTP_WRITE_PIPELINE_DEPTH` (`16`, `1 MiB` in flight) concurrent `64 KiB` (`SFTP_STREAM_CHUNK_SIZE`) `write_nowait` RPCs in `write_stream` (accumulating short `AsyncRead::read` returns up to `64 KiB`, checking `bytes_written > total_size` on every read return, overlapping source reads with the oldest in-flight ACK, draining all in-flight writes cleanly before `close`/`setstat`/`before_commit`/`VerifyReadBack`/`posix-rename` per **I12**, and draining in-flight writes before closing/removing the staged temp on error per **I4**). `read_stream` and `compute_temp_hash`/`VerifyReadBack` share `PipelinedReadDriver`, issuing up to `SFTP_READ_PIPELINE_DEPTH` (`16`, `1 MiB` in flight) offset-ordered `SSH_FXP_READ` requests into a bounded `mpsc::channel` (`SFTP_READER_CAPACITY = 8`, `512 KiB` queued; `<= 1.625 MiB` worst-case per worker, strictly `<= 10 MiB` §13 cap). Reads probe the server's effective chunk size with a single request first, treat `lstat` `attrs.size` only as a speculative fan-out cap (always preserving `size: None` when `SSH_FILEXFER_ATTR_SIZE` is omitted and confirming true `StatusCode::Eof` / empty `Data` past any `size_hint` — including `Some(0)` in `VerifyReadBack`/`compute_temp_hash`), discard speculative requests + rewind + re-probe on mid-stream short reads (handling servers capping `SSH_FXP_READ` below `64 KiB`, e.g. `32 KiB`, without gaps, duplicates, or early EOF), and fail closed on oversized replies (`data.len() > requested_len`). `read_stream` returns clean 0-byte EOF with zero `READ` RPCs at exact `offset == size`, and for `offset < size` fails closed with `StorageError::Transient` on mid-read truncation (`bytes_read < size - offset`) or mid-read growth (`bytes_read > size - offset`, **I12**). `VerifyReadBack` asserts `bytes_hashed == total_size` in addition to matching `source_hash` (**I4**/**I12**).
  - **WebDAV:** `write_stream` buffers `PUT`s `<= WEBDAV_STREAM_BUFFER_BYTES` (`8 MiB`) for both atomic temp staging and non-atomic target writes so `before_commit` runs strictly before touching the target (**I12**) and transient retries can safely replay the `Bytes` payload. Above `8 MiB`, both atomic temp `PUT`s and non-atomic `PUT`s stream directly via `reqwest::Body::wrap_stream` in `64 KiB` chunks (`<= 256 KiB` in flight) with an in-loop `bytes_written > total_size` guard (no mid-stream retry). `read_stream` (and `compute_hash`) streams in a single HTTP `GET` (with `Range: bytes=<offset>-` when `offset > 0` and `If-Match: <strong_etag>` when available), slicing chunks to `<= 64 KiB` in a bounded queue (`<= 512 KiB` buffered).
  - **S3:** single-part threshold is `<= 8 MiB`; multipart uploads scale part size upward in `1 MiB` increments above `80 GiB` to stay within S3's `10,000`-part limit, with an in-loop `bytes_written > total_size` guard. `read_stream` (and `compute_hash`) streams in a single SigV4-signed `GetObject` HTTP request (with `Range: bytes=<offset>-` when `offset > 0` and `If-Match: <strong_etag>` when available), slicing chunks to `<= 64 KiB` in a bounded queue (`READER_CAPACITY = 8`, `<= 512 KiB` buffered, strictly `<= 10 MiB` §13 cap).
  - **SMB2/3:** `write_temp_exclusive`, `read_stream`, and `compute_file_hash` derive chunk sizes from negotiated `conn.params()` (`max_write_size` / `max_read_size`), clamped to `[64 KiB, 1 MiB]` (`SMB_MIN_STREAM_CHUNK_SIZE`..=`SMB_MAX_STREAM_CHUNK_SIZE`) with a `64 KiB` fallback when negotiate parameters are missing. `write_temp_exclusive` raises `smb2::FileWriter`'s wire chunk size via `with_chunk_size` and accumulates short `AsyncRead::read` returns up to the negotiated chunk size (checking `bytes_written > total_size` on every read return and exact `bytes_written == total_size` at EOF, **I4**). `SmbStreamReader` bounds its read-ahead queue to `SMB_READER_CAPACITY = 4` (`<= 6 MiB` worst-case across queue, consumer buffer, and producer read; strictly `<= 8 MiB` and `<= 10 MiB` §13 cap). `read_bounded` probe reads stay strictly bounded by `CASE_PROBE_MAX_BYTES`.
  - **Streaming / Range `GET` Integrity (WebDAV & S3):** attach `If-Match: <strong_etag>` from the initial `stat` onto every streaming or ranged `GET` (and `Range: bytes=<offset>-` when `offset > 0`). HTTP `412`/`416`, response `ETag` mismatch, unexpected `200` / invalid `Content-Range` when `offset > 0`, `Content-Length` mismatch, excess bytes (`bytes_read > expected_len`), or premature EOF (`bytes_read < expected_len`) fails closed (`PreconditionFailed` / `Transient`) — NEVER clean EOF.
- **`PreCommitHook` (`before_commit`):** Every `write_stream` computes streaming `Blake3` while reading `stream`, invokes `before_commit` strictly **after source EOF and BEFORE final target commit** (`posix-rename` / `MOVE` / `FileRenameInformation` / `CompleteMultipartUpload` or `PutObject`). On `before_commit` error (`SkippedConcurrentModification`), delete temp file or abort multipart upload and leave target untouched (**I12**).
- **`VerifyPolicy` Semantics:**
  - `supported_hashes` defaults to `Vec::new()` (empty) on SFTP, WebDAV, S3, and SMB2/3 because none provide a standardized server-side cryptographic hash over metadata listing — avoiding O(N) full-file downloads on every `HashIfAvailable` scan.
  - `VerifyPolicy::StreamHash` (default): computes streaming `Blake3` on transferred bytes, asserts `bytes_written == total_size`, and populates `WriteReceipt.verified_hash`. When paired with an endpoint whose `supported_hashes` excludes `Blake3` (e.g., OneDrive `[QuickXor]`), `sumsync-runner` selects the compatible verified hash from `before_commit` when persisting `baseline_entries.hash` (`docs/specs/runner.md` §8.3).
  - `VerifyPolicy::VerifyReadBack`: for temp-based backends (`SFTP`, `SMB2/3`, `WebDAV` atomic), reads back `.sumsync.tmp.<job8>.<op_id>` via `compute_temp_hash` and compares against `before_commit`'s source hash (in `source_hash.alg`, defaulting to `Blake3`) **BEFORE** renaming; for `S3` (and non-atomic writes), reads back target via `compute_hash` in `source_hash.alg` and returns `StorageError::VerificationMismatch` on mismatch without advancing baseline. Returns that verified read-back hash in `WriteReceipt.verified_hash` so callers do not re-download the target when `source_hash.alg != Blake3`.
- **Job-Scoped Temp Cleanup:** `cleanup_temp_files` removes ONLY `.sumsync.tmp.<job8>.*` partial temp files (never `.sumsync.swap.*` or `.sumsync.case.*`, which belong exclusively to Startup Reconciliation) and is reserved for full-root startup/post-reconcile sweeps. Whenever `(target_path, op_id)` is known (per-op cancellation and targeted reconciliation), callers invoke `cleanup_temp_file(target_path, op_id)` for O(1) direct unlink with zero directory tree walks: `SFTP` (`lstat` + ancestor containment + `remove` on `<parent>/.sumsync.tmp.<job8>.<op_id>`), `SMB2/3` (`stat` non-link ancestors & leaf + `delete_file` on `<parent>/.sumsync.tmp.<job8>.<op_id>`), `WebDAV` (`PROPFIND Depth: 0` + `DELETE` with strong `If-Match` on root-level `/.sumsync.tmp.<job8>.<op_id>`), and `S3` (O(1) no-op returning `Ok(false)` since `Copy` never stages `.sumsync.tmp.*` data objects).

### 8.3.5 Canonical Error Mapping Matrix

| Remote Failure Condition | `StorageError` Variant |
|---|---|
| Host unreachable, DNS failure, missing share/bucket/root dir | `RootUnavailable` |
| Auth failure, invalid/mismatched SSH host key, HTTP `401`/`403`, SMB `STATUS_ACCESS_DENIED` / `STATUS_LOGON_FAILURE` | `PermissionDenied` |
| HTTP `412 Precondition Failed`, `expected_target` / `expected_source` mismatch, unexpected existing file on no-clobber | `PreconditionFailed` |
| HTTP `423 Locked` (WebDAV), SMB `STATUS_SHARING_VIOLATION` / `STATUS_LOCK_CONFLICT` | `TargetLocked` |
| HTTP `429 Too Many Requests` / `503 Service Unavailable` (honoring `Retry-After`, capped at `MAX_RETRY_AFTER_CAP` = 3,600 s) | `Throttled { retry_after_secs }` |
| TCP reset, timeout, TLS/SSH disconnect, HTTP `408`/`500`/`502`/`504`, SFTP channel EOF | `Transient` |
| Hash mismatch on `VerifyReadBack`, byte-count mismatch | `VerificationMismatch` |
| Unsupported symlink / unsupported operation | `Unsupported` |
| Invalid path/config, HTTP `400`/`405`/`413` | `Permanent` |

#### Shared Cancellation-Aware `RetryPolicy` Semantics

All four remote backends share `RetryPolicy` in `crates/sumsync-remote/src/common.rs` (`max_retries = 3`, `base_delay = 250 ms`, `max_delay = 8 s`, `request_timeout = 30 s`, `connect_timeout = 30 s` (`DEFAULT_CONNECT_TIMEOUT_MS = 30_000`, user-configurable in `1..=600 s`), `MAX_RETRY_AFTER_CAP = 3,600 s`):

- **Backoff, Jitter & `Retry-After`:** Uses bounded exponential backoff (`base_delay * 2^attempt`, capped at `max_delay`) with positive CSPRNG jitter (`getrandom`). When a throttling response supplies `Retry-After`, the delay is `retry_after.min(MAX_RETRY_AFTER_CAP).max(backoff)` plus bounded positive jitter (never below the server minimum and never exceeding `MAX_RETRY_AFTER_CAP`).
- **Cancellation Responsiveness:** Every backoff sleep races against the backend's cooperative cancel signal (`watch::Receiver<bool>`), aborting promptly with `StorageError::Transient` instead of waiting out a backoff or `Retry-After` sleep. Retries skip cancellation only inside `sumsync_storage::with_uncancellable_cleanup` scopes (so post-commit temp/abort cleanup finishes cleanly per **I3**/**I4**).
- **Retryable vs. Non-Retryable Classes:** Retries ONLY `StorageError::Throttled` and `StorageError::Transient` (HTTP `408`/`429`/`500`/`502`/`503`/`504` and transport errors), plus `StorageError::TargetLocked` only when explicitly opted in for SMB sharing-violation backoff. **Never** retries `PermissionDenied` (`401`/`403`), `PreconditionFailed` (`412`/`409`), HTTP `404`, `VerificationMismatch`, `Unsupported`, `Permanent` (`400`/`405`/`413`), `RootUnavailable`, or `CursorExpired`.
- **Secret Hygiene:** Retry diagnostics report only the operation label and never log URLs, auth headers, credentials, or presigned query strings.

---

## 8.4 Protocol-Specific Contracts

### 8.4.1 SFTP (`sumsync-remote::sftp` — `russh 0.67` + `russh-sftp 4.0`)

- **Host-Key Verification (Security-Critical):**
  - Default `known_hosts_policy = strict`: validates server host key against OpenSSH-format `<state_dir>/known_hosts` (or configured path) before authenticating. Unknown hosts fail closed with `StorageError::PermissionDenied` showing the SHA-256 fingerprint and instructing the user to verify and re-run with `--accept-new-host-key` (or add to `known_hosts`).
  - `accept_new`: pins previously unseen host keys atomically into owner-only `<state_dir>/known_hosts` on first connection; a **changed** host key ALWAYS fails closed with a loud MITM mismatch error.
- **Authentication:**
  - `key_file`: loads OpenSSH/PEM private key (Ed25519, ECDSA, RSA); if encrypted, retrieves passphrase from `SecretStore` (`sumsync:remote:sftp:key_passphrase:v1:<name>`).
  - `ssh_agent`: authenticates via local OpenSSH agent (`SSH_AUTH_SOCK` on Unix, OpenSSH named pipe / Pageant on Windows).
  - `password`: retrieves password from `SecretStore` (`sumsync:remote:sftp:password:v1:<name>`).
- **Capabilities:**
  - `case_folding`: starts `UnicodeFull`, dynamically probed in `probe_root()`.
  - `supports_atomic_rename`: `true` iff `posix-rename@openssh.com` is advertised; else `false`.
  - `supports_server_side_move = true`, `supports_dir_move = true`, `preserves_mtime = true` (`SETSTAT`), `mtime_granularity_ms = 1_000`, `supports_symlinks = true` (enforcing `SymlinkPolicy` + root containment on `Follow`), `supports_delta_scan = false`, `preferred_hash = None`, `supported_hashes = []`.
- **Operations, Containment & Concurrency:**
  - Enforces ancestor symlink rejection and `REALPATH` root containment (`verify_ancestors_no_symlink_and_contained`) before I/O across `write_stream` (re-verified in Phase 6 immediately before commit and inside error cleanup before removing `temp_remote`), `move_entry_if_unchanged` (both `from` and `to`), `delete_entry_if_unchanged`, `create_symlink` (all policies), `compute_temp_hash`, `CaseProbeOps`, and `stat`/`read_stream` (under `SymlinkPolicy::Skip`/`PreserveIfSupported`; `Follow` enforces `REALPATH` containment). Server-path separator normalization in `follow_contained` keys off Windows path shape (`\\...`, `//?/...`, drive letters) rather than client `#[cfg(windows)]`.
  - **Bounded Parent-Directory Case-Folding Cache (**I6**):** On case-insensitive endpoints (`!capabilities.is_case_sensitive()`), `SftpEndpoint` maintains a bounded LRU `DirCaseCache` (default `65,536` total sibling entries; completely inert when `CaseFoldingMode::None`) populated from complete raw `readdir` listings during `scan_with_options` (including NFC-colliding siblings, symlinks, and system artifacts) or on the first cache-missing `case_collision_exists` check, updated incrementally on `write_stream` (new creates), `create_symlink` (new creates), `create_dir_all`, `move_entry_if_unchanged`, and `delete_entry_if_unchanged`, and invalidated on unexpected `PreconditionFailed` or casing drift. `write_stream` checks the cache (and reserves an RAII in-flight slot to serialize concurrent in-process non-native Unicode full-folding collisions such as `Straße.txt` vs `STRASSE.txt`) in Phase 1; Phase 6 avoids a second `opendir`/`readdir` scan, relying on an in-memory cache re-check, `lstat`, and no-clobber `RENAME` (`replace = false`, surfacing concurrent `Failure`+existing-target races as `PreconditionFailed` and invalidating the parent cache). Thus uploading `N` new files into one directory is `O(N)` in RPCs (`0` extra directory listings after `scan_with_options`, `1` on a cold directory) instead of `O(N²)`. Note: because remote SFTP lacks an `O(1)` high-resolution directory change stamp, non-native Unicode full-folding siblings created externally *after* `scan_with_options` / cache warm-up are discovered on the next scan or cache invalidation, while native server collisions are always caught by `lstat` and no-clobber `RENAME`.
  - Writes to `.sumsync.tmp.<job8>.<op_id>` (`CREATE | EXCLUDE | WRITE`; confirms `StatusCode::Failure` via `lstat` to surface `PreconditionFailed` on existing temp collisions without deleting the pre-existing temp) -> pipelined `64 KiB` streaming writes (up to `16` in flight, drained completely before proceeding) -> flush -> `setstat(mtime)` (clamping negative pre-1970 `mtime_ms` to `0`) -> `before_commit` -> optional `VerifyReadBack` (pipelined read-back) -> `posix-rename@openssh.com` (atomic) or non-atomic delete+rename ONLY when `supports_atomic_rename == false` and caller/planner has already versioned or authorized overwrite. Skips best-effort `close`/`remove` RPCs on already-broken session guards (and poisons sessions via `PoisonOnDrop` if a pipelined future is cancelled mid-flight or hits a transport error).
  - `cleanup_temp_files` propagates root errors and non-`Eof`/non-subdir-`PermissionDenied`/non-subdir-`NoSuchFile` transport errors.
  - `move_entry_if_unchanged`: verifies `expected_source` and `expected_target` via `lstat`; refuses to clobber an occupied target when `expected_target.exists == false` (standard SFTP v3 `RENAME` fails on existing destination; when using `posix-rename`, MUST guard `expected_target.exists == false` explicitly via pre-check + versioning).
  - Bounded SFTP session pool (matching `max_concurrency`, default `<= 4` channels/sessions) with transparent reconnect on idle channel drop, bounded cancellation-aware `RetryPolicy` reconnect retries on transient connect drops (excluding timeout expirations so stalled handshakes/auth/init never multiply the timeout) and safe idempotent operations (`probe_root` reachability, `scan_with_options`, `stat`, `read_stream` open, `create_dir_all`, `compute_temp_hash`) when a session breaks (`guard.is_broken()`), never blindly retrying non-idempotent mutations (`write_stream`, `create_symlink`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`). End-to-end `connect_timeout` (default `30 s`, `DEFAULT_CONNECT_TIMEOUT_MS`, overridable via `SftpEndpoint::with_connect_timeout`) covers TCP + KEX + authentication/agent RPCs + subsystem + `sftp.init`; during `sftp.init`, the per-request SFTP timeout is temporarily raised to `max(request_timeout_secs, connect_timeout + 1 s)` and restored to `request_timeout_secs` immediately afterward, while `russh` keepalive (`15s`, `keepalive_max = max(3, ceil(connect_timeout / 15s))`) and `inactivity_timeout = max(60s, connect_timeout + 1s)` scale with `connect_timeout` so `--connect-timeout 61..=600` is never cut short prematurely. `scan_with_options` fans out subdirectory scans concurrently across the pool up to `max_concurrency` (reusing warm `SessionGuard`s directly across tasks to avoid per-directory `realpath(".")` round-trips, poisoning in-flight sessions on cancellation/abort so orphaned requests never re-enter the idle pool, carrying immutable per-path ancestor canonical chains under `SymlinkPolicy::Follow` to preserve cycle prevention without skipping diamond/sibling links, merging into deterministic `BTreeMap`/`BTreeSet` outputs and sorted `ScanIssue` order, and recording `DirCaseCache` using each directory's pre-`opendir` epoch).

### 8.4.2 WebDAV (`sumsync-remote::webdav` — `opendal 0.57` `services-webdav` + `rustls` `ring`)

- **TLS, Timeouts & Transport:** Uses `opendal` `reqwest-rustls-no-provider-tls` with `rustls` `ring` provider. Rejects plain `http://` unless host is loopback (`127.0.0.1` / `localhost` / `::1`) or `allow_insecure_http = true` was explicitly configured. Both the `opendal` HTTP client (`WebDavHttpFetch`) and the streaming `reqwest` client (`stream_client()`) configure explicit `connect_timeout` (`30s`, `DEFAULT_CONNECT_TIMEOUT_MS`) and per-read idle `read_timeout` (`60s`, `DEFAULT_HTTP_READ_TIMEOUT_MS` — **NOT** whole-request `.timeout()`, so slow actively flowing transfers never abort prematurely), overridable via `with_connect_timeout` / `with_read_timeout`. `stream_client()` enforces `redirect::Policy::none()` to prevent credential forwarding across redirects. Transport/body timeouts map to `StorageError::Transient` (or `StorageError::RootUnavailable` when `probe_root()` fails to connect/probe) with actionable messages and zero URL/credential leakage (§8.3.5).
- **Capabilities:**
  - Starts from `EndpointCapabilities::non_atomic_webdav()` (`CaseFoldingMode::UnicodeFull`, `supports_atomic_rename = false`, `preserves_mtime = false`, `supports_server_side_move = true`, `supports_dir_move = true`, `supports_symlinks = false`, `mtime_granularity_ms = 1_000`, `preferred_hash = None`, `supported_hashes = []`).
  - `probe_root()` dynamically probes:
    1. Root reachability via SumSync's panic-free RFC 4918 `PROPFIND` parser,
    2. Case sensitivity (§8.3.1), and
    3. Reusing the single CSPRNG nonce-scoped temp file pair: `PUT If-None-Match: *` enforcement (`412 Precondition Failed` on an existing target), `MOVE Overwrite: F` no-clobber rejection (`412`), and atomic `MOVE Overwrite: T` plus RFC 4918 §10.4 tagged-list `If: <dest-uri> (["<bogus>"])` rejection (`412`) when a strong destination ETag is exposed (§8.3.2), setting `supports_atomic_rename = true` only when verified. `CaseProbeOps::probe_read` uses a bounded ranged `GET` (`0..=CASE_PROBE_MAX_BYTES`) with incremental chunk capping.
- **Panic-Free RFC 4918 `PROPFIND` XML Parser & Subdir Status Checks (**I10**):**
  - `WebDavEndpoint` bypasses `opendal-service-webdav 0.57.0`'s `PROPFIND` parser/lister (which panics on `<D:status>` with `< 3` tokens or empty `<D:getcontentlength/>`, fails on multi-`<D:propstat>` responses and collections omitting `<D:getlastmodified>`, OOB-slices absolute `<D:href>`, and maps subdirectory HTTP `404` to `Ok(vec![])`).
  - Uses a zero-dependency, `#![forbid(unsafe_code)]`, single-pass RFC 4918 XML parser supporting `Vec<Propstat>`, optional `getlastmodified` / `getcontentlength`, scheme+authority stripping for absolute `<D:href>` (RFC 4918 §8.3), strict percent-decoding, exact self-entry matching only, and fail-closed errors on malformed/truncated XML, DTD `ENTITY` declarations, non-`2xx` entries, or out-of-root/recased `<D:href>`.
  - Subdirectory `403` emits `ScanIssue::PermissionDenied { is_directory: true, .. }` and continues siblings; subdirectory `404` and all other `>= 400` errors fail closed (`StorageError::Transient` on `404`, canonical mapping otherwise).
  - `scan_with_options` fans out subdirectory `PROPFIND Depth: 1` requests concurrently up to `max_concurrency`, preserving deterministic `BTreeMap`/`BTreeSet` outputs and sorted `ScanIssue` order.
- **ETags, Caching, Round-Trip Elision & Streaming:**
  - Persist server `ETag` in `FileEntry.etag` for `matches_baseline_fast_path` change detection and `ExpectedEntryState` verification (NEVER treat WebDAV `ETag` as a cryptographic `ContentHash`).
  - Maintain a per-endpoint ensured-directory cache (populated by `create_dir_all`, `ensure_parent_dirs`, and `scan_with_options`) to elide redundant `MKCOL` calls. Invalidate affected entries (including descendants) on `delete_entry_if_unchanged` / `move_entry_if_unchanged`; bypass the cache for unreplayable large (`> 8 MiB`) non-atomic streaming `PUT`s; and on missing-parent `404`/`409` during buffered `PUT` or `MOVE`, invalidate the cached parent, re-ensure directories, and retry once without re-running `before_commit`.
  - Pass `If-None-Match: *` on non-atomic `PUT` whenever `expected_target.is_some_and(|e| !e.exists)`, and `If-Match: <strong_etag>` on overwrites, deletes, file moves, and `GET`s when a strong ETag (not prefixed with `W/`) is present; fall back to pre-op `stat()` check when the server emits weak or absent ETags (accepting exact match or strictly one-way weak-to-strong graduation `W/<tag>` → strong `<tag>` when `size` and `mtime_ms` also match).
  - When `expect_absent` and `probe_root()` verified no-clobber enforcement (`PUT If-None-Match: *` on non-atomic servers, `MOVE Overwrite: F` on atomic servers), `write_stream` elides the pre-`PUT` `stat_wire` while still failing closed with `StorageError::PreconditionFailed` on `412`. Unverified servers keep the pre-`PUT` `stat_wire`.
  - On atomic `MOVE Overwrite: T` (both `write_stream` and `move_entry_if_unchanged`), stage temp files exclusively with `If-None-Match: *` (never unlinking a pre-existing temp rejected with `412`), attach RFC 4918 §10.4.2 tagged-list `If: <dest-uri> ([<target_strong_etag>])` when a strong destination ETag exists, re-stat `target_wire` strictly after `before_commit` when `dest_if_etag` is `None`, and pass `Overwrite: F` when `expected_target.exists == false`.
  - Stream atomic temp `PUT`s `> 8 MiB` (and non-atomic `PUT`s `> 8 MiB`) via `reqwest::Body::wrap_stream` in `64 KiB` chunks with `Content-Length: total_size` and an in-loop `bytes_written > total_size` guard (**SPEC §13**). Small `PUT`s (`<= 8 MiB`, both atomic temp staging and non-atomic target writes) buffer boundedly so `before_commit` executes strictly before touching the target (**I12**) and transient retries can safely replay the `Bytes` payload.
  - **Bounded `RetryPolicy` Retries (§8.3.5):** Retries transient HTTP `408`/`429`/`500`/`502`/`503`/`504` and transport errors on `PROPFIND`, `stat_wire`, `MKCOL`, `GET` open/range fetch (including `probe_read`), conditional `MOVE`/`DELETE` (preserving `If-Match` / `If:` / `Overwrite:`), and buffered `PUT` (`<= 8 MiB`). On potentially post-commit `408`/`500`/`502`/`504`/transport errors for `If-None-Match: *` `PUT`s, servers with verified `If-None-Match: *` enforcement retry directly (failing closed with `412 PreconditionFailed` if the upstream already committed); unverified servers run `stat_wire` first and fail closed with `PreconditionFailed` if the resource exists rather than risking a clobber (**I2** / **I4**). Already-consumed streaming `PUT` bodies (`> 8 MiB`) are **never** retried mid-stream — staged temps are cleaned up (unless `412`) and recovery is delegated to the runner / Startup Reconciliation (**I4**).
  - Stream downloads in `read_stream` (and `compute_hash`) via a single HTTP `GET` (`If-Match: <strong_etag>` when strong; `Range: bytes=<offset>-` only when `offset > 0`), validating `412`/`416`, response `ETag`, `Content-Range` (when `offset > 0` or status `206`), and `bytes_read == expected_len` (fail closed on premature EOF).
- **Mtime Reality:** Because standard RFC 4918 WebDAV does not guarantee writable `getlastmodified`, `preserves_mtime` remains `false`; `WriteReceipt.entry.mtime_ms` reuses `ETag` and `Last-Modified` from the commit response (`PUT` or `MOVE`) when BOTH headers are present and valid, falling back to post-write `stat_wire` whenever either is absent so `baseline.right_mtime_ms` / `etag` converge cleanly on re-plan (**I1**).

### 8.4.3 S3 (`sumsync-remote::s3` — `opendal 0.57` `services-s3` + `rustls` `ring`)

- **TLS, Timeouts & Transport:** Both `S3HttpFetch` (backing `opendal` `services-s3`) and the reused `copy_client` `reqwest::Client` (used for SigV4-signed `CopyObject` and single-`GET` streaming `GetObject`) configure explicit `connect_timeout` (`30s`, `DEFAULT_CONNECT_TIMEOUT_MS`) and per-read idle `read_timeout` (`60s`, `DEFAULT_HTTP_READ_TIMEOUT_MS` — **NOT** whole-request `.timeout()`, so slow actively flowing transfers never abort prematurely), overridable via `with_connect_timeout` / `with_read_timeout`. The `copy_client` enforces `redirect::Policy::none()` (avoiding redirecting a SigV4-signed `Host` request). Transport/body timeouts map to `StorageError::Transient` (or `StorageError::RootUnavailable` when `probe_root()` fails to connect/probe) with actionable messages and zero URL/credential leakage (§8.3.5).
- **Object-Store Capability Profile (`EndpointCapabilities::s3_object_store()`):**
  - `case_folding = CaseFoldingMode::None`
  - `supports_case_only_rename = true`
  - `supports_atomic_rename = true` (`PutObject` / `CompleteMultipartUpload` are atomically visible on commit)
  - `supports_server_side_move = true` (single-file `CopyObject` + `DeleteObject` for objects `<= 5 GiB`, enabling fast `.sumsync-versions` preservation and single-file renames; larger objects fail over or use multipart copy cleanly)
  - `supports_dir_move = false` (S3 has no atomic directory rename; `sumsync-engine` & `sumsync-runner` already implement full `!supports_dir_move` per-file versioning and Startup Reconciliation fallback!)
  - `supports_delta_scan = false`, `preserves_mtime = false`, `mtime_granularity_ms = 1_000`, `supports_symlinks = false`, `preferred_hash = None`, `supported_hashes = []`, `max_path_len = Some(1_024)` (UTF-8 byte limit for S3 object keys), `root_prefix_len` set to the trimmed prefix length in UTF-8 bytes, `max_component_len = None`.
- **Virtual Directories & Empty-Folder Markers:**
  - `scan()` lists objects under `<base_prefix>/<root_path>/` (excluding `<version_folder>/` prefix and `.sumsync.tmp.*` keys), synthesizes intermediate `EntryKind::Directory` entries for nested keys, and recognizes explicit 0-byte trailing-`/` directory marker objects created by `create_dir_all()`.
  - `delete_entry_if_unchanged` on an empty directory deletes its 0-byte `dir/` marker if present (verifying no child keys remain underneath first — failing closed with `PreconditionFailed` if children exist).
- **Conditional Probing, Pagination Guards, Collisions & Post-Write Verification:**
  - **`probe_root()` Conditional Probe (**I2**, **I12**):** After verifying bucket reachability via `ListObjectsV2?max-keys=1`, creates a CSPRNG nonce-scoped `.sumsync.tmp.<job8>.condprobe-<nonce>` key and verifies `PutObject If-None-Match: *` (`412`/`409`), `PutObject If-Match` (`412`/`409`), AND `DeleteObject If-Match` (`412`/`409`), with guaranteed cleanup (including best-effort cleanup if the initial `PutObject` fails transiently). If any check is ignored or fails, `supports_atomic_rename` is downgraded to `false` so callers enforce non-atomic safety semantics explicitly.
  - **`ListObjectsV2` Pagination Guard (**I10**):** `S3HttpFetch` inspects every `ListObjectsV2` XML page before passing it to OpenDAL `S3ListerV2` (avoiding `opendal-service-s3 0.57.0`'s infinite loop) and fails closed with `StorageError::Transient` if `<IsTruncated>true</IsTruncated>` lacks a non-empty `<NextContinuationToken>` or repeats any previously seen/requested continuation token.
  - **File + Prefix Collisions:** When both `"foo"` (object) and `"foo/bar.txt"` (prefix) exist in S3, `scan_with_options` emits `ScanIssue::NormalizationCollision` for `"foo"` and omits both conflicting forms (and `"foo"`'s subtree) rather than silently hiding the file.
  - **Signed `x-amz-copy-source-if-match`:** `move_entry_if_unchanged` builds and AWS `SigV4`-signs `CopyObject` directly so `x-amz-copy-source-if-match` is included in `SignedHeaders` (closing source TOCTOU races without `403 SignatureDoesNotMatch`, **I12**).
- **Atomic Uploads, Dynamic Part Sizing, Abort Hygiene & Post-Write ETag Check:**
  - Files `<= 8 MiB`: single `PutObject` after reading stream into bounded buffer and passing `before_commit` (passing `If-Match` when overwriting with known ETag or `If-None-Match: *` when `expected_target.exists == false`).
  - Files `> 8 MiB`: S3 Multipart Upload with dynamic part size (`multipart_part_size_for`: `8 MiB` up to `80 GiB`, scaling in `1 MiB` increments above `80 GiB` to stay within S3's `10,000`-part limit) and an in-loop `bytes_written > total_size` guard; invokes `before_commit` strictly BEFORE `CompleteMultipartUpload`; calls `AbortMultipartUpload` synchronously via `abort_now()` on every error/cancellation path (with best-effort `Drop` spawn fallback if cancelled mid-future).
  - **Post-Write `ETag` Check:** Captures the committed `ETag` from `PutObject` response headers or `CompleteMultipartUploadResult` XML `<ETag>` and fails closed with `StorageError::Transient` if post-write `stat_wire` returns a mismatched `ETag`.
  - **Bounded `RetryPolicy` Retries (§8.3.5):** `S3HttpFetch` retries transient HTTP `408`/`429`/`500`/`502`/`503` (`SlowDown`)/`504` and transport errors per HTTP request with cancellation-aware backoff/jitter (capped by `MAX_SIGV4_REPLAY_BUDGET = 600 s` cumulative replay sleep so stale pre-signed `x-amz-date` headers never cross the 15-minute SigV4 clock-skew limit and turn throttles into `403 RequestTimeTooSkewed`; longer `Retry-After` responses return `Throttled` directly) — covering `ListObjectsV2` (per page, running pagination-cycle validation only on `200 OK` so retrying a failed page never pollutes `seen_continuation_tokens`), `HeadObject`, buffered `PutObject` (`<= 8 MiB`), `UploadPart` (`8 MiB` multipart part buffer), `CompleteMultipartUpload` (`408`/`429`/`500`/`503` only, without re-running `before_commit`, **I12** — never retrying `502`/`504` or transport errors so lost-response commits surface as `Transient` and trigger Case A Startup Reconciliation instead of a bogus `412`/`404`, **I3**/**I4**), `AbortMultipartUpload` (inside `with_uncancellable_cleanup`, **I4**), and `DeleteObject` (preserving `If-Match`). Automatic in-layer retry is disabled via `S3HttpRequestOverrides::disable_retry` for mutations lacking a verified server-enforced precondition header (`!supports_atomic_rename` or missing strong `If-Match` on overwrites/deletes, **I2**/**I12**). Direct SigV4-signed `CopyObject` and `GetObject` (initial open only — never mid-stream after bytes are yielded) retry in `s3/ops.rs`, re-signing each attempt so `x-amz-date` stays fresh while preserving `x-amz-copy-source-if-match`, `If-Match`, `If-None-Match: *`, and `Range` (and re-verifying source/destination via `stat_wire` after backoff on `CopyObject` whenever a server-enforced precondition is absent). Non-retryable statuses (`401`/`403`/`404`/`409`/`412`/`416`/`400`/`405`/`413`) fail fast immediately.
  - **Single-`GET` Streaming Integrity:** `read_stream` (and `compute_hash`) signs and issues a single `GetObject` request per object (no `64 KiB` ranged-`GET` loop), attaching `If-Match: <strong_etag>` from initial `stat` (and `Range: bytes=<offset>-` only when `offset > 0`), handling `offset == total_size` (0-byte clean EOF with no `GET`) and `offset > total_size` (`PreconditionFailed`), validating HTTP `412`/`416`/`409` (`PreconditionFailed`), response `ETag` mismatch, `206` + `Content-Range` (when `offset > 0` or status `206`), `Content-Length`, excess bytes (`bytes_read > expected_len`), and premature EOF (`bytes_read < expected_len` -> `Transient`) while streaming `<= 64 KiB` zero-copy slices through a bounded `mpsc::channel` (`READER_CAPACITY = 8`, `<= 512 KiB` queued, strictly `<= 10 MiB` §13 cap).
  - **ETag Reality:** S3 `ETag` is NOT a content hash (multipart ETags are `<md5-of-md5s>-<parts>` and SSE-KMS ETags are opaque). Store `ETag` strictly in `FileEntry.etag` for `ExpectedEntryState` / baseline fast-pathing; NEVER populate `FileEntry.hash` from S3 `ETag`.
  - **Mtime & I1 Idempotency:** S3 `LastModified` is server upload time (`preserves_mtime = false`). Because `ListObjectsV2` emits ISO-8601 `<LastModified>` timestamps that may carry sub-second fractional digits (e.g. `.456Z` on Cloudflare R2) while `HeadObject` emits RFC 7231 HTTP-date `Last-Modified` with 1-second resolution, `S3Endpoint` floors all parsed S3 `LastModified` timestamps to whole-second granularity (`1_000` ms, matching `mtime_granularity_ms = 1_000` — including Euclidean floor toward `-∞` for pre-epoch timestamps) so `scan_with_options()` and `stat()` produce identical `mtime_ms` values without weakening **I12** source stability checks. `WriteReceipt.entry` captures the fresh server `LastModified` + `ETag` via `stat()` after commit so immediate re-plan produces 0 actions (**I1**). For non-atomic `CopyObject` + `DeleteObject` moves, Startup Reconciliation (`docs/specs/state.md` §7.4) both recovers half-completed moves (deleting the source conditionally once destination content hash matches source) and verifies post-move Case A identity by content hash when `CopyObject` resets `LastModified`.

### 8.4.4 SMB2/3 (`sumsync-remote::smb` — `smb2 0.35`)

- **Protocol & Security:**
  - Pure-Rust SMB2/3 client (`smb2 0.35.0`) over TCP (default port `445`); SMB1 is strictly forbidden.
  - Configures explicit end-to-end session establishment `connect_timeout` (`30 s`, `DEFAULT_CONNECT_TIMEOUT_MS`, bounding TCP connect + `NEGOTIATE` + `SESSION_SETUP` + `TREE_CONNECT`) and per-request response timeout (`max(30 s, connect_timeout)`), overridable via `SmbEndpoint::with_connect_timeout` / `SmbEndpoint::with_retry_policy` (rebuilding `LiveSmbSessionFactory` cleanly).
  - Enables SMB3 message signing by default (`require_signing = true`) when negotiated; supports optional SMB3 transport encryption (`require_encryption = true`) for untrusted networks.
  - **Fail-Closed Encryption & `smb2 0.35.0` MSRV Limitation:** When `require_encryption = true` and the session is not already encrypted, `enforce_security_policy` fails closed with `StorageError::PermissionDenied` unless SMB 3.x is negotiated, session encryption keys are derived, **and** the server negotiated an explicit encryption cipher (never guessing a cipher and sending an unnegotiated `TRANSFORM_HEADER`). Note that `smb2 0.35.0` (the latest release compatible with MSRV Rust `1.89`; `0.36–0.40` require Rust `1.91` and `0.41–0.44` require Rust `1.90`) omits `SMB2_GLOBAL_CAP_ENCRYPTION` (`0x0000_0040`) in `NegotiateRequest.capabilities`, so Samba 4.20 does not negotiate an SMB3 cipher and `require_encryption = true` fails closed with `PermissionDenied` until the workspace MSRV advances to Rust `1.90+` and `smb2` is upgraded.
  - Authenticates with `username`, optional `domain`, and password retrieved from `SecretStore` (`sumsync:remote:smb:password:v1:<name>`).
- **Capabilities:**
  - Starts from `EndpointCapabilities::smb_nas()` (`CaseFoldingMode::UnicodeFull`, `supports_server_side_move = true`, `supports_dir_move = true`, `supports_case_only_rename = false`, `preserves_mtime = true`, `mtime_granularity_ms = 1_000`, `supports_atomic_rename = true`, `supports_symlinks = false`, `preferred_hash = None`, `supported_hashes = []`, Windows-safe disallowed chars `"*:<>?/\|` and reserved names).
  - `probe_root()` verifies share & `base_path` reachability (`RootUnavailable` on missing share/path), dynamically probes case sensitivity (§8.3.1 — narrowing to `CaseFoldingMode::None` on case-sensitive Samba shares while retaining `UnicodeFull` on Windows/macOS/case-insensitive NAS shares), and verifies atomic `FileRenameInformation(ReplaceIfExists)` support.
- **Atomic Writes & Mutations:**
  - Writes to `.sumsync.tmp.<job8>.<op_id>` -> flush -> set `LastWriteTime` (`mtime_ms`) -> invoke `before_commit` -> optional `VerifyReadBack` -> `FileRenameInformation(ReplaceIfExists = true)` (or `ReplaceIfExists = false` for no-clobber `move_entry_if_unchanged` when `expected_target.exists == false`).
  - Maps `STATUS_SHARING_VIOLATION` / `STATUS_LOCK_CONFLICT` cleanly to `StorageError::TargetLocked` (bounded cancellation-aware `RetryPolicy` backoff via the shared retry helper before returning `TargetLocked` so active NAS clients never cause data corruption or abort unrelated operations).
  - Performs bounded cancellation-aware `RetryPolicy` reconnect retries on `StorageError::Transient` (evicting the broken session before each reconnect so `require_signing`/`require_encryption` are re-enforced) for transient connect failures and safe idempotent operations (`probe_root` reachability, `scan_with_options`, `stat`, `read_stream` open, `create_dir_all`, `compute_hash`, `compute_temp_hash`). `RootUnavailable` and non-idempotent mutations (`write_stream`, `move_entry_if_unchanged`, `delete_entry_if_unchanged`) are never blindly retried.
  - Validates every segment with `validate_smb_segment` (rejecting `/`, `\`, NUL, `.`, `..`) in `remote_path`, `scan_with_options` (emitting `ScanIssue::InvalidLocalPath`), and `cleanup_temp_files` (skipping invalid names); `join_share_paths` does not blindly rewrite `\` to `/`.
  - **Bounded Parent-Directory Case-Folding Cache (**I6**):** Mirrors `SftpEndpoint` by sharing `DirCaseCache` (default `65,536` total sibling entries; inert when `CaseFoldingMode::None`): populated during `scan_with_options` (from complete raw `list_dir` entries) or on the first cache-missing `case_collision_exists` check, updated incrementally on mutations, guarded against concurrent in-process non-native Unicode full-folding collisions (`Straße.txt` vs `STRASSE.txt`) via RAII in-flight reservations, and invalidated on `PreconditionFailed` / casing drift. `write_stream` runs the remote-list-capable check only in Phase 1; Phase 5 re-checks `DirCaseCache` in memory (`0` RPCs), re-`stat`s the target, and uses `FileRenameInformation(ReplaceIfExists = false)` as the authoritative server-side no-clobber guard. Uploading `N` new files into one directory is `O(N)` in RPCs (`0` extra `list_dir` calls after `scan_with_options`, `1` on a cold directory) instead of `O(N²)`.
  - **Multiplexed Metadata RPCs & Concurrent Scan:** Because `auto_reconnect = false` and `dfs_enabled = false`, `LiveSmbSession` retains `SmbClient` solely for session/connection lifetime and dispatches `stat`, `list_dir_counted`, `create_dir`, `rename`, `delete_file`, `delete_dir`, `read_stream`, `read_bounded`, `write_direct`, `write_temp_exclusive`, and `compute_file_hash` directly over cloned `smb2::client::Connection` handles (`Arc<Inner>`), avoiding `Mutex<SmbClient>` serialization across concurrent workers. `scan_with_options` fans out subdirectory `list_dir_counted` calls concurrently up to `max_concurrency`, verifying and listing the root first (**I8**), aborting/draining in-flight tasks promptly on cancellation or fatal/vanished-subdir errors (**I10**), recording `DirCaseCache` with each directory's pre-`list_dir_counted` epoch (**I6**), and merging results into deterministic `BTreeMap`/`BTreeSet` outputs and sorted `ScanIssue` order.

---

## 8.5 Verification Strategy & `v0.4` Implementation Breakdown (Step 8a–8f)

### Mandatory Test Gates

1. **Cross-Platform Unit & Mock Tests (Ubuntu, Windows, macOS CI + MSRV 1.89):**
   - URI validation (rejecting embedded credentials, invalid profile names, traversal segments), `remotes.json` atomic owner-only persistence & zero-secret checks, `known_hosts` strict/TOFU/mismatch verification, error classification, NFC collision detection, and dynamic case/atomicity probing logic.
2. **Real-Server Containerized Integration Suite (`ubuntu-latest` CI Docker services + local opt-in):**
   - **OpenSSH SFTP** (testing both `posix-rename` enabled and legacy non-atomic mode, case-sensitive Linux root, and `known_hosts` rejection on key change).
   - **WebDAV** (testing both atomic `MOVE Overwrite: T` and non-atomic `supports_atomic_rename = false` + Case C crash recovery).
   - **S3-compatible (MinIO / Garage)** (testing virtual dirs, `> 8 MiB` multipart upload & mid-upload abort, `If-None-Match`/`If-Match`, `!supports_dir_move` per-file versioning, and **I1** idempotency under `preserves_mtime = false`).
   - **Samba SMB2/3** (testing both case-sensitive and case-insensitive shares, `FileRenameInformation` atomic replace, and sharing-violation `TargetLocked` handling).
3. **Invariant Coverage (`I1–I8, I10–I12`):**
   - **I1** Idempotency across all 4 protocols (including `preserves_mtime = false` on S3/WebDAV).
   - **I2** Zero silent data loss across `TwoWay`, `Mirror`, and `Update`.
   - **I3 / I4** Crash recovery, mid-stream drop, S3 multipart abort, and WebDAV/legacy-SFTP non-atomic overwrite protection + Case C recovery.
   - **I6** Dynamic `probe_root()` case-sensitive vs. case-insensitive remote roots (`Readme.md`/`readme.md`).
   - **I8** Unreachable/empty remote root triggers `RootUnavailable` or `PossibleUnmountedRoot` with **0 deletes**.
   - **I10 / I11 / I12** Unreadable remote directory barriers, `File <-> Dir` type transitions (including `!supports_dir_move` on S3), and `PreCommitHook` source mid-read mutation abort.

### Phased Sub-Issues Under `#9` (`v0.4`)

1. **Step 8a:** `sumsync-remote` crate scaffold, `check-dag.sh` DAG/TLS enforcement, shared probing & NFC utilities, `remotes.json` + `SecretStore` profile registry, and `sumsync remote` CLI (`add`/`list`/`show`/`remove`/`test`).
2. **Step 8b:** SFTP backend (`russh 0.67` + `russh-sftp 4.0`), `known_hosts` verification, `posix-rename` probing, `sftp://` job/CLI wiring, and OpenSSH integration tests.
3. **Step 8c:** WebDAV backend (`opendal 0.57` + `rustls` `ring`), dynamic case & `MOVE Overwrite: T` atomicity probing, non-atomic Case C recovery, `webdav://` job/CLI wiring, and WebDAV integration tests.
4. **Step 8d:** S3 backend (`opendal 0.57` + `rustls` `ring`), `EndpointCapabilities::s3_object_store()`, virtual dirs, conditional `PutObject` & multipart abort, `s3://` job/CLI wiring, and S3-compatible (MinIO/Garage) integration tests.
5. **Step 8e:** SMB2/3 backend (`smb2 0.35`), atomic `FileRenameInformation`, dynamic case probing, `TargetLocked` sharing-violation handling, `smb://` job/CLI wiring, and Samba integration tests.
6. **Step 8f:** Cross-protocol E2E & **I1–I12** invariant test suite (Local ↔ Remote & Remote ↔ Remote), CI Docker integration workflow, and `README.md` NAS & Cloud setup guide.
