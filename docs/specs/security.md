# SumSync Spec — Security & Secrets Model

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §9)  
> **Scope & Context:** Cross-cutting security contract referenced by [`state.md`](state.md), [`storage.md`](storage.md), [`onedrive.md`](onedrive.md), and [`remote.md`](remote.md)

---

## 9. Security & Secrets Model

1. **Zero Secrets in Config or Job Tables:** `jobs` and TOML configs store only opaque `account_id` references.
2. **Credential Storage & Headless Daemon Unlock:**
   - **Headless Daemon Unlock (`v0.2`, `sumsync-runner` `DaemonUnlockSource` + `EncryptedFileSecretStore`):**
     - Implements `sumsync_storage::SecretStore` backed by an encrypted local vault file (`ChaCha20-Poly1305`, `0600`) for headless Linux servers without D-Bus and unattended daemon runs.
     - **Unlock Sources & Defaults:**
       - `systemd` `LoadCredential=`: `$CREDENTIALS_DIRECTORY/<name>`, defaulting to credential name **`sumsync-vault-key`** (`<name>` must be a single path segment; empty names, `.`, `..`, `/`, `\`, and NUL are rejected).
       - Explicit `0600` keyfile: **`$SUMSYNC_KEYFILE`** environment variable or an explicit filesystem path.
       - **`Auto` resolution order:** checks `$CREDENTIALS_DIRECTORY/<name>` first whenever `$CREDENTIALS_DIRECTORY` is non-empty and the credential path exists; falls back to `$SUMSYNC_KEYFILE` only if `$CREDENTIALS_DIRECTORY` is unset/empty or the credential path does not exist (never silently falling back across symlink, permission, or I/O errors).
     - **Keyfile & Vault Safety Constraints:**
       - Refuse symlinks and reparse points atomically (`O_NOFOLLOW | O_NONBLOCK` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` + reparse-point check on Windows) and reject non-regular files (directories, FIFOs, sockets, device nodes).
       - On Unix, inspect permissions via `fstat` on the already-opened file descriptor (zero `stat`-to-`open` TOCTOU window) and require owner-only permissions `(mode & !0o600) == 0` (accepting `0600` user keyfiles/vaults and `0400` read-only `systemd` `LoadCredential=` files; rejecting any group, world, execute, or setuid/setgid/sticky bits).
       - On Windows, inspect the security descriptor via `GetSecurityInfo` on the already-opened file handle (zero path-to-open TOCTOU window) and fail closed if:
         - the filesystem does not support Windows ACL security descriptors, or the DACL is absent / `NULL` (which grants unrestricted access to `Everyone`);
         - the file owner SID is missing/invalid or outside `{current effective user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}` (allowing elevated Windows processes whose default `TokenOwner` is `BUILTIN\Administrators`);
         - any effective (non-`INHERIT_ONLY_ACE`) `ACCESS_ALLOWED_ACE` grants access to any SID outside `{current effective user SID, NT AUTHORITY\SYSTEM, BUILTIN\Administrators}` (rejecting `Everyone` `S-1-1-0`, `BUILTIN\Users` `S-1-5-32-545`, `Authenticated Users` `S-1-5-11`, other users, and non-admin groups); or
         - any effective ACE uses an unrecognized or extended non-deny ACE type.
       - Keyfiles are read verbatim (no whitespace trimming, preserving raw binary key entropy), bounded to **minimum 32 bytes** (256 bits) and **maximum 4,096 bytes** (4 KiB). The 256-bit vault encryption key is derived via domain-separated `blake3::derive_key("sumsync vault master key v1", raw_key_bytes)`.
       - Encrypted vault files are bounded to **maximum 4 MiB** (`4,194,304` bytes).
       - Vault mutations verify any existing vault target before overwriting and perform atomic temp-write in the vault's parent directory (`0700` on Unix / protected owner-only DACL on Windows; exclusive `0600` temp file with `O_NOFOLLOW` on Unix / `CREATE_NEW` with `FILE_FLAG_OPEN_REPARSE_POINT` and protected owner-only `SECURITY_ATTRIBUTES` on Windows) -> `flush` + `sync_all` -> close -> atomic `rename` -> best-effort parent directory `sync_all` on Unix.
     - **Encrypted Vault Wire Format:**
       ```text
       magic (8 bytes = "SSVAULT1") || version (1 byte = 0x01) || nonce (12 bytes CSPRNG, unique per write) || ciphertext || poly1305_tag (16 bytes)
       ```
       - Algorithm: `ChaCha20-Poly1305` (256-bit derived master key).
       - **Mandatory Associated Data (AAD):** the 9-byte versioned header `magic || version` (`"SSVAULT1" || 0x01`), authenticating both magic and format version against tampering.
       - Stores encrypted `SecretStore` key-value entries, including persistent `UploadSessionCipher` keyring serialization under key `sumsync:upload_session_keyring:v1`.
   - **OS Keyring Backend (`v0.3`, `sumsync-storage` `OsKeyringSecretStore`):**
     - Implements `sumsync_storage::SecretStore` backed by the native platform keyring (`keyring` crate: Windows Credential Manager via `windows-native`, macOS Keychain via `apple-native`, and Linux Freedesktop Secret Service via pure-Rust D-Bus `async-secret-service` + `crypto-rust` with zero OpenSSL/`libdbus` C dependencies).
     - Runs blocking OS keyring operations on Tokio's blocking thread pool (`spawn_blocking`) serialized per store instance, stores raw UTF-8 secret bytes (`set_secret`/`get_secret` to maximize Windows Credential Manager's 2,560-byte blob limit), zeroizes transient byte buffers via `Zeroizing`, and never exposes raw secret bytes in errors or `Debug`.
     - Used by default on desktop environments when neither `--keyfile` nor `$CREDENTIALS_DIRECTORY/<name>` / `$SUMSYNC_KEYFILE` is configured; on headless systems without a desktop keyring (`NoStorageAccess`), surfaces actionable guidance to configure the encrypted local vault.
   - **Deferred to later `v0.3`+ milestones:** Interactive Argon2id passphrase prompting/unlock when no OS keyring is available and `sumsync daemon` CLI subcommands.
3. **Formal AEAD Envelope for `transfer_journal.upload_session_url_enc`:**
   - Algorithm: `ChaCha20-Poly1305` (256-bit key stored in OS keyring / headless vault).
   - Binary envelope layout:
     ```text
     version (1 byte = 0x01) || key_id (4 bytes u32 BE) || nonce (12 bytes CSPRNG, unique per encryption) || ciphertext || poly1305_tag (16 bytes)
     ```
   - **Mandatory Associated Data (AAD):** `"sumsync:transfer_journal:upload_session_url:v1:" || version (1B) || key_id (4B BE) || ":" || job_id || ":" || run_id || ":" || op_id` where `job_id`, `run_id`, and `op_id` are validated canonical lowercase hyphenated UUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) to prevent delimiter injection (including the 5-byte envelope header in AAD authenticates `version` and `key_id` against tampering, while preventing transplanting ciphertext across jobs, runs, or ops; adoption into a new run re-encrypts with a fresh random 12-byte nonce and the new run's AAD!).
   - **Key Rotation:** Increment `key_id`; retain previous key version in keyring/vault only until all `resumable` rows using old `key_id` are superseded/cleared.
   - Always wipe `upload_session_url_enc = NULL` on terminal status (`done`, `reconciled`, `superseded`, `failed`, `aborted`).
4. **Filesystem Permissions:** State DB directory, `state.db`, `-wal`, `-shm`, pre-migration online backups (`state.db.bak.v<N>`), lock directory (`locks/`), job lock files (`locks/<job_id>.lock`), encrypted vault directory/files, config dir, and audit logs are created and hardened owner-only:
   - **Unix (`v0.1`+):** `0700` directories / `0600` files.
   - **Windows (`v0.2`+):** Protected owner-only DACLs (`SE_DACL_PROTECTED` / `PROTECTED_DACL_SECURITY_INFORMATION`, disabling inherited ACEs such as `Everyone`, `BUILTIN\Users`, `Authenticated Users`, and `BUILTIN\Administrators`) granting `FILE_ALL_ACCESS` exclusively to the current effective user SID (from thread impersonation token or process `TokenUser`) and `NT AUTHORITY\SYSTEM` (`S-1-5-18`, deduplicated when running as `SYSTEM`). Newly created directories carry `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` so SQLite sidecars and child artifacts inherit only `[current user, SYSTEM]` immediately; regular files carry `0` inheritance flags. Pre-existing files are hardened via handle-based `SetSecurityInfo` opened with `FILE_FLAG_OPEN_REPARSE_POINT` (refusing symlinks/reparse points with zero path TOCTOU).
   - **Unsafe / FFI Boundary:** Win32 security FFI is isolated solely inside a small audited `#[cfg(windows)]` module in `sumsync-state` (`#![deny(unsafe_code)]` at crate root, `#[allow(unsafe_code)]` only on the Windows DACL module), keeping `sumsync-model`, `sumsync-engine`, and `sumsync-runner` strictly `#![forbid(unsafe_code)]`.
5. **In-Memory & Log Redaction:** Wrap all tokens, passwords, and session URLs in `secrecy::SecretString` and zeroize raw key/plaintext buffers via `zeroize::Zeroizing`; never log auth headers, tokens, keys, or session URLs.
6. **Path Traversal Defense:** `RelPath` forbids `..`, leading `/`, NUL; `LocalEndpoint` enforces canonical root containment.
