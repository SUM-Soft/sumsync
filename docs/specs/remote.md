# SumSync Spec — NAS & Cloud Backends (`sumsync-remote`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (`SPEC.md` v0.3.3, Step 8 / `v0.4`)  
> **Scope & Context:** Depends on `sumsync-model` and `sumsync-storage` (NEVER `sumsync-state`); see [`storage.md`](storage.md), [`runner.md`](runner.md), and [`security.md`](security.md)

---

## Status

Target release: **`v0.4` (Step 8)** — detailed protocol contracts for `SFTP`, `WebDAV`, `S3`, and `SMB2/3` will be authored here before implementation begins.

## Verified Pure-Rust Crate & MSRV 1.85 Matrix

Verified with `edition = "2024"` / Cargo resolver 3 (`rust-version = "1.85"`) and zero C/TLS system dependencies (`openssl-sys`, `native-tls`, `aws-lc-sys`, `libssh2`, `libsmbclient`):

| Protocol | Crate(s) | MSRV 1.85 Baseline | Required Feature Hygiene |
|---|---|---|---|
| **SFTP** | `russh` + `russh-sftp` | `russh 0.55` + `russh-sftp 3.0` | `russh`: `default-features = false, features = ["ring", "rsa"]` (avoids `aws-lc-rs`/CMake and avoids `russh 0.56`–`0.63` pre-release RustCrypto RC breakage) |
| **S3 & WebDAV** | `opendal` + `rustls` | `opendal 0.57` + `rustls 0.23` | `opendal`: `default-features = false, features = ["reqwest-rustls-no-provider-tls", "executors-tokio", "services-s3", "services-webdav"]` paired with `rustls` `ring` provider (avoids `aws-lc-rs`) |
| **SMB2/3** | `smb2` | `smb2 0.34` (`0.34.1`) | Default `tokio` feature; 100% pure Rust with zero OpenSSL/SSPI dependencies |

*(Note: newer upstream releases such as `russh 0.66+` / `smb2 0.44+` / `opendal 0.60+` require Rust 1.89–1.95; the baseline above preserves workspace MSRV 1.85 cleanly without forcing an MSRV bump.)*

## Baseline Constraints (Already Normative)

1. **100% Pure Rust Dependencies ([`../SPEC.md` §1, §2.2](../SPEC.md#22-strict-dependency-dag-enforced-by-code-review--ci)):**
   - Pure-Rust clients only (`smb2`, `russh`/`russh-sftp`, `opendal`, `rustls` with `ring`, `secrecy`) — no external C/Go system libraries (`libsmbclient`, `libssh2`, OpenSSL, `aws-lc-sys`).
   - MUST NOT depend on `sumsync-state`; credentials use the shared `SecretStore` trait in [`storage.md`](storage.md) and rules in [`security.md`](security.md).
2. **Case Folding & Probing ([`storage.md`](storage.md)):**
   - Server-dependent remote endpoints (`SMB NAS`, `SFTP`, `WebDAV`) default conservatively to `CaseFoldingMode::UnicodeFull`, with `probe_root` dynamically probing case sensitivity when writable and falling back conservatively to `UnicodeFull` if unavailable.
3. **Atomicity & Non-Atomic Overwrite Guards ([`runner.md` §8.1](runner.md#81-backend-atomicity-matrix)):**
   - **S3:** `PutObject` / Multipart `CompleteMultipartUpload` (`supports_atomic_rename = true`); abort incomplete multipart uploads on failure.
   - **SMB2/3:** `.sumsync.tmp.<job8>.<op_id>` -> `FileRenameInformation(ReplaceIfExists)` (`supports_atomic_rename = true`); fall back to versioning-before-overwrite if server rejects atomic replace.
   - **SFTP / WebDAV:** Dynamically probe atomic replace (`posix-rename@openssh.com` / `PUT` temp + `MOVE Overwrite: T`); when unsupported, set `supports_atomic_rename = false` so the planner enforces versioning or explicit `allow_non_atomic_overwrite` + Case C crash recovery.
