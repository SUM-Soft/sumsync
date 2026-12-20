# SumSync

[![CI](https://github.com/SUM-Soft/sumsync/actions/workflows/ci.yml/badge.svg)](https://github.com/SUM-Soft/sumsync/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**A 100% native Rust file synchronization engine designed around data safety, by [SUMsoft Solutions](https://sumsoftsolutions.com/).**

> **Core Principle: Zero silent data loss.**  
> All sync planning is pure, deterministic, previewable, auditable, and protected by safety guardrails before any I/O occurs.
> *(Note: SumSync is a file synchronization engine with protective version snapshots — not a replacement for dedicated off-site or archival backups.)*

<p align="center">
  <img src="docs/assets/sumsync-demo.gif" alt="SumSync v0.3 CLI demo: OneDrive Personal dry-run plan, QuickXorHash-verified conflict-safe sync, and atomic version restore" width="800" />
  <br />
  <em>Preview Local ↔ OneDrive Personal changes with <code>sumsync plan</code> · Hold conflicts untouched during verified <code>sumsync sync</code> · Restore atomically with <code>sumsync versions restore</code> (<a href="https://www.sumsoftsolutions.com/products/sumsync/#demo">watch 40s narrated demo</a>)</em>
</p>

---

## Why SumSync?

- **100% Pure Rust Core:** No Go FFI, no external OpenSSL / `libssh2` / `libsmbclient` runtime dependencies. Built on `rustls`, pure-Rust protocol clients, and bundled SQLite (`WAL` + `synchronous = FULL`).
- **Pure Functional 3-Way Planner:** `sumsync-model` and `sumsync-engine` perform **zero I/O** (`no tokio`, `no std::fs`), making diff planning deterministic, previewable (`sumsync plan --json`), and exhaustively testable.
- **Built for Safety & Crash Recovery:**
  - Kernel-enforced OS exclusive file locks + monotonic `fencing_token` job leases preventing split-brain runs
  - Two-phase intent journal + Startup Reconciliation closing the filesystem-vs-SQLite dual-write crash window
  - Two-sided TOCTOU checks (source stability mid-read + target stability pre-overwrite/delete)
  - Collision-free version snapshots before destructive operations (`.sumsync-versions/<timestamp>_<run_id>/<op_id>/<path>`)
  - Empty-root unmounted NAS/USB circuit breaker, delete-threshold circuit breaker, case-collision & Unicode NFC collision guards
- **Linux First-Class & Cross-OS Correct:** Headless, automation-ready CLI running identically across Linux, Windows, and macOS — ready for unattended scheduling via `systemd` timers, `cron`, `launchd`, or Windows Task Scheduler (`--non-interactive`, OS lock overlap protection, and encrypted `LoadCredential`/keyfile vault).

## How SumSync Compares

SumSync focuses specifically on **deterministic dry-run planning, crash-recoverable dual-write state, and explicit conflict/version safety** in a single zero-FFI Rust binary:

- **vs. `rsync`:** `rsync` excels at one-way mirroring over SSH, but does not maintain a 3-way baseline for bidirectional conflict detection or atomic crash-reconciled version recovery.
- **vs. `unison`:** `unison` pioneered safe bidirectional sync, but requires matching OCaml versions across peers and has no native cloud/object backends; SumSync ships single-binary local and OneDrive Personal (`v0.3`) sync today, with NAS/cloud (`v0.4`) and OneDrive for Business/SharePoint (`v0.5`) next.
- **vs. `rclone bisync`:** `rclone` supports dozens of remotes today, whereas SumSync trades breadth for a strictly verified, pure zero-I/O 3-way planner (`proptest` invariants **I1–I12**), fenced OS+SQLite locks, and built-in collision-free version snapshots.
- **vs. `Syncthing`:** `Syncthing` is ideal for continuous peer-to-peer mesh sync between always-on devices; SumSync targets explicit, previewable job-based sync (`plan` → `sync` → `audit`) across local drives, removable media, OneDrive Personal, and upcoming OneDrive Business/NAS endpoints.

## Architecture Overview

```text
[0. Lock, Fence & Reconcile] -> [1. Scan Left & Right] -> [2. Pure 3-Way Planner] -> [3. Safety & Preview Gate] -> [4. Journaled Executor]
   (OS Lock + Recovery)            (Async I/O)           (Zero I/O, Pure Rust)       (Circuit Breakers + UI)      (Atomic + Verified)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for a concise overview of the workspace dependency DAG, crash-recovery protocol, and mandatory verification invariants (**I1–I12**), and [docs/SPEC.md](docs/SPEC.md) (plus the modular crate specs in `docs/specs/`) for the full technical specification.

## Roadmap

Track public progress on the [SumSync Roadmap](https://github.com/users/SUM-Soft/projects/1):

- **`v0.1`:** Local ↔ Local CLI (`TwoWay`, `Mirror`, `Update`), pure 3-way planner, SQLite WAL state, dry-run `plan`, `sync`, and `audit`
- **`v0.2`:** Full crash recovery reconciliation, `fencing_token` hardening, `VerifyPolicy`, collision-free versioning, property-based chaos invariants (**I1–I8, I10–I12**), and Linux/Windows OS integration tests
- **`v0.3`:** OneDrive Personal (`sumsync-onedrive`, pure-Rust `QuickXorHash` + **I9**, PKCE & Device Code auth, transactional `/delta`, resumable 320 KiB chunked uploads)
- **`v0.4`:** Pure-Rust NAS & cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`)
- **`v0.5`:** OneDrive for Business & SharePoint Document Libraries (BYO Entra ID Client/Tenant ID, admin consent diagnostics)

## Installation

> **Latest release:** See [GitHub Releases](https://github.com/SUM-Soft/sumsync/releases/latest) and [CHANGELOG.md](CHANGELOG.md). The `v0.3` series delivers native **Local ↔ OneDrive Personal** synchronization (`sumsync-onedrive` over Microsoft Graph v1.0 with OAuth 2.0 PKCE & Device Code auth, pure-Rust `QuickXorHash` **I9**, transactional `/delta`, and AEAD-encrypted resumable 320 KiB chunked uploads) alongside the hardened Local ↔ Local CLI (`TwoWay`, `Mirror`, `Update`) with full crash-recovery reconciliation, `fencing_token` split-brain hardening, read-back verification, and `conflicts` / `versions` commands. Pure-Rust NAS & cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`) ship in `v0.4`, followed by OneDrive for Business & SharePoint Document Libraries in `v0.5`.

### Pre-built Binaries (GitHub Releases)

Download the archive for your platform along with `SHA256SUMS` from the [latest GitHub Release](https://github.com/SUM-Soft/sumsync/releases/latest) (where `<version>` is the release tag, e.g. `v0.3.x`):

- **Linux (`x86_64`):** `sumsync-<version>-linux-x86_64.tar.gz`
- **Windows (`x86_64`):** `sumsync-<version>-windows-x86_64.zip`
- **macOS (Apple Silicon):** `sumsync-<version>-macos-arm64.tar.gz`
- **macOS (Intel):** `sumsync-<version>-macos-x86_64.tar.gz`

> **Linux glibc baseline:** `linux-x86_64` binaries are cross-linked against a **glibc 2.28** baseline
> (Debian 10+, Ubuntu 20.04+, RHEL 8+) via `cargo-zigbuild`, and every release is verified in CI with
> zero `GLIBC_*` linker warnings inside Debian 12 (glibc 2.36) and Ubuntu 22.04 LTS (glibc 2.35)
> containers. Systems with glibc older than 2.28 are not supported.

Verify the checksum, extract, and confirm the binary runs:

```bash
# Linux (set VERSION to the release tag)
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "sumsync-${VERSION}-linux-x86_64.tar.gz"
"./sumsync-${VERSION}-linux-x86_64/sumsync" --version

# macOS (replace <platform> with macos-arm64 or macos-x86_64)
grep "sumsync-${VERSION}-<platform>.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar -xzf "sumsync-${VERSION}-<platform>.tar.gz"
"./sumsync-${VERSION}-<platform>/sumsync" --version
```

```powershell
# Windows (PowerShell; set $Version to the release tag)
Get-FileHash ".\sumsync-$Version-windows-x86_64.zip" -Algorithm SHA256
Expand-Archive ".\sumsync-$Version-windows-x86_64.zip" -DestinationPath .
".\sumsync-$Version-windows-x86_64\sumsync.exe" --version
```

### Build from Source

Requires Rust **1.89+** (`edition = "2024"`):

```bash
cargo install --path apps/sumsync-cli --locked
sumsync --version
```

## CLI Quickstart (Local ↔ Local)

```bash
# 1. Create a two-way local sync job with 30-day version snapshots
sumsync job create "Docs-Sync" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/drive/Docs \
  --exclude "**/node_modules/**" \
  --exclude "**/.git/**" \
  --versioning trash:30d

# (On Windows, pass e.g. --left local:///C:/Users/you/Docs --right local:///D:/Drive/Docs)

# 2. Preview the deterministic diff plan (dry-run; no files modified)
sumsync plan "Docs-Sync"
sumsync plan "Docs-Sync" --json

# 3. Execute the sync (or pass --dry-run to preview)
sumsync sync "Docs-Sync"

# 4. Inspect configured jobs and the persisted run audit trail
sumsync job list
sumsync job show "Docs-Sync"
sumsync audit <run-id>
sumsync audit <run-id> --json

# 5. Review and resolve conflicts flagged for manual review
sumsync conflicts list "Docs-Sync"
sumsync conflicts resolve "Docs-Sync" --all --choose keep-both

# 6. List and atomically restore preserved version snapshots
sumsync versions list "Docs-Sync"
sumsync versions restore "Docs-Sync" Reports/q3.xlsx --to Reports/q3-restored.xlsx
```

**Safety defaults:**
- Creating a destructive `--mode mirror` job requires interactive confirmation or `--confirm-mirror-destructive` in scripts.
- Unattended runs (`--non-interactive`) never delete files unless the job was created with `--allow-unattended-deletes`, and strictly forbid `--force-delete-override` and `--confirm-empty-root`.
- State is persisted in your OS user data directory by default; override with `--state-db <PATH>` or `SUMSYNC_STATE_DB`.

## OneDrive Personal Setup (`v0.3`)

SumSync supports native **Local ↔ OneDrive Personal** synchronization via Microsoft Graph v1.0 using least-privilege delegated scopes (`offline_access` + `Files.ReadWrite`), pure-Rust `QuickXorHash` verification (**I9**), transactional `/delta` cursors, and AEAD-encrypted resumable 320 KiB chunked uploads.

```bash
# 1. Authenticate a Microsoft Personal account (PKCE browser flow on desktop;
#    pass --device-code or run over SSH/headless Linux for Device Code Flow)
sumsync auth login onedrive --name home
sumsync auth status

# 2. Create a Local <-> OneDrive Personal sync job (drive root: onedrive://home,
#    or a subfolder root: onedrive://home/Docs)
sumsync job create "Cloud-Docs" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right onedrive://home/Docs \
  --versioning trash:30d

# 3. Preview the deterministic diff plan without modifying local or cloud files
sumsync plan "Cloud-Docs"
sumsync sync "Cloud-Docs" --dry-run

# 4. Execute the sync (initial full scan, then incremental /delta on subsequent runs)
sumsync sync "Cloud-Docs"

# 5. Sign out and remove the stored refresh token when no longer needed
sumsync auth logout onedrive --name home
```

- **Headless / Server Vault:** On headless Linux servers without a desktop keyring, supply a `0600` keyfile via `--keyfile <PATH>`, `SUMSYNC_KEYFILE`, or systemd `LoadCredential=sumsync-vault-key` to store OAuth refresh tokens and the upload-session AEAD keyring in an encrypted local vault (`vault.ssv`).
- **BYO Entra ID App:** Pass `--client-id <ID>` (or `SUMSYNC_ONEDRIVE_CLIENT_ID`) and `--tenant <TENANT>` (or `SUMSYNC_ONEDRIVE_TENANT`, default `consumers`) to `sumsync auth login onedrive` if you prefer your own Entra ID public client registration.
- **Opt-In Live Smoke Test:** To run the live integration smoke test against a dedicated Personal OneDrive test folder (never the drive root; cleans up its unique `run-<uuid>` subfolder automatically):

  ```bash
  SUMSYNC_ONEDRIVE_LIVE_TEST=1 \
  SUMSYNC_ONEDRIVE_LIVE_REFRESH_TOKEN="<refresh-token>" \
  SUMSYNC_ONEDRIVE_LIVE_ROOT="_sumsync-live-smoke-tests" \
  cargo test --locked -p sumsync-runner --test onedrive_live_smoke -- --ignored --nocapture
  ```

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Building & Testing

Requires Rust **1.89+** (`edition = "2024"`):

```bash
# Full CI-parity verification (Linux / macOS / Git Bash)
bash scripts/verify.sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

## Feedback & Contributing

- **Questions, feedback, and architecture discussions:** [GitHub Discussions](https://github.com/SUM-Soft/sumsync/discussions)
- **Bugs and feature requests:** [GitHub Issues](https://github.com/SUM-Soft/sumsync/issues/new/choose)
- **Security vulnerabilities:** See [SECURITY.md](SECURITY.md)

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org/), and strict dependency DAG boundaries plus all safety invariants are enforced as CI gates.

## License

Dual-licensed under either:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
