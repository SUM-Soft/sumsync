# SumSync

[![CI](https://github.com/SUM-Soft/sumsync/actions/workflows/ci.yml/badge.svg)](https://github.com/SUM-Soft/sumsync/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**Safe, fast file synchronization across your computer, USB drives, home NAS, and cloud storage — by [SUMsoft Solutions](https://sumsoftsolutions.com/).**

> **Core Promise: Zero silent data loss.**  
> SumSync lets you **preview** every change before touching a single file, **pauses** when the same file is edited in two places, and **keeps previous versions** before overwriting or deleting anything.  
> *(Note: SumSync keeps your folders in sync with built-in version snapshots, though it is not a replacement for dedicated off-site archival backups.)*

<p align="center">
  <img src="docs/assets/sumsync-demo.gif" alt="SumSync CLI demo: previewing changes with sumsync plan, keeping conflicts safe during sumsync sync, and restoring an earlier file version with sumsync versions restore" width="800" />
  <br />
  <em>Preview changes with <code>sumsync plan</code> · Keep conflicting edits safe during <code>sumsync sync</code> · Bring back earlier versions anytime with <code>sumsync versions restore</code> (<a href="https://www.sumsoftsolutions.com/products/sumsync/#demo">watch 40s narrated demo</a>)</em>
</p>

<p align="center">
  <a href="#what-you-can-sync">What You Can Sync</a> ·
  <a href="#why-sumsync">Why SumSync?</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#get-started">Get Started</a> ·
  <a href="#connect-cloud--nas">Connect Cloud &amp; NAS</a> ·
  <a href="#under-the-hood">Under the Hood</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

---

## What You Can Sync

SumSync connects **any two locations** — your computer to a USB drive, your laptop to OneDrive or a home NAS, or even directly from your NAS to cloud storage:

```mermaid
flowchart LR
    subgraph Local["Your Devices & Drives"]
        PC["Computer Folders (Windows, macOS, Linux)"]
        USB["External & USB Drives"]
    end

    CORE(["SumSync"])

    subgraph Remote["Cloud & Network Storage"]
        OD["OneDrive Personal"]
        NAS["Home NAS & Network Shares (SMB2/3 & SFTP)"]
        S3["Cloud Storage (AWS S3, Cloudflare R2, Backblaze B2)"]
        DAV["WebDAV (Nextcloud, ownCloud & more)"]
    end

    PC <--> CORE
    USB <--> CORE
    CORE <--> OD
    CORE <--> NAS
    CORE <--> S3
    CORE <--> DAV
```

*Works in any combination: **Local ↔ Local**, **Local ↔ Cloud/NAS**, or **Cloud/NAS ↔ Cloud/NAS**.*

### Choose the Sync Mode That Fits Your Goal

| Mode | What It Does | Best For |
|---|---|---|
| **`two-way`** | Keeps both folders in sync in **both directions**. Changes on either side are copied to the other, and conflicting edits are paused safely. | Working on the same files across a laptop, NAS, USB drive, or OneDrive |
| **`mirror`** | Makes the **right** side an exact copy of the **left** side (including deleting files removed from the left). | One-way backup copies from a PC or NAS to another drive or S3 bucket |
| **`update`** | Copies new and updated files from left to right and **never deletes** anything on the right. | Safe, append-only archives where you never want old files removed |

---

## Why SumSync?

- **See What Will Happen First:** Run `sumsync plan` to get a clear preview of every copy, move, rename, and delete before anything on disk or in the cloud is touched.
- **Built-In Safety Nets Against Real-World Accidents:**
  - **Unplugged USB drive or offline NAS?** If a folder suddenly looks empty, SumSync hits the brakes and deletes **0 files**.
  - **Edited the same file on two devices?** SumSync keeps both versions safe until you choose which one to keep (or keep both).
  - **Accidentally overwrote or deleted something?** Previous versions are saved automatically in `.sumsync-versions` and can be restored in one command — locally, on OneDrive, or on your NAS/cloud.
- **Survives Wi-Fi Drops, Laptop Sleep, and Power Cuts:** If a sync gets interrupted halfway through, original files stay intact. Just run `sumsync sync` again and SumSync recovers cleanly with zero half-written or corrupted files.
- **One Small App, Zero Setup Headaches:** Ships as a single standalone executable for Windows, macOS, and Linux — no Python, Java, OpenSSL, or system libraries to install.
- **Handles Windows, macOS & Linux Quirks Automatically:** Safely syncs across different operating systems and drives without falling into filename-case traps (`Report.pdf` vs `report.pdf`), USB FAT32 timestamp loops, or Windows long-path errors.
- **Great for Automation:** Run on a schedule with Windows Task Scheduler, macOS `launchd`, Linux `cron`, or `systemd` timers — with overlap protection and safe defaults so automated runs never surprise-delete your files.

### How SumSync Compares

| Tool | Best Known For | How SumSync Differs |
|---|---|---|
| **`rsync`** | Fast one-way mirroring over SSH | `rsync` does not track a 3-way sync history for two-way conflict detection or built-in version restore. |
| **`Syncthing`** | Always-on peer-to-peer sync between devices | SumSync focuses on **on-demand and scheduled** previewable syncs (`plan` → `sync` → `audit`) to USB drives, NAS, OneDrive, and cloud storage. |
| **`rclone bisync`** | Huge catalog of cloud providers | SumSync trades breadth for a single-purpose, heavily verified 3-way engine with crash-safe recovery, conflict protection, and built-in version snapshots. |
| **`Unison`** | Classic two-way local/SSH sync | `Unison` requires matching versions on both machines and lacks cloud/NAS protocols; SumSync ships as one standalone binary with native OneDrive, SMB, SFTP, S3, and WebDAV support. |

---

## How It Works

### 1. The 5-Step Safe Sync Pipeline

Every time you run `sumsync sync`, your files move through five protected stages:

```mermaid
flowchart LR
    S1["1. Lock & Recover"] --> S2["2. Scan Both Sides"]
    S2 --> S3["3. Smart 3-Way Plan"]
    S3 --> S4["4. Safety Check"]
    S4 --> S5["5. Snapshot, Copy & Verify"]
```

1. **Lock & Recover:** Makes sure two syncs aren't running on the same job at once, and cleanly finishes or cleans up anything left behind by an earlier crash or power cut.
2. **Scan Both Sides:** Checks what files and folders currently exist on the Left and Right (skipping excluded folders like `node_modules` for speed).
3. **Smart 3-Way Plan:** Compares **Left**, **Right**, and **what both sides looked like after your last sync** to calculate the exact minimal set of changes — without touching a single file yet.
4. **Safety Check:** Verifies there are no unmounted drives, unexpected mass deletions, or cross-OS filename collisions. If anything looks wrong, SumSync stops and tells you why.
5. **Snapshot, Copy & Verify:** Moves any file about to be overwritten or deleted into `.sumsync-versions` first, writes new data safely via temporary files, verifies integrity, and saves the updated sync memory.

### 2. Why "3-Way" Sync Matters

Simple sync tools only look at Left and Right. If a file is on Left but missing from Right, a simple tool can't tell whether you **just created it on Left** or **deleted it on Right**.

SumSync remembers a lightweight **Baseline** (what both sides looked like after your last successful sync) and compares all three:

```mermaid
flowchart TD
    L["Left Folder (Now)"] --> PLAN["SumSync 3-Way Planner"]
    B["Baseline (Last Sync Memory)"] --> PLAN
    R["Right Folder (Now)"] --> PLAN

    PLAN -->|"Only Left changed"| A1["Copy Left to Right"]
    PLAN -->|"Deleted on Left, unchanged on Right"| A2["Move Right copy to Version Trash"]
    PLAN -->|"Renamed cleanly"| A3["Move in place (no re-upload)"]
    PLAN -->|"Changed on BOTH sides"| A4["Pause as Conflict (keep both safe)"]
```

### 3. What Happens When Something Goes Wrong

```mermaid
flowchart TD
    E1["USB drive unplugged or NAS offline"] --> R1["Empty-folder brake trips: 0 files deleted"]
    E2["Same file edited on two devices"] --> R2["Both versions held safely until you choose"]
    E3["File overwritten or deleted"] --> R3["Previous copy saved in .sumsync-versions"]
    R3 --> R3B["Restore anytime with sumsync versions restore"]
    E4["Power cut or Wi-Fi drop mid-copy"] --> R4["Original file stays untouched; next run recovers"]
```

---

## Get Started

> **Latest release:** See [GitHub Releases](https://github.com/SUM-Soft/sumsync/releases/latest) and [CHANGELOG.md](CHANGELOG.md). The `v0.4` series includes **Local ↔ Local**, **OneDrive Personal**, and pure-Rust **NAS & Cloud** backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`), live progress bars, configurable timeouts/retries, and version restore across all local, OneDrive, and remote endpoints.

### Step 1: Download SumSync

Grab the ready-to-run download for your operating system from the [latest GitHub Release](https://github.com/SUM-Soft/sumsync/releases/latest):

- **Windows (64-bit):** `sumsync-<version>-windows-x86_64.zip`
- **macOS (Apple Silicon / M1–M4):** `sumsync-<version>-macos-arm64.tar.gz`
- **macOS (Intel):** `sumsync-<version>-macos-x86_64.tar.gz`
- **Linux (64-bit):** `sumsync-<version>-linux-x86_64.tar.gz`

Unzip it and check that it runs:

```powershell
# Windows (PowerShell)
Expand-Archive ".\sumsync-<version>-windows-x86_64.zip" -DestinationPath .
".\sumsync-<version>-windows-x86_64\sumsync.exe" --version
```

```bash
# macOS / Linux
tar -xzf "sumsync-<version>-<platform>.tar.gz"
"./sumsync-<version>-<platform>/sumsync" --version
```

<details>
<summary><strong>Verify SHA-256 checksums, Linux compatibility note, or build from source</strong></summary>

#### Verify Download Checksums (`SHA256SUMS`)

```bash
# Linux (set VERSION to the release tag, e.g. VERSION=v0.4.3)
sha256sum -c SHA256SUMS --ignore-missing

# macOS (replace <platform> with macos-arm64 or macos-x86_64)
grep "sumsync-${VERSION}-<platform>.tar.gz" SHA256SUMS | shasum -a 256 -c -
```

```powershell
# Windows (PowerShell; compare against SHA256SUMS)
Get-FileHash ".\sumsync-$Version-windows-x86_64.zip" -Algorithm SHA256
```

> **Linux glibc baseline:** `linux-x86_64` binaries target **glibc 2.28+** (Debian 10+, Ubuntu 20.04+, RHEL 8+) via `cargo-zigbuild` and are verified in CI inside Debian 12 and Ubuntu 22.04 containers with zero linker warnings. Systems older than glibc 2.28 are not supported.

#### Build from Source

Requires Rust **1.89+** (`edition = "2024"`):

```bash
cargo install --path apps/sumsync-cli --locked
sumsync --version
```

</details>

### Step 2: Run Your First Sync (3 Commands)

Here's a complete example syncing a `Docs` folder on your computer with an external drive, keeping 30 days of version snapshots:

```bash
# 1. Create a sync job (tell SumSync what to sync and what to skip)
sumsync job create "Docs-Sync" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right local:///mnt/drive/Docs \
  --exclude "**/node_modules/**" \
  --exclude "**/.git/**" \
  --versioning trash:30d

# (On Windows, use drive paths like:
#   --left local:///C:/Users/you/Docs --right local:///D:/Drive/Docs)

# 2. Preview what SumSync plans to do (dry-run — changes nothing)
sumsync plan "Docs-Sync"

# 3. Run the sync!
sumsync sync "Docs-Sync"
```

### Everyday Commands

```bash
# See your saved jobs and past sync runs
sumsync job list
sumsync job show "Docs-Sync"
sumsync audit <run-id>

# Review and resolve any file edited on both sides
sumsync conflicts list "Docs-Sync"
sumsync conflicts resolve "Docs-Sync" --all --choose keep-both

# Browse and restore saved version snapshots (works on Local, OneDrive, NAS & Cloud!)
sumsync versions list "Docs-Sync"
sumsync versions restore "Docs-Sync" Reports/q3.xlsx --to Reports/q3-restored.xlsx
sumsync versions history "Docs-Sync"
```

> **Good-to-know safety defaults:**
> - **Previewing is easy:** Add `--json` to `plan`, `sync`, `audit`, `conflicts`, or `versions` for machine-readable output, or `--progress <auto|bar|plain|never>` to customize live progress output.
> - **Destructive modes ask first:** Creating or switching a job to `--mode mirror` asks for confirmation (pass `--confirm-mirror-destructive` in scripts).
> - **Unattended runs won't surprise-delete:** When running in a script or scheduler (`--non-interactive` or non-TTY), SumSync will not delete files unless you explicitly opted in with `--allow-unattended-deletes`, and interactive safety overrides (`--force-delete-override`, `--confirm-empty-root`) are blocked.
> - **Where SumSync keeps its data:** Your job list and sync memory live in your OS user data directory by default (override with `--state-db <PATH>` or `SUMSYNC_STATE_DB`).

---

## Connect Cloud & NAS

SumSync keeps your login details safe by design:
- **Never in plain text or URLs:** Remote job addresses look like `onedrive://home/Docs` or `smb://synology/Photos` — they never contain passwords or secret keys.
- **Stored in your OS keychain (or an encrypted vault):** Passwords and tokens go straight into Windows Credential Manager, macOS Keychain, Linux Secret Service, or an encrypted keyfile vault on headless servers.
- **Tunable for sleeping NAS drives & slow networks:** Pass `--connect-timeout <SECS>`, `--request-timeout <SECS>`, or `--max-retries <COUNT>` when adding a remote or running `plan` / `sync` / `versions` (default connect timeout is `30s` so sleeping NAS disks have time to spin up).

### OneDrive Personal

Sync a local folder directly with your Microsoft Personal OneDrive (fast incremental `/delta` updates after the first scan, resumable uploads for large files, and built-in `QuickXorHash` verification):

```bash
# 1. Sign in (opens your browser; add --device-code on SSH or headless servers)
sumsync auth login onedrive --name home
sumsync auth status

# 2. Create a sync job (use onedrive://home for the root, or onedrive://home/Docs for a folder)
sumsync job create "Cloud-Docs" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right onedrive://home/Docs \
  --versioning trash:30d

# 3. Preview, then sync
sumsync plan "Cloud-Docs"
sumsync sync "Cloud-Docs"

# 4. Sign out later if you want to remove the saved login
sumsync auth logout onedrive --name home
```

<details>
<summary><strong>Advanced OneDrive options (headless server vault &amp; BYO Entra ID app)</strong></summary>

- **Headless / Server Vault:** On Linux servers without a desktop keyring, provide a `0600` keyfile via `--keyfile <PATH>`, `SUMSYNC_KEYFILE`, or systemd `LoadCredential=sumsync-vault-key` to store OAuth refresh tokens and upload-session keys in an encrypted local vault (`vault.ssv`).
- **BYO Entra ID App:** Pass `--client-id <ID>` (or `SUMSYNC_ONEDRIVE_CLIENT_ID`) and `--tenant <TENANT>` (or `SUMSYNC_ONEDRIVE_TENANT`, default `consumers`) to `sumsync auth login onedrive` if you prefer your own Entra ID public client registration.

</details>

### Home NAS & Cloud Storage (`SMB2/3`, `SFTP`, `S3`, `WebDAV`)

First, save a named connection profile with `sumsync remote add`, test it with `sumsync remote test`, and then use it in any job.

> **Password tip:** If you omit `--password-stdin` / `--secret-stdin`, SumSync will prompt you with hidden input interactively — or pipe the secret via stdin in scripts.

#### Home NAS & Network Shares via SMB2/3 (Synology, TrueNAS, Windows / Samba)

SMB1 is disabled for security; SMB3 message signing is enabled by default (`--no-require-signing` is available for legacy servers).

```bash
printf '%s' "$SMB_PASSWORD" | sumsync remote add smb \
  --name synology-docs \
  --host 192.168.1.50 \
  --port 445 \
  --share Documents \
  --user syncuser \
  --domain WORKGROUP \
  --base-path Archive \
  --password-stdin

sumsync remote test synology-docs
```

*(Note on `--require-encryption`: enforces SMB3 transport encryption fail-closed. Under `smb2 0.35.0` on MSRV Rust `1.89`, `NegotiateRequest` omits `SMB2_GLOBAL_CAP_ENCRYPTION`, so `--require-encryption` currently fails closed against Samba 4.20+ until `smb2` is upgraded on Rust `1.90+`; see [docs/specs/remote.md](docs/specs/remote.md) §8.4.4.)*

#### Linux Server / NAS via SFTP (SSH)

Verifies server host keys strictly by default (`--accept-new-host-key` pins a server's key on first connection; a changed key always fails closed). Supports SSH keys (`--key`, plus `--passphrase-stdin` for encrypted keys), SSH agent (`--agent`), or password (`--password-stdin`).

```bash
# SSH key authentication (recommended)
sumsync remote add sftp \
  --name home-nas \
  --host nas.example.com \
  --port 22 \
  --user backup \
  --base-path /volume1/sync \
  --key ~/.ssh/id_ed25519 \
  --accept-new-host-key

sumsync remote test home-nas
```

#### S3 & S3-Compatible (AWS S3, Cloudflare R2, Backblaze B2, MinIO)

```bash
# AWS S3
printf '%s' "$AWS_SECRET_ACCESS_KEY" | sumsync remote add s3 \
  --name aws-backup \
  --bucket my-sumsync-bucket \
  --region eu-central-1 \
  --base-prefix docs \
  --access-key-id "$AWS_ACCESS_KEY_ID" \
  --secret-stdin

# Cloudflare R2 (or Backblaze B2 / MinIO — add --path-style for MinIO)
printf '%s' "$R2_SECRET_KEY" | sumsync remote add s3 \
  --name r2-backup \
  --bucket my-bucket \
  --region auto \
  --endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --access-key-id "$R2_ACCESS_KEY_ID" \
  --secret-stdin

sumsync remote test aws-backup
```

#### WebDAV (Nextcloud, ownCloud, or any WebDAV server)

Requires `https://` by default (`--allow-insecure-http` is required for non-loopback plain HTTP endpoints).

```bash
# Nextcloud WebDAV
printf '%s' "$WEBDAV_PASSWORD" | sumsync remote add webdav \
  --name nextcloud \
  --url "https://cloud.example.com/remote.php/dav/files/alice" \
  --user alice \
  --base-path Sync \
  --password-stdin

sumsync remote test nextcloud
```

#### Use Your Remotes in Sync Jobs

```bash
# Local <-> NAS (two-way)
sumsync job create "Docs-to-NAS" \
  --mode two-way \
  --left local:///home/user/Docs \
  --right sftp://home-nas/Docs \
  --versioning trash:30d

# NAS -> S3 Cloud Mirror (Remote <-> Remote!)
sumsync job create "NAS-to-S3" \
  --mode mirror \
  --confirm-mirror-destructive \
  --left smb://synology-docs/Projects \
  --right s3://aws-backup/Projects \
  --versioning trash:30d

# Preview, run, and manage remote profiles
sumsync plan "NAS-to-S3"
sumsync sync "NAS-to-S3" --non-interactive --json
sumsync remote list
sumsync remote show aws-backup
sumsync remote remove legacy-nas
```

### Scheduling Automatic Syncs

Because SumSync is a single headless CLI with built-in lock protection and `--non-interactive` safety rules, you can schedule it using the built-in scheduler on your OS:
- **Windows:** Task Scheduler
- **macOS:** `launchd`
- **Linux:** `cron` or `systemd` timers

<details>
<summary><strong>Example: Headless Linux <code>systemd</code> nightly timer with encrypted vault</strong></summary>

On headless Linux servers without a desktop keyring, store remote secrets in an encrypted vault (`vault.ssv`) unlocked via a `0600` keyfile passed with `--vault` / `--keyfile`, `SUMSYNC_KEYFILE`, or systemd's `$CREDENTIALS_DIRECTORY/sumsync-vault-key`:

```bash
# 1. Create the service user state dir and a root-owned 0600 vault keyfile
sudo install -d -m 0700 /etc/sumsync
sudo install -d -m 0700 -o sumsync -g sumsync /var/lib/sumsync
sudo sh -c 'openssl rand -base64 32 > /etc/sumsync/vault.key && chmod 0600 /etc/sumsync/vault.key'

# 2. Register both remote profiles using the same --state-db and --vault
printf '%s' "$SMB_PASSWORD" | sudo sumsync remote add smb \
  --name synology-docs \
  --host 192.168.1.50 \
  --share Documents \
  --user syncuser \
  --password-stdin \
  --state-db /var/lib/sumsync/state.db \
  --vault /var/lib/sumsync/vault.ssv \
  --keyfile /etc/sumsync/vault.key

printf '%s' "$S3_SECRET_KEY" | sudo sumsync remote add s3 \
  --name off-site \
  --bucket my-bucket \
  --region eu-central-1 \
  --access-key-id "$S3_ACCESS_KEY_ID" \
  --secret-stdin \
  --state-db /var/lib/sumsync/state.db \
  --vault /var/lib/sumsync/vault.ssv \
  --keyfile /etc/sumsync/vault.key

# 3. Create the job (add --allow-unattended-deletes only if deletions should run unattended)
sudo sumsync job create "Nightly-Backup" \
  --mode mirror \
  --confirm-mirror-destructive \
  --left smb://synology-docs/Projects \
  --right s3://off-site/Projects \
  --versioning trash:30d \
  --state-db /var/lib/sumsync/state.db

# 4. Hand ownership of state.db, remotes.json, vault.ssv, and locks/ to the service user
sudo chown -R sumsync:sumsync /var/lib/sumsync
```

`/etc/systemd/system/sumsync-nightly.service`:

```ini
[Unit]
Description=SumSync Nightly Backup (NAS -> S3)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=sumsync
Group=sumsync
LoadCredential=sumsync-vault-key:/etc/sumsync/vault.key
ExecStart=/usr/local/bin/sumsync sync "Nightly-Backup" \
  --state-db /var/lib/sumsync/state.db \
  --vault /var/lib/sumsync/vault.ssv \
  --non-interactive \
  --json
```

`/etc/systemd/system/sumsync-nightly.timer`:

```ini
[Unit]
Description=Run SumSync Nightly Backup daily

[Timer]
OnCalendar=02:30
Persistent=true
RandomizedDelaySec=10m

[Install]
WantedBy=timers.target
```

Enable with `sudo systemctl enable --now sumsync-nightly.timer`. SumSync automatically detects `$CREDENTIALS_DIRECTORY/sumsync-vault-key`, holds an OS exclusive lock to prevent overlapping runs, and writes JSON run reports to the systemd journal.

</details>

---

## Under the Hood

For engineers, sysadmins, and contributors who want the full technical picture:

- **100% Pure Rust Core:** No Go FFI and no external OpenSSL / `libssh2` / `libsmbclient` C runtime dependencies. Uses `rustls`, pure-Rust protocol clients (`russh`/`russh-sftp`, `smb2`, `opendal`), and bundled SQLite (`WAL` + `synchronous = FULL`).
- **Pure Zero-I/O Planner:** `sumsync-model` and `sumsync-engine` perform **zero I/O** (`no tokio`, `no std::fs`), making diff planning deterministic, previewable (`sumsync plan --json`), and exhaustively testable.
- **Crash-Safe & Split-Brain-Proof Execution:**
  - Kernel-enforced OS exclusive file locks (`flock` / `LockFileEx`) + monotonic SQLite `fencing_token` job leases
  - Two-phase intent journal + Startup Reconciliation closing the filesystem-vs-SQLite dual-write crash window
  - Two-sided TOCTOU checks (source stability mid-read + conditional target preconditions pre-overwrite/delete)
  - Collision-free version snapshots (`.sumsync-versions/<timestamp>_<run_id>/<op_id>/<path>`) and read-back verification (`VerifyReadBack`)
  - Unicode NFC normalization & collision guards, ICU4X endpoint-aware case folding, and dynamic remote capability probing
- **Continuously Verified Invariants (`I1–I12`):** Every change is checked against deterministic chaos property tests (`proptest`), real Linux (`ext4`) / Windows (`NTFS` + `FAT32`/`exFAT` VHD) OS integration tests, and containerized cross-protocol integration tests.

**Deep-dive documentation:**
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Workspace dependency DAG, crash-recovery protocol, and invariants **I1–I12**
- [docs/SPEC.md](docs/SPEC.md) — Canonical technical specification index and modular subsystem specs (`docs/specs/`)
- [docs/audits/audit-report-v0.4.md](docs/audits/audit-report-v0.4.md) — `v0.4` adversarial security & reliability audit report

<details>
<summary><strong>Building, running CI-parity tests, and opt-in live/Docker integration suites</strong></summary>

Requires Rust **1.89+** (`edition = "2024"`):

```bash
# Full CI-parity verification (Linux / macOS / Git Bash)
bash scripts/verify.sh
```

```powershell
# Full CI-parity verification (Windows PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

#### Opt-In Docker Cross-Protocol Integration Suite

Runs real-server integration and cross-protocol **I1–I12** tests against containerized OpenSSH SFTP, Apache WebDAV, S3-compatible (VersityGW), and Samba SMB2/3 servers:

```bash
bash scripts/run-remote-docker-e2e.sh
```

#### Opt-In Live OneDrive Personal Smoke Test

Runs against a dedicated Personal OneDrive test folder (never the drive root; cleans up its unique `run-<uuid>` subfolder automatically):

```bash
SUMSYNC_ONEDRIVE_LIVE_TEST=1 \
SUMSYNC_ONEDRIVE_LIVE_REFRESH_TOKEN="<refresh-token>" \
SUMSYNC_ONEDRIVE_LIVE_ROOT="_sumsync-live-smoke-tests" \
cargo test --locked -p sumsync-runner --test onedrive_live_smoke -- --ignored --nocapture
```

</details>

---

## Roadmap

Track public progress on the [SumSync Roadmap](https://github.com/users/SUM-Soft/projects/1):

| Version | Status | Highlights |
|---|---|---|
| **`v0.1`** | Released | Local ↔ Local CLI (`two-way`, `mirror`, `update`), pure 3-way planner, SQLite WAL state, `plan`, `sync`, `audit` |
| **`v0.2`** | Released | Crash-recovery reconciliation, `fencing_token` hardening, read-back verification, collision-free version snapshots, `conflicts` & `versions` commands, **I1–I8, I10–I12** chaos tests |
| **`v0.3`** | Released | OneDrive Personal (`QuickXorHash` + **I9**, PKCE & Device Code login, incremental `/delta`, resumable 320 KiB chunked uploads) |
| **`v0.4`** | Released | Pure-Rust NAS & cloud backends (`SMB2/3`, `SFTP`, `S3`, `WebDAV`), Remote ↔ Remote jobs, live progress, configurable timeouts/retries, remote & OneDrive version restore |
| **`v0.5`** | Next | OneDrive for Business & SharePoint Document Libraries (BYO Entra ID Client/Tenant ID, admin consent diagnostics) |

---

## Feedback & Contributing

- **Questions, ideas, and discussions:** [GitHub Discussions](https://github.com/SUM-Soft/sumsync/discussions)
- **Bug reports and feature requests:** [GitHub Issues](https://github.com/SUM-Soft/sumsync/issues/new/choose)
- **Security vulnerabilities:** See [SECURITY.md](SECURITY.md)

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Commits follow [Conventional Commits](https://www.conventionalcommits.org/), and strict workspace boundaries plus safety invariants are enforced by CI.

## License

Dual-licensed under either:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
