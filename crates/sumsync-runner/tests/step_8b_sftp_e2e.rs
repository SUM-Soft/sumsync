//! Step 8b: End-to-end `LocalEndpoint <-> SftpEndpoint` integration tests against the
//! in-process filesystem-backed SFTP server ([`sumsync_remote::mock::TestSftpServer`]) over the
//! real `russh` + `russh-sftp` v3 protocol (`docs/SPEC.md` §10, §13; `docs/specs/remote.md`
//! §8.4.1; Issue #108).
//!
//! These tests drive the full runner (`plan_job_with_endpoints` / `sync_job_with_endpoints`) over
//! a live SFTP session pool and verify the storage safety invariants that the SFTP backend must
//! uphold:
//!
//! - **I1 (Idempotency):** a fresh dry-run `plan` immediately after a completed sync yields 0
//!   actions and 0 conflicts (stable size+mtime comparison at 1s mtime granularity).
//! - **I2 (No Unintended / Silent Data Loss):** `TwoWay` propagation preserves every file's exact
//!   bytes on both sides (including 0-byte files and nested paths).
//! - **I4 (Mid-Stream / Non-Atomic Safety):** the forced non-atomic write path
//!   (`with_forced_non_atomic`) commits exact bytes through the versioned / authorized
//!   delete+rename fallback.
//! - **I8 (Unmounted / Unreachable Root Circuit Breaker):** an unreachable SFTP root aborts the
//!   run WITHOUT deleting any baseline or local data.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::SecretString;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, BaselineEntry, CompareMethod, ConflictPolicy, ExpectedEntryState, FilterRules,
    JobConfig, JournalStatus, PlanIssueKind, RelPath, SafetyPolicy, Side, SymlinkPolicy, SyncMode,
    VerifyPolicy, VersioningPolicy,
};
use sumsync_remote::KnownHostsPolicy;
use sumsync_remote::mock::TestSftpServer;
use sumsync_remote::sftp::{SftpAuthMethod, SftpEndpoint, SftpEndpointConfig};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, plan_job_with_endpoints, sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore};
use sumsync_storage::{
    LocalEndpoint, MemorySecretStore, SecretStore, StorageEndpoint, compute_bytes_hash, job_prefix,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Remote profile name; its password secret key is `sumsync:remote:sftp:password:v1:testprof`.
const PROFILE: &str = "testprof";
const PASSWORD: &str = "test-passw0rd";

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

/// Global monotonic sequence guaranteeing unique temp-dir paths even when parallel tests call
/// `TempDir::new` within the same clock tick.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "sumsync_8b_sftp_e2e_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = (i as u64)
                .wrapping_mul(37)
                .wrapping_add(u64::from(seed).wrapping_mul(131))
                ^ ((i as u64) >> 5);
            (x & 0xFF) as u8
        })
        .collect()
}

fn write_local(root: &Path, rel_path: &str, bytes: &[u8]) {
    let full = root.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create local parent dirs");
    }
    fs::write(&full, bytes).expect("write local file");
}

fn write_local_with_mtime(root: &Path, rel_path: &str, bytes: &[u8], mtime_secs: u64) {
    write_local(root, rel_path, bytes);
    let full = root.join(rel_path);
    let file = fs::File::options()
        .write(true)
        .open(&full)
        .expect("open local file for mtime");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime_secs))
        .expect("set local file mtime");
}

fn read_local(root: &Path, rel_path: &str) -> Option<Vec<u8>> {
    fs::read(root.join(rel_path)).ok()
}

/// Recursively searches `root` for any file whose bytes equal `expected`.
fn tree_contains_bytes(root: &Path, expected: &[u8]) -> bool {
    let Ok(rd) = fs::read_dir(root) else {
        return false;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if tree_contains_bytes(&path, expected) {
                return true;
            }
        } else if fs::read(&path).ok().as_deref() == Some(expected) {
            return true;
        }
    }
    false
}

/// A running mock SFTP server + its served root + `known_hosts` + secret store, mirroring the
/// `sumsync-remote` endpoint test env so runner tests get a live server for free.
struct SftpTestEnv {
    served: TempDir,
    local: TempDir,
    /// Dedicated directory for the state DB, runner `locks/`, and the pinned `known_hosts` — kept
    /// OUTSIDE both sync roots so the scan never tries to sync the fs4-locked `.lock` files, the
    /// SQLite database, or the host-key file.
    state: TempDir,
    server: TestSftpServer,
    store: Arc<MemorySecretStore>,
    known_hosts_path: PathBuf,
}

impl SftpTestEnv {
    async fn new(advertise_posix_rename: bool) -> Self {
        let remote_dir = TempDir::new("served");
        let server = TestSftpServer::start(remote_dir.path().to_path_buf(), advertise_posix_rename)
            .await
            .expect("start test SFTP server");

        let state = TempDir::new("state");
        let known_hosts_path = state.join("known_hosts");
        // Strict verification: pin the server host key for `[127.0.0.1]:<port>` up front.
        fs::write(
            &known_hosts_path,
            format!(
                "[127.0.0.1]:{} {}\n",
                server.port(),
                server.host_key_public_openssh().trim()
            ),
        )
        .expect("write known_hosts");

        let store = Arc::new(MemorySecretStore::new());
        store
            .set_secret(
                &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
                SecretString::from(PASSWORD),
            )
            .await
            .expect("store password");

        Self {
            served: remote_dir,
            local: TempDir::new("local"),
            state,
            server,
            store,
            known_hosts_path,
        }
    }

    /// State DB path, kept outside both sync roots (so `locks/` + the DB are never scanned).
    fn db_path(&self) -> PathBuf {
        self.state.join("state.db")
    }

    /// Builds an [`SftpEndpoint`] wired to this server (password auth, strict `known_hosts`).
    fn endpoint(&self, job: &JobRecord) -> Arc<dyn StorageEndpoint> {
        self.endpoint_with(job, |ep| ep)
    }

    fn endpoint_with(
        &self,
        job: &JobRecord,
        f: impl FnOnce(SftpEndpoint) -> SftpEndpoint,
    ) -> Arc<dyn StorageEndpoint> {
        let config = SftpEndpointConfig {
            profile_name: PROFILE.to_owned(),
            host: "127.0.0.1".to_owned(),
            port: self.server.port(),
            username: "testuser".to_owned(),
            base_path: Some("/".to_owned()),
            root_path: None,
            auth_method: SftpAuthMethod::Password,
            private_key_path: None,
            known_hosts_policy: KnownHostsPolicy::Strict,
            known_hosts_path: self.known_hosts_path.clone(),
            secret_store: self.store.clone(),
        };
        let endpoint = SftpEndpoint::new("right", config).expect("build SftpEndpoint");
        Arc::new(
            f(endpoint)
                .with_job_id(&job.job_id)
                .with_symlink_policy(job.config.symlink_policy),
        )
    }

    /// Writes a file directly into the served root (bypassing SFTP) for setup/assertions.
    fn seed_served(&self, rel_path: &str, bytes: &[u8]) {
        let full = self.served.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create served parent");
        }
        fs::write(&full, bytes).expect("seed served file");
    }

    /// Writes a file into the served root with an explicit mtime (for clean baseline convergence
    /// where the local side uses `write_local_with_mtime` at the same timestamp).
    fn seed_served_with_mtime(&self, rel_path: &str, bytes: &[u8], mtime_secs: u64) {
        let full = self.served.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create served parent");
        }
        fs::write(&full, bytes).expect("seed served file");
        let file = fs::File::options()
            .write(true)
            .open(&full)
            .expect("open served file for mtime");
        file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime_secs))
            .expect("set served mtime");
    }

    fn read_served(&self, rel_path: &str) -> Option<Vec<u8>> {
        fs::read(self.served.join(rel_path)).ok()
    }

    fn served_path(&self, rel_path: &str) -> PathBuf {
        self.served.join(rel_path)
    }

    fn local_path(&self) -> &Path {
        self.local.path()
    }
}

fn make_sftp_job(
    store: &mut StateStore,
    local_root: &Path,
    mode: SyncMode,
    conflict_policy: ConflictPolicy,
    versioning: VersioningPolicy,
    safety: SafetyPolicy,
) -> JobRecord {
    let config = JobConfig {
        mode,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning,
        safety,
    };
    let left_cfg = EndpointConfig::local(local_root);
    let right_cfg = EndpointConfig::sftp(PROFILE, None);
    store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("sftp-job-{}", Uuid::new_v4()),
            config,
            left_endpoint_json: left_cfg.to_json().expect("left json"),
            right_endpoint_json: right_cfg.to_json().expect("right json"),
            now_ms: 1_700_000_000_000,
        })
        .expect("create job")
}

fn build_local_ep(local_root: &Path, job: &JobRecord) -> Arc<dyn StorageEndpoint> {
    Arc::new(
        LocalEndpoint::new("left", local_root)
            .expect("create LocalEndpoint")
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    )
}

fn permissive_safety() -> SafetyPolicy {
    SafetyPolicy {
        max_delete_percent: Some(100.0),
        max_delete_count: Some(10_000),
        block_if_root_empty: false,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite: false,
    }
}

/// Permissive safety with an explicit `allow_non_atomic_overwrite` toggle (I4 planner gating).
fn safety_with_non_atomic(allow_non_atomic_overwrite: bool) -> SafetyPolicy {
    SafetyPolicy {
        allow_non_atomic_overwrite,
        ..permissive_safety()
    }
}

/// Loads the current baseline map for `job_id` (for before/after "baseline not advanced"
/// comparisons; [`BaselineEntry`] is `PartialEq`).
fn baseline_map(store: &StateStore, job_id: &str) -> BTreeMap<RelPath, BaselineEntry> {
    store.load_baseline(job_id).expect("load baseline")
}

/// Recursively searches `root` for any `.sumsync.tmp.*` temp remnant (zero-temp-remnant
/// assertions). Returns the found relative names.
fn find_temp_remnants(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            out.extend(
                find_temp_remnants(&path)
                    .into_iter()
                    .map(|rel| format!("{name}/{rel}")),
            );
        } else if name.starts_with(".sumsync.tmp.") {
            out.push(name);
        }
    }
    out
}

// =============================================================================
// 1. TwoWay Full Lifecycle: initial scan, bidirectional propagation, I1 idempotency,
//    incremental delta, deletes with versioning, and a concurrent conflict held untouched.
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn twoway_local_sftp_full_lifecycle_i1_i2() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed Local: small, 0-byte, nested, and a multi-hundred-KiB file.
    let big = deterministic_payload(400_000, 11);
    write_local_with_mtime(&local_dir, "local.txt", b"hello from local", 1_700_000_100);
    write_local_with_mtime(&local_dir, "empty_local.txt", b"", 1_700_000_100);
    write_local_with_mtime(&local_dir, "docs/big.bin", &big, 1_700_000_100);

    // Seed the SFTP served root: normal, 0-byte, and nested.
    env.seed_served("remote.txt", b"hello from sftp");
    env.seed_served("empty_remote.txt", b"");
    env.seed_served("shared/note.md", b"# remote note");

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    // --- Run 1: initial bidirectional sync ---
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(
        out1.run.status,
        RunStatus::Completed,
        "run error: {:?}; actions_failed={}",
        out1.run.error_summary,
        out1.actions_failed
    );
    assert_eq!(out1.actions_failed, 0);

    // Local -> SFTP propagation (byte-for-byte, incl. 0-byte + nested + large).
    assert_eq!(
        env.read_served("local.txt").as_deref(),
        Some(&b"hello from local"[..])
    );
    assert_eq!(
        env.read_served("empty_local.txt").as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        env.read_served("docs/big.bin").as_deref(),
        Some(big.as_slice())
    );
    // SFTP -> Local propagation.
    assert_eq!(
        read_local(&local_dir, "remote.txt").as_deref(),
        Some(&b"hello from sftp"[..])
    );
    assert_eq!(
        read_local(&local_dir, "empty_remote.txt").as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        read_local(&local_dir, "shared/note.md").as_deref(),
        Some(&b"# remote note"[..])
    );

    // --- I1: dry-run plan immediately after sync MUST produce 0 actions / 0 conflicts ---
    {
        let ro_store = StateStore::open(&db_path).unwrap();
        let plan = plan_job_with_endpoints(
            &ro_store,
            &job,
            local_arc.as_ref(),
            sftp_arc.as_ref(),
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
        .expect("plan after sync");
        assert!(
            plan.diff_plan.actions.is_empty(),
            "expected 0 actions after sync (I1), got: {:?}",
            plan.diff_plan.actions
        );
        assert!(
            plan.diff_plan.conflicts.is_empty(),
            "expected 0 conflicts after sync (I1), got: {:?}",
            plan.diff_plan.conflicts
        );
    }

    // --- Run 2: incremental changes on BOTH sides + deletes + a held conflict ---
    // 1. Edit `local.txt` on Local only.
    write_local_with_mtime(&local_dir, "local.txt", b"local v2 edit", 1_700_000_500);
    // 2. Delete `empty_remote.txt` on Local (must delete the SFTP copy).
    fs::remove_file(local_dir.join("empty_remote.txt")).unwrap();
    // 3. Delete `empty_local.txt` on SFTP (must delete the Local copy).
    fs::remove_file(env.served_path("empty_local.txt")).unwrap();
    // 4. Conflict: edit `remote.txt` on BOTH sides with different content.
    write_local_with_mtime(
        &local_dir,
        "remote.txt",
        b"local conflict edit",
        1_700_000_600,
    );
    env.seed_served("remote.txt", b"remote conflict edit");

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 sync");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // Local edit propagated to SFTP.
    assert_eq!(
        env.read_served("local.txt").as_deref(),
        Some(&b"local v2 edit"[..])
    );
    // Local delete propagated to SFTP.
    assert!(env.read_served("empty_remote.txt").is_none());
    // SFTP delete propagated to Local.
    assert!(read_local(&local_dir, "empty_local.txt").is_none());

    // The conflict was held untouched on both sides and surfaced in plan.conflicts (I2: no
    // silent data loss — both edited versions survive).
    assert_eq!(out2.plan.conflicts.len(), 1);
    assert_eq!(out2.plan.conflicts[0].path, rel("remote.txt"));
    assert_eq!(
        read_local(&local_dir, "remote.txt").as_deref(),
        Some(&b"local conflict edit"[..])
    );
    assert_eq!(
        env.read_served("remote.txt").as_deref(),
        Some(&b"remote conflict edit"[..])
    );
}

// =============================================================================
// 2. Forced non-atomic write path (I4): versioned overwrite commits exact bytes through
//    the delete+rename fallback when `posix-rename@openssh.com` is forced off.
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn forced_non_atomic_overwrite_commits_exact_bytes_i4() {
    let env = SftpTestEnv::new(true).await; // server DOES advertise posix-rename ...
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed Local with v1.
    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    // ... but the endpoint FORCES the non-atomic path.
    let sftp_arc = env.endpoint_with(&job, SftpEndpoint::with_forced_non_atomic);
    let shared_store = Arc::new(Mutex::new(store));

    // Run 1: initial create (non-atomic no-clobber create path).
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 non-atomic create");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(out1.actions_failed, 0);
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1-bytes"[..])
    );

    // Overwrite locally with v2 (different size + content).
    let v2 = deterministic_payload(5_000, 99);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);

    // Run 2: versioned overwrite via the non-atomic delete+rename fallback.
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 non-atomic overwrite");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // v2 committed byte-for-byte on SFTP ...
    assert_eq!(env.read_served("doc.bin").as_deref(), Some(v2.as_slice()));
    // ... and the v1 victim was preserved in the versioned folder tree (I4: no data loss). The
    // runner nests versions under `.sumsync-versions/<timestamp>_<run>/<op>/<rel_path>`.
    let versions_dir = env.served_path(".sumsync-versions");
    assert!(versions_dir.exists(), "versioned victim folder must exist");
    assert!(
        tree_contains_bytes(&versions_dir, b"original-v1-bytes"),
        "original v1 bytes must be preserved in .sumsync-versions after a non-atomic overwrite"
    );

    // I1: a fresh plan after the non-atomic overwrite is idempotent (0 actions).
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        sftp_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan after non-atomic overwrite");
    assert!(
        plan.diff_plan.actions.is_empty(),
        "expected 0 actions after non-atomic overwrite (I1), got: {:?}",
        plan.diff_plan.actions
    );
}

// =============================================================================
// 3. Unreachable root circuit breaker (I8): a sync against a dead SFTP endpoint aborts
//    WITHOUT deleting any baseline or local data.
// =============================================================================

#[tokio::test]
async fn unreachable_sftp_root_aborts_without_deleting_local_data_i8() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed Local + SFTP, then establish a populated baseline.
    write_local_with_mtime(&local_dir, "keep.txt", b"must survive", 1_700_000_100);
    env.seed_served("remote_only.txt", b"remote data");

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("baseline sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    // TwoWay propagated `remote_only.txt` to Local; the baseline is now populated on both sides.
    assert!(read_local(&local_dir, "remote_only.txt").is_some());
    {
        let guard = shared_store.lock().unwrap();
        assert!(
            !guard.load_baseline(&job.job_id).unwrap().is_empty(),
            "baseline must be populated before the root goes unreachable"
        );
    }

    // Kill the server -> NEW connections to the SFTP root are now refused (the listener is
    // dropped). Run 1's established session may linger in `sftp_arc`'s pool, so use a FRESH
    // endpoint (empty session pool) that must connect from scratch.
    env.server.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let dead_sftp: Arc<dyn StorageEndpoint> = env.endpoint(&job);

    // A TwoWay sync against an unreachable root MUST fail closed: it cannot treat the dead root
    // as "empty" and propagate mass deletes to Local / wipe the baseline (I8 circuit breaker).
    let result = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        dead_sftp,
        SyncOptions::default(),
    )
    .await;
    // The run must NOT complete successfully against an unreachable root: either a hard error or
    // a `Failed` run status is the fail-closed outcome (I8).
    if let Ok(outcome) = &result {
        assert_ne!(
            outcome.run.status,
            RunStatus::Completed,
            "sync against an unreachable SFTP root must not complete successfully (I8); \
             error_summary={:?}",
            outcome.run.error_summary
        );
    }

    // Local data survived untouched: neither file was deleted by the failed run.
    assert_eq!(
        read_local(&local_dir, "keep.txt").as_deref(),
        Some(&b"must survive"[..])
    );
    assert!(
        read_local(&local_dir, "remote_only.txt").is_some(),
        "I8: an unreachable root must NOT trigger local deletes"
    );
    // The baseline was NOT cleared / advanced by the failed run.
    {
        let guard = shared_store.lock().unwrap();
        assert!(
            !guard.load_baseline(&job.job_id).unwrap().is_empty(),
            "I8: a failed unreachable-root run must not wipe the baseline"
        );
    }
    // The served file is also untouched (server is down, but the data on disk remains).
    assert_eq!(
        env.read_served("remote_only.txt").as_deref(),
        Some(&b"remote data"[..])
    );
}

// =============================================================================
// I3: Crash & Case C recovery — orphaned temp artifacts + mid-op failures
// reconcile cleanly to the exact converged state with zero temp remnants and
// zero false conflicts.
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i3_orphan_temp_and_midstream_failure_reconcile_cleanly() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed Local with a file; served root starts empty.
    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));
    let job8 = job_prefix(&job.job_id);

    // --- Run 1: baseline convergence (local -> served). ---
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1"[..])
    );

    // --- Crash simulation: a stranded `.sumsync.tmp.<job8>.<op>` temp from a crashed run. ---
    env.seed_served(&format!(".sumsync.tmp.{job8}.op-crashed"), b"partial");

    // --- Edit Local (v2) and run with a mid-stream write drop injected. ---
    let v2 = deterministic_payload(200_000, 42);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);
    env.server.faults().arm_fail_write_on_nth(2);
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 sync (mid-stream drop)");
    // The injected failure must NOT corrupt the existing target (I4): served still holds v1.
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1"[..]),
        "a mid-stream drop must leave the existing target byte-for-byte intact"
    );
    // The stranded orphan temp was reconciled away (zero temp remnants after the run).
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "I3: zero temp remnants after reconciliation, got {:?}",
        find_temp_remnants(env.served.path())
    );
    // Zero FALSE conflicts: the mid-stream failure is a transient op failure, not a conflict.
    assert!(
        out2.plan.conflicts.is_empty(),
        "I3: no false conflicts expected, got {:?}",
        out2.plan.conflicts
    );

    // --- Run 3 (fault disarmed): exact convergence. ---
    env.server.faults().disarm_fail_write();
    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 3 sync");
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(env.read_served("doc.bin").as_deref(), Some(v2.as_slice()));
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "zero temp remnants must be left on the served root"
    );
    // I1: the converged state is idempotent.
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        sftp_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan after convergence");
    assert!(
        plan.diff_plan.actions.is_empty(),
        "expected 0 actions after reconciliation (I1), got {:?}",
        plan.diff_plan.actions
    );

    env.server.shutdown();
}

// =============================================================================
// I3/I4 Case C: interrupted NON-ATOMIC overwrite on `SftpEndpoint` — the served
// target holds corrupt partial bytes (crash between the versioned victim move and
// the delete+rename commit) while the intact v1 victim sits in `.sumsync-versions`.
// Startup Reconciliation Case C must restore the backup, mark the op `Aborted`,
// and the fresh run must converge with zero false conflicts + zero temp remnants.
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i3_case_c_interrupted_non_atomic_overwrite_restores_backup_on_sftp() {
    const CRASH_RUN_ID: &str = "run-interrupted-case-c";
    const CRASH_OP_ID: &str = "op-case-c-crash";
    /// The interrupted run's `started_at_ms`; `1_700_000_000_000` ms == 2023-11-14 22:13:20 UTC,
    /// which `ActiveVersioning` formats into the version run bucket `2023-11-14_22-13-20_<run_id>`.
    const CRASH_RUN_STARTED_MS: i64 = 1_700_000_000_000;

    let env = SftpTestEnv::new(true).await; // server DOES advertise posix-rename ...
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // ... but the endpoint FORCES the non-atomic path: Case C only applies to
    // `!supports_atomic_rename` targets.
    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        // MoveToTrashFolder: the interrupted overwrite MUST have left a versioned v1
        // backup that Case C can restore.
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint_with(&job, SftpEndpoint::with_forced_non_atomic);
    let shared_store = Arc::new(Mutex::new(store));

    // --- Run 1: baseline convergence (local v1 -> served v1, non-atomic create). ---
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1-bytes"[..])
    );

    // Snapshot the served v1 entry for the interrupted op's `target_pre_state` (exactly
    // what `exec_copy` records before an overwrite).
    let v1_target_pre = ExpectedEntryState::from_entry(
        &sftp_arc
            .stat(&rel("doc.bin"))
            .await
            .unwrap()
            .expect("served v1 entry"),
    );

    // --- Crash simulation: run 2 never finished (interrupted mid non-atomic overwrite). ---
    let v2 = deterministic_payload(5_000, 7);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);
    let v2_source_pre = ExpectedEntryState::from_entry(
        &local_arc
            .stat(&rel("doc.bin"))
            .await
            .unwrap()
            .expect("local v2 entry"),
    );

    // Seed the interrupted state:
    // 1. The intact v1 victim at the EXACT version path Startup Reconciliation derives:
    //    `<version_root>/<YYYY-MM-DD_HH-MM-SS>_<run_id>/<op_id>/<rel_path>` with
    //    `run_bucket` = `ActiveVersioning::from_policy(versioning, run.started_at_ms, run_id)`.
    //    The versioned victim keeps the pre-overwrite mtime so the restored target matches
    //    the baseline (zero false conflicts).
    let backup_rel =
        format!(".sumsync-versions/2023-11-14_22-13-20_{CRASH_RUN_ID}/{CRASH_OP_ID}/doc.bin");
    env.seed_served_with_mtime(&backup_rel, b"original-v1-bytes", 1_700_000_100);
    // 2. Corrupt partial bytes at the target slot: the crash left the target matching
    //    NEITHER `target_pre_state` (v1) NOR the expected post-state (v2) — the Case C
    //    precondition on a non-atomic endpoint.
    fs::write(env.served_path("doc.bin"), vec![0x77u8; 20]).expect("corrupt served target");

    // 3. The interrupted `in_progress` Copy journal row under a dedicated (now superseded)
    //    lease: startup reconciliation aborts the crashed run and transitions the row to
    //    `reconcile_required` (`fencing_token` < the new run's lease).
    {
        let mut guard = shared_store.lock().unwrap();
        let seed_lease = guard
            .acquire_lease(
                &job.job_id,
                "case-c-crash-seed",
                60_000,
                CRASH_RUN_STARTED_MS,
            )
            .expect("acquire seed lease");
        guard
            .start_sync_run(
                &seed_lease,
                CRASH_RUN_ID,
                RunStatus::Running,
                CRASH_RUN_STARTED_MS,
            )
            .expect("start interrupted run");
        guard
            .insert_journal_entries(
                &seed_lease,
                &[NewJournalEntry {
                    run_id: CRASH_RUN_ID.to_owned(),
                    op_index: 0,
                    op_id: CRASH_OP_ID.to_owned(),
                    action_group_id: None,
                    resumed_from_op_id: None,
                    rel_path: rel("doc.bin"),
                    action: Action::Copy {
                        from: Side::Left,
                        to: Side::Right,
                        path: rel("doc.bin"),
                        expected_target: v1_target_pre.clone(),
                        action_group_id: None,
                    },
                    status: JournalStatus::InProgress,
                    source_pre_state: Some(v2_source_pre),
                    target_pre_state: Some(v1_target_pre),
                    expected_size: Some(v2.len() as u64),
                    expected_hash: Some(compute_bytes_hash(
                        &v2,
                        sumsync_model::HashAlgorithm::Blake3,
                    )),
                    upload_session_url_enc: None,
                    session_expires_ms: None,
                    bytes_transferred: 0,
                    total_bytes: v2.len() as u64,
                    last_error: Some(
                        "simulated crash: interrupted mid non-atomic overwrite".to_owned(),
                    ),
                    updated_at_ms: CRASH_RUN_STARTED_MS + 1_000,
                }],
            )
            .expect("seed interrupted journal row");
        guard
            .release_lease(&seed_lease)
            .expect("release seed lease");
    }

    // --- Run 2: Startup Reconciliation Case C restores the backup, then the fresh run
    // converges (v1 restored -> v2 copied through the versioned non-atomic path). ---
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 sync (Case C recovery)");
    assert_eq!(
        out2.run.status,
        RunStatus::Completed,
        "run error: {:?}; actions_failed={}",
        out2.run.error_summary,
        out2.actions_failed
    );
    assert_eq!(out2.actions_failed, 0);
    // Exact convergence: v2 byte-for-byte on the served side.
    assert_eq!(env.read_served("doc.bin").as_deref(), Some(v2.as_slice()));
    assert_eq!(
        read_local(&local_dir, "doc.bin").as_deref(),
        Some(v2.as_slice())
    );
    // Zero FALSE conflicts: the restored v1 matches the baseline, so only the local v2
    // edit is pending — no phantom both-sides-modified conflict.
    assert!(
        out2.plan.conflicts.is_empty(),
        "Case C recovery must produce zero false conflicts, got {:?}",
        out2.plan.conflicts
    );
    // Zero temp remnants on the served root.
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "Case C recovery must leave zero temp remnants, got {:?}",
        find_temp_remnants(env.served.path())
    );

    // The interrupted op was reconciled as Case C RESTORED (`Aborted`, never `Failed`),
    // the crashed run was aborted, and NO unrecoverable-overwrite audit was emitted.
    {
        let guard = shared_store.lock().unwrap();
        let op = guard
            .get_journal_entry(CRASH_OP_ID)
            .unwrap()
            .expect("journal row");
        assert_eq!(
            op.status,
            JournalStatus::Aborted,
            "Case C must restore the backup and abort the op (not fail)"
        );
        assert_eq!(
            guard
                .get_sync_run(CRASH_RUN_ID)
                .unwrap()
                .expect("interrupted run row")
                .status,
            RunStatus::Aborted
        );
        let audits = guard
            .list_audit_events(&out2.run.run_id, None)
            .expect("list audit events");
        assert!(
            !audits.iter().any(|a| a.action_summary.as_deref()
                == Some("startup_reconciliation:case_c_unrecoverable_overwrite")),
            "a successful Case C backup restore must NOT emit the unrecoverable audit"
        );
    }
    // The versioned backup was consumed (moved back onto the target slot), and the
    // re-copied v1 victim is preserved under run 2's own version bucket (**I4**).
    assert!(
        !env.served_path(&backup_rel).exists(),
        "Case C must consume the versioned backup"
    );
    let versions_dir = env.served_path(".sumsync-versions");
    assert!(
        tree_contains_bytes(&versions_dir, b"original-v1-bytes"),
        "the pre-overwrite v1 victim must survive in .sumsync-versions (**I4**)"
    );

    // I1: the converged state is idempotent.
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        sftp_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan after Case C convergence");
    assert!(
        plan.diff_plan.actions.is_empty(),
        "expected 0 actions after Case C convergence (I1), got {:?}",
        plan.diff_plan.actions
    );

    env.server.shutdown();
}

// =============================================================================
// I4: Non-atomic overwrite — the planner allows it ONLY with versioning OR
// `allow_non_atomic_overwrite`; without either the overwrite is blocked.
// =============================================================================

#[tokio::test]
async fn i4_non_atomic_overwrite_allowed_commits_exact_bytes() {
    let env = SftpTestEnv::new(true).await; // server advertises posix-rename ...
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    // Forced non-atomic + PermanentDelete (no versioning) + allow_non_atomic_overwrite = true:
    // the planner MUST allow the overwrite and ops.rs executes the non-atomic delete+rename.
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        safety_with_non_atomic(true),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint_with(&job, SftpEndpoint::with_forced_non_atomic);
    let shared_store = Arc::new(Mutex::new(store));

    // Run 1: initial create (non-atomic no-clobber path).
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 non-atomic create");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(out1.actions_failed, 0);

    // Overwrite locally with v2 (different size + content).
    let v2 = deterministic_payload(6_000, 77);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);

    // Run 2: authorized non-atomic overwrite via delete+rename (ops.rs non-atomic path).
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 non-atomic overwrite");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);
    assert_eq!(env.read_served("doc.bin").as_deref(), Some(v2.as_slice()));
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "zero temp remnants must be left on the served root"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn i4_non_atomic_overwrite_blocked_without_versioning_or_optin() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    // Forced non-atomic + PermanentDelete (no versioning) + allow_non_atomic_overwrite = false:
    // the planner MUST block the overwrite with NonAtomicOverwriteBlocked.
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        safety_with_non_atomic(false),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint_with(&job, SftpEndpoint::with_forced_non_atomic);
    let shared_store = Arc::new(Mutex::new(store));

    // Run 1: initial create succeeds (no overwrite yet).
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 non-atomic create");
    assert_eq!(out1.run.status, RunStatus::Completed);

    // Overwrite locally with v2.
    let v2 = deterministic_payload(6_000, 88);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);

    // Run 2: the overwrite MUST be blocked by the planner (NonAtomicOverwriteBlocked issue).
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 blocked overwrite");
    assert!(
        out2.plan
            .issues
            .iter()
            .any(|i| matches!(&i.kind, PlanIssueKind::NonAtomicOverwriteBlocked { .. })),
        "I4: non-atomic overwrite must be blocked without versioning/opt-in; got {:?}",
        out2.plan.issues
    );
    // The existing target is NOT overwritten (still v1 bytes).
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1-bytes"[..]),
        "a blocked non-atomic overwrite must leave the target untouched"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn i4_mid_stream_drop_leaves_target_and_baseline_intact() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    // Run 1: baseline convergence.
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    let baseline_before = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert!(!baseline_before.is_empty(), "baseline must be populated");

    // Overwrite locally + inject a mid-stream write drop.
    let v2 = deterministic_payload(200_000, 99);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);
    env.server.faults().arm_fail_write_on_nth(2);
    let _out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 mid-stream drop");

    // Target intact + baseline NOT advanced by the failed run + zero temp remnants.
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1-bytes"[..])
    );
    let baseline_after = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert_eq!(
        baseline_before, baseline_after,
        "I4/I12: a failed mid-stream run must NOT advance the baseline"
    );
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "zero temp remnants must be left on the served root"
    );

    env.server.shutdown();
}

// =============================================================================
// I6: Dynamic probe_root() case sensitivity — a case-insensitive SFTP server
// emits CaseCollision for case-colliding pairs; a case-sensitive server syncs
// distinct names cleanly.
// =============================================================================

#[tokio::test]
async fn i6_case_insensitive_remote_emits_case_collision_and_refuses_overwrite() {
    let env = SftpTestEnv::new(true).await;
    // Force case-insensitive aliasing on EVERY host OS (Linux case-sensitive ext4 included).
    env.server.set_case_insensitive(true);
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed the served root with `Readme.md` and inject the case-variant `readme.md` listing
    // so the colliding pair is deterministic cross-platform. Local stays EMPTY (no case
    // collision on the local side, which would be host-OS-dependent).
    env.seed_served("Readme.md", b"remote-capital-R");
    env.server
        .inject_raw_sibling_names("", vec!["readme.md".to_owned()]);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);

    // The case-insensitive server MUST probe UnicodeFull (aliasing detected).
    sftp_arc.probe_root().await.expect("probe_root");
    assert_eq!(
        sftp_arc.capabilities().case_folding,
        sumsync_model::CaseFoldingMode::UnicodeFull
    );

    let plan = plan_job_with_endpoints(
        &store,
        &job,
        local_arc.as_ref(),
        sftp_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan");
    assert!(
        plan.diff_plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::CaseCollision { paths, .. }
                if paths.contains(&rel("Readme.md")) && paths.contains(&rel("readme.md"))
        )),
        "I6: a case-insensitive remote with Readme.md/readme.md must emit CaseCollision; got {:?}",
        plan.diff_plan.issues
    );

    // Sync refuses the colliding overwrite: BOTH sides' bytes are preserved (no silent loss).
    let shared_store = Arc::new(Mutex::new(store));
    let out = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("sync");
    assert_eq!(
        out.run.status,
        RunStatus::Completed,
        "the collision-guarded sync must complete (colliding writes cancelled)"
    );
    assert_eq!(
        env.read_served("Readme.md").as_deref(),
        Some(&b"remote-capital-R"[..]),
        "the colliding remote entry must be preserved (overwrite refused)"
    );

    env.server.shutdown();
}

// Linux-only: requires a case-SENSITIVE host filesystem (Linux ext4) so the LOCAL side can
// hold both `Readme.md` and `readme.md` distinctly AND the SFTP case probe narrows to
// `CaseFoldingMode::None`. `#[cfg(unix)]` would include macOS, whose default APFS is
// case-INSENSITIVE — the `CaseFoldingMode::None` assertion plus the distinct-case sync would
// panic/fail there (guaranteed `Test (macos-latest)` CI failure, issue #108); Windows is
// case-insensitive as well.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn i6_case_sensitive_remote_syncs_distinct_names_cleanly() {
    let env = SftpTestEnv::new(true).await;
    // Default (flag off) + case-sensitive Linux host FS => probe narrows to CaseFoldingMode::None.
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Local: two DISTINCT-case files; served root: empty.
    write_local_with_mtime(&local_dir, "Readme.md", b"capital-R-content", 1_700_000_100);
    write_local_with_mtime(
        &local_dir,
        "readme.md",
        b"lowercase-r-content",
        1_700_000_200,
    );

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);

    sftp_arc.probe_root().await.expect("probe_root");
    assert_eq!(
        sftp_arc.capabilities().case_folding,
        sumsync_model::CaseFoldingMode::None,
        "a case-sensitive remote must narrow to CaseFoldingMode::None"
    );

    let shared_store = Arc::new(Mutex::new(store));
    let out = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("sync");
    assert_eq!(out.run.status, RunStatus::Completed);
    assert_eq!(out.actions_failed, 0);
    // Both distinct-case names synced cleanly to the case-sensitive remote.
    assert_eq!(
        env.read_served("Readme.md").as_deref(),
        Some(&b"capital-R-content"[..])
    );
    assert_eq!(
        env.read_served("readme.md").as_deref(),
        Some(&b"lowercase-r-content"[..])
    );
    // No false CaseCollision on a case-sensitive server.
    assert!(
        !out.plan
            .issues
            .iter()
            .any(|i| matches!(&i.kind, PlanIssueKind::CaseCollision { .. })),
        "a case-sensitive remote must not emit CaseCollision for distinct names"
    );

    env.server.shutdown();
}

// =============================================================================
// I8: Missing SFTP root — RootUnavailable + ZERO deletes.
// =============================================================================

#[tokio::test]
async fn i8_missing_root_returns_root_unavailable_with_zero_deletes() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Local data that MUST survive a missing-root run untouched.
    write_local_with_mtime(&local_dir, "keep.txt", b"must-survive", 1_700_000_100);
    write_local_with_mtime(
        &local_dir,
        "also_keep.txt",
        b"also-must-survive",
        1_700_000_100,
    );

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);

    // An endpoint whose root_path points at a NON-EXISTENT directory under the served root.
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: "127.0.0.1".to_owned(),
        port: env.server.port(),
        username: "testuser".to_owned(),
        base_path: Some("/".to_owned()),
        root_path: Some(rel("no-such-root")),
        auth_method: SftpAuthMethod::Password,
        private_key_path: None,
        known_hosts_policy: KnownHostsPolicy::Strict,
        known_hosts_path: env.known_hosts_path.clone(),
        secret_store: env.store.clone(),
    };
    let missing_root: Arc<dyn StorageEndpoint> = Arc::new(
        SftpEndpoint::new("right", config)
            .expect("build endpoint")
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    );

    // probe_root against the missing root fails closed with RootUnavailable.
    let probe_err = missing_root.probe_root().await.unwrap_err();
    assert!(
        matches!(probe_err, sumsync_storage::StorageError::RootUnavailable(_)),
        "a missing root must map to RootUnavailable, got {probe_err:?}"
    );

    // A sync against the missing root fails closed and performs ZERO deletes on Local.
    let shared_store = Arc::new(Mutex::new(store));
    let result = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&missing_root),
        SyncOptions::default(),
    )
    .await;
    if let Ok(outcome) = &result {
        assert_ne!(
            outcome.run.status,
            RunStatus::Completed,
            "sync against a missing root must not complete successfully (I8)"
        );
    }
    assert_eq!(
        read_local(&local_dir, "keep.txt").as_deref(),
        Some(&b"must-survive"[..]),
        "I8: a missing root must NOT trigger local deletes"
    );
    assert_eq!(
        read_local(&local_dir, "also_keep.txt").as_deref(),
        Some(&b"also-must-survive"[..])
    );

    env.server.shutdown();
}

// =============================================================================
// I10: Unreadable remote directory — subtree barrier protects baseline
// descendants from deletion while sibling directories still sync cleanly.
// =============================================================================

#[tokio::test]
async fn i10_unreadable_remote_directory_barrier_protects_baseline() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Baseline: `locked/a.txt` + `open/b.txt` converge on both sides (matching mtimes so run 1
    // converges cleanly into the baseline instead of conflicting).
    write_local_with_mtime(&local_dir, "locked/a.txt", b"locked-a", 1_700_000_100);
    write_local_with_mtime(&local_dir, "open/b.txt", b"open-b-v1", 1_700_000_100);
    env.seed_served_with_mtime("locked/a.txt", b"locked-a", 1_700_000_100);
    env.seed_served_with_mtime("open/b.txt", b"open-b-v1", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("baseline sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    let baseline_before = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert!(
        baseline_before.contains_key(&rel("locked/a.txt")),
        "baseline must hold locked/a.txt before the barrier"
    );

    // Make the remote `locked/` directory UNREADABLE and edit the sibling `open/b.txt`.
    env.server.add_unreadable_dir("locked");
    write_local_with_mtime(&local_dir, "open/b.txt", b"open-b-v2", 1_700_000_500);

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("barrier sync");

    // The barrier is surfaced as a scan issue (SubtreeScanIncomplete for the barrier subtree)...
    assert!(
        out2.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete { .. }
                | PlanIssueKind::ScanPermissionDenied { .. }
        )),
        "I10: an unreadable remote directory must surface a scan-barrier issue; got {:?}",
        out2.plan.issues
    );
    // ...and baseline descendants under it are NEVER deleted (locked/a.txt survives both sides).
    assert_eq!(
        env.read_served("locked/a.txt").as_deref(),
        Some(&b"locked-a"[..]),
        "I10: baseline descendants under an unreadable directory must not be deleted remotely"
    );
    assert_eq!(
        read_local(&local_dir, "locked/a.txt").as_deref(),
        Some(&b"locked-a"[..]),
        "I10: baseline descendants under an unreadable directory must not be deleted locally"
    );
    let baseline_after = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert!(
        baseline_after.contains_key(&rel("locked/a.txt")),
        "I10: the baseline row for the unreadable subtree must survive"
    );
    // Sibling directories still sync cleanly (open/b.txt v1 -> v2 on the remote).
    assert_eq!(
        env.read_served("open/b.txt").as_deref(),
        Some(&b"open-b-v2"[..]),
        "I10: sibling directories must still sync cleanly under a subtree barrier"
    );

    env.server.shutdown();
}

// =============================================================================
// I11: File <-> Dir type transitions converge cleanly without data loss, plus
// NFC collision safety.
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i11_file_dir_type_transitions_converge_without_data_loss() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(), // MoveToTrashFolder: Dir->File versions the subtree
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    // --- Run 1: Local has `thing` as a FILE; converge it to the remote. ---
    write_local_with_mtime(&local_dir, "thing", b"file-content-v1", 1_700_000_100);
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 file sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(
        env.read_served("thing").as_deref(),
        Some(&b"file-content-v1"[..])
    );

    // --- Run 2: Local transitions `thing` File -> Dir (with a child). The remote must follow
    // via PreReplaceDelete + CreateDir + Copy (File -> Dir). ---
    fs::remove_file(local_dir.join("thing")).unwrap();
    write_local_with_mtime(
        &local_dir,
        "thing/child.txt",
        b"child-content",
        1_700_000_200,
    );
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 File->Dir transition");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);
    // The remote `thing` is now a DIRECTORY holding the child (no data loss).
    let served_thing = env.served_path("thing");
    assert!(
        served_thing.is_dir(),
        "I11: remote 'thing' must become a directory after File->Dir transition"
    );
    assert_eq!(
        fs::read(served_thing.join("child.txt")).ok().as_deref(),
        Some(&b"child-content"[..]),
        "I11: the File->Dir transition must propagate the child without data loss"
    );

    // --- Run 3: Local transitions back Dir -> File. The remote must follow via ReplaceSubtree
    // (Dir -> File), versioning the old subtree. The served directory is LEFT in place so the
    // runner's Dir->File transition (ReplaceSubtree) is what actually moves it. ---
    fs::remove_file(local_dir.join("thing/child.txt")).unwrap();
    fs::remove_dir(local_dir.join("thing")).unwrap();
    write_local_with_mtime(&local_dir, "thing", b"file-content-v2", 1_700_000_300);
    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 3 Dir->File transition");
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(out3.actions_failed, 0);
    // The remote `thing` is now a FILE with the new content (Dir -> File via ReplaceSubtree).
    assert!(
        served_thing.is_file(),
        "I11: remote 'thing' must become a file after Dir->File transition"
    );
    assert_eq!(
        fs::read(&served_thing).ok().as_deref(),
        Some(&b"file-content-v2"[..]),
        "I11: the Dir->File transition must converge without data loss"
    );

    env.server.shutdown();
}

#[tokio::test]
async fn i11_nfc_collision_does_not_block_other_syncs() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    // Seed an NFC-colliding pair under `sub/` on the SERVED side (NFD real file + injected NFC
    // listing), plus a clean LOCAL-ONLY file that MUST still sync (a fresh create, not a
    // both-sides edit, so no mtime/size conflict interferes).
    env.seed_served("sub/Cafe\u{301}note.txt", b"nfd-bytes");
    env.server
        .inject_raw_sibling_names("sub", vec!["Caf\u{e9}note.txt".to_owned()]);
    write_local_with_mtime(&local_dir, "clean.txt", b"clean-local-v2", 1_700_000_500);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    let out = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("sync with NFC collision");

    // The NFC collision is surfaced and both colliding siblings are omitted (never guessed)...
    assert!(
        out.plan
            .issues
            .iter()
            .any(|i| matches!(&i.kind, PlanIssueKind::NormalizationCollision { .. })),
        "I11: an NFC collision must surface a NormalizationCollision issue; got {:?}",
        out.plan.issues
    );
    // ...while the clean file still syncs (the collision does not block unrelated work).
    assert_eq!(
        env.read_served("clean.txt").as_deref(),
        Some(&b"clean-local-v2"[..]),
        "I11: an NFC collision must not block unrelated syncs"
    );
    // The seeded NFD file survives untouched on the server.
    assert_eq!(
        env.read_served("sub/Cafe\u{301}note.txt").as_deref(),
        Some(&b"nfd-bytes"[..])
    );

    env.server.shutdown();
}

// =============================================================================
// I12: Pre-commit abort (commit/rename failure) — the remote target is not
// corrupted and the baseline is not advanced.
// =============================================================================

#[tokio::test]
async fn i12_commit_abort_leaves_target_intact_and_baseline_unadvanced() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();

    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let sftp_arc = env.endpoint(&job);
    let shared_store = Arc::new(Mutex::new(store));

    // Run 1: baseline convergence.
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    let baseline_before = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert!(!baseline_before.is_empty());

    // Overwrite locally + inject a rename outage so the target commit (posix-rename) aborts.
    let v2 = deterministic_payload(5_000, 123);
    write_local_with_mtime(&local_dir, "doc.bin", &v2, 1_700_000_500);
    env.server.faults().arm_fail_rename();
    let _out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 2 commit abort");

    // Target NOT corrupted (still v1) + baseline NOT advanced + zero temp remnants.
    assert_eq!(
        env.read_served("doc.bin").as_deref(),
        Some(&b"original-v1-bytes"[..]),
        "I12: an aborted commit must leave the remote target byte-for-byte intact"
    );
    let baseline_after = baseline_map(&shared_store.lock().unwrap(), &job.job_id);
    assert_eq!(
        baseline_before, baseline_after,
        "I12: an aborted commit must NOT advance the baseline"
    );
    assert!(
        find_temp_remnants(env.served.path()).is_empty(),
        "zero temp remnants must be left on the served root"
    );

    // Disarm + re-run: exact convergence.
    env.server.faults().disarm_fail_rename();
    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("run 3 convergence");
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(env.read_served("doc.bin").as_deref(), Some(v2.as_slice()));

    env.server.shutdown();
}

// =============================================================================
// Real external OpenSSH `sshd` integration (#[ignore], opt-in via environment).
//
// Driven by environment variables (matching how SumSync gates real-server tests):
//   SUMSYNC_OPENSSH_HOST      (required) remote host name or address
//   SUMSYNC_OPENSSH_PORT      (optional, default 22) SSH port
//   SUMSYNC_OPENSSH_USER      (required) SSH username
//   SUMSYNC_OPENSSH_KEY       (optional) path to an OpenSSH/PEM private key (encrypted keys
//                             fetch their passphrase from the in-memory secret store)
//   SUMSYNC_OPENSSH_PASSWORD  (optional) SSH password (used when SUMSYNC_OPENSSH_KEY is unset)
//   SUMSYNC_OPENSSH_ROOT      (optional) base path on the server (default: the effective root)
//
// Run with:  cargo test -p sumsync-runner --test step_8b_sftp_e2e -- --ignored
// The test skips cleanly (with a diagnostic on stderr) when the env vars are absent, so
// `-- --ignored` never fails spuriously without a live server. It exercises the full
// Local <-> real OpenSSH SFTP sync path: TOFU `known_hosts` pinning, `probe_root()`, and
// **I1** (idempotency), **I2** (no silent data loss), **I4** (overwrite convergence).
// =============================================================================

#[tokio::test]
#[ignore = "opt-in real OpenSSH sshd sync test; requires SUMSYNC_OPENSSH_HOST/USER + (KEY|PASSWORD) env vars (see step docs)"]
#[allow(clippy::too_many_lines)]
async fn real_openssh_local_sftp_sync_i1_i2_i4() {
    let host = match std::env::var("SUMSYNC_OPENSSH_HOST") {
        Ok(h) if !h.trim().is_empty() => h,
        _ => {
            eprintln!("skipping real OpenSSH test: set SUMSYNC_OPENSSH_HOST (see module docs)");
            return;
        }
    };
    let user = match std::env::var("SUMSYNC_OPENSSH_USER") {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            eprintln!("skipping real OpenSSH test: set SUMSYNC_OPENSSH_USER (see module docs)");
            return;
        }
    };
    let port: u16 = std::env::var("SUMSYNC_OPENSSH_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    let key_path = std::env::var("SUMSYNC_OPENSSH_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let password = std::env::var("SUMSYNC_OPENSSH_PASSWORD")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if key_path.is_none() && password.is_none() {
        eprintln!(
            "skipping real OpenSSH test: set SUMSYNC_OPENSSH_KEY or SUMSYNC_OPENSSH_PASSWORD"
        );
        return;
    }
    let root_path = std::env::var("SUMSYNC_OPENSSH_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim_start_matches('/').to_owned());

    // Fresh temp known_hosts + TOFU (AcceptNew) pinning against the real server.
    let kh_dir = TempDir::new("openssh_kh");
    let known_hosts_path = kh_dir.join("known_hosts");
    let secret_store = Arc::new(MemorySecretStore::new());
    if let Some(pw) = &password {
        secret_store
            .set_secret(
                &format!("sumsync:remote:sftp:password:v1:{PROFILE}"),
                SecretString::from(pw.as_str()),
            )
            .await
            .expect("store password");
    }

    let auth_method = if key_path.is_some() {
        SftpAuthMethod::KeyFile
    } else {
        SftpAuthMethod::Password
    };
    let config = SftpEndpointConfig {
        profile_name: PROFILE.to_owned(),
        host: host.clone(),
        port,
        username: user.clone(),
        base_path: root_path.clone().map(|r| format!("/{r}")),
        root_path: None,
        auth_method,
        private_key_path: key_path.clone().map(PathBuf::from),
        known_hosts_policy: KnownHostsPolicy::AcceptNew,
        known_hosts_path: known_hosts_path.clone(),
        secret_store,
    };
    let sftp_endpoint = SftpEndpoint::new("right", config).expect("build endpoint");

    let local_dir = TempDir::new("openssh_local");
    let local_path = local_dir.path().to_path_buf();
    write_local_with_mtime(
        &local_path,
        "live.txt",
        b"real-openssh-payload",
        1_700_000_100,
    );

    // Keep the state DB (and the runner's `locks/`) OUTSIDE the sync root so the live SQLite
    // files are never scanned/synced to the server (mirrors `SftpTestEnv::db_path`).
    let state_dir = TempDir::new("openssh_state");
    let db_path = state_dir.join("state.db");
    let mut job_store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut job_store,
        &local_path,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let local_arc = build_local_ep(&local_path, &job);
    let sftp_arc: Arc<dyn StorageEndpoint> = Arc::new(
        sftp_endpoint
            .with_job_id(&job.job_id)
            .with_symlink_policy(job.config.symlink_policy),
    );
    let shared_store = Arc::new(Mutex::new(job_store));

    // TOFU pinning + probe_root against the real server.
    sftp_arc.probe_root().await.expect("real probe_root");
    assert!(
        known_hosts_path.exists(),
        "TOFU must pin the real server host key"
    );

    // --- I2: initial sync propagates the file to the real server. ---
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("real sync run 1");
    assert_eq!(out1.run.status, RunStatus::Completed, "real run 1 failed");
    assert_eq!(out1.actions_failed, 0);

    // Verify the file landed on the real server by reading it back through the endpoint.
    let mut stream = sftp_arc
        .read_stream(&rel("live.txt"), 0)
        .await
        .expect("read_stream from real server");
    let mut buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf)
        .await
        .expect("read to end");
    assert_eq!(
        buf, b"real-openssh-payload",
        "I2: real sync must preserve bytes"
    );

    // --- I1: a fresh plan immediately after the sync yields 0 actions. ---
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        sftp_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("real plan after sync");
    assert!(
        plan.diff_plan.actions.is_empty(),
        "I1: expected 0 actions after real sync, got {:?}",
        plan.diff_plan.actions
    );

    // --- I4: overwrite converges on the real server (atomic posix-rename path). ---
    let v2 = deterministic_payload(8_000, 200);
    write_local_with_mtime(&local_path, "live.txt", &v2, 1_700_000_500);
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&sftp_arc),
        SyncOptions::default(),
    )
    .await
    .expect("real sync run 2 (overwrite)");
    assert_eq!(out2.run.status, RunStatus::Completed, "real run 2 failed");
    assert_eq!(out2.actions_failed, 0);
    let mut stream2 = sftp_arc
        .read_stream(&rel("live.txt"), 0)
        .await
        .expect("read_stream after overwrite");
    let mut buf2 = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream2, &mut buf2)
        .await
        .expect("read to end");
    assert_eq!(
        buf2, v2,
        "I4: the real overwrite must converge byte-for-byte"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn sftp_i3_fresh_endpoint_crash01_i5_i7_i8_empty_i10a_i12() {
    use sumsync_model::SafetyViolation;

    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    let db_path = env.db_path();
    write_local_with_mtime(&local_dir, "alpha.txt", b"alpha-v1", 1_700_000_100);
    write_local_with_mtime(&local_dir, "folder/a.txt", b"folder-a", 1_700_000_100);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));
    let left_arc = build_local_ep(&local_dir, &job);

    // Run 1 with unprobed endpoint #1.
    let sftp_run1 = env.endpoint(&job);
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        sftp_run1,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);

    // Fresh unprobed endpoint #2 cleans up orphan temp (I3/I4 real restart).
    let job8 = job_prefix(&job.job_id);
    let orphan = format!(".sumsync.tmp.{job8}.restart");
    env.seed_served(&orphan, b"partial-bytes");
    let sftp_run2 = env.endpoint(&job);
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run2),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert!(env.read_served(&orphan).is_none());

    // CRASH-01 Case A & Case B(2): remote commit succeeds, response dropped -> Case A reconciles
    // when remote is untouched; Case B(2) preserves a newer remote edit made before restart.
    // Use fresh creates (`crash01_a.txt` / `crash01_b2.txt`) so the very first rename is the
    // temp->target commit (rather than moving a pre-existing victim into `.sumsync-versions`).
    write_local_with_mtime(
        &local_dir,
        "crash01_a.txt",
        b"alpha-v2-crash01",
        1_700_000_300,
    );
    env.server.faults().arm_drop_after_rename_commit();
    let out_c1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run2),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(out_c1.actions_failed >= 1 || out_c1.run.status != RunStatus::Completed);
    // Remote commit actually landed on disk before TCP drop!
    assert_eq!(
        env.read_served("crash01_a.txt").as_deref(),
        Some(&b"alpha-v2-crash01"[..])
    );
    // Restart with a brand-new unprobed endpoint -> Case A converges cleanly with 0 conflicts!
    let sftp_run3 = env.endpoint(&job);
    let out_c1_rec = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run3),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_c1_rec.run.status, RunStatus::Completed);
    assert_eq!(out_c1_rec.run.counters.conflicts_count, 0);

    // Case B(2): CRASH-01 commit dropped, then remote receives a newer edit before restart ->
    // restart MUST preserve the newer remote edit (never silently clobber it with Local!).
    write_local_with_mtime(
        &local_dir,
        "crash01_b2.txt",
        b"alpha-v3-crash01",
        1_700_000_500,
    );
    env.server.faults().arm_drop_after_rename_commit();
    let _ = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run3),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    env.seed_served_with_mtime("crash01_b2.txt", b"alpha-v4-newer-remote", 1_700_000_900);
    let sftp_run4 = env.endpoint(&job);
    let out_case_b2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run4),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_case_b2.run.status, RunStatus::Completed);
    assert!(
        env.read_served("crash01_b2.txt").as_deref() == Some(&b"alpha-v4-newer-remote"[..])
            || tree_contains_bytes(env.served.path(), b"alpha-v4-newer-remote"),
        "CRASH-01 Case B(2): newer remote edit must be preserved on restart"
    );

    // I5: clean file & folder rename + modified-descendant veto.
    write_local_with_mtime(&local_dir, "ren.txt", b"ren-payload", 1_700_001_000);
    sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run4),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    fs::rename(local_dir.join("ren.txt"), local_dir.join("ren2.txt")).unwrap();
    fs::rename(local_dir.join("folder"), local_dir.join("folder2")).unwrap();
    sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run4),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(env.read_served("ren.txt").is_none());
    assert_eq!(
        env.read_served("ren2.txt").as_deref(),
        Some(&b"ren-payload"[..])
    );
    assert_eq!(
        env.read_served("folder2/a.txt").as_deref(),
        Some(&b"folder-a"[..])
    );
    // Modified-descendant veto: rename folder on Left while modifying descendant on SFTP.
    fs::rename(local_dir.join("folder2"), local_dir.join("folder3")).unwrap();
    env.seed_served_with_mtime("folder2/a.txt", b"sftp-modified-desc", 1_700_001_500);
    sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left_arc),
        Arc::clone(&sftp_run4),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        env.read_served("folder2/a.txt").as_deref(),
        Some(&b"sftp-modified-desc"[..]),
        "I5 veto: modified descendant on SFTP must survive"
    );

    // I7: ContentHashAlways -> PlanIssueKind::HashUnavailable + .500s mtime quantization stability.
    let mut i7_store = StateStore::open(env.state.join("i7.db")).unwrap();
    let mut i7_job = make_sftp_job(
        &mut i7_store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    i7_job.config.compare_method = CompareMethod::ContentHashAlways;
    let i7_shared = Arc::new(Mutex::new(i7_store));
    let i7_plan = plan_job_with_endpoints(
        &StateStore::open(env.state.join("i7.db")).unwrap(),
        &i7_job,
        build_local_ep(&local_dir, &i7_job).as_ref(),
        env.endpoint(&i7_job).as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        i7_plan
            .diff_plan
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::HashUnavailable { .. })),
        "I7 violation: expected PlanIssueKind::HashUnavailable under ContentHashAlways on SFTP, got {:?}",
        i7_plan.diff_plan.issues
    );
    drop(i7_shared);

    // Sub-second (.500s) local mtime stability under HashIfAvailable (1s SFTP quantization).
    let sub_local = TempDir::new("sftp_i7_sub_local");
    let sub_file = sub_local.join("subsec.txt");
    fs::write(&sub_file, b"subsec-sftp").unwrap();
    let sub_t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_222_500);
    fs::File::options()
        .write(true)
        .open(&sub_file)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(sub_t))
        .unwrap();
    let sub_db = env.state.join("i7_sub.db");
    let mut sub_store = StateStore::open(&sub_db).unwrap();
    let sub_job = make_sftp_job(
        &mut sub_store,
        sub_local.path(),
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let sub_shared = Arc::new(Mutex::new(sub_store));
    let sub_left = build_local_ep(sub_local.path(), &sub_job);
    let sub_right = env.endpoint(&sub_job);
    sync_job_with_endpoints(
        Arc::clone(&sub_shared),
        &sub_job,
        Arc::clone(&sub_left),
        Arc::clone(&sub_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    let sub_replan = plan_job_with_endpoints(
        &StateStore::open(&sub_db).unwrap(),
        &sub_job,
        sub_left.as_ref(),
        sub_right.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        sub_replan.diff_plan.actions.is_empty(),
        "I7 violation: expected 0 re-plan actions with .500s local mtime on SFTP, got {:?}",
        sub_replan.diff_plan.actions
    );

    // I8: reachable-but-empty remote root triggers PossibleUnmountedRoot.
    let empty_dir = TempDir::new("empty_served");
    let empty_srv = TestSftpServer::start(empty_dir.path().to_path_buf(), true)
        .await
        .unwrap();
    let empty_kh = env.state.join("empty_known_hosts");
    fs::write(
        &empty_kh,
        format!(
            "[127.0.0.1]:{} {}\n",
            empty_srv.port(),
            empty_srv.host_key_public_openssh().trim()
        ),
    )
    .unwrap();
    let empty_ep: Arc<dyn StorageEndpoint> = Arc::new(
        SftpEndpoint::new(
            "right",
            SftpEndpointConfig {
                profile_name: PROFILE.to_owned(),
                host: "127.0.0.1".to_owned(),
                port: empty_srv.port(),
                username: "testuser".to_owned(),
                base_path: Some("/".to_owned()),
                root_path: None,
                auth_method: SftpAuthMethod::Password,
                private_key_path: None,
                known_hosts_policy: KnownHostsPolicy::Strict,
                known_hosts_path: empty_kh,
                secret_store: env.store.clone(),
            },
        )
        .unwrap()
        .with_job_id(&job.job_id),
    );
    let mut i8_job = job.clone();
    i8_job.config.safety.block_if_root_empty = true;
    shared_store
        .lock()
        .unwrap()
        .update_job(
            &i8_job.job_id,
            &i8_job.name,
            &i8_job.config,
            &i8_job.left_endpoint_json,
            &i8_job.right_endpoint_json,
            1_700_002_000_000,
        )
        .unwrap();
    let i8_err = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &i8_job,
        Arc::clone(&left_arc),
        empty_ep,
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            i8_err,
            sumsync_runner::RunnerError::SafetyBlocked { ref violations, .. }
                if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
        ),
        "I8 violation: expected PossibleUnmountedRoot on empty SFTP root, got {i8_err:?}"
    );
    empty_srv.shutdown();

    // I10a: parent delete on Left vs child create on SFTP preserves child.
    let i10_env = SftpTestEnv::new(true).await;
    let i10_local = i10_env.local_path().to_path_buf();
    write_local_with_mtime(&i10_local, "parent/orig.txt", b"orig", 1_700_000_100);
    let mut i10_store = StateStore::open(i10_env.db_path()).unwrap();
    let i10_job = make_sftp_job(
        &mut i10_store,
        &i10_local,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let i10_shared = Arc::new(Mutex::new(i10_store));
    let i10_left = build_local_ep(&i10_local, &i10_job);
    let i10_right = i10_env.endpoint(&i10_job);
    sync_job_with_endpoints(
        Arc::clone(&i10_shared),
        &i10_job,
        Arc::clone(&i10_left),
        Arc::clone(&i10_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    fs::remove_dir_all(i10_local.join("parent")).unwrap();
    i10_env.seed_served_with_mtime("parent/new-child.txt", b"sftp-child-keep", 1_700_000_900);
    sync_job_with_endpoints(
        Arc::clone(&i10_shared),
        &i10_job,
        i10_left,
        i10_right,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        i10_env.read_served("parent/new-child.txt").as_deref(),
        Some(&b"sftp-child-keep"[..]),
        "I10a violation: child created on SFTP must survive parent delete on Left"
    );
    i10_env.server.shutdown();

    // I12b: Split-brain lease usurpation DURING sync_job_with_endpoints aborts with
    // RunnerError::LeaseLost and leaves zero remote mutations on SFTP.
    let i12b_env = SftpTestEnv::new(true).await;
    let i12b_local = i12b_env.local_path().to_path_buf();
    write_local_with_mtime(
        &i12b_local,
        "must_not_sync.txt",
        b"stale-owner",
        1_700_000_100,
    );
    let mut i12b_store = StateStore::open(i12b_env.db_path()).unwrap();
    let i12b_job = make_sftp_job(
        &mut i12b_store,
        &i12b_local,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let i12b_shared = Arc::new(Mutex::new(i12b_store));
    let i12b_inner = i12b_env.endpoint(&i12b_job);
    i12b_inner.probe_root().await.unwrap();
    let i12b_wrapped: Arc<dyn StorageEndpoint> = Arc::new(UsurpLeaseDynEndpoint {
        inner: i12b_inner,
        store: Arc::clone(&i12b_shared),
        job_id: i12b_job.job_id.clone(),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    let lease_err = sync_job_with_endpoints(
        Arc::clone(&i12b_shared),
        &i12b_job,
        build_local_ep(&i12b_local, &i12b_job),
        i12b_wrapped,
        SyncOptions::default(),
    )
    .await
    .expect_err("usurped lease during SFTP sync MUST fail with LeaseLost");
    assert!(
        matches!(lease_err, sumsync_runner::RunnerError::LeaseLost { .. }),
        "I12b violation: expected RunnerError::LeaseLost on SFTP, got {lease_err:?}"
    );
    assert!(
        i12b_env.read_served("must_not_sync.txt").is_none(),
        "I12b violation: stale owner mutated SFTP despite LeaseLost"
    );
    i12b_env.server.shutdown();

    env.server.shutdown();
}

struct UsurpLeaseDynEndpoint {
    inner: Arc<dyn StorageEndpoint>,
    store: Arc<Mutex<StateStore>>,
    job_id: String,
    armed: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl StorageEndpoint for UsurpLeaseDynEndpoint {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.inner.capabilities()
    }
    async fn probe_root(&self) -> Result<sumsync_model::RootInfo, sumsync_storage::StorageError> {
        self.inner.probe_root().await
    }
    async fn scan(
        &self,
        cursor: Option<&str>,
    ) -> Result<sumsync_storage::ScanResult, sumsync_storage::StorageError> {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2));
            let _ = self.store.lock().unwrap().acquire_lease(
                &self.job_id,
                "usurper",
                60_000,
                now + 600_000,
            );
        }
        self.inner.scan(cursor).await
    }
    async fn stat(
        &self,
        path: &RelPath,
    ) -> Result<Option<sumsync_model::FileEntry>, sumsync_storage::StorageError> {
        self.inner.stat(path).await
    }
    async fn read_stream(
        &self,
        path: &RelPath,
        offset: u64,
    ) -> Result<sumsync_storage::BoxAsyncRead, sumsync_storage::StorageError> {
        self.inner.read_stream(path, offset).await
    }
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        stream: sumsync_storage::BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        resume_ctx: Option<sumsync_storage::ResumeContext>,
        on_checkpoint: sumsync_storage::CheckpointCallback,
        before_commit: sumsync_storage::PreCommitHook,
    ) -> Result<sumsync_storage::WriteReceipt, sumsync_storage::StorageError> {
        self.inner
            .write_stream(
                op_id,
                path,
                total_size,
                mtime_ms,
                stream,
                expected_target,
                verify,
                resume_ctx,
                on_checkpoint,
                before_commit,
            )
            .await
    }
    async fn create_dir_all(&self, path: &RelPath) -> Result<(), sumsync_storage::StorageError> {
        self.inner.create_dir_all(path).await
    }
    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected: &ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
        self.inner.create_symlink(path, target, expected).await
    }
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        exp_from: &ExpectedEntryState,
        exp_to: &ExpectedEntryState,
    ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
        self.inner
            .move_entry_if_unchanged(from, to, exp_from, exp_to)
            .await
    }
    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), sumsync_storage::StorageError> {
        self.inner.delete_entry_if_unchanged(path, expected).await
    }
    async fn cleanup_temp_files(
        &self,
        op_id_filter: Option<&str>,
    ) -> Result<usize, sumsync_storage::StorageError> {
        self.inner.cleanup_temp_files(op_id_filter).await
    }
    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
        self.inner.compute_hash(path, alg).await
    }
    async fn compute_temp_hash(
        &self,
        op_id: &str,
        target_path: &RelPath,
        alg: sumsync_model::HashAlgorithm,
    ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
        self.inner.compute_temp_hash(op_id, target_path, alg).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_e2e_mitm_host_key_mismatch_fails_closed_without_mutations() {
    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    write_local_with_mtime(&local_dir, "secret.txt", b"must-not-leak", 1_700_000_100);

    // Pin a WRONG ed25519 host key to simulate MITM.
    let mitm_kh = env.state.join("mitm_known_hosts");
    fs::write(
        &mitm_kh,
        format!(
            "[127.0.0.1]:{} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE+6uzKBUV4Y/Z+Z5n2LBEq6rzu1A96J0ZE21IjxMaRw wrong@example\n",
            env.server.port()
        ),
    )
    .unwrap();
    let mut store = StateStore::open(env.db_path()).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let mitm_ep: Arc<dyn StorageEndpoint> = Arc::new(
        SftpEndpoint::new(
            "right",
            SftpEndpointConfig {
                profile_name: PROFILE.to_owned(),
                host: "127.0.0.1".to_owned(),
                port: env.server.port(),
                username: "testuser".to_owned(),
                base_path: Some("/".to_owned()),
                root_path: None,
                auth_method: SftpAuthMethod::Password,
                private_key_path: None,
                known_hosts_policy: KnownHostsPolicy::Strict,
                known_hosts_path: mitm_kh,
                secret_store: env.store.clone(),
            },
        )
        .unwrap()
        .with_job_id(&job.job_id),
    );
    let err = sync_job_with_endpoints(
        Arc::new(Mutex::new(store)),
        &job,
        build_local_ep(&local_dir, &job),
        mitm_ep,
        SyncOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            sumsync_runner::RunnerError::Storage(sumsync_storage::StorageError::PermissionDenied(
                _
            ))
        ),
        "MITM mismatch must fail closed with PermissionDenied, got {err:?}"
    );
    assert!(env.read_served("secret.txt").is_none());
    env.server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn sftp_concurrent_target_edit_between_scan_and_commit_is_preserved() {
    use async_trait::async_trait;
    use sumsync_model::{EndpointCapabilities, FileEntry, RootInfo};
    use sumsync_storage::{
        BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanResult, StorageError,
        WriteReceipt,
    };

    struct EditTargetBeforeWrite {
        inner: Arc<dyn StorageEndpoint>,
        served_path: PathBuf,
        target: RelPath,
        payload: Vec<u8>,
        armed: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl StorageEndpoint for EditTargetBeforeWrite {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.inner.capabilities()
        }
        async fn probe_root(&self) -> Result<RootInfo, StorageError> {
            self.inner.probe_root().await
        }
        async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
            self.inner.scan(cursor).await
        }
        async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
            self.inner.stat(path).await
        }
        async fn read_stream(
            &self,
            path: &RelPath,
            offset: u64,
        ) -> Result<BoxAsyncRead, StorageError> {
            self.inner.read_stream(path, offset).await
        }
        async fn write_stream(
            &self,
            op_id: &str,
            path: &RelPath,
            total_size: u64,
            mtime_ms: i64,
            stream: BoxAsyncRead,
            expected_target: Option<&ExpectedEntryState>,
            verify: VerifyPolicy,
            resume_ctx: Option<ResumeContext>,
            on_checkpoint: CheckpointCallback,
            before_commit: PreCommitHook,
        ) -> Result<WriteReceipt, StorageError> {
            if path == &self.target && self.armed.swap(false, Ordering::SeqCst) {
                fs::write(&self.served_path, &self.payload).unwrap();
            }
            self.inner
                .write_stream(
                    op_id,
                    path,
                    total_size,
                    mtime_ms,
                    stream,
                    expected_target,
                    verify,
                    resume_ctx,
                    on_checkpoint,
                    before_commit,
                )
                .await
        }
        async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
            self.inner.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner.create_symlink(path, target, expected).await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            exp_from: &ExpectedEntryState,
            exp_to: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, exp_from, exp_to)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &ExpectedEntryState,
        ) -> Result<(), StorageError> {
            self.inner.delete_entry_if_unchanged(path, expected).await
        }
        async fn cleanup_temp_files(
            &self,
            op_id_filter: Option<&str>,
        ) -> Result<usize, StorageError> {
            self.inner.cleanup_temp_files(op_id_filter).await
        }
        async fn compute_hash(
            &self,
            path: &RelPath,
            alg: sumsync_model::HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_hash(path, alg).await
        }
        async fn compute_temp_hash(
            &self,
            op_id: &str,
            target_path: &RelPath,
            alg: sumsync_model::HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, StorageError> {
            self.inner.compute_temp_hash(op_id, target_path, alg).await
        }
    }

    let env = SftpTestEnv::new(true).await;
    let local_dir = env.local_path().to_path_buf();
    write_local_with_mtime(&local_dir, "race.txt", b"v1-base", 1_700_000_100);
    let mut store = StateStore::open(env.db_path()).unwrap();
    let job = make_sftp_job(
        &mut store,
        &local_dir,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));
    let left = build_local_ep(&local_dir, &job);
    let inner_right = env.endpoint(&job);
    sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&left),
        Arc::clone(&inner_right),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    write_local_with_mtime(&local_dir, "race.txt", b"v2-local-loser", 1_700_000_500);
    let wrapped: Arc<dyn StorageEndpoint> = Arc::new(EditTargetBeforeWrite {
        inner: inner_right,
        served_path: env.served_path("race.txt"),
        target: rel("race.txt"),
        payload: b"v2-remote-concurrent-winner!".to_vec(),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    let out = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        left,
        wrapped,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        out.actions_skipped_concurrent >= 1 || out.actions_failed >= 1,
        "concurrent Phase1->Phase6 target edit must skip/abort rather than overwrite"
    );
    assert_eq!(
        env.read_served("race.txt").as_deref(),
        Some(&b"v2-remote-concurrent-winner!"[..]),
        "concurrent remote edit between Phase 1 and Phase 6 must NEVER be overwritten"
    );
    env.server.shutdown();
}
