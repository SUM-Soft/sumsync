//! Step 5h: Real-filesystem E2E runner integration suite across Linux (`ext4`), Windows (`NTFS`),
//! and macOS (`APFS`) (`docs/SPEC.md` §13, Invariants I1, I2, I3, I5, I6, I10, I11, I12).
//!
//! Exercises the full `sumsync-runner` pipeline (`OsJobLock` + SQLite `StateStore` + Startup
//! Reconciliation + `LocalEndpoint` + `sumsync-engine` + collision-free versioning & restore)
//! directly against real OS filesystem semantics with zero flaky sleeps and deterministic cleanup.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, CaseFoldingMode, CompareMethod, EndpointCapabilities, EntryKind, ExecutionEvent,
    ExpectedEntryState, HashAlgorithm, JobConfig, JournalStatus, PlanIssueKind, RelPath, Side,
    SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{
    EndpointConfig, EventEmitter, ListVersionsOptions, OsJobLock, RestoreVersionOptions,
    RunnerError, SyncOptions, list_job_versions, plan_job, restore_job_version, sync_endpoints,
    sync_job,
};
use sumsync_state::{
    DEFAULT_LEASE_TTL_MS, JobRecord, NewJob, NewJournalEntry, RunStatus, StateStore,
};
use sumsync_storage::{
    CASE_PREFIX, LocalEndpoint, SWAP_PREFIX, StorageEndpoint, TMP_PREFIX, case_file_name,
    compute_bytes_hash, job_prefix, swap_file_name, temp_file_name,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

static WORKSPACE_SEQ: AtomicU64 = AtomicU64::new(1);

const ENV_CHILD_LOCK_DB: &str = "SUMSYNC_E2E_CHILD_LOCK_DB";
const ENV_CHILD_LOCK_JOB_ID: &str = "SUMSYNC_E2E_CHILD_LOCK_JOB_ID";
const CRASH_TS_MS: i64 = 1_700_000_000_000; // 2023-11-14_22-13-20 UTC
const CRASH_TS_STR: &str = "2023-11-14_22-13-20";

// ============================================================================
// Shared Real-FS Test Harness & Deterministic Cleanup Guards
// ============================================================================

#[derive(Debug)]
struct TempWorkspace {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let seq = WORKSPACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "sumsync-realfs-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let left = root.join("left");
        let right = root.join("right");
        let db_path = root.join("state").join("state.db");
        fs::create_dir_all(&left).expect("create left root");
        fs::create_dir_all(&right).expect("create right root");
        Self {
            root,
            left,
            right,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(
            StateStore::open(&self.db_path).expect("open SQLite state store"),
        ))
    }

    fn create_local_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        config: JobConfig,
    ) -> JobRecord {
        let left_json = EndpointConfig::local(&self.left)
            .to_json()
            .expect("serialize left endpoint");
        let right_json = EndpointConfig::local(&self.right)
            .to_json()
            .expect("serialize right endpoint");
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: name.to_owned(),
                config,
                left_endpoint_json: left_json,
                right_endpoint_json: right_json,
                now_ms: CRASH_TS_MS,
            })
            .expect("create local job")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let extended = LocalEndpoint::to_extended_path(&self.root);
        let _ = fs::remove_dir_all(&extended);
    }
}

/// Deterministic RAII guard that restricts a directory's permissions and unconditionally
/// restores them on `Drop` (including during panic unwinding) so temp cleanup never fails.
#[derive(Debug)]
struct UnreadableDirGuard {
    path: PathBuf,
    armed: bool,
}

impl UnreadableDirGuard {
    #[allow(clippy::unnecessary_wraps)]
    fn lock(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            Self::lock_unix_mode(path, 0o000)
        }
        #[cfg(windows)]
        {
            let output = Command::new("icacls")
                .arg(path)
                .args(["/deny", "*S-1-1-0:(OI)(CI)(R)"])
                .output()
                .expect("invoke icacls /deny");
            assert!(
                output.status.success(),
                "icacls /deny failed (status={}): stdout={}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            Some(Self {
                path: path.to_path_buf(),
                armed: true,
            })
        }
    }

    #[cfg(unix)]
    fn lock_unix_mode(path: &Path, mode: u32) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;

        // Root (uid == 0) bypasses DAC directory permissions on Linux/macOS.
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIPPING unreadable dir barrier test: running as root (uid == 0)");
            return None;
        }
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod unreadable dir");
        Some(Self {
            path: path.to_path_buf(),
            armed: true,
        })
    }
}

impl Drop for UnreadableDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        {
            let _ = Command::new("icacls")
                .arg(&self.path)
                .args(["/remove:d", "*S-1-1-0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Deterministic RAII guard for a spawned child OS process + its stdout reader thread.
///
/// Unconditionally terminates and reaps the child (and joins the reader thread) on `Drop`,
/// preventing orphan processes or Windows open-handle races with [`TempWorkspace::drop`] if
/// any timeout or assertion panics before explicit termination.
#[derive(Debug)]
struct ChildProcessGuard {
    child: Option<std::process::Child>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl ChildProcessGuard {
    const fn new(child: std::process::Child) -> Self {
        Self {
            child: Some(child),
            reader_thread: None,
        }
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn attach_reader(&mut self, handle: std::thread::JoinHandle<()>) {
        self.reader_thread = Some(handle);
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Hard-kill and reap BEFORE dropping `child.stdin` so the child remains blocked on
            // `stdin().read_line` until terminated (`SIGKILL` / `TerminateProcess`) rather than
            // observing EOF and running `OsJobLock::drop` cleanly.
            let _ = child.kill();
            let _ = child.wait();
            drop(child.stdin.take());
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn rp(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn extended_join(base: &Path, rel: &str) -> PathBuf {
    let mut full = LocalEndpoint::to_extended_path(base);
    for seg in rel.split('/') {
        if !seg.is_empty() {
            full.push(seg);
        }
    }
    full
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = extended_join(base, rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, bytes).expect("write test file");
}

fn read_file(base: &Path, rel: &str) -> Vec<u8> {
    let full = extended_join(base, rel);
    fs::read(&full).expect("read test file")
}

fn path_exists_nofollow(base: &Path, rel: &str) -> bool {
    let full = extended_join(base, rel);
    fs::symlink_metadata(&full).is_ok()
}

fn direct_child_names(dir: &Path) -> Vec<String> {
    let ext = LocalEndpoint::to_extended_path(dir);
    let mut names: Vec<String> = fs::read_dir(&ext)
        .expect("read_dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn assert_no_temp_remnants(root: &Path) {
    fn walk(dir: &Path, found: &mut Vec<String>) {
        let ext = LocalEndpoint::to_extended_path(dir);
        let Ok(rd) = fs::read_dir(&ext) else {
            return;
        };
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with(TMP_PREFIX)
                || name.starts_with(SWAP_PREFIX)
                || name.starts_with(CASE_PREFIX)
            {
                found.push(item.path().display().to_string());
            }
            if let Ok(meta) = fs::symlink_metadata(item.path())
                && meta.is_dir()
                && !is_symlink_or_reparse(&meta)
            {
                walk(&item.path(), found);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, &mut found);
    assert!(
        found.is_empty(),
        "expected zero stranded .sumsync.tmp/swap/case remnants under '{}', found: {found:?}",
        root.display()
    );
}

fn collect_events() -> (EventEmitter, mpsc::UnboundedReceiver<ExecutionEvent>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (EventEmitter::from_channel(tx), rx)
}

fn drain_events(rx: &mut mpsc::UnboundedReceiver<ExecutionEvent>) -> Vec<ExecutionEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

async fn assert_idempotent_replan(store: &Arc<Mutex<StateStore>>, job_name: &str) {
    let db_path = {
        let guard = store.lock().unwrap();
        guard
            .db_path()
            .expect("file-backed SQLite store")
            .to_path_buf()
    };
    let cancel = CancellationToken::new();
    let plan_store = StateStore::open(&db_path).expect("open store for plan_job");
    let (_, plan_outcome) = plan_job(
        &plan_store,
        job_name,
        PlanOptions::default(),
        &cancel,
        &EventEmitter::noop(),
    )
    .await
    .expect("idempotent plan_job must succeed");
    assert!(
        plan_outcome.diff_plan.actions.is_empty(),
        "Invariant I1 violated: immediate re-plan produced actions: {:?}",
        plan_outcome.diff_plan.actions
    );
    assert!(
        plan_outcome.diff_plan.conflicts.is_empty(),
        "unexpected conflicts on idempotent re-plan: {:?}",
        plan_outcome.diff_plan.conflicts
    );
    assert!(
        plan_outcome.diff_plan.issues.is_empty(),
        "unexpected issues on idempotent re-plan: {:?}",
        plan_outcome.diff_plan.issues
    );
    assert!(
        plan_outcome.diff_plan.safety_violations.is_empty(),
        "unexpected safety violations on idempotent re-plan: {:?}",
        plan_outcome.diff_plan.safety_violations
    );
}

/// Helper to create an OS symlink in tests; returns `false` ONLY on unprivileged Windows hosts
/// lacking Developer Mode / `SeCreateSymbolicLinkPrivilege` (`ERROR_PRIVILEGE_NOT_HELD`, 1314).
fn try_create_file_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX file symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows symlink E2E assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows file symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

fn try_create_dir_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create POSIX dir symlink");
        true
    }
    #[cfg(windows)]
    {
        match std::os::windows::fs::symlink_dir(target, link) {
            Ok(()) => true,
            Err(err) if err.raw_os_error() == Some(1314) => {
                eprintln!(
                    "SKIPPING Windows dir symlink E2E assertion: ERROR_PRIVILEGE_NOT_HELD (enable Developer Mode or run elevated)"
                );
                false
            }
            Err(err) => panic!(
                "unexpected error creating Windows dir symlink '{}' -> '{}': {err}",
                link.display(),
                target.display()
            ),
        }
    }
}

fn rename_case_two_step(dir: &Path, from_name: &str, to_name: &str) {
    let from = dir.join(from_name);
    let mid = dir.join(format!(".test-case-mid-{}", Uuid::new_v4()));
    let to = dir.join(to_name);
    fs::rename(&from, &mid).expect("step 1 case rename");
    fs::rename(&mid, &to).expect("step 2 case rename");
}

// ============================================================================
// 1. Cross-Platform Real-FS Runner E2E (`ext4`, `NTFS`, `APFS`)
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_sync_job_verify_read_back_durability_versioning_and_idempotency() {
    let ws = TempWorkspace::new("roundtrip-vrb");
    let store = ws.open_store();

    let cfg = JobConfig {
        mode: SyncMode::TwoWay,
        compare_method: CompareMethod::HashIfAvailable,
        verify_policy: VerifyPolicy::VerifyReadBack,
        versioning: VersioningPolicy::default(),
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "realfs-roundtrip", cfg);

    // Phase 1: Initial bidirectional sync with VerifyReadBack.
    write_file(&ws.left, "docs/alpha.txt", b"alpha-v1-verified");
    write_file(
        &ws.left,
        "docs/nested/beta.bin",
        b"\x00\x01\x02beta-payload",
    );
    fs::create_dir_all(ws.left.join("empty_dir")).expect("create empty_dir");
    write_file(&ws.right, "right_only.txt", b"from-right-initial");

    let (emitter, mut rx) = collect_events();
    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            emitter,
            now_ms_override: Some(CRASH_TS_MS),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("initial sync_job with VerifyReadBack must succeed");

    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(r1.actions_failed, 0);
    let events1 = drain_events(&mut rx);
    assert!(events1.iter().any(|e| matches!(
        e,
        ExecutionEvent::LockAcquired {
            fencing_token: 1,
            ..
        }
    )));
    assert!(events1.iter().any(|e| matches!(
        e,
        ExecutionEvent::RunFinished { status, conflicts: 0, .. } if status == "completed"
    )));

    assert_eq!(read_file(&ws.right, "docs/alpha.txt"), b"alpha-v1-verified");
    assert_eq!(
        read_file(&ws.right, "docs/nested/beta.bin"),
        b"\x00\x01\x02beta-payload"
    );
    assert!(ws.right.join("empty_dir").is_dir());
    assert_eq!(read_file(&ws.left, "right_only.txt"), b"from-right-initial");
    assert_no_temp_remnants(&ws.left);
    assert_no_temp_remnants(&ws.right);

    // Baseline has verified Blake3 hashes and stable host file_ids.
    let baseline1 = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let alpha_base = baseline1
        .get(&rp("docs/alpha.txt"))
        .expect("alpha in baseline");
    assert_eq!(
        alpha_base.hash,
        Some(compute_bytes_hash(
            b"alpha-v1-verified",
            HashAlgorithm::Blake3
        ))
    );
    assert!(alpha_base.left_file_id.is_some());
    assert!(alpha_base.right_file_id.is_some());

    let right_only_fid_before = baseline1
        .get(&rp("right_only.txt"))
        .expect("right_only in baseline")
        .right_file_id
        .clone();

    // Invariant I1: Immediate re-plan produces 0 actions.
    assert_idempotent_replan(&store, &job.name).await;

    // Phase 2: Overwrite, zero-byte inode-preserving rename (I5), and delete with versioning.
    write_file(&ws.left, "docs/alpha.txt", b"alpha-v2-longer-payload");
    fs::rename(
        ws.left.join("right_only.txt"),
        ws.left.join("renamed_from_right.txt"),
    )
    .expect("real OS rename on Left");
    fs::remove_file(ws.left.join("docs/nested/beta.bin")).expect("delete beta on Left");

    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("second sync_job must succeed");

    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.actions_failed, 0);
    assert_eq!(
        r2.run.counters.files_moved, 1,
        "rename must execute as zero-byte Move (I5)"
    );
    assert_eq!(r2.run.counters.files_copied, 1);
    assert_eq!(r2.run.counters.files_deleted, 1);

    assert_eq!(
        read_file(&ws.right, "docs/alpha.txt"),
        b"alpha-v2-longer-payload"
    );
    assert!(!path_exists_nofollow(&ws.right, "right_only.txt"));
    assert_eq!(
        read_file(&ws.right, "renamed_from_right.txt"),
        b"from-right-initial"
    );
    assert!(!path_exists_nofollow(&ws.right, "docs/nested/beta.bin"));
    assert_no_temp_remnants(&ws.left);
    assert_no_temp_remnants(&ws.right);

    let baseline2 = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let renamed_base = baseline2
        .get(&rp("renamed_from_right.txt"))
        .expect("renamed entry in baseline");
    assert_eq!(
        renamed_base.right_file_id, right_only_fid_before,
        "real OS Move on Right must preserve file_id (zero-byte rename)"
    );
    assert!(!baseline2.contains_key(&rp("right_only.txt")));
    assert!(!baseline2.contains_key(&rp("docs/nested/beta.bin")));

    assert_idempotent_replan(&store, &job.name).await;

    // Phase 3: List preserved version snapshots & atomically restore with VerifyReadBack.
    let versions = {
        let guard = store.lock().unwrap();
        list_job_versions(&guard, &job.name, &ListVersionsOptions::default())
            .expect("list_job_versions")
    };
    assert!(
        versions
            .snapshots
            .iter()
            .any(|s| s.side == Side::Right && s.rel_path == rp("docs/alpha.txt")),
        "overwritten docs/alpha.txt v1 must be versioned on Right: {:?}",
        versions.snapshots
    );
    assert!(
        versions
            .snapshots
            .iter()
            .any(|s| s.side == Side::Right && s.rel_path == rp("docs/nested/beta.bin")),
        "deleted docs/nested/beta.bin must be versioned on Right: {:?}",
        versions.snapshots
    );

    let mut restore_alpha = RestoreVersionOptions::new(rp("docs/alpha.txt"));
    restore_alpha.side = Some(Side::Right);
    restore_alpha.overwrite = true;
    restore_alpha.now_ms_override = Some(CRASH_TS_MS + 20_000);
    let alpha_restored = restore_job_version(Arc::clone(&store), &job.name, restore_alpha)
        .await
        .expect("restore docs/alpha.txt v1 on Right");
    assert!(alpha_restored.overwritten);
    assert!(alpha_restored.preserved_existing_path.is_some());
    assert!(alpha_restored.original_snapshot_intact);
    assert_eq!(read_file(&ws.right, "docs/alpha.txt"), b"alpha-v1-verified");

    let mut restore_beta = RestoreVersionOptions::new(rp("docs/nested/beta.bin"));
    restore_beta.side = Some(Side::Right);
    restore_beta.now_ms_override = Some(CRASH_TS_MS + 21_000);
    let _beta_restored = restore_job_version(Arc::clone(&store), &job.name, restore_beta)
        .await
        .expect("restore deleted docs/nested/beta.bin on Right");
    assert_eq!(
        read_file(&ws.right, "docs/nested/beta.bin"),
        b"\x00\x01\x02beta-payload"
    );

    // Sync restored versions back to Left and confirm clean convergence (I1).
    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 30_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("post-restore sync_job succeeds");
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(r3.actions_failed, 0);
    assert_eq!(read_file(&ws.left, "docs/alpha.txt"), b"alpha-v1-verified");
    assert_eq!(
        read_file(&ws.left, "docs/nested/beta.bin"),
        b"\x00\x01\x02beta-payload"
    );
    assert_no_temp_remnants(&ws.left);
    assert_no_temp_remnants(&ws.right);
    assert_idempotent_replan(&store, &job.name).await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_startup_reconciliation_tmp_swap_case_and_replace_subtree_crashes() {
    // ------------------------------------------------------------------------
    // Subtest A: Stranded `.sumsync.tmp.<job8>.<op_id>` (Case B uncommitted +
    // Case A dual-write committed + foreign-job `.sumsync.tmp.*` & `.sumsync.swap.*` isolation)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("reconcile-tmp");
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "reconcile-tmp-job", cfg);
        let job8 = job_prefix(&job.job_id);

        write_file(&ws.left, "keep.txt", b"v1-keep");
        write_file(&ws.left, "dual.txt", b"v1-dual");
        let init = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial sync");
        assert_eq!(init.run.status, RunStatus::Completed);

        // Mutate both files on Left.
        write_file(&ws.left, "keep.txt", b"v2-keep-updated");
        write_file(&ws.left, "dual.txt", b"v2-dual-committed");

        let left_ep = LocalEndpoint::new("left", &ws.left)
            .unwrap()
            .with_job_id(&job.job_id);
        let right_ep = LocalEndpoint::new("right", &ws.right)
            .unwrap()
            .with_job_id(&job.job_id);

        let left_keep = left_ep.stat(&rp("keep.txt")).await.unwrap().unwrap();
        let right_keep = right_ep.stat(&rp("keep.txt")).await.unwrap().unwrap();
        let left_dual = left_ep.stat(&rp("dual.txt")).await.unwrap().unwrap();
        let right_dual_pre = right_ep.stat(&rp("dual.txt")).await.unwrap().unwrap();

        // Simulate Case B crash for `keep.txt`: target untouched, stranded `.sumsync.tmp.<job8>.op-tmp-b`.
        let op_tmp_b = "op-tmp-b";
        write_file(
            &ws.right,
            &temp_file_name(&job8, op_tmp_b),
            b"partial-uncommitted",
        );

        // Simulate Case A dual-write crash for `dual.txt`: target bytes committed on disk + stranded
        // `.sumsync.tmp.<job8>.op-tmp-a` + pre-commit `expected_hash` persisted in journal.
        let op_tmp_a = "op-tmp-a";
        write_file(&ws.right, "dual.txt", b"v2-dual-committed");
        write_file(
            &ws.right,
            &temp_file_name(&job8, op_tmp_a),
            b"stale-temp-after-commit",
        );

        // Drop a foreign-job temp file and an unmatched `.sumsync.swap.*` file: generic
        // `cleanup_temp_files` MUST NEVER remove either of these!
        let foreign_tmp = temp_file_name(&job_prefix("foreign-job-999"), "op-other");
        let unmatched_swap = swap_file_name(&job8, "unmatched-swap");
        write_file(&ws.right, &foreign_tmp, b"other-job-inflight");
        write_file(&ws.right, &unmatched_swap, b"never-delete-swap");

        let dual_hash = compute_bytes_hash(b"v2-dual-committed", HashAlgorithm::Blake3);
        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(
                    &job.job_id,
                    "crashed-tmp-owner",
                    DEFAULT_LEASE_TTL_MS,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .start_sync_run(
                    &lease,
                    "run-crash-tmp",
                    RunStatus::Running,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[
                        NewJournalEntry {
                            run_id: "run-crash-tmp".to_owned(),
                            op_index: 0,
                            op_id: op_tmp_b.to_owned(),
                            action_group_id: None,
                            resumed_from_op_id: None,
                            rel_path: rp("keep.txt"),
                            action: Action::Copy {
                                from: Side::Left,
                                to: Side::Right,
                                path: rp("keep.txt"),
                                expected_target: ExpectedEntryState::from_entry(&right_keep),
                                action_group_id: None,
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&left_keep)),
                            target_pre_state: Some(ExpectedEntryState::from_entry(&right_keep)),
                            expected_size: Some(left_keep.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: left_keep.size,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                        NewJournalEntry {
                            run_id: "run-crash-tmp".to_owned(),
                            op_index: 1,
                            op_id: op_tmp_a.to_owned(),
                            action_group_id: None,
                            resumed_from_op_id: None,
                            rel_path: rp("dual.txt"),
                            action: Action::Copy {
                                from: Side::Left,
                                to: Side::Right,
                                path: rp("dual.txt"),
                                expected_target: ExpectedEntryState::from_entry(&right_dual_pre),
                                action_group_id: None,
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&left_dual)),
                            target_pre_state: Some(ExpectedEntryState::from_entry(&right_dual_pre)),
                            expected_size: Some(left_dual.size),
                            expected_hash: Some(dual_hash.clone()),
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: left_dual.size,
                            total_bytes: left_dual.size,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                    ],
                )
                .unwrap();
            // Leave SQLite lease unreleased to exercise crash takeover too!
        }

        let (emitter, mut rx) = collect_events();
        let rec = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                emitter,
                now_ms_override: Some(CRASH_TS_MS + 5_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("recovery sync_job for stranded .sumsync.tmp.* succeeds");

        assert_eq!(rec.run.status, RunStatus::Completed);
        assert_eq!(rec.actions_failed, 0);
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 1,
                aborted: 1,
                failed: 0,
                ..
            }
        )));
        // Case A reconciled `dual.txt` without re-copying; fresh plan copied ONLY `keep.txt`!
        assert_eq!(rec.run.counters.files_copied, 1);
        assert_eq!(read_file(&ws.right, "keep.txt"), b"v2-keep-updated");
        assert_eq!(read_file(&ws.right, "dual.txt"), b"v2-dual-committed");

        // Job-scoped `.sumsync.tmp.<job8>.*` files removed; foreign temp & `.sumsync.swap.*` preserved.
        assert!(!path_exists_nofollow(
            &ws.right,
            &temp_file_name(&job8, op_tmp_b)
        ));
        assert!(!path_exists_nofollow(
            &ws.right,
            &temp_file_name(&job8, op_tmp_a)
        ));
        assert!(
            path_exists_nofollow(&ws.right, &foreign_tmp),
            "cleanup_temp_files must NEVER delete another job's .sumsync.tmp.*"
        );
        assert!(
            path_exists_nofollow(&ws.right, &unmatched_swap),
            "cleanup_temp_files must NEVER delete .sumsync.swap.*"
        );

        // Remove scratch foreign/unmatched files and confirm clean I1 idempotency.
        fs::remove_file(ws.right.join(&foreign_tmp)).unwrap();
        fs::remove_file(ws.right.join(&unmatched_swap)).unwrap();
        assert_no_temp_remnants(&ws.right);
        assert_idempotent_replan(&store, &job.name).await;
    }

    // ------------------------------------------------------------------------
    // Subtest B: Stranded `.sumsync.swap.<job8>.<op_id>` (interrupted swap cycle on disk)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("reconcile-swap");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "reconcile-swap-job", JobConfig::default());
        let job8 = job_prefix(&job.job_id);

        write_file(&ws.left, "a.txt", b"payload-A");
        write_file(&ws.left, "b.txt", b"payload-B");
        let init = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial swap seed sync");
        assert_eq!(init.run.status, RunStatus::Completed);

        // Swap `a.txt <-> b.txt` on Left (preserving real OS file_ids).
        let mid_left = ws.left.join(".tmp-swap-seed");
        fs::rename(ws.left.join("a.txt"), &mid_left).unwrap();
        fs::rename(ws.left.join("b.txt"), ws.left.join("a.txt")).unwrap();
        fs::rename(&mid_left, ws.left.join("b.txt")).unwrap();

        let right_ep = LocalEndpoint::new("right", &ws.right)
            .unwrap()
            .with_job_id(&job.job_id);
        let ra = right_ep.stat(&rp("a.txt")).await.unwrap().unwrap();
        let rb = right_ep.stat(&rp("b.txt")).await.unwrap().unwrap();

        let swap1 = rp(&swap_file_name(&job8, "s1"));
        let swap2 = rp(&swap_file_name(&job8, "s2"));
        right_ep
            .move_entry_if_unchanged(
                &rp("a.txt"),
                &swap1,
                &ExpectedEntryState::from_entry(&ra),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        right_ep
            .move_entry_if_unchanged(
                &rp("b.txt"),
                &swap2,
                &ExpectedEntryState::from_entry(&rb),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(
                    &job.job_id,
                    "crash-swap",
                    DEFAULT_LEASE_TTL_MS,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .start_sync_run(
                    &lease,
                    "run-crash-swap",
                    RunStatus::Running,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[
                        NewJournalEntry {
                            run_id: "run-crash-swap".to_owned(),
                            op_index: 0,
                            op_id: "op-s1-leg1".to_owned(),
                            action_group_id: Some("grp-s1".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: swap1.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: rp("a.txt"),
                                to: swap1.clone(),
                                kind: EntryKind::File,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&ra),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s1".to_owned()),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(ra.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                        NewJournalEntry {
                            run_id: "run-crash-swap".to_owned(),
                            op_index: 1,
                            op_id: "op-s2-leg1".to_owned(),
                            action_group_id: Some("grp-s2".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: swap2.clone(),
                            action: Action::Move {
                                side: Side::Right,
                                from: rp("b.txt"),
                                to: swap2.clone(),
                                kind: EntryKind::File,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&rb),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s2".to_owned()),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(rb.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                        NewJournalEntry {
                            run_id: "run-crash-swap".to_owned(),
                            op_index: 2,
                            op_id: "op-s1-leg2".to_owned(),
                            action_group_id: Some("grp-s1".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("b.txt"),
                            action: Action::Move {
                                side: Side::Right,
                                from: swap1.clone(),
                                to: rp("b.txt"),
                                kind: EntryKind::File,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&ra),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s1".to_owned()),
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&ra)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(ra.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                        NewJournalEntry {
                            run_id: "run-crash-swap".to_owned(),
                            op_index: 3,
                            op_id: "op-s2-leg2".to_owned(),
                            action_group_id: Some("grp-s2".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("a.txt"),
                            action: Action::Move {
                                side: Side::Right,
                                from: swap2.clone(),
                                to: rp("a.txt"),
                                kind: EntryKind::File,
                                case_only: false,
                                expected_source: ExpectedEntryState::from_entry(&rb),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-s2".to_owned()),
                            },
                            status: JournalStatus::Pending,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&rb)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(rb.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS + 100,
                        },
                    ],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        let rec = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 5_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("recovery sync_job for stranded .sumsync.swap.* succeeds");

        assert_eq!(rec.run.status, RunStatus::Completed);
        assert_eq!(rec.actions_failed, 0);
        assert_eq!(read_file(&ws.right, "a.txt"), b"payload-B");
        assert_eq!(read_file(&ws.right, "b.txt"), b"payload-A");
        assert_no_temp_remnants(&ws.right);
        assert_idempotent_replan(&store, &job.name).await;
    }

    // ------------------------------------------------------------------------
    // Subtest C: Stranded `.sumsync.case.<job8>.<op_id>` (interrupted 2-step case-only rename)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("reconcile-case");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "reconcile-case-job", JobConfig::default());
        let job8 = job_prefix(&job.job_id);

        write_file(&ws.left, "report.txt", b"case-only-recovery-payload");
        let init = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial case seed sync");
        assert_eq!(init.run.status, RunStatus::Completed);

        rename_case_two_step(&ws.left, "report.txt", "Report.txt");

        let right_probe = LocalEndpoint::new("right", &ws.right)
            .unwrap()
            .with_job_id(&job.job_id);
        let _ = right_probe.probe_root().await.unwrap();
        let native_two_step_case = !right_probe.capabilities().supports_case_only_rename;

        let r_old = right_probe.stat(&rp("report.txt")).await.unwrap().unwrap();
        let op_case = "op-case-crash";
        let case_temp = rp(&case_file_name(&job8, op_case));
        right_probe
            .move_entry_if_unchanged(
                &rp("report.txt"),
                &case_temp,
                &ExpectedEntryState::from_entry(&r_old),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(
                    &job.job_id,
                    "crash-case",
                    DEFAULT_LEASE_TTL_MS,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .start_sync_run(
                    &lease,
                    "run-crash-case",
                    RunStatus::Running,
                    CRASH_TS_MS + 100,
                )
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[NewJournalEntry {
                        run_id: "run-crash-case".to_owned(),
                        op_index: 0,
                        op_id: op_case.to_owned(),
                        action_group_id: None,
                        resumed_from_op_id: None,
                        rel_path: rp("Report.txt"),
                        action: Action::Move {
                            side: Side::Right,
                            from: rp("report.txt"),
                            to: rp("Report.txt"),
                            kind: EntryKind::File,
                            case_only: true,
                            expected_source: ExpectedEntryState::from_entry(&r_old),
                            expected_target: ExpectedEntryState::absent(),
                            action_group_id: None,
                        },
                        status: JournalStatus::InProgress,
                        source_pre_state: Some(ExpectedEntryState::from_entry(&r_old)),
                        target_pre_state: Some(ExpectedEntryState::absent()),
                        expected_size: Some(r_old.size),
                        expected_hash: None,
                        upload_session_url_enc: None,
                        session_expires_ms: None,
                        bytes_transferred: 0,
                        total_bytes: 0,
                        last_error: None,
                        updated_at_ms: CRASH_TS_MS + 100,
                    }],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        let (emitter, mut rx) = collect_events();
        let rec = if native_two_step_case {
            // Windows NTFS & case-insensitive macOS APFS run natively via `sync_job`.
            sync_job(
                Arc::clone(&store),
                &job.name,
                SyncOptions {
                    emitter,
                    now_ms_override: Some(CRASH_TS_MS + 5_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("native sync_job recovers stranded .sumsync.case.*")
        } else {
            // On case-sensitive ext4 / case-sensitive APFS, exercise the exact same real-disk
            // LocalEndpoint with `!supports_case_only_rename` capabilities via `sync_endpoints`.
            let left_ep = Arc::new(
                LocalEndpoint::new("left", &ws.left)
                    .unwrap()
                    .with_job_id(&job.job_id)
                    .with_capabilities(EndpointCapabilities::windows_ntfs()),
            );
            let right_ep = Arc::new(
                LocalEndpoint::new("right", &ws.right)
                    .unwrap()
                    .with_job_id(&job.job_id)
                    .with_capabilities(EndpointCapabilities::windows_ntfs()),
            );
            sync_endpoints(
                Arc::clone(&store),
                &job,
                left_ep,
                right_ep,
                SyncOptions {
                    emitter,
                    now_ms_override: Some(CRASH_TS_MS + 5_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("real-disk sync_endpoints recovers stranded .sumsync.case.*")
        };

        assert_eq!(rec.run.status, RunStatus::Completed);
        assert_eq!(rec.actions_failed, 0);
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 1,
                failed: 0,
                ..
            }
        )));
        assert!(
            rec.plan.actions.is_empty(),
            "Pre-Step must complete .sumsync.case.* -> Report.txt and commit baseline before scan"
        );
        assert_eq!(direct_child_names(&ws.right), vec!["Report.txt".to_owned()]);
        assert_eq!(
            read_file(&ws.right, "Report.txt"),
            b"case-only-recovery-payload"
        );
        assert_no_temp_remnants(&ws.right);

        let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert!(base.contains_key(&rp("Report.txt")));
        assert!(!base.contains_key(&rp("report.txt")));
        assert_idempotent_replan(&store, &job.name).await;
    }

    // ------------------------------------------------------------------------
    // Subtest D: Mid-group `ReplaceSubtree + Copy` real-disk crashes (Case B & Case A)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("reconcile-replace-subtree");
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            versioning: VersioningPolicy::default(),
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "reconcile-rs-job", cfg);
        let job8 = job_prefix(&job.job_id);

        // Seed two directories (`item/` for Case B mid-group crash, `box/` for Case A dual-write crash).
        write_file(&ws.left, "item/one.txt", b"old-item-one");
        write_file(&ws.left, "item/sub/two.txt", b"old-item-two");
        write_file(&ws.left, "box/k.txt", b"old-box-k");
        let init = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial ReplaceSubtree seed sync");
        assert_eq!(init.run.status, RunStatus::Completed);

        // Replace both directories with regular files on Left.
        fs::remove_dir_all(ws.left.join("item")).unwrap();
        write_file(&ws.left, "item", b"replacement-item-file");
        fs::remove_dir_all(ws.left.join("box")).unwrap();
        write_file(&ws.left, "box", b"replacement-box-file");

        let left_ep = LocalEndpoint::new("left", &ws.left)
            .unwrap()
            .with_job_id(&job.job_id);
        let right_ep = LocalEndpoint::new("right", &ws.right)
            .unwrap()
            .with_job_id(&job.job_id);

        let left_item_file = left_ep.stat(&rp("item")).await.unwrap().unwrap();
        let right_item_dir = right_ep.stat(&rp("item")).await.unwrap().unwrap();
        let left_box_file = left_ep.stat(&rp("box")).await.unwrap().unwrap();
        let right_box_dir = right_ep.stat(&rp("box")).await.unwrap().unwrap();

        // Case B mid-group crash for `item`: Step 1 (`ReplaceSubtree`) moved `right/item/` to
        // `.sumsync-versions/<ts>_run-crash-rs/op-rs-1/item/`, Step 2 (`Copy`) crashed leaving
        // `.sumsync.tmp.<job8>.op-rs-2` and a vacant `right/item` slot.
        let run_crash_id = "run-crash-rs";
        let op_rs_1 = "op-rs-1";
        let op_rs_2 = "op-rs-2";
        let item_ver_dest = rp(&format!(
            ".sumsync-versions/{CRASH_TS_STR}_{run_crash_id}/{op_rs_1}/item"
        ));
        right_ep
            .create_dir_all(&item_ver_dest.parent().unwrap())
            .await
            .unwrap();
        right_ep
            .move_entry_if_unchanged(
                &rp("item"),
                &item_ver_dest,
                &ExpectedEntryState::from_entry(&right_item_dir),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        write_file(
            &ws.right,
            &temp_file_name(&job8, op_rs_2),
            b"partial-item-copy",
        );

        // Case A dual-write crash for `box`: BOTH Step 1 (`ReplaceSubtree` -> versions) AND Step 2
        // (`Copy` -> `right/box`) landed on real disk before SQLite ack!
        let op_box_replace = "op-box-1";
        let op_box_copy = "op-box-2";
        let box_ver_dest = rp(&format!(
            ".sumsync-versions/{CRASH_TS_STR}_{run_crash_id}/{op_box_replace}/box"
        ));
        right_ep
            .create_dir_all(&box_ver_dest.parent().unwrap())
            .await
            .unwrap();
        right_ep
            .move_entry_if_unchanged(
                &rp("box"),
                &box_ver_dest,
                &ExpectedEntryState::from_entry(&right_box_dir),
                &ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        write_file(&ws.right, "box", b"replacement-box-file");
        write_file(
            &ws.right,
            &temp_file_name(&job8, op_box_copy),
            b"leftover-tmp-after-rename",
        );
        let box_hash = compute_bytes_hash(b"replacement-box-file", HashAlgorithm::Blake3);

        {
            let mut guard = store.lock().unwrap();
            let lease = guard
                .acquire_lease(
                    &job.job_id,
                    "crash-rs-owner",
                    DEFAULT_LEASE_TTL_MS,
                    CRASH_TS_MS,
                )
                .unwrap();
            guard
                .start_sync_run(&lease, run_crash_id, RunStatus::Running, CRASH_TS_MS)
                .unwrap();
            guard
                .insert_journal_entries(
                    &lease,
                    &[
                        NewJournalEntry {
                            run_id: run_crash_id.to_owned(),
                            op_index: 0,
                            op_id: op_rs_1.to_owned(),
                            action_group_id: Some("grp-item".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("item"),
                            action: Action::ReplaceSubtree {
                                target_side: Side::Right,
                                path: rp("item"),
                                descendants_deepest_first: vec![
                                    (rp("item/sub/two.txt"), EntryKind::File),
                                    (rp("item/sub"), EntryKind::Directory),
                                    (rp("item/one.txt"), EntryKind::File),
                                ],
                                replacement_kind: EntryKind::File,
                                action_group_id: "grp-item".to_owned(),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: None,
                            target_pre_state: Some(ExpectedEntryState::from_entry(&right_item_dir)),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS,
                        },
                        NewJournalEntry {
                            run_id: run_crash_id.to_owned(),
                            op_index: 1,
                            op_id: op_rs_2.to_owned(),
                            action_group_id: Some("grp-item".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("item"),
                            action: Action::Copy {
                                from: Side::Left,
                                to: Side::Right,
                                path: rp("item"),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-item".to_owned()),
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&left_item_file)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(left_item_file.size),
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: left_item_file.size,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS,
                        },
                        NewJournalEntry {
                            run_id: run_crash_id.to_owned(),
                            op_index: 2,
                            op_id: op_box_replace.to_owned(),
                            action_group_id: Some("grp-box".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("box"),
                            action: Action::ReplaceSubtree {
                                target_side: Side::Right,
                                path: rp("box"),
                                descendants_deepest_first: vec![(rp("box/k.txt"), EntryKind::File)],
                                replacement_kind: EntryKind::File,
                                action_group_id: "grp-box".to_owned(),
                            },
                            status: JournalStatus::Done,
                            source_pre_state: None,
                            target_pre_state: Some(ExpectedEntryState::from_entry(&right_box_dir)),
                            expected_size: None,
                            expected_hash: None,
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: 0,
                            total_bytes: 0,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS,
                        },
                        NewJournalEntry {
                            run_id: run_crash_id.to_owned(),
                            op_index: 3,
                            op_id: op_box_copy.to_owned(),
                            action_group_id: Some("grp-box".to_owned()),
                            resumed_from_op_id: None,
                            rel_path: rp("box"),
                            action: Action::Copy {
                                from: Side::Left,
                                to: Side::Right,
                                path: rp("box"),
                                expected_target: ExpectedEntryState::absent(),
                                action_group_id: Some("grp-box".to_owned()),
                            },
                            status: JournalStatus::InProgress,
                            source_pre_state: Some(ExpectedEntryState::from_entry(&left_box_file)),
                            target_pre_state: Some(ExpectedEntryState::absent()),
                            expected_size: Some(left_box_file.size),
                            expected_hash: Some(box_hash),
                            upload_session_url_enc: None,
                            session_expires_ms: None,
                            bytes_transferred: left_box_file.size,
                            total_bytes: left_box_file.size,
                            last_error: None,
                            updated_at_ms: CRASH_TS_MS,
                        },
                    ],
                )
                .unwrap();
            guard.release_lease(&lease).unwrap();
        }

        let (emitter, mut rx) = collect_events();
        let rec = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                emitter,
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("recovery sync_job for mid-group ReplaceSubtree + Copy succeeds");

        assert_eq!(rec.run.status, RunStatus::Completed);
        assert_eq!(rec.actions_failed, 0);
        assert!(rec.plan.conflicts.is_empty(), "zero false conflicts (I3)");

        let events = drain_events(&mut rx);
        assert!(events.iter().any(|e| matches!(
            e,
            ExecutionEvent::ReconciliationCompleted {
                reconciled: 1,
                aborted: 1,
                failed: 0,
                ..
            }
        )));
        // `box` was reconciled atomically (Case A -> 0 fresh copies), while `item` was restored
        // (Case B) and then cleanly replaced by fresh `ReplaceSubtree + Copy` (1 fresh copy)!
        assert_eq!(rec.run.counters.files_copied, 1);

        assert!(ws.right.join("item").is_file());
        assert_eq!(read_file(&ws.right, "item"), b"replacement-item-file");
        assert!(ws.right.join("box").is_file());
        assert_eq!(read_file(&ws.right, "box"), b"replacement-box-file");
        assert_no_temp_remnants(&ws.right);

        let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert_eq!(base.get(&rp("item")).unwrap().kind, EntryKind::File);
        assert!(!base.contains_key(&rp("item/one.txt")));
        assert!(!base.contains_key(&rp("item/sub/two.txt")));
        assert_eq!(base.get(&rp("box")).unwrap().kind, EntryKind::File);
        assert!(!base.contains_key(&rp("box/k.txt")));

        // Replaced subtrees for both `item/` and `box/` are safely preserved in `.sumsync-versions`.
        let versions = {
            let guard = store.lock().unwrap();
            list_job_versions(&guard, &job.name, &ListVersionsOptions::default()).unwrap()
        };
        assert!(
            versions
                .snapshots
                .iter()
                .any(|s| s.rel_path == rp("item/one.txt"))
        );
        assert!(
            versions
                .snapshots
                .iter()
                .any(|s| s.rel_path == rp("item/sub/two.txt"))
        );
        assert!(
            versions
                .snapshots
                .iter()
                .any(|s| s.rel_path == rp("box/k.txt"))
        );

        assert_idempotent_replan(&store, &job.name).await;
    }
}

/// Ignored helper invoked as a real child OS process by
/// [`real_fs_two_process_and_dual_handle_os_lock_contention_and_stale_lease_takeover`].
#[test]
#[ignore = "helper spawned as child OS process by real_fs_two_process_and_dual_handle_os_lock_contention_and_stale_lease_takeover"]
fn child_process_lock_holder_helper() {
    let Ok(db_path) = std::env::var(ENV_CHILD_LOCK_DB) else {
        return;
    };
    let Ok(job_id) = std::env::var(ENV_CHILD_LOCK_JOB_ID) else {
        return;
    };

    let mut store = StateStore::open(Path::new(&db_path)).expect("child open SQLite state store");
    let _os_lock = OsJobLock::acquire_for_store(&store, &job_id)
        .expect("child acquire OsJobLock")
        .expect("file-backed store must yield OsJobLock");

    // Acquire a fresh SQLite lease with a long TTL (60s) and deliberately keep it unreleased so
    // killing this child tests instant kernel lock release + stale SQLite lease superseding.
    let lease = store
        .acquire_lease(&job_id, "child-proc-owner", 60_000, CRASH_TS_MS + 5_000)
        .expect("child acquire SQLite lease");

    println!("LOCKED:{}", lease.fencing_token);
    std::io::stdout().flush().expect("flush LOCKED handshake");

    // Block deterministically on stdin until parent terminates or closes the pipe (zero sleeps).
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_two_process_and_dual_handle_os_lock_contention_and_stale_lease_takeover() {
    let ws = TempWorkspace::new("two-proc-lock");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "lock-contention-job", JobConfig::default());

    write_file(&ws.left, "first.txt", b"initial-lock-payload");

    // Part 1: Dual-handle in-process OsJobLock contention blocks sync_job before touching SQLite.
    let handle1 = {
        let guard = store.lock().unwrap();
        OsJobLock::acquire_for_store(&guard, &job.job_id)
            .expect("handle 1 acquires OsJobLock")
            .expect("file-backed DB yields OsJobLock")
    };
    assert!(handle1.path().exists());

    {
        let guard = store.lock().unwrap();
        let err = OsJobLock::acquire_for_store(&guard, &job.job_id).unwrap_err();
        assert!(
            matches!(err, RunnerError::JobAlreadyRunning { ref job_id } if job_id == &job.job_id),
            "dual handle must fail with JobAlreadyRunning, got {err:?}"
        );
    }

    let sync_err = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(sync_err, RunnerError::JobAlreadyRunning { ref job_id } if job_id == &job.job_id),
        "sync_job must fail with JobAlreadyRunning while OS lock is held, got {sync_err:?}"
    );
    assert!(
        store
            .lock()
            .unwrap()
            .get_job_lock(&job.job_id)
            .unwrap()
            .is_none(),
        "blocked sync_job must NOT touch SQLite job_locks"
    );

    // Release handle 1, leave a dangling unexpired SQLite lease (simulating crashed holder whose
    // OS lock already vanished), and confirm immediate superseding without waiting lease_ttl_ms.
    drop(handle1);
    {
        let mut guard = store.lock().unwrap();
        let stale = guard
            .acquire_lease(&job.job_id, "dead-local-owner", 60_000, CRASH_TS_MS)
            .unwrap();
        assert_eq!(stale.fencing_token, 1);
    }

    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 100),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync_job must supersede stale SQLite lease immediately once OS lock is free");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(r1.run.fencing_token, 2);
    assert_eq!(read_file(&ws.right, "first.txt"), b"initial-lock-payload");
    let lock_after_r1 = store
        .lock()
        .unwrap()
        .get_job_lock(&job.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(lock_after_r1.fencing_token, 2);
    assert!(lock_after_r1.owner_id.is_none());

    // Part 2: Real two-process OS exclusive lock contention (`flock` / `LockFileEx`) +
    // crash-kill recovery of an unexpired SQLite lease.
    let exe = std::env::current_exe().expect("resolve current integration test binary");
    let mut child_guard = ChildProcessGuard::new(
        Command::new(exe)
            .args([
                "--exact",
                "child_process_lock_holder_helper",
                "--ignored",
                "--nocapture",
            ])
            .env(ENV_CHILD_LOCK_DB, &ws.db_path)
            .env(ENV_CHILD_LOCK_JOB_ID, &job.job_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child lock holder process"),
    );

    let child_stdout = child_guard.take_stdout().expect("capture child stdout");
    let (ready_tx, ready_rx) = std_mpsc::channel();
    child_guard.attach_reader(std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Some(tok_str) = line.trim().strip_prefix("LOCKED:") {
                let _ = ready_tx.send(tok_str.parse::<i64>().expect("valid fencing token"));
                break;
            }
            line.clear();
        }
    }));

    let child_token = ready_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("child process must acquire lock and signal LOCKED within timeout");
    assert_eq!(
        child_token, 3,
        "child process must have advanced fencing_token to 3"
    );

    // While child process holds real kernel OS lock: parent OsJobLock & sync_job MUST fail immediately.
    {
        let guard = store.lock().unwrap();
        let err = OsJobLock::acquire_for_store(&guard, &job.job_id).unwrap_err();
        assert!(
            matches!(err, RunnerError::JobAlreadyRunning { ref job_id } if job_id == &job.job_id),
            "parent OsJobLock must fail while child process holds kernel lock, got {err:?}"
        );
    }
    let parent_err = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(parent_err, RunnerError::JobAlreadyRunning { ref job_id } if job_id == &job.job_id),
        "parent sync_job must fail with JobAlreadyRunning while child process holds lock, got {parent_err:?}"
    );

    // Confirm SQLite fencing_token stayed untouched at 3 with child's owner_id.
    let lock_during_child = store
        .lock()
        .unwrap()
        .get_job_lock(&job.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(lock_during_child.fencing_token, 3);
    assert_eq!(
        lock_during_child.owner_id.as_deref(),
        Some("child-proc-owner")
    );

    // Simulate hard crash (`SIGKILL` / `TerminateProcess`) of the child process while its 60s
    // SQLite lease is still unexpired.
    child_guard.kill_and_wait();

    // Parent immediately runs sync_job (zero wait for 60s TTL): kernel released OS lock ->
    // Layer 2 supersedes dead child's SQLite lease (`fencing_token` 3 -> 4) -> sync converges!
    write_file(&ws.left, "after_crash.txt", b"post-child-crash-payload");
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 5_100),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("parent sync_job must immediately take over after child crash");

    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.run.fencing_token, 4);
    assert_eq!(
        read_file(&ws.right, "after_crash.txt"),
        b"post-child-crash-payload"
    );
    let lock_after_r2 = store
        .lock()
        .unwrap()
        .get_job_lock(&job.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(lock_after_r2.fencing_token, 4);
    assert!(lock_after_r2.owner_id.is_none());

    assert_idempotent_replan(&store, &job.name).await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_symlink_policies_skip_follow_preserve_without_root_escape() {
    // ------------------------------------------------------------------------
    // Part A: SymlinkPolicy::Skip (contained & escaping symlinks never synced or escaped)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("sym-skip");
        let outside_file = ws.root.join("outside_secret.txt");
        let outside_dir = ws.root.join("left_outside");
        fs::write(&outside_file, b"OUTSIDE-SECRET-FILE").unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("escape_secret.txt"), b"OUTSIDE-SECRET-DIR").unwrap();

        write_file(&ws.left, "normal.txt", b"normal-payload");
        write_file(&ws.left, "real_dir/child.txt", b"child-payload");

        if !try_create_file_symlink(&ws.left.join("link_inside.txt"), Path::new("normal.txt")) {
            return;
        }
        assert!(try_create_file_symlink(
            &ws.left.join("link_escape.txt"),
            &outside_file
        ));
        assert!(try_create_dir_symlink(
            &ws.left.join("dir_link_inside"),
            Path::new("real_dir")
        ));
        assert!(try_create_dir_symlink(
            &ws.left.join("dir_link_escape"),
            &outside_dir
        ));

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Skip,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "sym-skip-job", cfg);

        let r = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("SymlinkPolicy::Skip sync_job succeeds");

        assert_eq!(r.run.status, RunStatus::Completed);
        assert_eq!(r.actions_failed, 0);
        assert_eq!(read_file(&ws.right, "normal.txt"), b"normal-payload");
        assert_eq!(read_file(&ws.right, "real_dir/child.txt"), b"child-payload");
        assert!(!path_exists_nofollow(&ws.right, "link_inside.txt"));
        assert!(!path_exists_nofollow(&ws.right, "link_escape.txt"));
        assert!(!path_exists_nofollow(&ws.right, "dir_link_inside"));
        assert!(!path_exists_nofollow(&ws.right, "dir_link_escape"));
        assert_eq!(fs::read(&outside_file).unwrap(), b"OUTSIDE-SECRET-FILE");
        assert_eq!(
            fs::read(outside_dir.join("escape_secret.txt")).unwrap(),
            b"OUTSIDE-SECRET-DIR"
        );

        let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert!(base.contains_key(&rp("normal.txt")));
        assert!(base.contains_key(&rp("real_dir/child.txt")));
        assert!(!base.contains_key(&rp("link_inside.txt")));
        assert!(!base.contains_key(&rp("link_escape.txt")));
        assert_idempotent_replan(&store, &job.name).await;
    }

    // ------------------------------------------------------------------------
    // Part B: SymlinkPolicy::Follow (root-contained dereference + cycle guard + escape rejection)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("sym-follow");
        let outside_file = ws.root.join("outside_secret.txt");
        let outside_dir = ws.root.join("left_outside");
        fs::write(&outside_file, b"OUTSIDE-FOLLOW-SECRET").unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("leaked.txt"), b"MUST-NOT-LEAK").unwrap();

        write_file(&ws.left, "real.txt", b"contained-real");
        write_file(&ws.left, "sub/nested.txt", b"contained-nested");

        assert!(try_create_file_symlink(
            &ws.left.join("follow_file.txt"),
            Path::new("real.txt")
        ));
        assert!(try_create_dir_symlink(
            &ws.left.join("follow_dir"),
            Path::new("sub")
        ));
        // Real directory cycle strictly inside root: must not cause infinite recursion.
        assert!(try_create_dir_symlink(
            &ws.left.join("sub").join("cycle_up"),
            Path::new("..")
        ));
        // Escaping symlinks (including prefix-confusion `left_outside` dir): MUST NEVER escape!
        assert!(try_create_file_symlink(
            &ws.left.join("escape_file.txt"),
            &outside_file
        ));
        assert!(try_create_dir_symlink(
            &ws.left.join("escape_dir"),
            &outside_dir
        ));

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Follow,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "sym-follow-job", cfg);

        let r = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("SymlinkPolicy::Follow sync_job succeeds");

        assert_eq!(r.run.status, RunStatus::Completed);
        assert_eq!(r.actions_failed, 0);
        assert_eq!(read_file(&ws.right, "real.txt"), b"contained-real");
        assert_eq!(read_file(&ws.right, "follow_file.txt"), b"contained-real");
        assert_eq!(read_file(&ws.right, "sub/nested.txt"), b"contained-nested");
        assert_eq!(
            read_file(&ws.right, "follow_dir/nested.txt"),
            b"contained-nested"
        );
        assert!(
            !path_exists_nofollow(&ws.right, "escape_file.txt"),
            "escaping file symlink must NEVER be copied under Follow"
        );
        assert!(
            !path_exists_nofollow(&ws.right, "escape_dir"),
            "escaping dir symlink must NEVER be traversed or copied under Follow"
        );
        assert_eq!(fs::read(&outside_file).unwrap(), b"OUTSIDE-FOLLOW-SECRET");
        assert_eq!(
            fs::read(outside_dir.join("leaked.txt")).unwrap(),
            b"MUST-NOT-LEAK"
        );
        assert_idempotent_replan(&store, &job.name).await;
    }

    // ------------------------------------------------------------------------
    // Part C: SymlinkPolicy::PreserveIfSupported (create, update target, delete symlink)
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("sym-preserve");
        write_file(&ws.left, "target_v1.txt", b"target-one");
        write_file(&ws.left, "target_v2.txt", b"target-two");
        assert!(try_create_file_symlink(
            &ws.left.join("managed.lnk"),
            Path::new("target_v1.txt")
        ));

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::PreserveIfSupported,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "sym-preserve-job", cfg);

        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("PreserveIfSupported initial sync_job succeeds");
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert_eq!(r1.actions_failed, 0);

        let right_link = ws.right.join("managed.lnk");
        let meta = fs::symlink_metadata(&right_link).expect("symlink created on Right");
        assert!(
            meta.file_type().is_symlink(),
            "managed.lnk on Right must be a real OS symlink"
        );
        assert_eq!(
            fs::read_link(&right_link).unwrap(),
            Path::new("target_v1.txt")
        );

        let base1 = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        let sym_base = base1.get(&rp("managed.lnk")).expect("symlink in baseline");
        assert_eq!(sym_base.kind, EntryKind::Symlink);
        assert_eq!(sym_base.symlink_target.as_deref(), Some("target_v1.txt"));
        assert_idempotent_replan(&store, &job.name).await;

        // Retarget symlink on Left -> sync updates symlink on Right cleanly.
        fs::remove_file(ws.left.join("managed.lnk")).unwrap();
        assert!(try_create_file_symlink(
            &ws.left.join("managed.lnk"),
            Path::new("target_v2.txt")
        ));
        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("PreserveIfSupported symlink retarget sync_job succeeds");
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.actions_failed, 0);
        assert_eq!(
            fs::read_link(&right_link).unwrap(),
            Path::new("target_v2.txt")
        );
        assert_idempotent_replan(&store, &job.name).await;

        // Delete symlink on Left -> removes symlink on Right without deleting target file.
        fs::remove_file(ws.left.join("managed.lnk")).unwrap();
        let r3 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 20_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("PreserveIfSupported symlink delete sync_job succeeds");
        assert_eq!(r3.run.status, RunStatus::Completed);
        assert!(!path_exists_nofollow(&ws.right, "managed.lnk"));
        assert_eq!(read_file(&ws.right, "target_v2.txt"), b"target-two");
        assert_idempotent_replan(&store, &job.name).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_fs_permission_denied_directory_barrier_protects_synced_descendants_i10() {
    let ws = TempWorkspace::new("perm-barrier-i10");
    let store = ws.open_store();
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "perm-barrier-job", cfg);

    write_file(&ws.left, "alpha/visible.txt", b"alpha-v1");
    write_file(&ws.left, "private/secret.txt", b"must-never-delete-secret");
    write_file(
        &ws.left,
        "private/nested/deep.txt",
        b"must-never-delete-deep",
    );
    write_file(&ws.left, "zeta/sibling.txt", b"zeta-v1");

    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("initial sync before permission barrier");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(
        read_file(&ws.right, "private/secret.txt"),
        b"must-never-delete-secret"
    );
    assert_eq!(
        read_file(&ws.right, "private/nested/deep.txt"),
        b"must-never-delete-deep"
    );

    // Lock `left/private` using OS ACL / POSIX `0o000` (auto-restored on Drop).
    let private_dir = ws.left.join("private");
    let Some(perm_guard) = UnreadableDirGuard::lock(&private_dir) else {
        return;
    };

    // Mutate sibling subtrees while `left/private` is unreadable.
    write_file(&ws.left, "alpha/visible.txt", b"alpha-v2-updated");
    write_file(&ws.left, "zeta/new_sibling.txt", b"zeta-created");

    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync_job must continue past PermissionDenied barrier without deleting descendants");

    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.run.counters.files_deleted, 0,
        "Invariant I10: zero deletes allowed"
    );
    assert!(
        r2.plan.issues.iter().any(|issue| matches!(
            &issue.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Left,
                barrier_path,
                ..
            } if barrier_path == &rp("private")
        )),
        "expected SubtreeScanIncomplete plan issue for 'private', got {:?}",
        r2.plan.issues
    );

    // Siblings synced cleanly; ALL protected descendants on Right & in baseline remain intact!
    assert_eq!(
        read_file(&ws.right, "alpha/visible.txt"),
        b"alpha-v2-updated"
    );
    assert_eq!(
        read_file(&ws.right, "zeta/new_sibling.txt"),
        b"zeta-created"
    );
    assert_eq!(
        read_file(&ws.right, "private/secret.txt"),
        b"must-never-delete-secret"
    );
    assert_eq!(
        read_file(&ws.right, "private/nested/deep.txt"),
        b"must-never-delete-deep"
    );
    let base_during = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert!(base_during.contains_key(&rp("private/secret.txt")));
    assert!(base_during.contains_key(&rp("private/nested/deep.txt")));

    // Restore permissions -> subsequent edits inside `private/` sync and converge to I1.
    drop(perm_guard);
    write_file(&ws.left, "private/secret.txt", b"recovered-secret-v2");
    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("post-restore sync_job succeeds");
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(
        read_file(&ws.right, "private/secret.txt"),
        b"recovered-secret-v2"
    );
    assert_eq!(
        read_file(&ws.right, "private/nested/deep.txt"),
        b"must-never-delete-deep"
    );
    assert_idempotent_replan(&store, &job.name).await;
}

// ============================================================================
// 2. Windows (`NTFS`)-Specific E2E Scenarios (`#[cfg(windows)]`)
// ============================================================================

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_sharing_violation_lock_preserves_target_and_converges_after_release() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    use sumsync_model::AuditOutcome;

    const FILE_SHARE_READ: u32 = 0x0000_0001;

    for (tag, versioning) in [
        ("versioned", VersioningPolicy::default()),
        ("permanent", VersioningPolicy::PermanentDelete),
    ] {
        let ws = TempWorkspace::new(&format!("win-lock-{tag}"));
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            versioning: versioning.clone(),
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, &format!("win-lock-{tag}"), cfg);

        write_file(&ws.left, "locked.txt", b"v1-original-intact");
        write_file(&ws.left, "unlocked.txt", b"u1-initial");

        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial Windows seed sync succeeds");
        assert_eq!(r1.run.status, RunStatus::Completed);

        let base_before = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        let locked_base_before = base_before
            .get(&rp("locked.txt"))
            .expect("locked.txt in baseline")
            .clone();

        // Update both files on Left while simulating an active reader / Defender scan on Right.
        write_file(&ws.left, "locked.txt", b"v2-updated-while-locked");
        write_file(&ws.left, "unlocked.txt", b"u2-updated-payload");

        let right_locked_path = ws.right.join("locked.txt");
        let reader_lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&right_locked_path)
            .expect("open active-reader handle denying rename/delete");

        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("sync_job returns Failed run outcome rather than panicking on TargetLocked");

        assert_eq!(r2.run.status, RunStatus::Failed);
        assert_eq!(r2.actions_failed, 1);
        assert_eq!(
            r2.versions_pruned, 0,
            "failed run must never prune versions"
        );

        let err_summary = r2.run.error_summary.as_deref().unwrap_or_default();
        assert!(
            err_summary.contains("target file is locked by another process"),
            "expected retryable TargetLocked surfaced in error_summary, got: {err_summary}"
        );

        let failed_audits = store
            .lock()
            .unwrap()
            .list_audit_events(&r2.run.run_id, Some(AuditOutcome::Failed))
            .unwrap();
        assert!(
            failed_audits.iter().any(|ev| {
                ev.rel_path == rp("locked.txt")
                    && ev
                        .detail_json
                        .as_deref()
                        .unwrap_or_default()
                        .contains("target file is locked by another process")
            }),
            "expected TargetLocked audit event for locked.txt, got: {failed_audits:?}"
        );

        // Target intact, sibling succeeded, zero temp remnants, baseline uncorrupted.
        assert_eq!(read_file(&ws.right, "locked.txt"), b"v1-original-intact");
        assert_eq!(read_file(&ws.right, "unlocked.txt"), b"u2-updated-payload");
        assert_no_temp_remnants(&ws.right);

        let base_during = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert_eq!(
            base_during.get(&rp("locked.txt")),
            Some(&locked_base_before),
            "TargetLocked failure must NEVER corrupt baseline for locked.txt"
        );

        // Release the active-reader handle -> next sync_job converges cleanly to I1.
        drop(reader_lock);

        let r3 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 20_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("sync_job after releasing sharing lock must succeed");

        assert_eq!(r3.run.status, RunStatus::Completed);
        assert_eq!(r3.actions_failed, 0);
        assert_eq!(
            read_file(&ws.right, "locked.txt"),
            b"v2-updated-while-locked"
        );
        assert_no_temp_remnants(&ws.right);

        if matches!(versioning, VersioningPolicy::MoveToTrashFolder { .. }) {
            let versions = {
                let guard = store.lock().unwrap();
                list_job_versions(&guard, &job.name, &ListVersionsOptions::default()).unwrap()
            };
            assert!(
                versions
                    .snapshots
                    .iter()
                    .any(|s| s.side == Side::Right && s.rel_path == rp("locked.txt")),
                "v1 must be preserved in .sumsync-versions once unlocked overwrite succeeds"
            );
        }

        assert_idempotent_replan(&store, &job.name).await;
    }
}

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_extended_length_long_paths_full_runner_lifecycle() {
    let ws = TempWorkspace::new("win-long-path");
    let store = ws.open_store();
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        versioning: VersioningPolicy::default(),
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "win-long-path-job", cfg);

    // Verify Windows LocalEndpoint canonicalizes to `\\?\` extended-length root.
    let left_ep = LocalEndpoint::new("left", &ws.left).expect("open Windows LocalEndpoint");
    let root_str = left_ep.root().to_string_lossy();
    assert!(
        root_str.starts_with(r"\\?\"),
        "Windows LocalEndpoint root must carry extended-length prefix, got '{root_str}'"
    );

    // Construct > 320-char relative path (versioned path exceeds 420+ chars!).
    let seg = "d".repeat(50);
    let deep_rel_str = format!("{seg}/{seg}/{seg}/{seg}/{seg}/{seg}/{}", "f".repeat(40));
    let deep_rel = rp(&deep_rel_str);
    assert!(
        ws.left.to_string_lossy().len() + deep_rel_str.len() > 320,
        "full path must exceed Win32 260-char MAX_PATH"
    );

    // 1. Scan -> Plan -> Copy -> Baseline (v1).
    let v1 = b"extended-length-ntfs-payload-v1";
    write_file(&ws.left, &deep_rel_str, v1);

    let cancel = CancellationToken::new();
    let (_, plan1) = {
        let plan_store = StateStore::open(&ws.db_path).unwrap();
        plan_job(
            &plan_store,
            &job.name,
            PlanOptions::default(),
            &cancel,
            &EventEmitter::noop(),
        )
        .await
        .expect("plan_job on >260-char path succeeds")
    };
    assert!(
        plan1
            .diff_plan
            .actions
            .iter()
            .any(|a| matches!(a, Action::Copy { path, .. } if path == &deep_rel)),
        "plan_job must schedule Copy for >260-char path"
    );

    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync_job copy on >260-char path succeeds");
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(r1.actions_failed, 0);
    assert_eq!(read_file(&ws.right, &deep_rel_str), v1);
    assert_idempotent_replan(&store, &job.name).await;

    // 2. Overwrite -> Version (>420-char versioned path in `.sumsync-versions`).
    let v2 = b"extended-length-ntfs-payload-v2-updated";
    write_file(&ws.left, &deep_rel_str, v2);
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync_job overwrite+version on >260-char path succeeds");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.actions_failed, 0);
    assert_eq!(read_file(&ws.right, &deep_rel_str), v2);
    assert_idempotent_replan(&store, &job.name).await;

    // 3. List & atomically restore >260-char version snapshot with VerifyReadBack.
    let listed = {
        let guard = store.lock().unwrap();
        list_job_versions(
            &guard,
            &job.name,
            &ListVersionsOptions {
                side: Some(Side::Right),
                path: Some(deep_rel.clone()),
                ..ListVersionsOptions::default()
            },
        )
        .expect("list_job_versions on >260-char path succeeds")
    };
    assert_eq!(listed.snapshots.len(), 1);
    assert_eq!(listed.snapshots[0].rel_path, deep_rel);
    assert_eq!(listed.snapshots[0].size, v1.len() as u64);

    let mut restore_opts = RestoreVersionOptions::new(deep_rel.clone());
    restore_opts.side = Some(Side::Right);
    restore_opts.overwrite = true;
    restore_opts.now_ms_override = Some(CRASH_TS_MS + 20_000);
    let restored = restore_job_version(Arc::clone(&store), &job.name, restore_opts)
        .await
        .expect("restore_job_version on >260-char path succeeds");
    assert!(restored.overwritten);
    assert_eq!(
        restored.verified_hash,
        Some(compute_bytes_hash(v1, HashAlgorithm::Blake3))
    );
    assert_eq!(read_file(&ws.right, &deep_rel_str), v1);

    // 4. Sync restored v1 back to Left -> baseline converges cleanly (I1).
    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 30_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("post-restore sync_job on >260-char path succeeds");
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(r3.actions_failed, 0);
    assert_eq!(read_file(&ws.left, &deep_rel_str), v1);

    let final_base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_eq!(
        final_base.get(&deep_rel).and_then(|b| b.hash.clone()),
        Some(compute_bytes_hash(v1, HashAlgorithm::Blake3))
    );
    assert_no_temp_remnants(&ws.left);
    assert_no_temp_remnants(&ws.right);
    assert_idempotent_replan(&store, &job.name).await;
}

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_case_only_rename_and_case_aliasing_safety() {
    // Part A: Case-only rename & grouped case-only rename + edit on real NTFS.
    {
        let ws = TempWorkspace::new("win-case-rename");
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "win-case-rename-job", cfg);

        let ep_check = LocalEndpoint::new("left", &ws.left).unwrap();
        let _ = ep_check.probe_root().await.unwrap();
        assert_eq!(
            ep_check.capabilities().case_folding,
            CaseFoldingMode::UnicodeSimple
        );
        assert!(!ep_check.capabilities().supports_case_only_rename);

        write_file(&ws.left, "report.txt", b"ntfs-case-v1");
        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("initial NTFS case seed sync");
        assert_eq!(r1.run.status, RunStatus::Completed);

        // Pure case-only rename on Left -> 2-step `.sumsync.case.*` move on Right.
        rename_case_two_step(&ws.left, "report.txt", "Report.txt");
        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("NTFS 2-step case-only rename sync succeeds");
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.actions_failed, 0);
        assert!(r2.plan.actions.iter().any(|a| matches!(
            a,
            Action::Move { from, to, case_only: true, .. }
                if from == &rp("report.txt") && to == &rp("Report.txt")
        )));
        assert_eq!(direct_child_names(&ws.right), vec!["Report.txt".to_owned()]);
        assert_eq!(read_file(&ws.right, "Report.txt"), b"ntfs-case-v1");
        assert_no_temp_remnants(&ws.right);
        assert_idempotent_replan(&store, &job.name).await;

        // Grouped case-only rename + content edit (`Report.txt` -> `REPORT.txt` + new bytes).
        rename_case_two_step(&ws.left, "Report.txt", "REPORT.txt");
        write_file(&ws.left, "REPORT.txt", b"ntfs-case-v2-edited");
        let r3 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 20_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("NTFS grouped case-only rename + edit succeeds");
        assert_eq!(r3.run.status, RunStatus::Completed);
        assert_eq!(r3.actions_failed, 0);
        let right_names = direct_child_names(&ws.right);
        assert!(
            right_names.iter().any(|n| n == "REPORT.txt"),
            "expected exact on-disk basename 'REPORT.txt', got {right_names:?}"
        );
        assert_eq!(read_file(&ws.right, "REPORT.txt"), b"ntfs-case-v2-edited");
        assert_no_temp_remnants(&ws.right);
        assert_idempotent_replan(&store, &job.name).await;
    }

    // Part B: Cross-side case-aliasing collision protection (I6), UnicodeSimple ß/SS non-collision,
    // and case-alias rejection during version restore.
    {
        let ws = TempWorkspace::new("win-case-alias");
        let store = ws.open_store();
        let job = ws.create_local_job(&store, "win-case-alias-job", JobConfig::default());

        // Case-differing siblings across Left & Right without baseline MUST trigger CaseCollision.
        write_file(&ws.left, "Alias.txt", b"left-alias-bytes");
        write_file(&ws.right, "alias.txt", b"right-alias-bytes");
        // Distinct 1-to-1 UnicodeSimple pair (`Straße.txt` vs `STRASSE.txt`) MUST coexist cleanly (I6).
        write_file(&ws.left, "Straße.txt", b"eszett-payload");
        write_file(&ws.left, "STRASSE.txt", b"double-s-payload");
        // Seed file to later overwrite and test case-alias rejection during restore.
        write_file(&ws.left, "other.txt", b"other-v1");

        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("sync_job handles case collision safely");
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert!(
            r1.plan.issues.iter().any(|issue| matches!(
                &issue.kind,
                PlanIssueKind::CaseCollision { paths, .. }
                    if paths.contains(&rp("Alias.txt")) && paths.contains(&rp("alias.txt"))
            )),
            "expected CaseCollision for Alias.txt/alias.txt, got {:?}",
            r1.plan.issues
        );
        // Neither colliding file was clobbered, while non-colliding UnicodeSimple siblings synced!
        assert_eq!(read_file(&ws.left, "Alias.txt"), b"left-alias-bytes");
        assert_eq!(read_file(&ws.right, "alias.txt"), b"right-alias-bytes");
        assert_eq!(read_file(&ws.right, "Straße.txt"), b"eszett-payload");
        assert_eq!(read_file(&ws.right, "STRASSE.txt"), b"double-s-payload");
        assert_eq!(read_file(&ws.right, "other.txt"), b"other-v1");

        // Overwrite `other.txt` to create a version snapshot, then verify restore refuses a
        // case-differing alias destination (`OTHER.txt`) on NTFS!
        write_file(&ws.left, "other.txt", b"other-v2-updated");
        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("overwrite other.txt");
        assert_eq!(r2.run.status, RunStatus::Completed);

        let mut alias_restore = RestoreVersionOptions::new(rp("other.txt"));
        alias_restore.side = Some(Side::Right);
        alias_restore.to = Some(rp("OTHER.txt"));
        alias_restore.overwrite = true;
        let alias_err = restore_job_version(Arc::clone(&store), &job.name, alias_restore)
            .await
            .unwrap_err();
        assert!(
            matches!(
                alias_err,
                RunnerError::Storage(sumsync_storage::StorageError::PreconditionFailed { .. })
            ),
            "restore onto case-differing NTFS alias must fail closed with PreconditionFailed, got {alias_err:?}"
        );
        assert_eq!(read_file(&ws.right, "other.txt"), b"other-v2-updated");
    }
}

#[cfg(windows)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn windows_ntfs_junction_containment_skip_and_follow_in_sync_job() {
    let mkjunction = |link: &Path, target: &Path| {
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("invoke mklink /J");
        assert!(
            output.status.success(),
            "mklink /J failed (status={}): stdout={}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    // Part A: `SymlinkPolicy::Skip` refuses to traverse or sync NTFS junctions (inside or escaping).
    {
        let ws = TempWorkspace::new("win-junc-skip");
        let outside_dir = ws.root.join("left_outside");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(outside_dir.join("secret.txt"), b"OUTSIDE-JUNC-SECRET").unwrap();
        write_file(&ws.left, "real_dir/child.txt", b"inside-junc-child");

        mkjunction(&ws.left.join("junc_inside"), &ws.left.join("real_dir"));
        mkjunction(&ws.left.join("junc_escape"), &outside_dir);
        mkjunction(&ws.left.join("real_dir").join("junc_cycle"), &ws.left);

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Skip,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "win-junc-skip-job", cfg);

        let r = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("Windows junction Skip sync_job succeeds");

        assert_eq!(r.run.status, RunStatus::Completed);
        assert_eq!(
            read_file(&ws.right, "real_dir/child.txt"),
            b"inside-junc-child"
        );
        assert!(!path_exists_nofollow(&ws.right, "junc_inside"));
        assert!(!path_exists_nofollow(&ws.right, "junc_escape"));
        assert!(!path_exists_nofollow(&ws.right, "real_dir/junc_cycle"));
        assert_eq!(
            fs::read(outside_dir.join("secret.txt")).unwrap(),
            b"OUTSIDE-JUNC-SECRET"
        );
        assert_idempotent_replan(&store, &job.name).await;
    }

    // Part B: `SymlinkPolicy::Follow` dereferences contained junctions, breaks cycles, and blocks escapes.
    {
        let ws = TempWorkspace::new("win-junc-follow");
        let outside_dir = ws.root.join("left_outside");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(
            outside_dir.join("secret.txt"),
            b"OUTSIDE-JUNC-FOLLOW-SECRET",
        )
        .unwrap();
        write_file(&ws.left, "real_dir/child.txt", b"follow-junc-child");

        mkjunction(&ws.left.join("junc_inside"), &ws.left.join("real_dir"));
        mkjunction(&ws.left.join("junc_escape"), &outside_dir);
        mkjunction(&ws.left.join("real_dir").join("junc_cycle"), &ws.left);

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Follow,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "win-junc-follow-job", cfg);

        let r = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("Windows junction Follow sync_job succeeds");

        assert_eq!(r.run.status, RunStatus::Completed);
        assert_eq!(
            read_file(&ws.right, "real_dir/child.txt"),
            b"follow-junc-child"
        );
        assert_eq!(
            read_file(&ws.right, "junc_inside/child.txt"),
            b"follow-junc-child"
        );
        assert!(
            !path_exists_nofollow(&ws.right, "junc_escape"),
            "escaping NTFS junction must NEVER be dereferenced under Follow"
        );
        assert_eq!(
            fs::read(outside_dir.join("secret.txt")).unwrap(),
            b"OUTSIDE-JUNC-FOLLOW-SECRET"
        );
        assert_idempotent_replan(&store, &job.name).await;
    }
}

// ============================================================================
// 3. Linux (`ext4`) & macOS (`APFS`)-Specific E2E Scenarios (`#[cfg(unix)]`)
// ============================================================================

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_ext4_case_sensitive_siblings_and_cross_os_case_collision_i6() {
    use sumsync_storage::MemoryEndpoint;

    let ws = TempWorkspace::new("ext4-case-siblings");
    let store = ws.open_store();
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "ext4-siblings-job", cfg.clone());

    let left_probe = LocalEndpoint::new("left", &ws.left).unwrap();
    let _ = left_probe.probe_root().await.unwrap();
    assert_eq!(
        left_probe.capabilities().case_folding,
        CaseFoldingMode::None
    );
    assert!(left_probe.capabilities().supports_case_only_rename);

    // Case-sensitive sibling files on real Linux ext4.
    write_file(&ws.left, "Readme.md", b"UPPER-README-V1");
    write_file(&ws.left, "readme.md", b"lower-readme-v1");
    write_file(&ws.left, "Café.txt", b"mixed-cafe");
    write_file(&ws.left, "CAFÉ.txt", b"upper-cafe");

    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("ext4 case-sensitive sibling sync_job succeeds");

    assert_eq!(r1.run.status, RunStatus::Completed);
    assert_eq!(r1.actions_failed, 0);
    assert!(
        r1.plan.issues.is_empty(),
        "expected zero plan issues on ext4 siblings, got {:?}",
        r1.plan.issues
    );
    assert_eq!(read_file(&ws.right, "Readme.md"), b"UPPER-README-V1");
    assert_eq!(read_file(&ws.right, "readme.md"), b"lower-readme-v1");
    assert_eq!(read_file(&ws.right, "Café.txt"), b"mixed-cafe");
    assert_eq!(read_file(&ws.right, "CAFÉ.txt"), b"upper-cafe");

    let base1 = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_ne!(
        base1.get(&rp("Readme.md")).unwrap().right_file_id,
        base1.get(&rp("readme.md")).unwrap().right_file_id
    );
    assert_idempotent_replan(&store, &job.name).await;

    // Editing only `Readme.md` must leave sibling `readme.md` completely untouched.
    write_file(&ws.left, "Readme.md", b"UPPER-README-V2-UPDATED");
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("edit single case-sensitive sibling succeeds");
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.run.counters.files_copied, 1);
    assert_eq!(
        read_file(&ws.right, "Readme.md"),
        b"UPPER-README-V2-UPDATED"
    );
    assert_eq!(read_file(&ws.right, "readme.md"), b"lower-readme-v1");
    assert_idempotent_replan(&store, &job.name).await;

    // Cross-OS Invariant I6: syncing real ext4 (`Readme.md` + `readme.md`) to a Windows NTFS
    // target must emit `CaseCollision` and refuse to overwrite.
    let cross_job = ws.create_local_job(&store, "ext4-to-ntfs-i6", cfg);
    let real_ext4_left = Arc::new(
        LocalEndpoint::new("ext4-left", &ws.left)
            .unwrap()
            .with_job_id(&cross_job.job_id),
    );
    let ntfs_right = Arc::new(MemoryEndpoint::new(
        "ntfs-right",
        EndpointCapabilities::windows_ntfs(),
    ));
    let r_cross = sync_endpoints(
        Arc::clone(&store),
        &cross_job,
        real_ext4_left,
        Arc::clone(&ntfs_right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("cross-OS sync completes without clobbering colliding siblings");

    assert!(
        r_cross.plan.issues.iter().any(|issue| matches!(
            &issue.kind,
            PlanIssueKind::CaseCollision {
                target_side: Side::Right,
                paths,
                ..
            } if paths.contains(&rp("Readme.md")) && paths.contains(&rp("readme.md"))
        )),
        "expected I6 CaseCollision syncing ext4 siblings to NTFS, got {:?}",
        r_cross.plan.issues
    );
    assert!(ntfs_right.stat(&rp("Readme.md")).await.unwrap().is_none());
    assert!(ntfs_right.stat(&rp("readme.md")).await.unwrap().is_none());
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_posix_o_nofollow_symlink_barriers_and_post_scan_swap_defense() {
    use std::sync::atomic::AtomicBool;

    use async_trait::async_trait;
    use sumsync_model::{ContentHash, FileEntry, RootInfo};
    use sumsync_storage::{
        BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, ScanResult, StorageError,
        WriteReceipt,
    };

    /// Real-`LocalEndpoint` wrapper that atomically swaps a target file on disk to an escaping
    /// POSIX symlink strictly AFTER `scan()` and immediately BEFORE `read_stream()`, proving
    /// POSIX `O_NOFOLLOW` blocks post-scan symlink-swap attacks inside `sync_endpoints`.
    #[derive(Debug)]
    struct PostScanSymlinkSwapEndpoint {
        inner: LocalEndpoint,
        swap_disk_path: PathBuf,
        escape_target: PathBuf,
        swapped: AtomicBool,
    }

    #[async_trait]
    impl StorageEndpoint for PostScanSymlinkSwapEndpoint {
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
            if path.as_str() == "bait.txt" && !self.swapped.swap(true, Ordering::AcqRel) {
                fs::remove_file(&self.swap_disk_path).expect("remove bait before swap");
                std::os::unix::fs::symlink(&self.escape_target, &self.swap_disk_path)
                    .expect("install post-scan escaping symlink");
            }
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
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .create_symlink(path, target, expected_target)
                .await
        }

        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &ExpectedEntryState,
            expected_target: &ExpectedEntryState,
        ) -> Result<FileEntry, StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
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
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            self.inner.compute_hash(path, alg).await
        }

        async fn compute_temp_hash(
            &self,
            op_id: &str,
            path: &RelPath,
            alg: HashAlgorithm,
        ) -> Result<ContentHash, StorageError> {
            self.inner.compute_temp_hash(op_id, path, alg).await
        }
    }

    // Scenario A: Post-scan source symlink swap defeated by POSIX `O_NOFOLLOW`.
    {
        let ws = TempWorkspace::new("posix-nofollow-swap");
        let outside_secret = ws.root.join("outside_secret.txt");
        fs::write(&outside_secret, b"SECRET-MUST-NEVER-LEAK").unwrap();
        write_file(&ws.left, "bait.txt", b"innocent-before-scan!!");

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Skip,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "nofollow-swap-job", cfg);

        let left_inner = LocalEndpoint::new("left", &ws.left)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_symlink_policy(SymlinkPolicy::Skip);
        let left_wrapped = Arc::new(PostScanSymlinkSwapEndpoint {
            inner: left_inner,
            swap_disk_path: ws.left.join("bait.txt"),
            escape_target: outside_secret.clone(),
            swapped: AtomicBool::new(false),
        });
        let right_ep = Arc::new(
            LocalEndpoint::new("right", &ws.right)
                .unwrap()
                .with_job_id(&job.job_id)
                .with_symlink_policy(SymlinkPolicy::Skip),
        );

        let r = sync_endpoints(
            Arc::clone(&store),
            &job,
            left_wrapped,
            right_ep,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("sync_endpoints handles O_NOFOLLOW failure cleanly");

        // Post-scan swap either triggers `SkippedConcurrentModification` (if `stat` catches kind
        // change first) OR fails with `O_NOFOLLOW` `ELOOP` during `read_stream` — in BOTH cases
        // ZERO bytes of `outside_secret.txt` may leak to Right or baseline!
        assert!(
            !path_exists_nofollow(&ws.right, "bait.txt"),
            "post-scan symlink swap must NEVER copy outside_secret to Right"
        );
        assert!(
            !store
                .lock()
                .unwrap()
                .load_baseline(&job.job_id)
                .unwrap()
                .contains_key(&rp("bait.txt"))
        );
        assert!(
            r.actions_failed > 0 || r.actions_skipped_concurrent > 0,
            "expected post-scan swap to be blocked/skipped, got {r:?}"
        );
        assert_eq!(
            fs::read(&outside_secret).unwrap(),
            b"SECRET-MUST-NEVER-LEAK"
        );
        assert_no_temp_remnants(&ws.right);
    }

    // Scenario B: Target-side symlinked file, symlinked directory, and symlinked `.sumsync-versions`
    // are never followed, overwritten through, or pruned during `sync_job`.
    {
        let ws = TempWorkspace::new("posix-target-sym");
        let outside_secret = ws.root.join("outside_secret.txt");
        let outside_dir = ws.root.join("outside_dir");
        let outside_versions = ws.root.join("outside_versions");
        fs::write(&outside_secret, b"OUTSIDE-TARGET-INTACT").unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(outside_versions.join("2020-01-01_00-00-00_old-run")).unwrap();
        fs::write(
            outside_versions
                .join("2020-01-01_00-00-00_old-run")
                .join("precious.txt"),
            b"DO-NOT-PRUNE",
        )
        .unwrap();

        write_file(&ws.left, "doc.txt", b"overwrite-attempt");
        write_file(&ws.left, "sub/child.txt", b"nested-escape-attempt");
        write_file(&ws.left, "safe.txt", b"safe-normal-file");

        std::os::unix::fs::symlink(&outside_secret, ws.right.join("doc.txt")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, ws.right.join("sub")).unwrap();
        std::os::unix::fs::symlink(&outside_versions, ws.right.join(".sumsync-versions")).unwrap();

        let store = ws.open_store();
        let cfg = JobConfig {
            symlink_policy: SymlinkPolicy::Skip,
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "posix-target-sym-job", cfg);

        let r = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("sync_job with target-side symlink barriers succeeds safely");

        assert_eq!(r.run.status, RunStatus::Completed);
        assert_eq!(
            r.versions_pruned, 0,
            "symlinked .sumsync-versions must never be pruned"
        );
        assert_eq!(read_file(&ws.right, "safe.txt"), b"safe-normal-file");
        assert_eq!(fs::read(&outside_secret).unwrap(), b"OUTSIDE-TARGET-INTACT");
        assert!(
            !outside_dir.join("child.txt").exists(),
            "must never write through symlinked target directory"
        );
        assert_eq!(
            fs::read(
                outside_versions
                    .join("2020-01-01_00-00-00_old-run")
                    .join("precious.txt")
            )
            .unwrap(),
            b"DO-NOT-PRUNE"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_posix_0o000_and_0o444_directory_barriers_in_sync_job_i10() {
    let ws = TempWorkspace::new("posix-000-444-i10");
    let store = ws.open_store();
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::VerifyReadBack,
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "posix-000-444-job", cfg);

    write_file(&ws.left, "locked_000/secret_a.txt", b"secret-000-a");
    write_file(&ws.left, "locked_000/deep/secret_b.txt", b"secret-000-b");
    write_file(&ws.left, "non_exec_444/direct.txt", b"direct-444");
    write_file(&ws.left, "non_exec_444/sub/precious.txt", b"precious-444");
    write_file(&ws.left, "healthy/keep.txt", b"healthy-v1");

    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("initial seed sync for 0o000/0o444 barriers");
    assert_eq!(r1.run.status, RunStatus::Completed);

    // Apply BOTH `0o000` (unreadable + non-searchable) and `0o444` (readable dir listing,
    // non-executable `lstat` -> `EACCES`) on Left; RAII guards restore `0o700` on Drop.
    let Some(guard_000) = UnreadableDirGuard::lock_unix_mode(&ws.left.join("locked_000"), 0o000)
    else {
        return;
    };
    let Some(guard_444) = UnreadableDirGuard::lock_unix_mode(&ws.left.join("non_exec_444"), 0o444)
    else {
        return;
    };

    write_file(&ws.left, "healthy/keep.txt", b"healthy-v2-updated");
    write_file(&ws.left, "healthy/added.txt", b"healthy-added");

    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 10_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("sync_job survives both 0o000 and 0o444 barriers without deleting descendants");

    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(
        r2.run.counters.files_deleted, 0,
        "Invariant I10: zero deletes"
    );

    // Healthy sibling updates synced normally.
    assert_eq!(
        read_file(&ws.right, "healthy/keep.txt"),
        b"healthy-v2-updated"
    );
    assert_eq!(read_file(&ws.right, "healthy/added.txt"), b"healthy-added");

    // ALL protected files under BOTH `0o000` and `0o444` directories remain intact on Right!
    assert_eq!(
        read_file(&ws.right, "locked_000/secret_a.txt"),
        b"secret-000-a"
    );
    assert_eq!(
        read_file(&ws.right, "locked_000/deep/secret_b.txt"),
        b"secret-000-b"
    );
    assert_eq!(
        read_file(&ws.right, "non_exec_444/direct.txt"),
        b"direct-444"
    );
    assert_eq!(
        read_file(&ws.right, "non_exec_444/sub/precious.txt"),
        b"precious-444"
    );

    assert!(
        r2.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Left,
                barrier_path,
                ..
            } if barrier_path == &rp("locked_000")
        )),
        "expected SubtreeScanIncomplete barrier for 0o000 dir, got {:?}",
        r2.plan.issues
    );
    assert!(
        r2.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Left,
                barrier_path,
                ..
            } if barrier_path == &rp("non_exec_444/sub") || barrier_path == &rp("non_exec_444")
        )),
        "expected SubtreeScanIncomplete barrier for 0o444 child dir, got {:?}",
        r2.plan.issues
    );
    assert!(
        r2.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::ScanPermissionDenied {
                side: Side::Left,
                path,
                ..
            } if path == &rp("non_exec_444/direct.txt")
        )) || r2.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Left,
                affected_path,
                ..
            } if affected_path == &rp("non_exec_444/direct.txt")
        )),
        "expected PermissionDenied barrier protecting non_exec_444/direct.txt, got {:?}",
        r2.plan.issues
    );

    let base_during = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    for protected in [
        "locked_000/secret_a.txt",
        "locked_000/deep/secret_b.txt",
        "non_exec_444/direct.txt",
        "non_exec_444/sub/precious.txt",
    ] {
        assert!(
            base_during.contains_key(&rp(protected)),
            "baseline must preserve protected entry '{protected}' during permission barrier"
        );
    }

    // Drop guards to restore 0o700, edit inside both dirs, and confirm clean convergence (I1).
    drop(guard_444);
    drop(guard_000);
    write_file(&ws.left, "locked_000/secret_a.txt", b"secret-000-a-v2");
    write_file(
        &ws.left,
        "non_exec_444/sub/precious.txt",
        b"precious-444-v2",
    );

    let r3 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(CRASH_TS_MS + 20_000),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("post-restore sync_job succeeds");
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(
        read_file(&ws.right, "locked_000/secret_a.txt"),
        b"secret-000-a-v2"
    );
    assert_eq!(
        read_file(&ws.right, "non_exec_444/sub/precious.txt"),
        b"precious-444-v2"
    );
    assert_idempotent_replan(&store, &job.name).await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn macos_apfs_dynamic_probe_case_rename_and_nfc_nfd_sync_job() {
    use std::ffi::OsStr;

    // ------------------------------------------------------------------------
    // Part A: Dynamic `probe_root` capability detection + case-only rename through `sync_job`
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("macos-apfs-probe-case");

        // Independently observe host APFS volume case sensitivity in an isolated scratch dir.
        let oracle_dir = ws.root.join("case_oracle");
        fs::create_dir_all(&oracle_dir).unwrap();
        let _f1 = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(oracle_dir.join("oracle_a"))
            .expect("create lower oracle");
        let volume_is_case_sensitive = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(oracle_dir.join("oracle_A"))
            .is_ok();

        // Before `probe_root`, APFS LocalEndpoint starts conservatively on `UnicodeFull`.
        let ep_check = LocalEndpoint::new("apfs-check", &ws.left).unwrap();
        assert_eq!(ep_check.capabilities(), EndpointCapabilities::macos_apfs());
        assert_eq!(
            ep_check.capabilities().case_folding,
            CaseFoldingMode::UnicodeFull
        );
        assert!(!ep_check.capabilities().supports_case_only_rename);

        let info = ep_check
            .probe_root()
            .await
            .expect("APFS probe_root succeeds");
        assert!(info.fingerprint.starts_with("local:macos:"));
        assert!(
            direct_child_names(&ws.left).is_empty(),
            "APFS probe_root must clean up all probe temp files"
        );
        if volume_is_case_sensitive {
            assert_eq!(ep_check.capabilities().case_folding, CaseFoldingMode::None);
            assert!(ep_check.capabilities().supports_case_only_rename);
        } else {
            assert_eq!(
                ep_check.capabilities().case_folding,
                CaseFoldingMode::UnicodeFull
            );
            assert!(!ep_check.capabilities().supports_case_only_rename);
        }

        // Run full `sync_job` round-trip + case-only rename on real APFS.
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "apfs-case-job", cfg);

        write_file(&ws.left, "report.txt", b"apfs-case-payload");
        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("APFS initial sync_job succeeds");
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert_eq!(r1.actions_failed, 0);
        assert_idempotent_replan(&store, &job.name).await;

        rename_case_two_step(&ws.left, "report.txt", "Report.txt");
        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("APFS case-only rename sync_job succeeds");
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.actions_failed, 0);
        assert_eq!(direct_child_names(&ws.right), vec!["Report.txt".to_owned()]);
        assert_eq!(read_file(&ws.right, "Report.txt"), b"apfs-case-payload");
        assert_no_temp_remnants(&ws.left);
        assert_no_temp_remnants(&ws.right);

        let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert!(base.contains_key(&rp("Report.txt")));
        assert!(!base.contains_key(&rp("report.txt")));
        assert_idempotent_replan(&store, &job.name).await;

        // Verify volume-appropriate case collision / coexistence semantics through `sync_job`.
        if volume_is_case_sensitive {
            write_file(&ws.left, "Readme.md", b"apfs-cs-upper");
            write_file(&ws.left, "readme.md", b"apfs-cs-lower");
            let r3 = sync_job(
                Arc::clone(&store),
                &job.name,
                SyncOptions {
                    now_ms_override: Some(CRASH_TS_MS + 20_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("case-sensitive APFS syncs Readme.md and readme.md cleanly");
            assert_eq!(r3.run.status, RunStatus::Completed);
            assert!(
                r3.plan.issues.is_empty(),
                "expected zero plan issues on case-sensitive APFS, got {:?}",
                r3.plan.issues
            );
            assert_eq!(read_file(&ws.right, "Readme.md"), b"apfs-cs-upper");
            assert_eq!(read_file(&ws.right, "readme.md"), b"apfs-cs-lower");
            assert_idempotent_replan(&store, &job.name).await;
        } else {
            write_file(&ws.left, "Alias.txt", b"apfs-left-alias");
            write_file(&ws.right, "alias.txt", b"apfs-right-alias");
            let r3 = sync_job(
                Arc::clone(&store),
                &job.name,
                SyncOptions {
                    now_ms_override: Some(CRASH_TS_MS + 20_000),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("case-insensitive APFS detects CaseCollision safely");
            assert_eq!(r3.run.status, RunStatus::Completed);
            assert!(r3.plan.issues.iter().any(|i| matches!(
                &i.kind,
                PlanIssueKind::CaseCollision { paths, .. }
                    if paths.contains(&rp("Alias.txt")) && paths.contains(&rp("alias.txt"))
            )));
            assert_eq!(read_file(&ws.left, "Alias.txt"), b"apfs-left-alias");
            assert_eq!(read_file(&ws.right, "alias.txt"), b"apfs-right-alias");
        }
    }

    // ------------------------------------------------------------------------
    // Part B: NFC/NFD preservation through full `sync_job`, overwrite, and version restore
    // ------------------------------------------------------------------------
    {
        let ws = TempWorkspace::new("macos-apfs-nfc-nfd");
        let store = ws.open_store();
        let cfg = JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            versioning: VersioningPolicy::default(),
            ..JobConfig::default()
        };
        let job = ws.create_local_job(&store, "apfs-nfc-nfd-job", cfg);

        let resume_nfd = "Re\u{0301}sume\u{0301}";
        let cafe_nfd = "Cafe\u{0301}.txt";
        let eclair_nfc = "Éclair.txt";

        let nfd_dir = ws.left.join(resume_nfd);
        fs::create_dir_all(&nfd_dir).expect("create NFD dir on APFS");
        fs::write(nfd_dir.join(cafe_nfd), b"apfs-nfd-v1").expect("write NFD file on APFS");
        fs::write(ws.left.join(eclair_nfc), b"apfs-nfc-v1").expect("write NFC file on APFS");

        let r1 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("APFS NFC/NFD initial sync_job succeeds");
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert_eq!(r1.actions_failed, 0);

        // Baseline stores canonical NFC RelPaths while APFS preserves raw creation names on Left.
        let base1 = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
        assert!(base1.contains_key(&rp("Résumé/Café.txt")));
        assert!(base1.contains_key(&rp("Éclair.txt")));

        let left_root_raw: Vec<_> = fs::read_dir(&ws.left)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            left_root_raw
                .iter()
                .any(|n| n.as_os_str() == OsStr::new(resume_nfd)),
            "APFS Left root must preserve raw NFD directory name: {left_root_raw:?}"
        );
        assert!(
            left_root_raw
                .iter()
                .any(|n| n.as_os_str() == OsStr::new(eclair_nfc)),
            "APFS Left root must preserve raw NFC file name: {left_root_raw:?}"
        );

        assert_eq!(read_file(&ws.right, "Résumé/Café.txt"), b"apfs-nfd-v1");
        assert_eq!(read_file(&ws.right, "Éclair.txt"), b"apfs-nfc-v1");
        assert_idempotent_replan(&store, &job.name).await;

        // Overwrite NFD file on Left -> sync updates Right without duplicate NFC+NFD siblings,
        // versions v1 cleanly, and restores via NFC RelPath.
        fs::write(nfd_dir.join(cafe_nfd), b"apfs-nfd-v2-updated")
            .expect("overwrite NFD file on Left");
        let r2 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 10_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("APFS NFD overwrite sync_job succeeds");
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.actions_failed, 0);
        assert_eq!(
            read_file(&ws.right, "Résumé/Café.txt"),
            b"apfs-nfd-v2-updated"
        );
        assert_eq!(
            fs::read_dir(ws.right.join("Résumé")).unwrap().count(),
            1,
            "overwrite must leave zero duplicate NFC+NFD siblings on APFS"
        );
        assert_idempotent_replan(&store, &job.name).await;

        let listed = {
            let guard = store.lock().unwrap();
            list_job_versions(
                &guard,
                &job.name,
                &ListVersionsOptions {
                    side: Some(Side::Right),
                    path: Some(rp("Résumé/Café.txt")),
                    ..ListVersionsOptions::default()
                },
            )
            .expect("list_job_versions finds APFS NFC-normalized snapshot")
        };
        assert_eq!(listed.snapshots.len(), 1);
        assert_eq!(listed.snapshots[0].rel_path, rp("Résumé/Café.txt"));

        let mut restore_opts = RestoreVersionOptions::new(rp("Résumé/Café.txt"));
        restore_opts.side = Some(Side::Right);
        restore_opts.overwrite = true;
        restore_opts.now_ms_override = Some(CRASH_TS_MS + 20_000);
        let restored = restore_job_version(Arc::clone(&store), &job.name, restore_opts)
            .await
            .expect("restore APFS NFD/NFC version snapshot succeeds");
        assert!(restored.overwritten);
        assert_eq!(read_file(&ws.right, "Résumé/Café.txt"), b"apfs-nfd-v1");

        // Sync restored v1 back to Left -> preserves raw NFD path without duplicates & hits I1!
        let r3 = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(CRASH_TS_MS + 30_000),
                ..SyncOptions::default()
            },
        )
        .await
        .expect("post-restore APFS sync_job succeeds");
        assert_eq!(r3.run.status, RunStatus::Completed);
        assert_eq!(fs::read(nfd_dir.join(cafe_nfd)).unwrap(), b"apfs-nfd-v1");
        assert_eq!(fs::read_dir(&nfd_dir).unwrap().count(), 1);
        assert_no_temp_remnants(&ws.left);
        assert_no_temp_remnants(&ws.right);
        assert_idempotent_replan(&store, &job.name).await;
    }
}
