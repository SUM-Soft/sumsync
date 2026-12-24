//! End-to-end integration tests for `sumsync-runner` covering:
//! - Two-layer single-host locking (`fs4` OS exclusive lock before SQLite `fencing_token`)
//! - Fresh scan + two-pass hash comparison loop (`HashIfAvailable` default)
//! - `TwoWay`, `Mirror`, and `Update` execution + idempotency
//! - Grouped `ReplaceSubtree + Copy` (`action_group_id`) atomic baseline commit & rollback safety
//! - `PreCommitHook` source stability guard + conditional target preconditions
//! - `StreamHash` & `VerifyReadBack` verification + mid-stream drop safety
//! - Collision-free versioning before overwrites/deletes & retention cleanup
//! - 2-step case-only renames on `!supports_case_only_rename` endpoints
//! - Safety guardrails (`DeleteThresholdExceeded`, `PossibleUnmountedRoot`, `UnattendedDeletesDisabled`)
//! - Structured `ExecutionEvent` stream

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sumsync_engine::PlanOptions;
use sumsync_model::{
    AuditOutcome, CompareMethod, ConflictPolicy, DecisionReason, EndpointCapabilities, EntryKind,
    ExecutionEvent, FilterRules, JobConfig, PlanIssueKind, RelPath, SafetyPolicy, SafetyViolation,
    Side, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_runner::{
    EndpointConfig, EventEmitter, OsJobLock, RunnerError, ScanCounts, SyncOptions, plan_job,
    sync_endpoints, sync_job,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{MemoryEndpoint, StorageEndpoint};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempWorkspace {
    root: PathBuf,
    left: PathBuf,
    right: PathBuf,
    db_path: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sumsync-runner-{prefix}-{}", Uuid::new_v4()));
        let left = root.join("left");
        let right = root.join("right");
        let db_path = root.join("state").join("state.db");
        fs::create_dir_all(&left).unwrap();
        fs::create_dir_all(&right).unwrap();
        Self {
            root,
            left,
            right,
            db_path,
        }
    }

    fn open_store(&self) -> Arc<Mutex<StateStore>> {
        Arc::new(Mutex::new(StateStore::open(&self.db_path).unwrap()))
    }

    fn create_local_job(
        &self,
        store: &Arc<Mutex<StateStore>>,
        name: &str,
        config: JobConfig,
    ) -> JobRecord {
        let left_json = EndpointConfig::local(&self.left).to_json().unwrap();
        let right_json = EndpointConfig::local(&self.right).to_json().unwrap();
        let mut guard = store.lock().unwrap();
        guard
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: name.to_owned(),
                config,
                left_endpoint_json: left_json,
                right_endpoint_json: right_json,
                now_ms: 1_700_000_000_000,
            })
            .unwrap()
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_file(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, bytes).unwrap();
}

fn collect_all_files(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[tokio::test]
async fn two_layer_locking_blocks_before_advancing_fencing_token() {
    let ws = TempWorkspace::new("two-layer-lock");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "lock-job", JobConfig::default());

    let locks_dir = ws.db_path.parent().unwrap().join("locks");
    let held_os_lock = OsJobLock::acquire(&locks_dir, &job.job_id).unwrap();

    // Second OS lock acquisition fails immediately.
    assert!(matches!(
        OsJobLock::acquire(&locks_dir, &job.job_id),
        Err(RunnerError::JobAlreadyRunning { .. })
    ));

    // Attempting sync_job while OS lock is held MUST fail BEFORE advancing SQLite fencing_token.
    let err = sync_job(Arc::clone(&store), "lock-job", SyncOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, RunnerError::JobAlreadyRunning { .. }));
    assert!(
        store
            .lock()
            .unwrap()
            .get_job_lock(&job.job_id)
            .unwrap()
            .is_none(),
        "Layer-1 OS lock failure must occur before acquiring SQLite job_locks"
    );

    // Release Layer-1 OS lock; sequential syncs now acquire monotonically increasing tokens.
    drop(held_os_lock);

    let r1 = sync_job(Arc::clone(&store), "lock-job", SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r1.run.fencing_token, 1);

    let lock_after_r1 = store
        .lock()
        .unwrap()
        .get_job_lock(&job.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(lock_after_r1.fencing_token, 1);
    assert!(lock_after_r1.owner_id.is_none());

    let r2 = sync_job(Arc::clone(&store), "lock-job", SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r2.run.fencing_token, 2);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn two_way_local_sync_rename_delete_versioning_and_events() {
    let ws = TempWorkspace::new("two-way-e2e");
    write_file(&ws.left, "alpha.txt", b"hello from left");
    write_file(&ws.left, "nested/doc.txt", b"nested content");
    write_file(&ws.right, "beta.txt", b"hello from right");

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "two-way", JobConfig::default());

    let (tx, mut rx) = mpsc::unbounded_channel();
    let opts = SyncOptions {
        emitter: EventEmitter::from_channel(tx),
        ..SyncOptions::default()
    };

    let outcome = sync_job(Arc::clone(&store), &job.name, opts).await.unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.run.counters.files_copied, 3);
    assert_eq!(
        fs::read(ws.right.join("alpha.txt")).unwrap(),
        b"hello from left"
    );
    assert_eq!(
        fs::read(ws.right.join("nested/doc.txt")).unwrap(),
        b"nested content"
    );
    assert_eq!(
        fs::read(ws.left.join("beta.txt")).unwrap(),
        b"hello from right"
    );

    // Verify structured ExecutionEvent stream emitted expected lifecycle events.
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(events.iter().any(|e| matches!(
        e,
        ExecutionEvent::LockAcquired {
            fencing_token: 1,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ExecutionEvent::ScanProgress {
            side: Side::Left,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ExecutionEvent::ScanProgress {
            side: Side::Right,
            ..
        }
    )));
    assert!(
        events.iter().any(|e| matches!(
            e,
            ExecutionEvent::PlanReady {
                total_bytes: 45,
                ..
            }
        )),
        "planned bytes are the sum of the three copied source files"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ExecutionEvent::ActionCompleted { .. }))
    );
    assert!(
        events.iter().any(
            |e| matches!(e, ExecutionEvent::RunFinished { status, .. } if status == "completed")
        )
    );

    // Invariant I1: immediate re-plan produces 0 actions.
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, second_plan) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        second_plan.diff_plan.actions.is_empty(),
        "expected 0 actions on immediate re-plan, got {:?}",
        second_plan.diff_plan.actions
    );

    // Verify baseline stored verified BLAKE3 hash for copied files.
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let alpha_base = baseline.get(&RelPath::new("alpha.txt").unwrap()).unwrap();
    assert!(alpha_base.hash.is_some());

    // Rename directory `nested` -> `renamed_dir` on Left and delete `beta.txt` on Left.
    fs::rename(ws.left.join("nested"), ws.left.join("renamed_dir")).unwrap();
    fs::remove_file(ws.left.join("beta.txt")).unwrap();

    let outcome2 = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(outcome2.run.status, RunStatus::Completed);
    assert_eq!(outcome2.run.counters.files_moved, 1);
    assert_eq!(outcome2.run.counters.files_deleted, 1);
    assert!(ws.right.join("renamed_dir/doc.txt").exists());
    assert!(!ws.right.join("nested").exists());
    assert!(!ws.right.join("beta.txt").exists());

    // Deleted `beta.txt` MUST be preserved inside Right's `.sumsync-versions`.
    let version_files = collect_all_files(&ws.right.join(".sumsync-versions"));
    assert!(
        version_files.iter().any(|p| p.ends_with("/beta.txt")),
        "expected deleted beta.txt in .sumsync-versions, got {version_files:?}"
    );

    // Re-plan after directory move + delete MUST produce 0 actions (baseline descendants remapped!).
    let read_store2 = StateStore::open(&ws.db_path).unwrap();
    let (_, third_plan) = plan_job(
        &read_store2,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        third_plan.diff_plan.actions.is_empty(),
        "expected 0 actions after dir move + delete, got {:?}",
        third_plan.diff_plan.actions
    );
}

#[tokio::test]
async fn scan_progress_counts_exclude_system_excluded_versions_entries() {
    let ws = TempWorkspace::new("scan-count");
    // Real planner-visible entries: Left = alpha.txt + nested/ + nested/doc.txt, Right = beta.txt.
    write_file(&ws.left, "alpha.txt", b"left alpha");
    write_file(&ws.left, "nested/doc.txt", b"left doc");
    write_file(&ws.right, "beta.txt", b"right beta");

    // Pre-existing `.sumsync-versions` snapshot trees (folder + subdirs + files on each side)
    // are hard system exclusions and MUST NOT inflate the reported ScanProgress counts.
    write_file(
        &ws.left,
        ".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/alpha.txt",
        b"old alpha",
    );
    write_file(
        &ws.left,
        ".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/nested/doc.txt",
        b"old doc",
    );
    write_file(
        &ws.right,
        ".sumsync-versions/2025-01-02_00-00-00_run-old/op-2/beta.txt",
        b"old beta",
    );

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "scan-count", JobConfig::default());

    let (tx, mut rx) = mpsc::unbounded_channel();
    // Pin the run clock to 2025-01-15 so the seeded snapshot buckets (2025-01-01/02) stay
    // inside the default 30-day retention window and are not pruned by retention cleanup.
    let opts = SyncOptions {
        now_ms_override: Some(1_736_900_000_000),
        emitter: EventEmitter::from_channel(tx),
        ..SyncOptions::default()
    };
    let outcome = sync_job(Arc::clone(&store), &job.name, opts).await.unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    let scan_count = |side: Side| {
        events.iter().find_map(|e| match e {
            ExecutionEvent::ScanProgress {
                side: s,
                entries_scanned,
                entries_excluded,
                in_progress: false,
            } if *s == side => Some((*entries_scanned, *entries_excluded)),
            _ => None,
        })
    };
    assert_eq!(
        scan_count(Side::Left),
        Some((3, 0)),
        "Left scan counts must exclude the .sumsync-versions tree (alpha.txt + nested + nested/doc.txt only) and report zero user exclusions"
    );
    assert_eq!(
        scan_count(Side::Right),
        Some((1, 0)),
        "Right scan counts must exclude the .sumsync-versions tree (beta.txt only) and report zero user exclusions"
    );

    // The seeded snapshot trees must remain untouched by the run.
    assert!(
        ws.left
            .join(".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/alpha.txt")
            .exists()
    );
    assert!(
        ws.right
            .join(".sumsync-versions/2025-01-02_00-00-00_run-old/op-2/beta.txt")
            .exists()
    );
}

#[tokio::test]
async fn scan_progress_reports_user_excluded_counts_per_side() {
    // Issue #103: `entries_excluded` must report the user-`FilterRules`-excluded subset of
    // planner-visible entries per side, while hard system exclusions (#94) stay uncounted
    // in BOTH counts. Excluded directory subtrees are pruned from the scan (issue #104):
    // only the bare directory entry is reported, which keeps I2/I10 ancestor protection.
    let ws = TempWorkspace::new("scan-excluded");
    // Left: 1 in-scope file, 1 glob-excluded file, a `/**`-excluded directory subtree, a
    // bare-directory-excluded subtree, plus a hard system-excluded version tree.
    write_file(&ws.left, "keep.txt", b"keep");
    write_file(&ws.left, "tool.exe", b"binary");
    write_file(&ws.left, "node_modules/pkg/index.js", b"dep");
    write_file(&ws.left, "vendor/lib.rb", b"lib");
    write_file(
        &ws.left,
        ".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/old.txt",
        b"old",
    );
    write_file(&ws.right, "beta.txt", b"beta");

    let store = ws.open_store();
    let job = ws.create_local_job(
        &store,
        "scan-excluded",
        JobConfig {
            filters: FilterRules {
                exclude_globs: vec![
                    "**/*.exe".to_owned(),
                    "**/node_modules/**".to_owned(),
                    "**/vendor".to_owned(),
                ],
                ..FilterRules::default()
            },
            ..JobConfig::default()
        },
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, outcome) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::from_channel(tx),
    )
    .await
    .unwrap();

    // `PlanOutcome` exposes the exact per-side counts without re-walking snapshots.
    // Left planner-visible: keep.txt, tool.exe, node_modules, vendor = 4 (the pruned
    // directories contribute their bare entry only; the `.sumsync-versions` tree is a
    // hard system exclusion and is never counted).
    // Left excluded: tool.exe (*.exe glob), node_modules (/**-derived directory exclude),
    // vendor (bare directory exclude) = 3.
    assert_eq!(
        outcome.left_scan_counts,
        ScanCounts {
            entries_scanned: 4,
            entries_excluded: 3,
        },
        "Left scan counts must include the .sumsync-versions tree in NEITHER count"
    );
    assert_eq!(
        outcome.right_scan_counts,
        ScanCounts {
            entries_scanned: 1,
            entries_excluded: 0,
        }
    );
    assert!(outcome.left_scan_counts.entries_excluded <= outcome.left_scan_counts.entries_scanned);
    assert!(
        outcome.right_scan_counts.entries_excluded <= outcome.right_scan_counts.entries_scanned
    );

    // The emitted `ScanProgress` events carry the identical counts.
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    let scan_counts = |side: Side| {
        events.iter().find_map(|e| match e {
            ExecutionEvent::ScanProgress {
                side: s,
                entries_scanned,
                entries_excluded,
                in_progress: false,
            } if *s == side => Some((*entries_scanned, *entries_excluded)),
            _ => None,
        })
    };
    assert_eq!(scan_counts(Side::Left), Some((4, 3)));
    assert_eq!(
        outcome.left_snapshot.pruned_excluded_dirs,
        ["node_modules", "vendor"]
            .into_iter()
            .map(|p| RelPath::new(p).unwrap())
            .collect()
    );
    assert_eq!(scan_counts(Side::Right), Some((1, 0)));
}

#[tokio::test]
async fn excluded_subtree_on_real_fs_survives_parent_delete_and_is_never_synced() {
    // Issue #104 on a real filesystem: Right keeps un-synced files inside an excluded
    // `node_modules`, which the pruned scan never enters. Deleting the parent on Left must
    // never delete it on Right (I2/I10).
    let ws = TempWorkspace::new("prune-real-fs");
    for base in [&ws.left, &ws.right] {
        write_file(base, "keep.txt", b"keep");
        write_file(base, "app/main.rs", b"fn main() {}");
    }
    write_file(&ws.right, "app/node_modules/pkg/index.js", b"dependency");

    let store = ws.open_store();
    let job = ws.create_local_job(
        &store,
        "prune-real-fs",
        JobConfig {
            filters: FilterRules {
                exclude_globs: vec!["**/node_modules/**".to_owned()],
                ..FilterRules::default()
            },
            ..JobConfig::default()
        },
    );

    let first = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(first.run.status, RunStatus::Completed);
    assert!(!ws.left.join("app/node_modules").exists());

    std::fs::remove_dir_all(ws.left.join("app")).unwrap();
    let second = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(second.run.status, RunStatus::Completed);

    assert!(!ws.right.join("app/main.rs").exists());
    assert_eq!(
        std::fs::read(ws.right.join("app/node_modules/pkg/index.js")).unwrap(),
        b"dependency"
    );
    assert!(!ws.left.join("app").exists());
}

#[tokio::test]
async fn scan_progress_counts_include_only_jobs_per_side() {
    // Issue #103: include-only jobs (`--include "*.rs"`) keep directories in scope on
    // both sides so nested matching files stay reachable; only non-matching entries are
    // user-excluded, per side.
    let ws = TempWorkspace::new("scan-include-only");
    write_file(&ws.left, "main.rs", b"fn main() {}");
    write_file(&ws.left, "notes.txt", b"notes");
    write_file(&ws.left, "src/lib.rs", b"pub fn lib() {}");
    write_file(&ws.right, "beta.txt", b"beta");

    let store = ws.open_store();
    let job = ws.create_local_job(
        &store,
        "scan-include-only",
        JobConfig {
            filters: FilterRules {
                include_globs: vec!["**/*.rs".to_owned()],
                ..FilterRules::default()
            },
            ..JobConfig::default()
        },
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, outcome) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::from_channel(tx),
    )
    .await
    .unwrap();

    // Left planner-visible: main.rs, notes.txt, src, src/lib.rs = 4 scanned; the
    // directories stay in scope and only notes.txt is user-excluded.
    assert_eq!(
        outcome.left_scan_counts,
        ScanCounts {
            entries_scanned: 4,
            entries_excluded: 1,
        }
    );
    // Include rules apply per side: Right's beta.txt does not match `**/*.rs`.
    assert_eq!(
        outcome.right_scan_counts,
        ScanCounts {
            entries_scanned: 1,
            entries_excluded: 1,
        }
    );
    assert!(outcome.left_scan_counts.entries_excluded <= outcome.left_scan_counts.entries_scanned);
    assert!(
        outcome.right_scan_counts.entries_excluded <= outcome.right_scan_counts.entries_scanned
    );

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    let scan_counts = |side: Side| {
        events.iter().find_map(|e| match e {
            ExecutionEvent::ScanProgress {
                side: s,
                entries_scanned,
                entries_excluded,
                in_progress: false,
            } if *s == side => Some((*entries_scanned, *entries_excluded)),
            _ => None,
        })
    };
    assert_eq!(scan_counts(Side::Left), Some((4, 1)));
    assert_eq!(scan_counts(Side::Right), Some((1, 1)));
}

#[tokio::test]
async fn scan_progress_counts_size_bounds_per_side_across_boundary_conflict() {
    // Issue #103: `min_size`/`max_size` count per side BEFORE cross-side diffing — a
    // `File` failing the bounds on one side counts in that side's `entries_excluded` even
    // when the opposite side passes and the plan emits `SizeFilterBoundaryConflict`
    // (`docs/specs/runner.md` §8.6). Directories are never size-filtered.
    let ws = TempWorkspace::new("scan-size-bounds");
    write_file(&ws.left, "big.bin", &vec![0u8; 5_000]); // exceeds max_size on Left
    write_file(&ws.left, "small.txt", b"tiny"); // below min_size
    write_file(&ws.left, "ok.txt", b"ok file content"); // in range on both sides
    fs::create_dir_all(ws.left.join("folder")).unwrap(); // Directory: no size bounds
    write_file(&ws.right, "big.bin", &vec![0u8; 500]); // in range on Right

    let store = ws.open_store();
    let job = ws.create_local_job(
        &store,
        "scan-size-bounds",
        JobConfig {
            filters: FilterRules {
                min_size: Some(10),
                max_size: Some(1_000),
                ..FilterRules::default()
            },
            ..JobConfig::default()
        },
    );

    let (tx, mut rx) = mpsc::unbounded_channel();
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, outcome) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::from_channel(tx),
    )
    .await
    .unwrap();

    // Left planner-visible: big.bin, small.txt, ok.txt, folder = 4 scanned; excluded:
    // big.bin (fails max_size) and small.txt (fails min_size). ok.txt is in range and
    // folder (Directory) is never size-filtered.
    assert_eq!(
        outcome.left_scan_counts,
        ScanCounts {
            entries_scanned: 4,
            entries_excluded: 2,
        }
    );
    // Right: big.bin (500 bytes) passes max_size — the per-side count happens before
    // cross-side diffing, so big.bin counts ONLY in Left's entries_excluded even though
    // the cross-side plan emits SizeFilterBoundaryConflict for it.
    assert_eq!(
        outcome.right_scan_counts,
        ScanCounts {
            entries_scanned: 1,
            entries_excluded: 0,
        }
    );

    // The cross-side size boundary protection still fires for big.bin (never deleted).
    assert!(
        outcome.diff_plan.issues.iter().any(|issue| matches!(
            &issue.kind,
            PlanIssueKind::SizeFilterBoundaryConflict {
                left_size: Some(5_000),
                right_size: Some(500),
                ..
            }
        )),
        "expected SizeFilterBoundaryConflict for big.bin, got {:?}",
        outcome.diff_plan.issues
    );
    assert!(outcome.left_scan_counts.entries_excluded <= outcome.left_scan_counts.entries_scanned);
    assert!(
        outcome.right_scan_counts.entries_excluded <= outcome.right_scan_counts.entries_scanned
    );

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    let scan_counts = |side: Side| {
        events.iter().find_map(|e| match e {
            ExecutionEvent::ScanProgress {
                side: s,
                entries_scanned,
                entries_excluded,
                in_progress: false,
            } if *s == side => Some((*entries_scanned, *entries_excluded)),
            _ => None,
        })
    };
    assert_eq!(scan_counts(Side::Left), Some((4, 2)));
    assert_eq!(scan_counts(Side::Right), Some((1, 0)));
}

#[tokio::test]
async fn audit_events_omit_system_excluded_decisions_unless_verbose() {
    let ws = TempWorkspace::new("audit-system-excluded");
    write_file(&ws.left, "alpha.txt", b"hello from left");
    // Pre-existing version snapshot trees on both sides (SumSync's own artifacts).
    write_file(
        &ws.left,
        ".sumsync-versions/2025-01-01_00-00-00_run-old/op-1/alpha.txt",
        b"old alpha",
    );
    write_file(
        &ws.right,
        ".sumsync-versions/2025-01-02_00-00-00_run-old/op-2/beta.txt",
        b"old beta",
    );

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "audit-sys", JobConfig::default());

    // Default (non-verbose) run: no `excluded_by_system_rule` audit rows are persisted.
    let r1 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_736_900_000_000),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);
    let default_events = store
        .lock()
        .unwrap()
        .list_audit_events(&r1.run.run_id, None)
        .unwrap();
    assert!(
        !default_events
            .iter()
            .any(|e| e.decision_reason == DecisionReason::ExcludedBySystemRule),
        "non-verbose run must persist zero excluded_by_system_rule rows, got {default_events:?}",
    );

    // Verbose run: the version-tree decisions materialize as audit rows.
    let r2 = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_736_900_060_000),
            verbose_decisions: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    let verbose_events = store
        .lock()
        .unwrap()
        .list_audit_events(&r2.run.run_id, None)
        .unwrap();
    assert!(
        verbose_events
            .iter()
            .any(|e| e.decision_reason == DecisionReason::ExcludedBySystemRule),
        "verbose run must persist excluded_by_system_rule rows"
    );
}

#[tokio::test]
async fn two_pass_hash_loop_converges_identical_files_and_flags_different_same_size() {
    let ws = TempWorkspace::new("two-pass-hash");
    // Identical content on both sides with no baseline -> two-pass hash loop converges with 0 copies.
    write_file(&ws.left, "same.txt", b"identical payload");
    write_file(&ws.right, "same.txt", b"identical payload");

    // Different content of identical byte length -> two-pass hash loop detects BothCreatedDifferent.
    write_file(&ws.left, "diff.txt", b"AAAA-1111");
    write_file(&ws.right, "diff.txt", b"BBBB-2222");

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "hash-job", JobConfig::default());

    let outcome = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(outcome.run.status, RunStatus::Completed);
    assert_eq!(outcome.run.counters.files_copied, 0);
    assert_eq!(outcome.run.counters.conflicts_count, 1);

    // Both sides of conflicted `diff.txt` remain untouched.
    assert_eq!(fs::read(ws.left.join("diff.txt")).unwrap(), b"AAAA-1111");
    assert_eq!(fs::read(ws.right.join("diff.txt")).unwrap(), b"BBBB-2222");

    // `same.txt` was recorded in baseline with verified hash.
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    let same_base = baseline.get(&RelPath::new("same.txt").unwrap()).unwrap();
    assert!(same_base.hash.is_some());
    assert!(!baseline.contains_key(&RelPath::new("diff.txt").unwrap()));

    // Conflict persisted in `run_audit_events`.
    let conflicts = store
        .lock()
        .unwrap()
        .list_audit_events(&outcome.run.run_id, Some(AuditOutcome::Conflict))
        .unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].rel_path.as_str(), "diff.txt");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mirror_and_update_modes_enforce_direction_and_versioning() {
    // --- Mirror Mode ---
    let ws_m = TempWorkspace::new("mirror");
    write_file(&ws_m.left, "keep.txt", b"left-v2");
    write_file(&ws_m.right, "keep.txt", b"right-v1");
    write_file(&ws_m.right, "extra.txt", b"should-be-deleted");

    let store_m = ws_m.open_store();
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        ..JobConfig::default()
    };
    let job_m = ws_m.create_local_job(&store_m, "mirror-job", mirror_cfg);

    let res_m = sync_job(Arc::clone(&store_m), &job_m.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(res_m.run.status, RunStatus::Completed);
    assert_eq!(fs::read(ws_m.right.join("keep.txt")).unwrap(), b"left-v2");
    assert!(!ws_m.right.join("extra.txt").exists());

    // Both overwritten `keep.txt` and deleted `extra.txt` MUST exist in `.sumsync-versions`.
    let vfiles = collect_all_files(&ws_m.right.join(".sumsync-versions"));
    assert!(vfiles.iter().any(|p| p.ends_with("/keep.txt")));
    assert!(vfiles.iter().any(|p| p.ends_with("/extra.txt")));

    // --- Update Mode ---
    let left_u = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right_u = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left_u
        .seed_file(
            &RelPath::new("new_on_left.txt").unwrap(),
            b"brand new".as_slice(),
            2_000_000,
        )
        .unwrap();
    left_u
        .seed_file(
            &RelPath::new("older_on_left.txt").unwrap(),
            b"older left".as_slice(),
            1_000_000,
        )
        .unwrap();
    right_u
        .seed_file(
            &RelPath::new("older_on_left.txt").unwrap(),
            b"newer right".as_slice(),
            2_000_000,
        )
        .unwrap();
    right_u
        .seed_file(
            &RelPath::new("right_only.txt").unwrap(),
            b"must not delete".as_slice(),
            2_000_000,
        )
        .unwrap();

    let store_u = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job_u = store_u
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "update-job".to_owned(),
            config: JobConfig {
                mode: SyncMode::Update,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 2_000_000,
        })
        .unwrap();

    let res_u = sync_endpoints(
        Arc::clone(&store_u),
        &job_u,
        Arc::clone(&left_u) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right_u) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(res_u.run.status, RunStatus::Completed);
    assert_eq!(res_u.run.counters.files_copied, 1);
    assert_eq!(res_u.run.counters.files_deleted, 0);
    assert_eq!(
        right_u
            .read_raw_bytes(&["new_on_left.txt"])
            .unwrap()
            .as_deref(),
        Some(b"brand new".as_slice())
    );
    assert_eq!(
        right_u
            .read_raw_bytes(&["older_on_left.txt"])
            .unwrap()
            .as_deref(),
        Some(b"newer right".as_slice())
    );
    assert_eq!(
        right_u
            .read_raw_bytes(&["right_only.txt"])
            .unwrap()
            .as_deref(),
        Some(b"must not delete".as_slice())
    );
}

#[tokio::test]
async fn grouped_replace_subtree_plus_copy_commits_atomically_and_versions_subtree() {
    let ws = TempWorkspace::new("replace-subtree");
    write_file(&ws.left, "Project/a.txt", b"old file a");
    write_file(&ws.left, "Project/sub/b.txt", b"old file b");

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "replace-job", JobConfig::default());

    // Initial sync establishes baseline with Project/ directory and nested files.
    let r1 = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);
    assert!(ws.right.join("Project/sub/b.txt").exists());

    // Replace `Project/` directory on Left with a regular file named `Project`.
    fs::remove_dir_all(ws.left.join("Project")).unwrap();
    write_file(&ws.left, "Project", b"now a regular file");

    let r2 = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert!(ws.right.join("Project").is_file());
    assert_eq!(
        fs::read(ws.right.join("Project")).unwrap(),
        b"now a regular file"
    );

    // Old subtree MUST be preserved in `.sumsync-versions`.
    let vfiles = collect_all_files(&ws.right.join(".sumsync-versions"));
    assert!(vfiles.iter().any(|p| p.ends_with("/Project/a.txt")));
    assert!(vfiles.iter().any(|p| p.ends_with("/Project/sub/b.txt")));

    // Baseline atomically removed old descendants and recorded `Project` as a File.
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert!(!baseline.contains_key(&RelPath::new("Project/a.txt").unwrap()));
    assert!(!baseline.contains_key(&RelPath::new("Project/sub/b.txt").unwrap()));
    assert_eq!(
        baseline
            .get(&RelPath::new("Project").unwrap())
            .unwrap()
            .kind,
        EntryKind::File
    );

    // Immediate re-plan produces 0 actions.
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, check_plan) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert_eq!(check_plan.diff_plan.actions.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn pre_commit_hook_source_stability_and_target_precondition_guards() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(
        &RelPath::new("src_race.txt").unwrap(),
        b"original-source-bytes".as_slice(),
        1_700_000_001_000,
    )
    .unwrap();
    right
        .seed_file(
            &RelPath::new("src_race.txt").unwrap(),
            b"original-target-bytes".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();

    // Inject mid-read source mutation after 4 bytes (Invariant I12).
    left.mutate_source_during_read(
        RelPath::new("src_race.txt").unwrap(),
        4,
        b"mutated-while-reading".as_slice(),
    );

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "toctou-job".to_owned(),
            config: JobConfig {
                mode: SyncMode::Mirror,
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(res.actions_skipped_concurrent, 1);
    // Target MUST NOT have been corrupted by partial/mutated source read!
    assert_eq!(
        right.read_raw_bytes(&["src_race.txt"]).unwrap().as_deref(),
        Some(b"original-target-bytes".as_slice())
    );
    assert!(
        store
            .lock()
            .unwrap()
            .load_baseline(&job.job_id)
            .unwrap()
            .is_empty()
    );

    let mut saw_skip = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(
            ev,
            ExecutionEvent::SkippedConcurrentModification {
                side: Side::Left,
                ..
            }
        ) {
            saw_skip = true;
        }
    }
    assert!(
        saw_skip,
        "expected SkippedConcurrentModification for Side::Left"
    );

    // Now test conditional target modification during execution.
    let left2 = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right2 = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left2
        .seed_file(
            &RelPath::new("tgt_race.txt").unwrap(),
            b"new-left-data".as_slice(),
            1_700_000_002_000,
        )
        .unwrap();
    right2
        .seed_file(
            &RelPath::new("tgt_race.txt").unwrap(),
            b"old-right-data".as_slice(),
            1_700_000_001_000,
        )
        .unwrap();
    right2.mutate_target_during_execution(
        RelPath::new("tgt_race.txt").unwrap(),
        b"concurrent-external-right-edit".as_slice(),
    );

    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let res2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left2) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right2) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            emitter: EventEmitter::from_channel(tx2),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(res2.actions_skipped_concurrent, 1);
    assert_eq!(
        right2.read_raw_bytes(&["tgt_race.txt"]).unwrap().as_deref(),
        Some(b"concurrent-external-right-edit".as_slice())
    );
    let mut saw_tgt_skip = false;
    while let Ok(ev) = rx2.try_recv() {
        if matches!(
            ev,
            ExecutionEvent::SkippedConcurrentModification {
                side: Side::Right,
                ..
            }
        ) {
            saw_tgt_skip = true;
        }
    }
    assert!(
        saw_tgt_skip,
        "expected SkippedConcurrentModification for Side::Right"
    );
}

#[tokio::test]
async fn mid_stream_drop_and_verify_read_back_protect_target_and_baseline() {
    // 1. Mid-stream drop leaves target untouched & baseline empty (Invariant I4).
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("big.bin").unwrap(),
        vec![0x5Au8; 1024],
        1_700_000_001_000,
    )
    .unwrap();
    right
        .seed_file(
            &RelPath::new("big.bin").unwrap(),
            b"safe-original".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();
    right.fail_after_bytes(64);

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "drop-job".to_owned(),
            config: JobConfig {
                mode: SyncMode::Mirror,
                versioning: VersioningPolicy::PermanentDelete,
                verify_policy: VerifyPolicy::VerifyReadBack,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(res.run.status, RunStatus::Failed);
    assert_eq!(res.actions_failed, 1);
    assert_eq!(
        right.read_raw_bytes(&["big.bin"]).unwrap().as_deref(),
        Some(b"safe-original".as_slice())
    );
    assert!(
        store
            .lock()
            .unwrap()
            .load_baseline(&job.job_id)
            .unwrap()
            .is_empty()
    );

    // 2. VerifyReadBack succeeds on real LocalEndpoint and stores verified hash.
    let ws = TempWorkspace::new("verify-readback");
    write_file(&ws.left, "verified.bin", &[0xABu8; 4096]);
    let local_store = ws.open_store();
    let local_job = ws.create_local_job(
        &local_store,
        "readback",
        JobConfig {
            verify_policy: VerifyPolicy::VerifyReadBack,
            ..JobConfig::default()
        },
    );
    let ok_res = sync_job(
        Arc::clone(&local_store),
        &local_job.name,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(ok_res.run.status, RunStatus::Completed);
    assert_eq!(
        fs::read(ws.right.join("verified.bin")).unwrap(),
        vec![0xABu8; 4096]
    );
}

#[tokio::test]
async fn case_only_rename_two_step_on_case_insensitive_endpoint() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));
    left.seed_file(
        &RelPath::new("readme.md").unwrap(),
        b"hello case".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "case-job".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Sync initial lowercase file.
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);

    // Case-only rename on Left (`readme.md` -> `README.md`) preserving file_id.
    let old_entry = left
        .stat(&RelPath::new("readme.md").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("readme.md").unwrap(),
        &RelPath::new("README.md").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&old_entry),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // Sync propagates case-only rename onto NTFS endpoint via 2-step `.sumsync.case.*`.
    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.run.counters.files_moved, 1);
    assert!(
        right
            .stat(&RelPath::new("README.md").unwrap())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        right
            .stat(&RelPath::new("readme.md").unwrap())
            .await
            .unwrap()
            .is_none()
    );

    // Subsequent sync produces 0 actions.
    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r3.plan.actions.len(), 0);
}

#[tokio::test]
async fn safety_guardrails_and_override_semantics() {
    let ws = TempWorkspace::new("safety");
    write_file(&ws.left, "f1.txt", b"1");
    write_file(&ws.left, "f2.txt", b"2");
    write_file(&ws.left, "f3.txt", b"3");

    let store = ws.open_store();
    let cfg = JobConfig {
        safety: SafetyPolicy {
            max_delete_count: Some(1),
            max_delete_percent: Some(100.0),
            block_if_root_empty: true,
            allow_unattended_deletes: false,
            allow_non_atomic_overwrite: false,
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "safety-job", cfg);

    // Sync initial 3 files.
    sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();

    // Delete 2 files on Left (exceeds max_delete_count = 1, root is still non-empty).
    fs::remove_file(ws.left.join("f1.txt")).unwrap();
    fs::remove_file(ws.left.join("f2.txt")).unwrap();

    // 1. Forbidden flag combo: non_interactive + force_delete_override MUST be rejected.
    let invalid_err = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            non_interactive: true,
            force_delete_override: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(invalid_err, RunnerError::InvalidFlags(_)));

    // 2. Default sync blocked by DeleteThresholdExceeded -> 0 deletes on Right.
    let blocked_err = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap_err();
    match blocked_err {
        RunnerError::SafetyBlocked { violations, .. } => {
            assert!(
                violations
                    .iter()
                    .any(|v| matches!(v, SafetyViolation::DeleteThresholdExceeded { .. }))
            );
        }
        other => panic!("expected SafetyBlocked, got {other:?}"),
    }
    assert!(ws.right.join("f1.txt").exists());
    assert!(ws.right.join("f2.txt").exists());

    // 3. Delete remaining file so Left is completely empty -> triggers PossibleUnmountedRoot.
    fs::remove_file(ws.left.join("f3.txt")).unwrap();

    // `--force-delete-override` MUST NEVER override PossibleUnmountedRoot!
    let empty_err = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            force_delete_override: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    match empty_err {
        RunnerError::SafetyBlocked { violations, .. } => {
            assert!(
                violations
                    .iter()
                    .any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. }))
            );
        }
        other => panic!("expected PossibleUnmountedRoot SafetyBlocked, got {other:?}"),
    }
    assert!(ws.right.join("f1.txt").exists());
    assert!(ws.right.join("f3.txt").exists());

    // 4. Restore f3.txt on Left so only DeleteThresholdExceeded applies, then override interactively.
    write_file(&ws.left, "f3.txt", b"3");
    let ok = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            force_delete_override: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ok.run.status, RunStatus::Completed);
    assert!(!ws.right.join("f1.txt").exists());
    assert!(!ws.right.join("f2.txt").exists());
    assert!(ws.right.join("f3.txt").exists());
}

#[tokio::test]
async fn keep_both_rename_conflict_policy_converges_cleanly() {
    let ws = TempWorkspace::new("keep-both");
    write_file(&ws.left, "shared.txt", b"left version");
    write_file(&ws.right, "shared.txt", b"right version");

    let store = ws.open_store();
    let job = ws.create_local_job(
        &store,
        "keep-both",
        JobConfig {
            conflict_policy: ConflictPolicy::KeepBothRename,
            compare_method: CompareMethod::HashIfAvailable,
            ..JobConfig::default()
        },
    );

    let r1 = sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);

    let left_files = collect_all_files(&ws.left);
    let right_files = collect_all_files(&ws.right);
    assert_eq!(left_files.len(), 2);
    assert_eq!(left_files, right_files);
    assert!(left_files.iter().any(|p| p == "shared.txt"));
    assert!(left_files.iter().any(|p| p.contains("(conflict ")));

    // Immediate re-plan produces 0 actions!
    let read_store = StateStore::open(&ws.db_path).unwrap();
    let (_, next_plan) = plan_job(
        &read_store,
        &job.name,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        next_plan.diff_plan.actions.is_empty(),
        "expected 0 actions after KeepBothRename, got {:?}",
        next_plan.diff_plan.actions
    );
}

#[tokio::test]
async fn replace_subtree_group_does_not_commit_baseline_if_followup_copy_aborts() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(
        &RelPath::new("Project/a.txt").unwrap(),
        b"important data".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "mid-group-abort".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Initial sync establishes baseline with `Project` (Directory) and `Project/a.txt` (File).
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Replace `Project/` on Left with regular file `Project`, then inject mid-read mutation so
    // the follow-up Copy step in the `action_group_id` aborts!
    let a_entry = left
        .stat(&RelPath::new("Project/a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("Project/a.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&a_entry),
    )
    .await
    .unwrap();
    let dir_entry = left
        .stat(&RelPath::new("Project").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("Project").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&dir_entry),
    )
    .await
    .unwrap();
    left.seed_file(
        &RelPath::new("Project").unwrap(),
        b"replacement-file-bytes".as_slice(),
        1_700_000_005_000,
    )
    .unwrap();
    left.mutate_source_during_read(
        RelPath::new("Project").unwrap(),
        4,
        b"mutated-mid-copy-bytes".as_slice(),
    );

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(res.actions_skipped_concurrent, 1);

    // Baseline MUST NOT have committed partial group changes (`Project` still Directory, `Project/a.txt` still present).
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_eq!(
        baseline
            .get(&RelPath::new("Project").unwrap())
            .unwrap()
            .kind,
        EntryKind::Directory
    );
    assert!(baseline.contains_key(&RelPath::new("Project/a.txt").unwrap()));

    // Old subtree MUST remain safely preserved in Right's `.sumsync-versions`.
    let snap_right = right.snapshot().unwrap();
    assert!(
        snap_right
            .entries
            .keys()
            .any(|p| p.as_str().starts_with(".sumsync-versions/")
                && p.as_str().ends_with("/Project/a.txt")),
        "expected old Project/a.txt preserved in .sumsync-versions"
    );
}

#[tokio::test]
async fn unattended_deletes_disabled_blocks_non_interactive_unless_opted_in() {
    let ws = TempWorkspace::new("unattended-del");
    write_file(&ws.left, "a.txt", b"a");
    write_file(&ws.left, "b.txt", b"b");

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "unattended", JobConfig::default());

    sync_job(Arc::clone(&store), &job.name, SyncOptions::default())
        .await
        .unwrap();

    // Delete one file on Left.
    fs::remove_file(ws.left.join("a.txt")).unwrap();

    // Non-interactive run MUST be blocked by UnattendedDeletesDisabled -> 0 deletes on Right.
    let err = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            non_interactive: true,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    match err {
        RunnerError::SafetyBlocked { violations, .. } => {
            assert!(
                violations
                    .iter()
                    .any(|v| matches!(v, SafetyViolation::UnattendedDeletesDisabled { .. }))
            );
        }
        other => panic!("expected UnattendedDeletesDisabled, got {other:?}"),
    }
    assert!(ws.right.join("a.txt").exists());
}

#[tokio::test]
async fn version_retention_prunes_only_expired_buckets_on_completed_run() {
    let ws = TempWorkspace::new("retention");
    write_file(&ws.left, "keep.txt", b"keep");

    // Seed one expired version bucket (2020) and one recent bucket (2025-12-05).
    let old_bucket = ws
        .right
        .join(".sumsync-versions")
        .join("2020-01-01_00-00-00_old-run")
        .join("op-1");
    let recent_bucket = ws
        .right
        .join(".sumsync-versions")
        .join("2025-12-05_00-00-00_recent-run")
        .join("op-2");
    fs::create_dir_all(&old_bucket).unwrap();
    fs::create_dir_all(&recent_bucket).unwrap();
    fs::write(old_bucket.join("old.txt"), b"old").unwrap();
    fs::write(recent_bucket.join("recent.txt"), b"recent").unwrap();

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "ret-job", JobConfig::default());

    let res = sync_job(
        Arc::clone(&store),
        &job.name,
        SyncOptions {
            now_ms_override: Some(1_765_026_123_000), // 2025-12-06 13:02:03 UTC
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(res.run.status, RunStatus::Completed);
    assert_eq!(res.versions_pruned, 1);
    assert!(
        !ws.right
            .join(".sumsync-versions")
            .join("2020-01-01_00-00-00_old-run")
            .exists()
    );
    assert!(
        ws.right
            .join(".sumsync-versions")
            .join("2025-12-05_00-00-00_recent-run")
            .exists()
    );
}

#[tokio::test]
async fn regression_b1_stage5_dir_delete_uses_non_recursive_rmdir() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(
        &RelPath::new("anchor.txt").unwrap(),
        b"keep-root-non-empty".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("folder/keep.txt").unwrap(),
        b"original".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b1-rmdir".to_owned(),
            config: JobConfig::default(), // MoveToTrashFolder active!
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Sync initial folder + child.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Delete `folder/keep.txt` and `folder` on Left.
    let f_entry = left
        .stat(&RelPath::new("folder/keep.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("folder/keep.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&f_entry),
    )
    .await
    .unwrap();
    let d_entry = left
        .stat(&RelPath::new("folder").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("folder").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&d_entry),
    )
    .await
    .unwrap();

    // Concurrently edit `folder/keep.txt` on Right during Stage 4 execution so Stage 4 skips!
    right.mutate_target_during_execution(
        RelPath::new("folder/keep.txt").unwrap(),
        b"user-edited-during-sync".as_slice(),
    );

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        res.actions_skipped_concurrent >= 2,
        "skipped={} failed={} plan={:?}",
        res.actions_skipped_concurrent,
        res.actions_failed,
        res.plan.actions
    );

    // Stage 5 MUST NOT move/delete the non-empty `folder` out of the working tree!
    assert_eq!(
        right
            .read_raw_bytes(&["folder", "keep.txt"])
            .unwrap()
            .as_deref(),
        Some(b"user-edited-during-sync".as_slice())
    );
    assert!(
        right
            .stat(&RelPath::new("folder").unwrap())
            .await
            .unwrap()
            .is_some()
    );
    // Baseline retains `folder` so next run sees the real state cleanly.
    let baseline = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert!(baseline.contains_key(&RelPath::new("folder").unwrap()));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_b2_dir_move_with_skipped_followup_overwrite_and_delete_retries_cleanly() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(
        &RelPath::new("docs/edit.txt").unwrap(),
        b"AAAA".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("docs/gone.txt").unwrap(),
        b"delete-me".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b2-dir-move".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Initial sync.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // On Left: rename `docs` -> `archive`, modify `archive/edit.txt` (same 4-byte size!), delete `archive/gone.txt`.
    let dir_e = left
        .stat(&RelPath::new("docs").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("docs").unwrap(),
        &RelPath::new("archive").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&dir_e),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.seed_file(
        &RelPath::new("archive/edit.txt").unwrap(),
        b"BBBB".as_slice(),
        1_700_000_005_000,
    )
    .unwrap();
    let gone_e = left
        .stat(&RelPath::new("archive/gone.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("archive/gone.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&gone_e),
    )
    .await
    .unwrap();

    // Force Stage 3 Copy (`archive/edit.txt`) to skip via mid-read source mutation (keeping v2)
    // and Stage 4 Delete (`archive/gone.txt`) to fail via injected op failure? Even simpler:
    // fail_after_bytes on Right makes Stage 3 Copy fail while Stage 2 dir move succeeds!
    right.fail_after_bytes(2);

    let r_partial = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_partial.actions_failed, 1);
    // Dir moved, `edit.txt` still has original v1 bytes on Right (victim restored!).
    assert_eq!(
        right
            .read_raw_bytes(&["archive", "edit.txt"])
            .unwrap()
            .as_deref(),
        Some(b"AAAA".as_slice())
    );

    // Clear fault and re-sync: MUST NOT silently diverge — MUST propagate `BBBB` cleanly!
    right.clear_faults();
    let r_retry = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_retry.run.status, RunStatus::Completed);
    assert_eq!(r_retry.run.counters.files_copied, 1);
    assert_eq!(
        right
            .read_raw_bytes(&["archive", "edit.txt"])
            .unwrap()
            .as_deref(),
        Some(b"BBBB".as_slice())
    );
    assert!(
        right
            .stat(&RelPath::new("archive/gone.txt").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        left.stat(&RelPath::new("archive/gone.txt").unwrap())
            .await
            .unwrap()
            .is_none(),
        "deleted child must not resurrect onto Left"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_b3_b4_swap_cycles_and_grouped_case_rename_plus_edit() {
    // 1. Case-fold swap cycle (`a.txt -> B.txt` & `b.txt -> A.txt`) on etag-rotating NTFS MemoryEndpoint.
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));
    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"payload-a".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("b.txt").unwrap(),
        b"payload-b".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b3-b4-swap".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Perform case-fold swap on Left: a.txt -> B.txt, b.txt -> A.txt (preserving file_ids).
    let ea = left
        .stat(&RelPath::new("a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let eb = left
        .stat(&RelPath::new("b.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let tmp = RelPath::new("tmp_swap_helper").unwrap();
    let ta = left
        .move_entry_if_unchanged(
            &RelPath::new("a.txt").unwrap(),
            &tmp,
            &sumsync_model::ExpectedEntryState::from_entry(&ea),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("b.txt").unwrap(),
        &RelPath::new("A.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&eb),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &tmp,
        &RelPath::new("B.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&ta),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    let r_swap = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_swap.run.status, RunStatus::Completed);
    assert_eq!(r_swap.actions_skipped_concurrent, 0);
    assert_eq!(
        right.read_raw_bytes(&["A.txt"]).unwrap().as_deref(),
        Some(b"payload-b".as_slice())
    );
    assert_eq!(
        right.read_raw_bytes(&["B.txt"]).unwrap().as_deref(),
        Some(b"payload-a".as_slice())
    );

    // Baseline MUST have deleted old `a.txt`/`b.txt` and retained hashes on `A.txt`/`B.txt`.
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert!(!base.contains_key(&RelPath::new("a.txt").unwrap()));
    assert!(!base.contains_key(&RelPath::new("b.txt").unwrap()));
    assert!(
        base.get(&RelPath::new("A.txt").unwrap())
            .unwrap()
            .hash
            .is_some()
    );
    assert!(
        base.get(&RelPath::new("B.txt").unwrap())
            .unwrap()
            .hash
            .is_some()
    );

    // Immediate re-sync produces 0 actions (Invariant I1)!
    let r_check = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_check.plan.actions.len(), 0);

    // 2. Grouped case-only rename + content edit (`A.txt` -> `a.txt` with new bytes) on etag-rotating NTFS.
    let e_upper = left
        .stat(&RelPath::new("A.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("A.txt").unwrap(),
        &RelPath::new("a.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&e_upper),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"edited-after-case-rename".as_slice(),
        1_700_000_010_000,
    )
    .unwrap();

    let r_case_edit = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_case_edit.run.status, RunStatus::Completed);
    let case_events = store
        .lock()
        .unwrap()
        .list_audit_events(&r_case_edit.run.run_id, None)
        .unwrap();
    assert_eq!(
        r_case_edit.actions_skipped_concurrent, 0,
        "plan={:?}\nevents={:?}",
        r_case_edit.plan.actions, case_events
    );
    assert_eq!(
        right.read_raw_bytes(&["a.txt"]).unwrap().as_deref(),
        Some(b"edited-after-case-rename".as_slice())
    );
    let r_case_check = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_case_check.plan.actions.len(), 0);

    // 3. Directory swap cycle (`dirA <-> dirB`) with unique children (`dirA/only_a.txt`, `dirB/only_b.txt`).
    let left_d = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right_d = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left_d
        .seed_file(
            &RelPath::new("dirA/only_a.txt").unwrap(),
            b"from-dir-a".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();
    left_d
        .seed_file(
            &RelPath::new("dirB/only_b.txt").unwrap(),
            b"from-dir-b".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();
    let job_d = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b4-dir-swap".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job_d,
        Arc::clone(&left_d) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right_d) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Swap `dirA` <-> `dirB` on Left preserving dir file_ids.
    let da = left_d
        .stat(&RelPath::new("dirA").unwrap())
        .await
        .unwrap()
        .unwrap();
    let db = left_d
        .stat(&RelPath::new("dirB").unwrap())
        .await
        .unwrap()
        .unwrap();
    let tmp_dir = RelPath::new("tmp_dir_swap").unwrap();
    let moved_da = left_d
        .move_entry_if_unchanged(
            &RelPath::new("dirA").unwrap(),
            &tmp_dir,
            &sumsync_model::ExpectedEntryState::from_entry(&da),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left_d
        .move_entry_if_unchanged(
            &RelPath::new("dirB").unwrap(),
            &RelPath::new("dirA").unwrap(),
            &sumsync_model::ExpectedEntryState::from_entry(&db),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left_d
        .move_entry_if_unchanged(
            &tmp_dir,
            &RelPath::new("dirB").unwrap(),
            &sumsync_model::ExpectedEntryState::from_entry(&moved_da),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let dir_swap_res = sync_endpoints(
        Arc::clone(&store),
        &job_d,
        Arc::clone(&left_d) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right_d) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(dir_swap_res.run.status, RunStatus::Completed);
    assert_eq!(dir_swap_res.actions_skipped_concurrent, 0);
    assert_eq!(
        right_d
            .read_raw_bytes(&["dirA", "only_b.txt"])
            .unwrap()
            .as_deref(),
        Some(b"from-dir-b".as_slice())
    );
    assert_eq!(
        right_d
            .read_raw_bytes(&["dirB", "only_a.txt"])
            .unwrap()
            .as_deref(),
        Some(b"from-dir-a".as_slice())
    );
    let base_d = store.lock().unwrap().load_baseline(&job_d.job_id).unwrap();
    assert!(!base_d.contains_key(&RelPath::new("dirA/only_a.txt").unwrap()));
    assert!(!base_d.contains_key(&RelPath::new("dirB/only_b.txt").unwrap()));
    assert!(
        base_d
            .get(&RelPath::new("dirA/only_b.txt").unwrap())
            .unwrap()
            .hash
            .is_some()
    );
    assert!(
        base_d
            .get(&RelPath::new("dirB/only_a.txt").unwrap())
            .unwrap()
            .hash
            .is_some()
    );

    let r_dswap_check = sync_endpoints(
        Arc::clone(&store),
        &job_d,
        Arc::clone(&left_d) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right_d) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_dswap_check.plan.actions.len(), 0);
}

#[tokio::test]
async fn regression_b5_default_versioning_restores_victim_on_mid_stream_failure() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("doc.bin").unwrap(),
        vec![0x11u8; 256],
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b5-restore".to_owned(),
            config: JobConfig::default(), // Default MoveToTrashFolder!
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // Initial sync establishes baseline.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Modify Left and fail mid-stream on Right under default MoveToTrashFolder.
    left.seed_file(
        &RelPath::new("doc.bin").unwrap(),
        vec![0x22u8; 512],
        1_700_000_005_000,
    )
    .unwrap();
    right.fail_after_bytes(32);

    let r_fail = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_fail.run.status, RunStatus::Failed);
    // Victim MUST have been restored to target path (not vanished!).
    assert_eq!(
        right.read_raw_bytes(&["doc.bin"]).unwrap().as_deref(),
        Some(vec![0x11u8; 256].as_slice())
    );

    // Retry after clearing fault MUST converge cleanly with ZERO false ModifyDelete conflicts!
    right.clear_faults();
    let r_ok = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_ok.run.status, RunStatus::Completed);
    assert_eq!(r_ok.run.counters.conflicts_count, 0);
    assert_eq!(
        right.read_raw_bytes(&["doc.bin"]).unwrap().as_deref(),
        Some(vec![0x22u8; 512].as_slice())
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_b6_keep_both_rename_loser_dir_on_left_converges_cleanly() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    // Initial sync: `foo` is a File in baseline.
    left.seed_file(
        &RelPath::new("foo").unwrap(),
        b"v1-file".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "b6-keep-both-dir".to_owned(),
            config: JobConfig {
                conflict_policy: ConflictPolicy::KeepBothRename,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Left replaces File `foo` with Directory `foo/` + `foo/child.txt` (older mtime -> loser on Left);
    // Right modifies File `foo` with newer mtime (-> winner on Right).
    let l_file = left
        .stat(&RelPath::new("foo").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("foo").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&l_file),
    )
    .await
    .unwrap();
    left.seed_file(
        &RelPath::new("foo/child.txt").unwrap(),
        b"left-dir-child".as_slice(),
        1_700_000_001_000,
    )
    .unwrap();
    right
        .seed_file(
            &RelPath::new("foo").unwrap(),
            b"right-file-winner".as_slice(),
            1_700_000_010_000,
        )
        .unwrap();

    let r_conflict = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_conflict.run.status, RunStatus::Completed);

    // Winner File `foo` exists on both sides; loser Directory renamed & copied to both sides.
    assert_eq!(
        left.read_raw_bytes(&["foo"]).unwrap().as_deref(),
        Some(b"right-file-winner".as_slice())
    );
    assert_eq!(
        right.read_raw_bytes(&["foo"]).unwrap().as_deref(),
        Some(b"right-file-winner".as_slice())
    );
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_eq!(
        base.get(&RelPath::new("foo").unwrap()).unwrap().kind,
        EntryKind::File
    );
    assert!(!base.contains_key(&RelPath::new("foo/child.txt").unwrap()));
    assert!(
        base.keys()
            .any(|p| p.as_str().contains("(conflict ") && p.as_str().ends_with("/child.txt")),
        "expected conflict-renamed child.txt in baseline, got {:?}",
        base.keys().collect::<Vec<_>>()
    );

    // Immediate re-sync produces 0 actions (Invariant I1)!
    let r_next = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r_next.plan.actions.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn regression_b8_heartbeat_lease_lost_surfaces_runner_error_lease_lost() {
    let ws = TempWorkspace::new("b8-lease-lost");
    let store = ws.open_store();
    let job = ws.create_local_job(&store, "lease-job", JobConfig::default());

    // Create a custom endpoint wrapper that simulates a lease takeover during scan while
    // heartbeat is running (short TTL = 150ms -> heartbeat every 50ms).
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"payload".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let (tx, mut rx) = mpsc::unbounded_channel();
    let store_for_usurper = Arc::clone(&store);
    let job_id_for_usurper = job.job_id.clone();

    // Spawn a task that supersedes the SQLite lease shortly after sync starts.
    let usurper = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut guard = store_for_usurper.lock().unwrap();
        let _ = guard.acquire_lease(
            &job_id_for_usurper,
            "usurper:999:test",
            30_000,
            1_700_000_099_000,
        );
    });

    // Use a slow pre-scan hook by starting with a short lease_ttl_ms and letting usurper fire;
    // even if sync finishes before usurper, verify either clean LeaseLost or re-test via direct
    // heartbeat verification. Better: wait inside a small wrapper endpoint!
    struct SlowScanEndpoint {
        inner: Arc<MemoryEndpoint>,
        delay_ms: u64,
    }

    #[async_trait::async_trait]
    impl StorageEndpoint for SlowScanEndpoint {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.inner.capabilities()
        }
        async fn probe_root(
            &self,
        ) -> Result<sumsync_model::RootInfo, sumsync_storage::StorageError> {
            self.inner.probe_root().await
        }
        async fn scan(
            &self,
            cursor: Option<&str>,
        ) -> Result<sumsync_storage::ScanResult, sumsync_storage::StorageError> {
            tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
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
            expected_target: Option<&sumsync_model::ExpectedEntryState>,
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
        async fn create_dir_all(
            &self,
            path: &RelPath,
        ) -> Result<(), sumsync_storage::StorageError> {
            self.inner.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected_target: &sumsync_model::ExpectedEntryState,
        ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
            self.inner
                .create_symlink(path, target, expected_target)
                .await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &sumsync_model::ExpectedEntryState,
            expected_target: &sumsync_model::ExpectedEntryState,
        ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &sumsync_model::ExpectedEntryState,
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
            path: &RelPath,
            alg: sumsync_model::HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
            self.inner.compute_temp_hash(op_id, path, alg).await
        }
    }

    let slow_left: Arc<dyn StorageEndpoint> = Arc::new(SlowScanEndpoint {
        inner: left,
        delay_ms: 200,
    });

    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        slow_left,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            lease_ttl_ms: 150, // heartbeat every 50ms
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();
    usurper.await.unwrap();

    assert!(
        matches!(
            err,
            RunnerError::LeaseLost {
                fencing_token: 1,
                ..
            }
        ),
        "expected RunnerError::LeaseLost, got {err:?}"
    );
    // Target MUST NOT have been mutated after lease loss!
    assert!(
        right
            .stat(&RelPath::new("a.txt").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let mut saw_lease_lost_event = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(
            ev,
            ExecutionEvent::LeaseLost {
                fencing_token: 1,
                ..
            }
        ) {
            saw_lease_lost_event = true;
        }
    }
    assert!(saw_lease_lost_event, "expected ExecutionEvent::LeaseLost");
}

#[tokio::test]
async fn regression_b3_grouped_case_only_move_plus_copy_refreshes_rotated_etag() {
    // Use real LocalEndpoint on Left (in-place `fs::write` preserves inode/FileId across
    // rename+edit) paired with etag-rotating `MemoryEndpoint::windows_ntfs()` on Right so
    // `sumsync-engine` emits a grouped `Move { case_only: true, gid } + Copy { gid }`.
    let ws = TempWorkspace::new("b3-case-move-copy");
    write_file(&ws.left, "Report.txt", b"v1-original");

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "b3-case-edit", JobConfig::default());

    let left_ep: Arc<dyn StorageEndpoint> = Arc::new(
        sumsync_storage::LocalEndpoint::new("left", &ws.left)
            .unwrap()
            .with_job_id(&job.job_id)
            .with_capabilities(EndpointCapabilities::linux_ext4()),
    );
    let right_mem = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));
    let right_ep: Arc<dyn StorageEndpoint> = Arc::clone(&right_mem) as Arc<dyn StorageEndpoint>;

    // Initial sync establishes baseline for `Report.txt`.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Case-only rename (`Report.txt` -> `report.txt`) + in-place edit preserving `file_id`.
    let temp_hop = ws.left.join(".rename_hop_helper");
    fs::rename(ws.left.join("Report.txt"), &temp_hop).unwrap();
    fs::rename(&temp_hop, ws.left.join("report.txt")).unwrap();
    fs::write(ws.left.join("report.txt"), b"v2-modified-after-case-rename").unwrap();

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(res.run.status, RunStatus::Completed);
    assert_eq!(res.actions_skipped_concurrent, 0);
    assert!(
        res.plan.actions.iter().any(|a| matches!(
            a,
            sumsync_model::Action::Move {
                case_only: true,
                action_group_id: Some(_),
                ..
            }
        )),
        "expected grouped case_only Move in plan, got {:?}",
        res.plan.actions
    );
    assert!(
        res.plan.actions.iter().any(|a| matches!(
            a,
            sumsync_model::Action::Copy {
                action_group_id: Some(_),
                ..
            }
        )),
        "expected grouped Copy in plan, got {:?}",
        res.plan.actions
    );
    assert_eq!(
        right_mem
            .read_raw_bytes(&["report.txt"])
            .unwrap()
            .as_deref(),
        Some(b"v2-modified-after-case-rename".as_slice())
    );

    // Immediate re-sync produces 0 actions (Invariant I1).
    let check = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left_ep),
        Arc::clone(&right_ep),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(check.plan.actions.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_b1_exact_file_swap_and_file_move_chain() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));

    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"short-a".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("b.txt").unwrap(),
        b"much-longer-payload-b".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "c2-b1-swap-chain".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // 1. Initial sync.
    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // 2. Exact-path file swap (`a.txt <-> b.txt`) on Left preserving file_ids.
    let ea = left
        .stat(&RelPath::new("a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let eb = left
        .stat(&RelPath::new("b.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let hop = RelPath::new("hop_exact_swap").unwrap();
    let moved_a = left
        .move_entry_if_unchanged(
            &RelPath::new("a.txt").unwrap(),
            &hop,
            &sumsync_model::ExpectedEntryState::from_entry(&ea),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("b.txt").unwrap(),
        &RelPath::new("a.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&eb),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &hop,
        &RelPath::new("b.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&moved_a),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    let swap_res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(swap_res.run.status, RunStatus::Completed);
    assert_eq!(swap_res.actions_skipped_concurrent, 0);
    assert_eq!(
        right.read_raw_bytes(&["a.txt"]).unwrap().as_deref(),
        Some(b"much-longer-payload-b".as_slice())
    );
    assert_eq!(
        right.read_raw_bytes(&["b.txt"]).unwrap().as_deref(),
        Some(b"short-a".as_slice())
    );

    // Baseline MUST reflect swapped sizes & hashes immediately!
    let base_after_swap = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_eq!(
        base_after_swap
            .get(&RelPath::new("a.txt").unwrap())
            .unwrap()
            .size,
        b"much-longer-payload-b".len() as u64
    );
    assert_eq!(
        base_after_swap
            .get(&RelPath::new("b.txt").unwrap())
            .unwrap()
            .size,
        b"short-a".len() as u64
    );

    // Immediate re-sync produces 0 actions (Invariant I1).
    let swap_idemp = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(swap_idemp.plan.actions.len(), 0);

    // 3. Non-swap file move chain: `b.txt -> c.txt`, `a.txt -> b.txt`.
    let ea2 = left
        .stat(&RelPath::new("a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let eb2 = left
        .stat(&RelPath::new("b.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("b.txt").unwrap(),
        &RelPath::new("c.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&eb2),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("a.txt").unwrap(),
        &RelPath::new("b.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&ea2),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    let chain_res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(chain_res.run.status, RunStatus::Completed);
    assert_eq!(chain_res.actions_skipped_concurrent, 0);
    assert!(
        right
            .stat(&RelPath::new("a.txt").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        right.read_raw_bytes(&["b.txt"]).unwrap().as_deref(),
        Some(b"much-longer-payload-b".as_slice())
    );
    assert_eq!(
        right.read_raw_bytes(&["c.txt"]).unwrap().as_deref(),
        Some(b"short-a".as_slice())
    );

    // Immediate re-sync produces 0 actions (Invariant I1).
    let chain_idemp = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(chain_idemp.plan.actions.len(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c2_b2_dir_swap_with_skipped_rewrite_delete_preserves_baseline() {
    // Case-fold directory swap (`dir_a -> DIR_B`, `dir_b -> DIR_A`) on `windows_ntfs()` emits
    // genuine Stage 2 directory swap-cycle moves (`dir_a -> .sumsync.swap.* -> DIR_B` and
    // `dir_b -> .sumsync.swap.* -> DIR_A`) PLUS a Stage 4 `RewriteDelete` (`DIR_B/del_a.txt`).
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));

    left.seed_file(
        &RelPath::new("dir_a/keep_a.txt").unwrap(),
        b"keep-a".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("dir_a/del_a.txt").unwrap(),
        b"del-a".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("dir_b/keep_b.txt").unwrap(),
        b"keep-b".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "c2-b2-dir-swap-del".to_owned(),
            config: JobConfig {
                versioning: VersioningPolicy::PermanentDelete,
                ..JobConfig::default()
            },
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // On Left: swap `dir_a -> DIR_B`, `dir_b -> DIR_A`, and delete `DIR_B/del_a.txt`.
    let da = left
        .stat(&RelPath::new("dir_a").unwrap())
        .await
        .unwrap()
        .unwrap();
    let db = left
        .stat(&RelPath::new("dir_b").unwrap())
        .await
        .unwrap()
        .unwrap();
    let hop = RelPath::new("hop_dir_swap_b2").unwrap();
    let moved_da = left
        .move_entry_if_unchanged(
            &RelPath::new("dir_a").unwrap(),
            &hop,
            &sumsync_model::ExpectedEntryState::from_entry(&da),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("dir_b").unwrap(),
        &RelPath::new("DIR_A").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&db),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &hop,
        &RelPath::new("DIR_B").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&moved_da),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    let del_a = left
        .stat(&RelPath::new("DIR_B/del_a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    left.delete_entry_if_unchanged(
        &RelPath::new("DIR_B/del_a.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&del_a),
    )
    .await
    .unwrap();

    // Concurrently edit `DIR_B/del_a.txt` on Right so Stage 4 Delete skips!
    right.mutate_target_during_execution(
        RelPath::new("DIR_B/del_a.txt").unwrap(),
        b"concurrent-right-edit".as_slice(),
    );

    let swap_del_res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        swap_del_res.plan.actions.iter().any(|a| matches!(
            a,
            sumsync_model::Action::Move {
                kind: EntryKind::Directory,
                ..
            }
        )),
        "expected directory swap Move in plan, got {:?}",
        swap_del_res.plan.actions
    );
    assert_eq!(
        swap_del_res.actions_skipped_concurrent, 1,
        "plan={:?}",
        swap_del_res.plan.actions
    );

    // `DIR_B/del_a.txt` MUST still exist in baseline (NOT wiped by `swap2 -> DIR_A`)!
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert!(
        base.contains_key(&RelPath::new("DIR_B/del_a.txt").unwrap()),
        "remapped baseline entry for skipped RewriteDelete must not be wiped by second swap leg"
    );

    // Next sync MUST surface a ModifyDelete conflict rather than silently resurrecting `DIR_B/del_a.txt` onto Left!
    let next_res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(next_res.run.counters.conflicts_count, 1);
    assert!(
        left.stat(&RelPath::new("DIR_B/del_a.txt").unwrap())
            .await
            .unwrap()
            .is_none(),
        "deleted file must not silently resurrect onto Left"
    );
}

#[tokio::test]
async fn regression_c2_b3_symlinked_versions_dir_is_never_traversed_or_pruned() {
    let ws = TempWorkspace::new("c2-b3-symlink-versions");
    write_file(&ws.left, "ok.txt", b"ok");

    // Create an external directory outside the sync root with a matching expired bucket name.
    let external_dir = ws.root.join("external_victim");
    let external_bucket = external_dir
        .join("2020-01-01_00-00-00_old-run")
        .join("op-1");
    fs::create_dir_all(&external_bucket).unwrap();
    fs::write(external_bucket.join("precious.txt"), b"must-not-delete").unwrap();

    let symlink_path = ws.right.join(".sumsync-versions");
    #[cfg(unix)]
    let symlink_created = std::os::unix::fs::symlink(&external_dir, &symlink_path).is_ok();
    #[cfg(windows)]
    let symlink_created = std::os::windows::fs::symlink_dir(&external_dir, &symlink_path).is_ok();
    #[cfg(not(any(unix, windows)))]
    let symlink_created = false;

    let store = ws.open_store();
    let job = ws.create_local_job(&store, "b3-sym-versions", JobConfig::default());

    if symlink_created {
        let res = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(1_765_026_123_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.run.status, RunStatus::Completed);
        assert_eq!(res.versions_pruned, 0);
        assert_eq!(
            fs::read(external_bucket.join("precious.txt")).unwrap(),
            b"must-not-delete"
        );
    } else {
        // Fallback check on unprivileged Windows hosts where symlink_dir requires elevation:
        // verify a regular file at `.sumsync-versions` is handled cleanly without error.
        fs::write(&symlink_path, b"not-a-dir").unwrap();
        let res = sync_job(
            Arc::clone(&store),
            &job.name,
            SyncOptions {
                now_ms_override: Some(1_765_026_123_000),
                ..SyncOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.run.status, RunStatus::Completed);
        assert_eq!(res.versions_pruned, 0);
        assert_eq!(fs::read(&symlink_path).unwrap(), b"not-a-dir");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn regression_c3_b2_synchronous_lease_loss_emits_execution_event() {
    // Supersede the SQLite fencing token during `scan()` while `lease_ttl_ms` is large (60s)
    // so the background heartbeat does NOT fire first; the synchronous fenced SQLite write
    // immediately after scan MUST return `RunnerError::LeaseLost` AND emit
    // `ExecutionEvent::LeaseLost`!
    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "c3-b2-sync-lease-lost".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"payload".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    struct LeaseStealingScanEndpoint {
        inner: Arc<MemoryEndpoint>,
        store: Arc<Mutex<StateStore>>,
        job_id: String,
    }

    #[async_trait::async_trait]
    impl StorageEndpoint for LeaseStealingScanEndpoint {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn capabilities(&self) -> EndpointCapabilities {
            self.inner.capabilities()
        }
        async fn probe_root(
            &self,
        ) -> Result<sumsync_model::RootInfo, sumsync_storage::StorageError> {
            self.inner.probe_root().await
        }
        async fn scan(
            &self,
            cursor: Option<&str>,
        ) -> Result<sumsync_storage::ScanResult, sumsync_storage::StorageError> {
            // Supersede SQLite fencing token synchronously during scan (before heartbeat fires).
            {
                let mut guard = self.store.lock().unwrap();
                let _ = guard.acquire_lease(
                    &self.job_id,
                    "sync-usurper:1:test",
                    30_000,
                    1_700_000_050_000,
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
            expected_target: Option<&sumsync_model::ExpectedEntryState>,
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
        async fn create_dir_all(
            &self,
            path: &RelPath,
        ) -> Result<(), sumsync_storage::StorageError> {
            self.inner.create_dir_all(path).await
        }
        async fn create_symlink(
            &self,
            path: &RelPath,
            target: &str,
            expected_target: &sumsync_model::ExpectedEntryState,
        ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
            self.inner
                .create_symlink(path, target, expected_target)
                .await
        }
        async fn move_entry_if_unchanged(
            &self,
            from: &RelPath,
            to: &RelPath,
            expected_source: &sumsync_model::ExpectedEntryState,
            expected_target: &sumsync_model::ExpectedEntryState,
        ) -> Result<sumsync_model::FileEntry, sumsync_storage::StorageError> {
            self.inner
                .move_entry_if_unchanged(from, to, expected_source, expected_target)
                .await
        }
        async fn delete_entry_if_unchanged(
            &self,
            path: &RelPath,
            expected: &sumsync_model::ExpectedEntryState,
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
            path: &RelPath,
            alg: sumsync_model::HashAlgorithm,
        ) -> Result<sumsync_model::ContentHash, sumsync_storage::StorageError> {
            self.inner.compute_temp_hash(op_id, path, alg).await
        }
    }

    let stealing_left: Arc<dyn StorageEndpoint> = Arc::new(LeaseStealingScanEndpoint {
        inner: left,
        store: Arc::clone(&store),
        job_id: job.job_id.clone(),
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    let err = sync_endpoints(
        Arc::clone(&store),
        &job,
        stealing_left,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions {
            lease_ttl_ms: 60_000, // heartbeat won't fire during fast in-memory sync
            emitter: EventEmitter::from_channel(tx),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(
            err,
            RunnerError::LeaseLost {
                fencing_token: 1,
                ..
            }
        ),
        "expected RunnerError::LeaseLost, got {err:?}"
    );
    // Target MUST NOT have been mutated!
    assert!(
        right
            .stat(&RelPath::new("a.txt").unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let mut lease_lost_events = 0usize;
    while let Ok(ev) = rx.try_recv() {
        if matches!(
            ev,
            ExecutionEvent::LeaseLost {
                fencing_token: 1,
                ..
            }
        ) {
            lease_lost_events += 1;
        }
    }
    assert_eq!(
        lease_lost_events, 1,
        "expected exactly one ExecutionEvent::LeaseLost on synchronous lease takeover"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c4_b1_swap_leg2_failure_rolls_back_evacuated_swap_entry() {
    // Case-fold swap cycle (`a.txt -> B.txt` & `b.txt -> A.txt`) on `windows_ntfs()` where
    // `b.txt` is concurrently modified on Right during execution: Leg 1a evacuates `a.txt` to
    // `.sumsync.swap.*`, Leg 1b skips `b.txt`, and Leg 2a fails because `b.txt` still case-collides
    // with `B.txt`. Leg 2a MUST roll back `.sumsync.swap.* -> a.txt` so `a.txt` is NOT stranded!
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::windows_ntfs(),
    ));

    left.seed_file(
        &RelPath::new("a.txt").unwrap(),
        b"original-a".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();
    left.seed_file(
        &RelPath::new("b.txt").unwrap(),
        b"original-b".as_slice(),
        1_700_000_000_000,
    )
    .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "c4-b1-swap-rollback".to_owned(),
            config: JobConfig::default(),
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Perform case-fold swap on Left: `a.txt -> B.txt`, `b.txt -> A.txt` preserving file_ids.
    let ea = left
        .stat(&RelPath::new("a.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let eb = left
        .stat(&RelPath::new("b.txt").unwrap())
        .await
        .unwrap()
        .unwrap();
    let hop = RelPath::new("hop_c4_swap").unwrap();
    let moved_a = left
        .move_entry_if_unchanged(
            &RelPath::new("a.txt").unwrap(),
            &hop,
            &sumsync_model::ExpectedEntryState::from_entry(&ea),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
    left.move_entry_if_unchanged(
        &RelPath::new("b.txt").unwrap(),
        &RelPath::new("A.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&eb),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();
    left.move_entry_if_unchanged(
        &hop,
        &RelPath::new("B.txt").unwrap(),
        &sumsync_model::ExpectedEntryState::from_entry(&moved_a),
        &sumsync_model::ExpectedEntryState::absent(),
    )
    .await
    .unwrap();

    // Concurrently modify `b.txt` on Right so Leg 1b skips and Leg 2a fails!
    right.mutate_target_during_execution(
        RelPath::new("b.txt").unwrap(),
        b"concurrent-edit-on-right-b".as_slice(),
    );

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        res.plan.actions.iter().any(|a| matches!(
            a,
            sumsync_model::Action::Move { to, .. } if to.as_str().starts_with(".sumsync.swap.")
        )),
        "expected swap-cycle evacuation Move in plan, got {:?}",
        res.plan.actions
    );
    assert!(
        res.actions_skipped_concurrent >= 2,
        "skipped={} failed={} plan={:?}",
        res.actions_skipped_concurrent,
        res.actions_failed,
        res.plan.actions
    );

    // `a.txt` MUST be rolled back to its original path with original bytes, `b.txt` keeps its
    // concurrent edit, and ZERO `.sumsync.swap.*` remnants remain on Right!
    assert_eq!(
        right.read_raw_bytes(&["a.txt"]).unwrap().as_deref(),
        Some(b"original-a".as_slice())
    );
    assert_eq!(
        right.read_raw_bytes(&["b.txt"]).unwrap().as_deref(),
        Some(b"concurrent-edit-on-right-b".as_slice())
    );
    let children = right.raw_children_names(&[]).unwrap();
    assert!(
        !children.iter().any(|n| n.starts_with(".sumsync.swap.")),
        "stranded .sumsync.swap.* file remained after Leg 2 rollback: {children:?}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c5_b1_record_baseline_only_does_not_inherit_stale_baseline_hash() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let f = RelPath::new("f.txt").unwrap();
    left.seed_file(&f, b"AAAAAAAAAA".as_slice(), 1_700_000_000_000)
        .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let job_id = Uuid::new_v4().to_string();
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: job_id.clone(),
            name: "c5-b1-stale-hash".to_owned(),
            config: JobConfig::default(), // HashIfAvailable
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    // 1. Initial sync under HashIfAvailable populates baseline.hash = Blake3("AAAAAAAAAA").
    let r1 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r1.run.status, RunStatus::Completed);
    let base1 = store.lock().unwrap().load_baseline(&job_id).unwrap();
    assert!(base1.get(&f).unwrap().hash.is_some());

    // 2. Both sides converge out-of-band to "BBBBBBBBBB" (same size, newer mtime) and sync
    //    under CompareMethod::TimeAndSize -> emits RecordBaselineOnly.
    left.seed_file(&f, b"BBBBBBBBBB".as_slice(), 1_700_000_005_000)
        .unwrap();
    right
        .seed_file(&f, b"BBBBBBBBBB".as_slice(), 1_700_000_005_000)
        .unwrap();
    let mut job_time_size = job.clone();
    job_time_size.config.compare_method = CompareMethod::TimeAndSize;
    store
        .lock()
        .unwrap()
        .update_job(
            &job_time_size.job_id,
            &job_time_size.name,
            &job_time_size.config,
            &job_time_size.left_endpoint_json,
            &job_time_size.right_endpoint_json,
            1_700_000_005_000,
        )
        .unwrap();

    let r2 = sync_endpoints(
        Arc::clone(&store),
        &job_time_size,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert!(
        r2.plan.actions.iter().any(
            |a| matches!(a, sumsync_model::Action::RecordBaselineOnly { path, .. } if path == &f)
        ),
        "expected RecordBaselineOnly in plan, got {:?}",
        r2.plan.actions
    );
    // Baseline MUST NOT inherit the stale hash of "AAAAAAAAAA"!
    let base2 = store.lock().unwrap().load_baseline(&job_id).unwrap();
    assert_eq!(
        base2.get(&f).unwrap().hash,
        None,
        "RecordBaselineOnly inherited stale baseline hash under TimeAndSize"
    );

    // 3. Switch back to HashIfAvailable and edit Left back to "AAAAAAAAAA" while Right stays
    //    "BBBBBBBBBB". Runner MUST detect Left changed and propagate it (no silent divergence!).
    store
        .lock()
        .unwrap()
        .update_job(
            &job.job_id,
            &job.name,
            &job.config,
            &job.left_endpoint_json,
            &job.right_endpoint_json,
            1_700_000_010_000,
        )
        .unwrap();
    left.seed_file(&f, b"AAAAAAAAAA".as_slice(), 1_700_000_010_000)
        .unwrap();
    let r3 = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(r3.run.status, RunStatus::Completed);
    assert_eq!(
        right.read_raw_bytes(&["f.txt"]).unwrap().as_deref(),
        Some(b"AAAAAAAAAA".as_slice()),
        "Left and Right silently diverged after RecordBaselineOnly!"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_c5_b2_no_endpoint_rollback_mutation_after_lease_lost() {
    // Scenario A: Lease takeover during an overwriting Copy (after target was moved to
    // `.sumsync-versions`). Process A MUST abort with `LeaseLost` and MUST NOT restore
    // the versioned victim back to the live path on the endpoint (Invariant I12).
    {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::linux_ext4(),
        ));
        let doc = RelPath::new("doc.bin").unwrap();
        left.seed_file(&doc, vec![0x11u8; 512], 1_700_000_000_000)
            .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "c5-b2-copy-lease-lost".to_owned(),
                config: JobConfig::default(), // Default MoveToTrashFolder
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions::default(),
        )
        .await
        .unwrap();

        // Update Left so Run 2 overwrites Right (versioning Right's `doc.bin` first).
        left.seed_file(&doc, vec![0x22u8; 1024], 1_700_000_005_000)
            .unwrap();

        let stolen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let store_for_cb = Arc::clone(&store);
        let job_id_for_cb = job.job_id.clone();
        let stolen_for_cb = Arc::clone(&stolen);
        let cancel_for_cb = cancel.clone();

        let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
            if matches!(ev, ExecutionEvent::TransferProgress { .. })
                && !stolen_for_cb.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let mut guard = store_for_cb.lock().unwrap();
                let _ = guard.acquire_lease(&job_id_for_cb, "process-b", 30_000, 1_700_000_006_000);
                drop(guard);
                cancel_for_cb.cancel();
            }
        });

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                cancel,
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("overwriting copy interrupted by lease takeover must return LeaseLost");

        assert!(
            matches!(err, RunnerError::LeaseLost { .. }),
            "expected RunnerError::LeaseLost, got {err:?}"
        );
        assert!(stolen.load(std::sync::atomic::Ordering::Acquire));
        // `doc.bin` was already moved to `.sumsync-versions` BEFORE lease loss; after lease loss
        // Process A MUST NOT mutate the target endpoint to restore `doc.bin`!
        assert!(
            right.stat(&doc).await.unwrap().is_none(),
            "stale task mutated target endpoint (restored victim) after LeaseLost!"
        );
    }

    // Scenario B: Lease takeover mid-swap-cycle (after Leg 1a evacuates `a.txt` to
    // `.sumsync.swap.*`). Process A MUST abort with `LeaseLost` and MUST NOT roll back
    // `.sumsync.swap.*` on the endpoint after Process B took over (Invariant I12).
    {
        let left = Arc::new(MemoryEndpoint::new(
            "left",
            EndpointCapabilities::linux_ext4(),
        ));
        let right = Arc::new(MemoryEndpoint::new(
            "right",
            EndpointCapabilities::windows_ntfs(),
        ));
        left.seed_file(
            &RelPath::new("a.txt").unwrap(),
            b"swap-a".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();
        left.seed_file(
            &RelPath::new("b.txt").unwrap(),
            b"swap-b".as_slice(),
            1_700_000_000_000,
        )
        .unwrap();

        let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
        let job = store
            .lock()
            .unwrap()
            .create_job(&NewJob {
                job_id: Uuid::new_v4().to_string(),
                name: "c5-b2-swap-lease-lost".to_owned(),
                config: JobConfig::default(),
                left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
                right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
                now_ms: 1_700_000_000_000,
            })
            .unwrap();

        sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions::default(),
        )
        .await
        .unwrap();

        // Case-fold swap on Left: `a.txt -> B.txt`, `b.txt -> A.txt`.
        let ea = left
            .stat(&RelPath::new("a.txt").unwrap())
            .await
            .unwrap()
            .unwrap();
        let eb = left
            .stat(&RelPath::new("b.txt").unwrap())
            .await
            .unwrap()
            .unwrap();
        let hop = RelPath::new("hop_c5_b2").unwrap();
        let moved_a = left
            .move_entry_if_unchanged(
                &RelPath::new("a.txt").unwrap(),
                &hop,
                &sumsync_model::ExpectedEntryState::from_entry(&ea),
                &sumsync_model::ExpectedEntryState::absent(),
            )
            .await
            .unwrap();
        left.move_entry_if_unchanged(
            &RelPath::new("b.txt").unwrap(),
            &RelPath::new("A.txt").unwrap(),
            &sumsync_model::ExpectedEntryState::from_entry(&eb),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();
        left.move_entry_if_unchanged(
            &hop,
            &RelPath::new("B.txt").unwrap(),
            &sumsync_model::ExpectedEntryState::from_entry(&moved_a),
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

        let stolen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let store_for_cb = Arc::clone(&store);
        let job_id_for_cb = job.job_id.clone();
        let stolen_for_cb = Arc::clone(&stolen);
        let cancel_for_cb = cancel.clone();

        // Steal lease right after the first swap evacuation action completes.
        let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
            if matches!(ev, ExecutionEvent::ActionCompleted { .. })
                && !stolen_for_cb.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let mut guard = store_for_cb.lock().unwrap();
                let _ = guard.acquire_lease(&job_id_for_cb, "process-b", 30_000, 1_700_000_006_000);
                drop(guard);
                cancel_for_cb.cancel();
            }
        });

        let err = sync_endpoints(
            Arc::clone(&store),
            &job,
            Arc::clone(&left) as Arc<dyn StorageEndpoint>,
            Arc::clone(&right) as Arc<dyn StorageEndpoint>,
            SyncOptions {
                cancel,
                emitter,
                ..SyncOptions::default()
            },
        )
        .await
        .expect_err("mid-swap lease takeover must return LeaseLost");

        assert!(
            matches!(err, RunnerError::LeaseLost { .. }),
            "expected RunnerError::LeaseLost, got {err:?}"
        );
        assert!(stolen.load(std::sync::atomic::Ordering::Acquire));
        // Process A MUST NOT have rolled back `.sumsync.swap.*` after losing its lease!
        let children = right.raw_children_names(&[]).unwrap();
        assert!(
            children.iter().any(|n| n.starts_with(".sumsync.swap.")),
            "stale task mutated endpoint (rolled back swap entry) after LeaseLost: {children:?}"
        );
    }
}

#[tokio::test]
async fn verify_policy_size_only_copies_and_commits_baseline() {
    let left = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let right = Arc::new(MemoryEndpoint::new(
        "right",
        EndpointCapabilities::linux_ext4(),
    ));
    let f = RelPath::new("payload.bin").unwrap();
    left.seed_file(&f, b"size-only-payload".as_slice(), 1_700_000_000_000)
        .unwrap();

    let store = Arc::new(Mutex::new(StateStore::open_in_memory().unwrap()));
    let cfg = JobConfig {
        verify_policy: VerifyPolicy::SizeOnly,
        ..JobConfig::default()
    };
    let job = store
        .lock()
        .unwrap()
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: "verify-size-only".to_owned(),
            config: cfg,
            left_endpoint_json: r#"{"kind":"local","path":"/tmp/l"}"#.to_owned(),
            right_endpoint_json: r#"{"kind":"local","path":"/tmp/r"}"#.to_owned(),
            now_ms: 1_700_000_000_000,
        })
        .unwrap();

    let res = sync_endpoints(
        Arc::clone(&store),
        &job,
        Arc::clone(&left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&right) as Arc<dyn StorageEndpoint>,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(res.run.status, RunStatus::Completed);
    assert_eq!(res.run.counters.files_copied, 1);
    assert_eq!(
        right.read_raw_bytes(&["payload.bin"]).unwrap().as_deref(),
        Some(b"size-only-payload".as_slice())
    );
    let base = store.lock().unwrap().load_baseline(&job.job_id).unwrap();
    assert_eq!(base.get(&f).unwrap().size, 17);
}

#[tokio::test]
async fn version_retention_cleanup_is_skipped_on_failed_run() {
    let ws = TempWorkspace::new("retention-skip-failed");
    let now_ms: i64 = 1_700_000_000_000;
    let old_bucket = ws
        .right
        .join(".sumsync-versions")
        .join("2020-01-01_00-00-00_oldrun")
        .join("op-1");
    fs::create_dir_all(&old_bucket).unwrap();
    let old_file = old_bucket.join("keep_me.txt");
    fs::write(&old_file, b"expired-backup").unwrap();

    // Seed `sub/` on both sides and `sub/payload.bin` on Left so `sync_job` plans a Copy into `sub/`.
    fs::create_dir_all(ws.left.join("sub")).unwrap();
    fs::create_dir_all(ws.right.join("sub")).unwrap();
    fs::write(ws.left.join("sub").join("payload.bin"), vec![0xABu8; 512]).unwrap();

    let store = Arc::new(Mutex::new(StateStore::open(&ws.db_path).unwrap()));
    let cfg = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".sumsync-versions".to_owned(),
            retention_days: 30,
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "retention-skip-failed", cfg);

    // Replace `ws.right/sub` with a regular file right as `Copy("sub/payload.bin")` starts so
    // `LocalEndpoint::write_stream` fails cross-platform with a storage error (`RunStatus::Failed`).
    let right_sub = ws.right.join("sub");
    let obstructed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let obstructed_cb = Arc::clone(&obstructed);
    let emitter = EventEmitter::from_callback(move |ev: ExecutionEvent| {
        if let ExecutionEvent::ActionStarted { path, .. } = ev
            && path.as_str() == "sub/payload.bin"
            && !obstructed_cb.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let _ = fs::remove_dir(&right_sub);
            let _ = fs::write(&right_sub, b"obstruction");
        }
    });

    let failed_res = sync_job(
        Arc::clone(&store),
        &job.job_id,
        SyncOptions {
            now_ms_override: Some(now_ms),
            emitter,
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(obstructed.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(failed_res.run.status, RunStatus::Failed);
    assert!(failed_res.actions_failed > 0);
    assert_eq!(failed_res.versions_pruned, 0);
    assert!(
        old_file.exists(),
        "expired version bucket must NOT be pruned when run finishes with Failed status"
    );

    // Positive control: clear the obstruction so `sync_job` completes cleanly; the exact same
    // expired bucket MUST now be pruned (`versions_pruned == 1`).
    fs::remove_file(ws.right.join("sub")).unwrap();
    fs::create_dir_all(ws.right.join("sub")).unwrap();

    let ok_res = sync_job(
        Arc::clone(&store),
        &job.job_id,
        SyncOptions {
            now_ms_override: Some(now_ms),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(ok_res.run.status, RunStatus::Completed);
    assert_eq!(ok_res.actions_failed, 0);
    assert_eq!(ok_res.versions_pruned, 1);
    assert!(
        !old_file.exists(),
        "expired version bucket must be pruned after a clean Completed run"
    );
}

#[tokio::test]
async fn sync_reloads_job_safety_policy_after_acquiring_fenced_lock() {
    let ws = TempWorkspace::new("reload-job-under-lock");
    let store = ws.open_store();

    // Create a Mirror job with permissive delete limit initially (`max_delete_count: None`).
    let initial_cfg = JobConfig {
        mode: SyncMode::Mirror,
        safety: SafetyPolicy {
            max_delete_count: None,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let job = ws.create_local_job(&store, "reload-job", initial_cfg);

    // Seed an anchor file and an extraneous file on Right that Mirror would delete.
    write_file(&ws.left, "keep.txt", b"keep");
    write_file(&ws.right, "keep.txt", b"keep");
    write_file(&ws.right, "extra.txt", b"extra");

    // Simulate a concurrent `job update` committing `max_delete_count: Some(0)` AFTER the caller
    // loaded the stale `JobRecord` (`job`) and BEFORE `sync_endpoints` acquires `FencedJobLock`.
    let mut tightened_cfg = job.config.clone();
    tightened_cfg.safety.max_delete_count = Some(0);
    {
        let mut guard = store.lock().unwrap();
        guard
            .update_job(
                &job.job_id,
                &job.name,
                &tightened_cfg,
                &job.left_endpoint_json,
                &job.right_endpoint_json,
                1_700_000_010_000,
            )
            .unwrap();
    }

    let left = Arc::new(sumsync_storage::LocalEndpoint::new("left", &ws.left).unwrap());
    let right = Arc::new(sumsync_storage::LocalEndpoint::new("right", &ws.right).unwrap());

    // Pass the STALE pre-update `job` handle: `run_under_lease` MUST reload from SQLite and block
    // the delete with `DeleteThresholdExceeded`!
    let err = sumsync_runner::sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions::default(),
    )
    .await
    .expect_err("tightened max_delete_count committed before lock acquire must block sync");

    assert!(
        matches!(
            err,
            RunnerError::SafetyBlocked { ref violations, .. }
                if violations.iter().any(|v| matches!(v, SafetyViolation::DeleteThresholdExceeded { max_count: Some(0), .. }))
        ),
        "expected DeleteThresholdExceeded(max_count=Some(0)), got {err:?}"
    );
    assert!(
        ws.right.join("extra.txt").exists(),
        "extraneous file must NOT be deleted when reloaded SafetyPolicy blocks it"
    );
}

#[tokio::test]
async fn pre_lock_endpoint_baked_config_drift_fails_closed() {
    let ws = TempWorkspace::new("config-drift");
    let store = Arc::new(Mutex::new(StateStore::open(&ws.db_path).unwrap()));
    let job = ws.create_local_job(&store, "drift-job", JobConfig::default());

    // Case 1: `symlink_policy` updated after pre-lock endpoint construction.
    let mut updated_symlink_cfg = job.config.clone();
    updated_symlink_cfg.symlink_policy = sumsync_model::SymlinkPolicy::Follow;
    {
        let mut guard = store.lock().unwrap();
        guard
            .update_job(
                &job.job_id,
                &job.name,
                &updated_symlink_cfg,
                &job.left_endpoint_json,
                &job.right_endpoint_json,
                1_700_000_010_000,
            )
            .unwrap();
    }
    let left = Arc::new(sumsync_storage::LocalEndpoint::new("left", &ws.left).unwrap());
    let right = Arc::new(sumsync_storage::LocalEndpoint::new("right", &ws.right).unwrap());
    let err = sumsync_runner::sync_job_with_endpoints(
        Arc::clone(&store),
        &job,
        left,
        right,
        SyncOptions::default(),
    )
    .await
    .expect_err("symlink_policy drift must fail closed");
    assert!(
        matches!(err, RunnerError::ConfigChanged { ref fields, .. } if fields.contains("symlink_policy")),
        "expected ConfigChanged(symlink_policy), got {err:?}"
    );

    // Case 2: `versioning.folder_name` updated after pre-lock endpoint construction.
    let mut updated_ver_cfg = updated_symlink_cfg.clone();
    updated_ver_cfg.versioning = VersioningPolicy::MoveToTrashFolder {
        folder_name: ".custom-versions".to_owned(),
        retention_days: 30,
    };
    let stale_job_with_follow = {
        let guard = store.lock().unwrap();
        guard.get_job(&job.job_id).unwrap().unwrap()
    };
    {
        let mut guard = store.lock().unwrap();
        guard
            .update_job(
                &job.job_id,
                &job.name,
                &updated_ver_cfg,
                &job.left_endpoint_json,
                &job.right_endpoint_json,
                1_700_000_020_000,
            )
            .unwrap();
    }
    let left2 = Arc::new(sumsync_storage::LocalEndpoint::new("left", &ws.left).unwrap());
    let right2 = Arc::new(sumsync_storage::LocalEndpoint::new("right", &ws.right).unwrap());
    let err2 = sumsync_runner::sync_job_with_endpoints(
        Arc::clone(&store),
        &stale_job_with_follow,
        left2,
        right2,
        SyncOptions::default(),
    )
    .await
    .expect_err("versioning folder drift must fail closed");
    assert!(
        matches!(err2, RunnerError::ConfigChanged { ref fields, .. } if fields.contains("versioning.folder_name")),
        "expected ConfigChanged(versioning.folder_name), got {err2:?}"
    );
}
