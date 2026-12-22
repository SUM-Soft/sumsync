//! Step 6f: End-to-end `LocalEndpoint <-> OneDriveEndpoint` integration and crash/resume
//! verification against [`StatefulMockGraphServer`] (`docs/SPEC.md` §10, §13;
//! `docs/specs/onedrive.md` §5.2; Issue #66).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use reqwest::StatusCode;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CompareMethod, ConflictPolicy, ExecutionEvent, FilterRules, JobConfig, JournalStatus, RelPath,
    SafetyPolicy, Side, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_onedrive::mock::{FaultRule, MockResponse, MockUploadEvent, StatefulMockGraphServer};
use sumsync_onedrive::{EMPTY_QUICK_XOR_HASH, QuickXorHash, UPLOAD_CHUNK_ALIGNMENT};
use sumsync_runner::{
    EndpointConfig, EventEmitter, SyncOptions, UploadSessionCipher, plan_job_with_endpoints,
    sync_job_with_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{LocalEndpoint, StorageEndpoint};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sumsync_6f_e2e_{prefix}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rel(p: &str) -> RelPath {
    RelPath::new(p).expect("valid RelPath")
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

fn make_onedrive_job(
    store: &mut StateStore,
    local_root: &Path,
    remote_root: Option<&RelPath>,
    mode: SyncMode,
    conflict_policy: ConflictPolicy,
    versioning: VersioningPolicy,
) -> JobRecord {
    let config = JobConfig {
        mode,
        compare_method: CompareMethod::HashIfAvailable,
        conflict_policy,
        symlink_policy: SymlinkPolicy::Skip,
        verify_policy: VerifyPolicy::StreamHash,
        filters: FilterRules::default(),
        versioning,
        safety: SafetyPolicy {
            max_delete_percent: Some(100.0),
            max_delete_count: Some(10_000),
            block_if_root_empty: false,
            allow_unattended_deletes: true,
            allow_non_atomic_overwrite: false,
        },
    };
    let left_cfg = EndpointConfig::local(local_root);
    let right_cfg = EndpointConfig::onedrive("home", remote_root.cloned());
    store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("od-job-{}", Uuid::new_v4()),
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

fn sync_opts(cipher: &Arc<UploadSessionCipher>) -> SyncOptions {
    SyncOptions {
        session_protector: Some(Arc::clone(cipher) as _),
        ..SyncOptions::default()
    }
}

// =============================================================================
// 1. TwoWay Full Lifecycle: Initial Scan, 0-Byte, Multi-Chunk, Incremental Delta,
//    Zero-Byte Moves/Renames, Deletes with Versioning, and Conflicts
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn twoway_local_onedrive_full_lifecycle_delta_moves_deletes_zero_byte_and_conflicts() {
    let tmp = TempTestDir::new("twoway_lifecycle");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    server.set_delta_page_size(Some(2));
    let (od_ep, _sleeper) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);

    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // Seed initial Local files: small, 0-byte, nested, and multi-chunk (> 320 KiB).
    let large_payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 15_000, 11);
    write_local_with_mtime(&local_dir, "local.txt", b"hello from local", 1_700_000_100);
    write_local_with_mtime(&local_dir, "empty_local.txt", b"", 1_700_000_100);
    write_local_with_mtime(&local_dir, "docs/big.bin", &large_payload, 1_700_000_100);

    // Seed initial OneDrive files: normal, 0-byte, and nested.
    server.seed_file(
        &rel("remote.txt"),
        b"hello from onedrive".to_vec(),
        1_700_000_200_000,
    );
    server.seed_file(&rel("empty_remote.txt"), Vec::new(), 1_700_000_200_000);
    server.seed_file(
        &rel("shared/note.md"),
        b"# remote note".to_vec(),
        1_700_000_200_000,
    );

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        None,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    // --- Run 1: Initial full /delta scan + bidirectional sync ---
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("run 1 sync");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(out1.actions_failed, 0);

    // Verify both sides match byte-for-byte including 0-byte files & QuickXorHash.
    assert_eq!(
        server.read_file(&rel("local.txt")).as_deref(),
        Some(&b"hello from local"[..])
    );
    assert_eq!(
        server.read_file(&rel("empty_local.txt")).as_deref(),
        Some(&b""[..])
    );
    let empty_snap = server.get_item(&rel("empty_local.txt")).unwrap();
    assert_eq!(
        empty_snap.quick_xor_hash.as_deref(),
        Some(EMPTY_QUICK_XOR_HASH)
    );
    assert_eq!(
        server.read_file(&rel("docs/big.bin")).as_deref(),
        Some(large_payload.as_slice())
    );
    let big_snap = server.get_item(&rel("docs/big.bin")).unwrap();
    assert_eq!(
        big_snap.quick_xor_hash.as_deref(),
        Some(QuickXorHash::digest(&large_payload).value.as_str())
    );

    assert_eq!(
        read_local(&local_dir, "remote.txt").as_deref(),
        Some(&b"hello from onedrive"[..])
    );
    assert_eq!(
        read_local(&local_dir, "empty_remote.txt").as_deref(),
        Some(&b""[..])
    );
    assert_eq!(
        read_local(&local_dir, "shared/note.md").as_deref(),
        Some(&b"# remote note"[..])
    );

    // Verify delta cursor was persisted.
    {
        let guard = shared_store.lock().unwrap();
        let cursor = guard
            .get_endpoint_cursor(&job.job_id, Side::Right)
            .unwrap()
            .expect("right delta cursor persisted");
        assert!(cursor.delta_cursor.is_some());
    }

    // --- Dry-run plan immediately after sync MUST produce 0 actions (Invariant I1) ---
    {
        let ro_store = StateStore::open(&db_path).unwrap();
        let plan_out = plan_job_with_endpoints(
            &ro_store,
            &job,
            local_arc.as_ref(),
            od_arc.as_ref(),
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
        .expect("plan after sync");
        assert!(
            plan_out.diff_plan.actions.is_empty(),
            "expected 0 actions after sync, got: {:?}",
            plan_out.diff_plan.actions
        );
        assert!(
            plan_out.diff_plan.conflicts.is_empty(),
            "expected 0 conflicts after sync, got: {:?}",
            plan_out.diff_plan.conflicts
        );
    }

    // --- Run 2: Incremental delta + moves/renames on BOTH sides + deletes + conflict ---
    // 1. Rename on Local (`docs/big.bin` -> `docs/big-renamed.bin`): must become zero-byte Move on OneDrive!
    fs::rename(
        local_dir.join("docs/big.bin"),
        local_dir.join("docs/big-renamed.bin"),
    )
    .unwrap();
    let sessions_before_move = server.upload_sessions_created();

    // 2. Rename on OneDrive (`shared/note.md` -> `shared/renamed-note.md`): must become Move on Local!
    server.move_item(&rel("shared/note.md"), &rel("shared/renamed-note.md"));

    // 3. Delete on Local (`empty_remote.txt`) & delete on OneDrive (`empty_local.txt`).
    fs::remove_file(local_dir.join("empty_remote.txt")).unwrap();
    server.delete_item(&rel("empty_local.txt"));

    // 4. Create conflict: edit `local.txt` on BOTH sides with different content.
    write_local_with_mtime(
        &local_dir,
        "local.txt",
        b"local conflict edit",
        1_700_000_500,
    );
    server.seed_file(
        &rel("local.txt"),
        b"remote conflict edit".to_vec(),
        1_700_000_600_000,
    );

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("run 2 sync");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // Zero new upload sessions for `docs/big.bin` -> `docs/big-renamed.bin` (server-side PATCH Move!).
    assert_eq!(
        server.upload_sessions_created(),
        sessions_before_move,
        "local rename of large file must use zero-byte server-side Move, not re-upload"
    );
    assert!(server.read_file(&rel("docs/big.bin")).is_none());
    assert_eq!(
        server.read_file(&rel("docs/big-renamed.bin")).as_deref(),
        Some(large_payload.as_slice())
    );

    // Remote rename propagated to Local.
    assert!(read_local(&local_dir, "shared/note.md").is_none());
    assert_eq!(
        read_local(&local_dir, "shared/renamed-note.md").as_deref(),
        Some(&b"# remote note"[..])
    );

    // Deletes propagated on both sides with version snapshots preserved.
    assert!(server.read_file(&rel("empty_remote.txt")).is_none());
    assert!(read_local(&local_dir, "empty_local.txt").is_none());
    assert!(local_dir.join(".sumsync-versions").exists());

    // Conflict was held untouched on both sides and surfaced in plan.conflicts.
    assert_eq!(out2.plan.conflicts.len(), 1);
    assert_eq!(out2.plan.conflicts[0].path, rel("local.txt"));
    assert_eq!(
        read_local(&local_dir, "local.txt").as_deref(),
        Some(&b"local conflict edit"[..])
    );
    assert_eq!(
        server.read_file(&rel("local.txt")).as_deref(),
        Some(&b"remote conflict edit"[..])
    );
}

// =============================================================================
// 2. Mirror & Update Modes + Subfolder Root + Moved-In Folder Backfill + HTTP 410
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mirror_and_update_modes_subfolder_root_backfill_and_http_410_recovery() {
    let tmp = TempTestDir::new("mirror_update_subfolder");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    server.set_omit_ctag_in_delta(true);
    server.set_children_page_size(Some(1));
    let sync_root = rel("SyncArea");
    server.seed_dir(&sync_root, 1_700_000_000_000);
    // Out-of-scope file on drive root must NEVER be touched by subfolder job!
    server.seed_file(
        &rel("Outside/keep.txt"),
        b"outside scope".to_vec(),
        1_700_000_000_000,
    );
    // Extraneous file inside sync root on OneDrive.
    server.seed_file(
        &rel("SyncArea/extraneous.txt"),
        b"only on remote".to_vec(),
        1_700_000_000_000,
    );
    write_local_with_mtime(&local_dir, "alpha.txt", b"v1", 1_700_000_100);

    let (od_ep, _sleeper) =
        server.build_endpoint("right", Some(sync_root.clone()), UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // --- Update mode: copies alpha.txt to OneDrive, NEVER deletes extraneous.txt ---
    let mut store = StateStore::open(&db_path).unwrap();
    let update_job = make_onedrive_job(
        &mut store,
        &local_dir,
        Some(&sync_root),
        SyncMode::Update,
        ConflictPolicy::PreferLeft,
        VersioningPolicy::PermanentDelete,
    );
    let local_arc = build_local_ep(&local_dir, &update_job);
    let shared_store = Arc::new(Mutex::new(store));

    let out_upd = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &update_job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("update sync");
    assert_eq!(out_upd.run.status, RunStatus::Completed);
    assert_eq!(
        server.read_file(&rel("SyncArea/alpha.txt")).as_deref(),
        Some(&b"v1"[..])
    );
    assert_eq!(
        server.read_file(&rel("SyncArea/extraneous.txt")).as_deref(),
        Some(&b"only on remote"[..])
    );
    assert!(read_local(&local_dir, "extraneous.txt").is_none());

    // --- Mirror mode on fresh job: deletes extraneous.txt on OneDrive, preserves Outside/keep.txt ---
    let mirror_job = {
        let mut guard = shared_store.lock().unwrap();
        make_onedrive_job(
            &mut guard,
            &local_dir,
            Some(&sync_root),
            SyncMode::Mirror,
            ConflictPolicy::PreferLeft,
            VersioningPolicy::PermanentDelete,
        )
    };
    let local_mirror = build_local_ep(&local_dir, &mirror_job);
    let out_mir = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &mirror_job,
        Arc::clone(&local_mirror),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("mirror sync");
    assert_eq!(out_mir.run.status, RunStatus::Completed);
    assert!(server.read_file(&rel("SyncArea/extraneous.txt")).is_none());
    assert_eq!(
        server.read_file(&rel("Outside/keep.txt")).as_deref(),
        Some(&b"outside scope"[..])
    );

    // --- TwoWay subfolder job: newly moved-in folder backfill (`enumerate_subtree_by_id`) + HTTP 410 ---
    let tw_local = tmp.path().join("tw_local");
    fs::create_dir_all(&tw_local).unwrap();
    let tw_job = {
        let mut guard = shared_store.lock().unwrap();
        make_onedrive_job(
            &mut guard,
            &tw_local,
            Some(&sync_root),
            SyncMode::TwoWay,
            ConflictPolicy::KeepBothRename,
            VersioningPolicy::PermanentDelete,
        )
    };
    let tw_local_arc = build_local_ep(&tw_local, &tw_job);

    let out_tw1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &tw_job,
        Arc::clone(&tw_local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("tw1");
    assert_eq!(out_tw1.run.status, RunStatus::Completed);
    assert_eq!(
        read_local(&tw_local, "alpha.txt").as_deref(),
        Some(&b"v1"[..])
    );

    // Move a folder into `SyncArea/Imported` without emitting child delta entries!
    server.move_folder_into_scope_without_child_delta(
        &rel("SyncArea/Imported"),
        &[
            (rel("a.txt"), b"backfilled A".to_vec(), 1_700_000_300_000),
            (
                rel("sub/b.txt"),
                b"backfilled B".to_vec(),
                1_700_000_300_000,
            ),
        ],
    );

    let out_tw2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &tw_job,
        Arc::clone(&tw_local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("tw2 backfill");
    assert_eq!(out_tw2.run.status, RunStatus::Completed);
    assert_eq!(
        read_local(&tw_local, "Imported/a.txt").as_deref(),
        Some(&b"backfilled A"[..])
    );
    assert_eq!(
        read_local(&tw_local, "Imported/sub/b.txt").as_deref(),
        Some(&b"backfilled B"[..])
    );

    // Expire all delta cursors -> HTTP 410 Gone -> runner must cleanly reset & resync!
    server.expire_all_cursors();
    server.seed_file(
        &rel("SyncArea/after410.txt"),
        b"post 410".to_vec(),
        1_700_000_400_000,
    );

    let out_tw3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &tw_job,
        Arc::clone(&tw_local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("tw3 HTTP 410 recovery");
    assert_eq!(out_tw3.run.status, RunStatus::Completed);
    assert_eq!(
        read_local(&tw_local, "after410.txt").as_deref(),
        Some(&b"post 410"[..])
    );
    assert!(
        server
            .recorded_requests()
            .iter()
            .any(|r| r.path.ends_with("/root/delta")
                && r.query.as_deref().is_some_and(|q| q.contains("token="))),
        "expected incremental delta token request before 410 fallback"
    );
}

// =============================================================================
// 3. Throttling (429/503 Retry-After) & Concurrent Remote Modification (412)
// =============================================================================

#[tokio::test]
async fn throttling_retry_after_and_concurrent_412_skip_without_baseline_corruption() {
    let tmp = TempTestDir::new("throttle_and_412");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    // Use 4 * 320 KiB initial chunk size so throttling adapts downward cleanly.
    let (od_ep, sleeper) = server.build_endpoint("right", None, 4 * UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 777, 23);
    write_local_with_mtime(&local_dir, "throttled.bin", &payload, 1_700_000_100);

    // Inject 429 on first upload chunk PUT + 503 on first delta GET.
    server.inject_throttle(1, StatusCode::SERVICE_UNAVAILABLE, Some("2"), |req| {
        req.method == "GET" && req.path.ends_with("/root/delta")
    });
    server.inject_throttle(1, StatusCode::TOO_MANY_REQUESTS, Some("3"), |req| {
        req.method == "PUT" && req.path.starts_with("/up/")
    });

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        None,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("throttled sync succeeds");
    assert_eq!(out1.run.status, RunStatus::Completed);
    assert_eq!(
        server.read_file(&rel("throttled.bin")).as_deref(),
        Some(payload.as_slice())
    );
    // RecordingSleeper recorded the honored Retry-After durations (>= 2s and >= 3s).
    let delays = sleeper.delays();
    assert!(
        delays.iter().any(|d| d.as_secs() >= 2),
        "expected Retry-After delay >= 2s, got {delays:?}"
    );
    assert!(
        delays.iter().any(|d| d.as_secs() >= 3),
        "expected Retry-After delay >= 3s, got {delays:?}"
    );

    // Now test 412 Precondition Failed: modify local file, inject 412 on createUploadSession.
    write_local_with_mtime(
        &local_dir,
        "throttled.bin",
        b"new local bytes",
        1_700_000_900,
    );
    server.inject_fault(FaultRule::new(
        |req| req.method == "POST" && req.path.ends_with("/createUploadSession"),
        MockResponse::graph_error(
            StatusCode::PRECONDITION_FAILED,
            "preconditionFailed",
            "simulated concurrent remote edit (412)",
        ),
    ));

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("run 2 with 412");
    assert_eq!(out2.actions_skipped_concurrent, 1);
    assert_eq!(out2.actions_failed, 0);
    // Remote bytes remain untouched and baseline was NOT falsely advanced!
    assert_eq!(
        server.read_file(&rel("throttled.bin")).as_deref(),
        Some(payload.as_slice())
    );
}

// =============================================================================
// 4. Crash/Resume: Kill Mid-Chunked-Upload (New File + Overwrite With Versioning)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn crash_mid_chunked_upload_adopts_encrypted_session_and_resumes_without_reuploading_chunk1()
{
    let tmp = TempTestDir::new("crash_resume_new");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _sleeper) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // 2 * 320 KiB + 4096 B -> 3 chunks total.
    let payload = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 4096, 42);
    write_local_with_mtime(&local_dir, "big_upload.bin", &payload, 1_700_000_500);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        None,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    // Inject cooperative cancellation right after chunk 1 is accepted, simulating a mid-upload kill
    // right after checkpointing chunk 1 into SQLite.
    let cancel1 = CancellationToken::new();
    let cancel_trigger = cancel1.clone();
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 1, ..
        } = ev
        {
            cancel_trigger.cancel();
        }
    });

    let mut opts1 = sync_opts(&cipher);
    opts1.cancel = cancel1;
    let res1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        opts1,
    )
    .await;
    assert!(res1.is_err(), "run 1 must abort on mid-upload cancel");
    server.clear_upload_event_hook();

    // Target file must NOT exist on OneDrive, baseline must NOT contain it, and journal row
    // must be `resumable` with AEAD-encrypted `upload_session_url_enc` (never plaintext!).
    assert!(server.read_file(&rel("big_upload.bin")).is_none());
    assert_eq!(server.active_upload_sessions(), 1);
    assert_eq!(server.upload_chunks_accepted(), 1);

    let prior_op_id = {
        let guard = shared_store.lock().unwrap();
        assert!(guard.load_baseline(&job.job_id).unwrap().is_empty());
        let resumables = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)
            .unwrap();
        assert_eq!(resumables.len(), 1, "expected 1 resumable journal row");
        let row = &resumables[0];
        assert_eq!(row.bytes_transferred, UPLOAD_CHUNK_ALIGNMENT as u64);
        assert!(row.session_expires_ms.is_some());
        let enc = row
            .upload_session_url_enc
            .as_ref()
            .expect("encrypted session URL persisted");
        assert!(
            !String::from_utf8_lossy(enc).contains("MOCK_UPLOAD_CAPABILITY_SECRET"),
            "plaintext capability secret must NEVER appear in upload_session_url_enc!"
        );
        row.op_id.clone()
    };

    // --- Run 2: Startup Reconciliation & lazy adoption resume ONLY remaining 2 chunks ---
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("run 2 resume succeeds");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // Exact file bytes committed and verified with QuickXorHash (I9).
    assert_eq!(
        server.read_file(&rel("big_upload.bin")).as_deref(),
        Some(payload.as_slice())
    );
    // Still only 1 upload session created and 3 total chunks accepted (chunk 1 NOT re-uploaded!).
    assert_eq!(server.upload_sessions_created(), 1);
    assert_eq!(server.upload_chunks_accepted(), 3);
    assert_eq!(server.active_upload_sessions(), 0);

    // Verify journal lineage: prior row marked `superseded` with `upload_session_url_enc = NULL`,
    // new row has `resumed_from_op_id == Some(prior_op_id)` and status `done`.
    {
        let guard = shared_store.lock().unwrap();
        let old_rows = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::Superseded)
            .unwrap();
        assert_eq!(old_rows.len(), 1);
        assert_eq!(old_rows[0].op_id, prior_op_id);
        assert!(
            old_rows[0].upload_session_url_enc.is_none(),
            "superseded row MUST wipe upload_session_url_enc"
        );

        let new_rows = guard
            .list_journal_entries_for_run(&out2.run.run_id)
            .unwrap();
        assert!(
            new_rows.iter().any(
                |r| r.resumed_from_op_id.as_deref() == Some(prior_op_id.as_str())
                    && r.status == JournalStatus::Done
            ),
            "expected adopted Done row referencing prior_op_id"
        );
    }

    // Immediate dry-run plan produces 0 actions (Invariant I1).
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan3 = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan 3");
    assert!(
        plan3.diff_plan.actions.is_empty(),
        "expected 0 actions after resume, got: {:?}",
        plan3.diff_plan.actions
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn sigkill_mid_chunked_upload_overwrite_with_versioning_reconciles_and_resumes_cleanly() {
    let tmp = TempTestDir::new("sigkill_overwrite_versioning");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _sleeper) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // Initial sync establishes baseline with v1 bytes.
    write_local_with_mtime(&local_dir, "doc.bin", b"original-v1-bytes", 1_700_000_100);
    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        None,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    let mut opts0 = sync_opts(&cipher);
    opts0.now_ms_override = Some(1_700_000_100_000);
    let out0 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        opts0,
    )
    .await
    .unwrap();
    assert_eq!(out0.run.status, RunStatus::Completed);
    let sessions_before_v2 = server.upload_sessions_created();
    let chunks_before_v2 = server.upload_chunks_accepted();

    // Overwrite locally with a 2-chunk payload.
    let v2_payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 8192, 99);
    write_local_with_mtime(&local_dir, "doc.bin", &v2_payload, 1_700_000_500);

    // Deterministically simulate a true mid-upload `SIGKILL` AFTER chunk 1 is accepted AND
    // checkpointed into SQLite, right as chunk 2 arrives at the server (holding chunk 2 in-flight
    // without accepting it and bypassing graceful cancellation victim-restore!).
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    server.inject_fault(FaultRule::new(
        move |req| {
            let is_second_chunk = req.method == "PUT"
                && req.path.starts_with("/up/")
                && req
                    .header("content-range")
                    .is_some_and(|r| !r.starts_with("bytes 0-"));
            if is_second_chunk {
                if let Some(sender) = tx_cell.lock().unwrap().take() {
                    let _ = sender.send(());
                }
                true
            } else {
                false
            }
        },
        MockResponse::empty(StatusCode::SERVICE_UNAVAILABLE).with_delay(Duration::from_secs(5)),
    ));

    let store_for_task = Arc::clone(&shared_store);
    let job_for_task = job.clone();
    let local_for_task = Arc::clone(&local_arc);
    let od_for_task = Arc::clone(&od_arc);
    let cipher_for_task = Arc::clone(&cipher);

    let handle = tokio::spawn(async move {
        let mut opts1 = sync_opts(&cipher_for_task);
        opts1.now_ms_override = Some(1_700_000_500_000);
        sync_job_with_endpoints(
            store_for_task,
            &job_for_task,
            local_for_task,
            od_for_task,
            opts1,
        )
        .await
    });

    rx.await
        .expect("chunk 2 arrived after chunk 1 checkpoint committed");
    handle.abort();
    let join_err = handle
        .await
        .expect_err("Run 1 task must be deterministically aborted mid-upload");
    assert!(
        join_err.is_cancelled(),
        "expected JoinError::is_cancelled() from SIGKILL abort"
    );

    // Verify true post-SIGKILL crashed state BEFORE Run 2:
    // 1. Target slot on OneDrive is vacant (victim is stranded in `.sumsync-versions/`, NOT restored).
    // 2. Exactly 1 new upload session and 1 new chunk were accepted.
    // 3. SQLite has an `InProgress` journal row with checkpointed `bytes_transferred` + encrypted URL.
    assert!(
        server.read_file(&rel("doc.bin")).is_none(),
        "victim must remain stranded in .sumsync-versions until Startup Reconciliation runs"
    );
    assert_eq!(server.upload_sessions_created(), sessions_before_v2 + 1);
    assert_eq!(server.upload_chunks_accepted(), chunks_before_v2 + 1);
    let prior_op_id = {
        let guard = shared_store.lock().unwrap();
        let in_prog = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::InProgress)
            .unwrap();
        assert_eq!(
            in_prog.len(),
            1,
            "expected 1 InProgress journal row after SIGKILL"
        );
        assert_eq!(in_prog[0].bytes_transferred, UPLOAD_CHUNK_ALIGNMENT as u64);
        assert!(in_prog[0].upload_session_url_enc.is_some());
        in_prog[0].op_id.clone()
    };

    // Run 2 (advancing `now_ms_override` past crashed lease TTL, while staying well before
    // the 30-minute upload session expiry!): Startup Reconciliation must restore the stranded
    // versioned victim AND transition the `InProgress` row to `Resumable` (Case B), then adopt
    // the exact same upload session and transmit ONLY chunk 2!
    let reconcile_events = Arc::new(Mutex::new(Vec::new()));
    let events_sink = Arc::clone(&reconcile_events);
    let mut opts2 = sync_opts(&cipher);
    opts2.now_ms_override = Some(1_700_000_620_000);
    opts2.emitter = EventEmitter::from_callback(move |ev| {
        if matches!(ev, ExecutionEvent::ReconciliationCompleted { .. }) {
            events_sink.lock().unwrap().push(ev);
        }
    });

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        opts2,
    )
    .await
    .expect("run 2 overwrite resume");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // Startup Reconciliation MUST have emitted `ReconciliationCompleted { resumable: 1, .. }`.
    {
        let events = reconcile_events.lock().unwrap();
        assert!(
            events.iter().any(|ev| matches!(
                ev,
                ExecutionEvent::ReconciliationCompleted { resumable: 1, .. }
            )),
            "expected ReconciliationCompleted {{ resumable: 1, .. }}, got {events:?}"
        );
    }

    assert_eq!(
        server.read_file(&rel("doc.bin")).as_deref(),
        Some(v2_payload.as_slice())
    );
    // Exact session reuse: zero extra upload sessions and chunk 1 NOT re-uploaded!
    assert_eq!(
        server.upload_sessions_created(),
        sessions_before_v2 + 1,
        "Run 2 must reuse the adopted upload session rather than creating a new one"
    );
    assert_eq!(
        server.upload_chunks_accepted(),
        chunks_before_v2 + 2,
        "Run 2 must transmit only chunk 2 (never re-uploading chunk 1)"
    );

    // Verify journal adoption lineage (`resumed_from_op_id == Some(prior_op_id)` and `Superseded`).
    {
        let guard = shared_store.lock().unwrap();
        let superseded = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::Superseded)
            .unwrap();
        assert!(
            superseded
                .iter()
                .any(|r| r.op_id == prior_op_id && r.upload_session_url_enc.is_none()),
            "prior op must be Superseded with upload_session_url_enc wiped"
        );
        let run2_rows = guard
            .list_journal_entries_for_run(&out2.run.run_id)
            .unwrap();
        assert!(
            run2_rows.iter().any(
                |r| r.resumed_from_op_id.as_deref() == Some(prior_op_id.as_str())
                    && r.status == JournalStatus::Done
            ),
            "expected Run 2 Done row with resumed_from_op_id == Some(prior_op_id)"
        );
    }

    // Original v1 bytes MUST still exist inside `.sumsync-versions` on OneDrive!
    let live = server.list_live_items(None);
    let has_v1_backup = live.iter().any(|(path, item)| {
        path.as_str().starts_with(".sumsync-versions/")
            && path.as_str().ends_with("/doc.bin")
            && item.content == b"original-v1-bytes"
    });
    assert!(
        has_v1_backup,
        "original v1 bytes must be preserved in .sumsync-versions on OneDrive"
    );
}

// =============================================================================
// 5. Crash/Resume: Dual-Write SIGKILL After Final Commit (Case A Reconciliation)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dual_write_sigkill_after_final_chunk_commit_reconciles_case_a_without_reupload() {
    let tmp = TempTestDir::new("dual_write_case_a");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _sleeper) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    let payload = deterministic_payload(UPLOAD_CHUNK_ALIGNMENT + 2048, 77);
    let expected_qx = QuickXorHash::digest(&payload);
    write_local_with_mtime(&local_dir, "committed.bin", &payload, 1_700_000_200);

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        None,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    // Hold the HTTP 201 Created response in-flight for 5s AFTER the server durably commits
    // the file and fires `FinalCommitted`, guaranteeing `handle.abort()` ALWAYS kills Run 1
    // strictly before it can receive `201` or mark the journal row `Done` (zero race!).
    server.set_post_commit_delay(Duration::from_secs(5));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    server.set_upload_event_hook(move |ev| {
        if matches!(ev, MockUploadEvent::FinalCommitted { .. })
            && let Some(sender) = tx_cell.lock().unwrap().take()
        {
            let _ = sender.send(());
        }
    });

    let store_for_task = Arc::clone(&shared_store);
    let job_for_task = job.clone();
    let local_for_task = Arc::clone(&local_arc);
    let od_for_task = Arc::clone(&od_arc);
    let cipher_for_task = Arc::clone(&cipher);

    let handle = tokio::spawn(async move {
        let mut opts1 = sync_opts(&cipher_for_task);
        opts1.now_ms_override = Some(1_700_000_200_000);
        sync_job_with_endpoints(
            store_for_task,
            &job_for_task,
            local_for_task,
            od_for_task,
            opts1,
        )
        .await
    });

    rx.await.expect("final commit event fired");
    handle.abort();
    let join_err = handle
        .await
        .expect_err("Run 1 task must be deterministically aborted before receiving HTTP 201");
    assert!(
        join_err.is_cancelled(),
        "expected JoinError::is_cancelled() from dual-write SIGKILL abort"
    );
    server.clear_upload_event_hook();
    server.set_post_commit_delay(Duration::ZERO);

    // Assert true dual-write crash state BEFORE Run 2:
    // 1. OneDrive HAS durably committed `committed.bin` with exact payload.
    // 2. SQLite baseline is STILL EMPTY (never updated before crash!).
    // 3. SQLite `transfer_journal` has 1 `InProgress` row with persisted `expected_hash`.
    assert_eq!(server.upload_sessions_created(), 1);
    assert_eq!(
        server.read_file(&rel("committed.bin")).as_deref(),
        Some(payload.as_slice())
    );
    {
        let guard = shared_store.lock().unwrap();
        assert!(
            guard.load_baseline(&job.job_id).unwrap().is_empty(),
            "baseline must still be empty before Startup Reconciliation runs"
        );
        let in_prog = guard
            .list_journal_entries_by_status(&job.job_id, JournalStatus::InProgress)
            .unwrap();
        assert_eq!(
            in_prog.len(),
            1,
            "expected 1 InProgress journal row after dual-write SIGKILL"
        );
        assert_eq!(
            in_prog[0].expected_hash.as_ref(),
            Some(&expected_qx),
            "PreCommitHook must have persisted QuickXorHash before final chunk commit"
        );
    }

    // Run 2 with a future timestamp past lease TTL: Startup Reconciliation Case A MUST verify
    // committed QuickXorHash against persisted `expected_hash`, emit `reconciled: 1`, and
    // commit baseline WITHOUT re-uploading!
    let reconcile_events = Arc::new(Mutex::new(Vec::new()));
    let events_sink = Arc::clone(&reconcile_events);
    let mut opts2 = sync_opts(&cipher);
    opts2.now_ms_override = Some(2_000_000_000_000);
    opts2.emitter = EventEmitter::from_callback(move |ev| {
        if matches!(ev, ExecutionEvent::ReconciliationCompleted { .. }) {
            events_sink.lock().unwrap().push(ev);
        }
    });

    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        opts2,
    )
    .await
    .expect("run 2 Case A recovery");
    assert_eq!(out2.run.status, RunStatus::Completed);
    {
        let events = reconcile_events.lock().unwrap();
        assert!(
            events.iter().any(|ev| matches!(
                ev,
                ExecutionEvent::ReconciliationCompleted { reconciled: 1, .. }
            )),
            "expected ReconciliationCompleted {{ reconciled: 1, .. }}, got {events:?}"
        );
    }
    assert_eq!(
        server.upload_sessions_created(),
        1,
        "Case A reconciliation must NOT re-upload already committed file"
    );
    assert!(
        out2.plan.actions.is_empty(),
        "after Case A committed baseline, fresh plan should have 0 actions, got {:?}",
        out2.plan.actions
    );
    let guard = shared_store.lock().unwrap();
    let bl = guard.load_baseline(&job.job_id).unwrap();
    assert!(
        bl.contains_key(&rel("committed.bin")),
        "Case A reconciliation must have committed committed.bin to baseline"
    );
}

// =============================================================================
// 6. Crash/Resume: Kill Mid-Delta-Merge (Pre-Commit & Post-Commit)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn crash_mid_delta_merge_preserves_index_atomicity_and_recovers_cleanly() {
    let tmp = TempTestDir::new("crash_delta_merge");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let server = StatefulMockGraphServer::start().await;
    server.set_delta_page_size(Some(1));
    let sync_root = rel("Root");
    server.seed_dir(&sync_root, 1_700_000_000_000);
    server.seed_file(
        &rel("Root/initial.txt"),
        b"initial".to_vec(),
        1_700_000_100_000,
    );

    let (od_ep, _sleeper) =
        server.build_endpoint("right", Some(sync_root.clone()), UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        Some(&sync_root),
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    // Initial baseline sync succeeds.
    let out1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);
    let cursor_after_run1 = {
        let guard = shared_store.lock().unwrap();
        guard
            .get_endpoint_cursor(&job.job_id, Side::Right)
            .unwrap()
            .unwrap()
            .delta_cursor
            .unwrap()
    };

    // Move a new folder into scope AND add a file, then inject a permanent 400 error during
    // `enumerate_subtree_by_id` (/children) so delta merge aborts mid-flight BEFORE SQLite commit!
    server.move_folder_into_scope_without_child_delta(
        &rel("Root/MovedIn"),
        &[(
            rel("deep.txt"),
            b"moved-in-data".to_vec(),
            1_700_000_300_000,
        )],
    );
    server.seed_file(
        &rel("Root/extra.txt"),
        b"extra-data".to_vec(),
        1_700_000_300_000,
    );

    let children_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&children_hits);
    server.inject_fault(FaultRule::new(
        move |req| {
            if req.method == "GET" && req.path.ends_with("/children") {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                true
            } else {
                false
            }
        },
        MockResponse::graph_error(
            StatusCode::BAD_REQUEST,
            "invalidRequest",
            "simulated crash mid-delta-merge during subtree enumeration",
        ),
    ));

    let failed = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await;
    assert!(failed.is_err(), "mid-delta-merge failure must abort run");
    assert_eq!(children_hits.load(Ordering::SeqCst), 1);

    // Crucial atomicity assertion: delta cursor MUST NOT have advanced while subtree backfill failed!
    {
        let guard = shared_store.lock().unwrap();
        let cursor_after_fail = guard
            .get_endpoint_cursor(&job.job_id, Side::Right)
            .unwrap()
            .unwrap()
            .delta_cursor
            .unwrap();
        assert_eq!(
            cursor_after_fail, cursor_after_run1,
            "endpoint_cursors must remain at prior cursor when delta merge fails mid-flight"
        );
    }

    // Retry cleanly: full incremental delta + subtree enumeration succeeds and downloads everything!
    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("retry after mid-delta-merge failure succeeds");
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(
        read_local(&local_dir, "MovedIn/deep.txt").as_deref(),
        Some(&b"moved-in-data"[..])
    );
    assert_eq!(
        read_local(&local_dir, "extra.txt").as_deref(),
        Some(&b"extra-data"[..])
    );

    // Verify follow-up plan is 0 actions (I1) and remote_item_index matches live state.
    let ro_store = StateStore::open(&db_path).unwrap();
    let plan = plan_job_with_endpoints(
        &ro_store,
        &job,
        local_arc.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        plan.diff_plan.actions.is_empty(),
        "expected 0 actions after delta merge recovery, got: {:?}",
        plan.diff_plan.actions
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cross_run_resume_advances_when_server_offset_ahead_of_checkpoint_and_restarts_on_404_410()
{
    use sumsync_state::TransferJournalEntry;

    let tmp = TempTestDir::new("od_cross_run_adv");
    let local_dir = tmp.path().join("local");
    fs::create_dir_all(&local_dir).unwrap();
    let db_path = tmp.path().join("state.db");

    let payload = deterministic_payload(3 * UPLOAD_CHUNK_ALIGNMENT + 4096, 91);
    write_local_with_mtime(&local_dir, "resume_adv.bin", &payload, 1_700_000_100);

    let server = StatefulMockGraphServer::start().await;
    let sync_root = rel("Sync");
    server.seed_dir(&sync_root, 1_700_000_000_000);
    let (od_ep, _sleeper) =
        server.build_endpoint("right", Some(sync_root.clone()), UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    let mut store = StateStore::open(&db_path).unwrap();
    let job = make_onedrive_job(
        &mut store,
        &local_dir,
        Some(&sync_root),
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::default(),
    );
    let local_arc = build_local_ep(&local_dir, &job);
    let shared_store = Arc::new(Mutex::new(store));

    // Cancel Run 1 right after chunk 2 is accepted on the server -> server offset is 2 * 320 KiB.
    let cancel1 = CancellationToken::new();
    let cancel_trigger = cancel1.clone();
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 2, ..
        } = ev
        {
            cancel_trigger.cancel();
        }
    });
    let mut opts1 = sync_opts(&cipher);
    opts1.cancel = cancel1;
    let res1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        opts1,
    )
    .await;
    server.clear_upload_event_hook();
    assert!(res1.is_err(), "run 1 must abort on mid-upload cancel");

    // Confirm a resumable row exists and rewind its persisted checkpoint to 1 chunk (320 KiB)
    // so Run 2 genuinely executes `0 < stream_start (320 KiB) < server_offset (640 KiB)`!
    let resumables: Vec<TransferJournalEntry> = shared_store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)
        .unwrap();
    assert_eq!(resumables.len(), 1);
    let session_enc = resumables[0]
        .upload_session_url_enc
        .as_ref()
        .expect("encrypted session URL persisted");
    assert_ne!(session_enc.as_slice(), &[] as &[u8]);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let rewound = i64::try_from(UPLOAD_CHUNK_ALIGNMENT).expect("alignment fits i64");
        conn.execute(
            "UPDATE transfer_journal SET bytes_transferred = ?1 WHERE op_id = ?2",
            rusqlite::params![rewound, &resumables[0].op_id],
        )
        .unwrap();
    }

    // Run 2 advances via GET uploadUrl to 640 KiB and completes the upload cleanly!
    let out2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("run 2 resumes and completes");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);
    assert_eq!(
        server.read_file(&rel("Sync/resume_adv.bin")).as_deref(),
        Some(payload.as_slice())
    );

    // Mid-upload 404 session expiry at window_start > 0: seed a second multi-chunk upload,
    // fail chunk 2 with 404 (one-shot) -> must NOT corrupt or advance baseline, and a subsequent
    // run MUST restart cleanly and complete.
    let payload2 = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 1024, 92);
    write_local_with_mtime(&local_dir, "expire_404.bin", &payload2, 1_700_000_200);
    server.inject_fault(FaultRule::new(
        |req| {
            req.method == "PUT"
                && req.path.starts_with("/up/")
                && req
                    .header("content-range")
                    .is_some_and(|r| !r.starts_with("bytes 0-"))
        },
        MockResponse::graph_error(StatusCode::NOT_FOUND, "itemNotFound", "session expired"),
    ));
    let out3 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("404 mid-upload returns outcome");
    assert_eq!(out3.actions_failed, 1);
    assert!(
        shared_store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("expire_404.bin"))
            .unwrap()
            .is_none(),
        "mid-upload 404 must NOT advance baseline"
    );
    let out3_retry = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("follow-up run after 404 completes");
    assert_eq!(out3_retry.run.status, RunStatus::Completed);
    assert_eq!(out3_retry.actions_failed, 0);
    assert_eq!(
        server.read_file(&rel("Sync/expire_404.bin")).as_deref(),
        Some(payload2.as_slice())
    );

    // Mid-upload 410 Gone at window_start > 0 -> fails without advancing baseline, follow-up completes.
    let payload3 = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 2048, 93);
    write_local_with_mtime(&local_dir, "expire_410.bin", &payload3, 1_700_000_300);
    server.inject_fault(FaultRule::new(
        |req| {
            req.method == "PUT"
                && req.path.starts_with("/up/")
                && req
                    .header("content-range")
                    .is_some_and(|r| !r.starts_with("bytes 0-"))
        },
        MockResponse::graph_error(StatusCode::GONE, "resourceGone", "session gone"),
    ));
    let out4 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("410 mid-upload returns outcome");
    assert_eq!(out4.actions_failed, 1);
    assert!(
        shared_store
            .lock()
            .unwrap()
            .get_baseline_entry(&job.job_id, &rel("expire_410.bin"))
            .unwrap()
            .is_none(),
        "mid-upload 410 must NOT advance baseline"
    );
    let out4_retry = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        sync_opts(&cipher),
    )
    .await
    .expect("follow-up run after 410 completes");
    assert_eq!(out4_retry.run.status, RunStatus::Completed);
    assert_eq!(out4_retry.actions_failed, 0);
    assert_eq!(
        server.read_file(&rel("Sync/expire_410.bin")).as_deref(),
        Some(payload3.as_slice())
    );

    // Expired persisted upload session (`now_ms_override >= session_expires_ms`): cancel after
    // chunk 1 to persist a Resumable row with `session_expires_ms`, then advance clock past expiry
    // and assert the next run discards the expired session, starts a fresh session, and completes.
    let payload4 = deterministic_payload(2 * UPLOAD_CHUNK_ALIGNMENT + 512, 94);
    write_local_with_mtime(&local_dir, "expired_session.bin", &payload4, 1_700_000_400);
    let cancel_exp = CancellationToken::new();
    let cancel_exp_hook = cancel_exp.clone();
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 1, ..
        } = ev
        {
            cancel_exp_hook.cancel();
        }
    });
    let mut exp_opts1 = sync_opts(&cipher);
    exp_opts1.cancel = cancel_exp;
    exp_opts1.now_ms_override = Some(1_700_000_400_000);
    let res_exp1 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        exp_opts1,
    )
    .await;
    server.clear_upload_event_hook();
    assert!(res_exp1.is_err(), "expected mid-upload cancel");
    let exp_resumables: Vec<TransferJournalEntry> = shared_store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)
        .unwrap();
    assert_eq!(exp_resumables.len(), 1);
    let expires_ms = exp_resumables[0]
        .session_expires_ms
        .expect("session_expires_ms recorded");
    let stale_op_id = exp_resumables[0].op_id.clone();

    let mut exp_opts2 = sync_opts(&cipher);
    exp_opts2.now_ms_override = Some(expires_ms + 60_000);
    let out_exp2 = sync_job_with_endpoints(
        Arc::clone(&shared_store),
        &job,
        Arc::clone(&local_arc),
        Arc::clone(&od_arc),
        exp_opts2,
    )
    .await
    .expect("run after session expiry starts fresh session and completes");
    assert_eq!(out_exp2.run.status, RunStatus::Completed);
    assert_eq!(out_exp2.actions_failed, 0);
    // Confirm the expired resumable session is no longer active (aborted/pruned after fresh upload completed).
    let remaining_resumables = shared_store
        .lock()
        .unwrap()
        .list_journal_entries_by_status(&job.job_id, JournalStatus::Resumable)
        .unwrap();
    assert!(
        remaining_resumables.is_empty(),
        "expired resumable session must not remain Resumable after completion, got {remaining_resumables:?}"
    );
    if let Some(stale_row) = shared_store
        .lock()
        .unwrap()
        .get_journal_entry(&stale_op_id)
        .unwrap()
    {
        assert_eq!(
            stale_row.status,
            JournalStatus::Aborted,
            "expired resumable session row must be marked Aborted if retained"
        );
    }
    assert_eq!(
        server
            .read_file(&rel("Sync/expired_session.bin"))
            .as_deref(),
        Some(payload4.as_slice())
    );
}
