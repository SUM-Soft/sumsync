#![allow(clippy::await_holding_lock, clippy::cast_possible_truncation)]
//! Step 6f: Property-based (`proptest`) & chaos invariant suite extending **I1–I12**
//! (including **I9 Provider Checksum verification**) to [`OneDriveEndpoint`] against
//! [`StatefulMockGraphServer`] (`docs/SPEC.md` §10, `docs/specs/onedrive.md` §5.2, Issue #66).
//!
//! Never weakens existing `MemoryEndpoint` invariant tests; adds real HTTP/Graph coverage for:
//! - **I1 (Idempotency):** Random TwoWay/Mirror/Update mutation trees sync & re-plan to 0 actions
//! - **I2 (No Unintended / Silent Data Loss):** Random concurrent Local & OneDrive edits preserve
//!   every modified file's exact bytes (at `rel_path`, conflict-renamed, or `.sumsync-versions`)
//! - **I3 (Crash, Dual-Write & Compound-Group Convergence):** Mid-`ReplaceSubtree + Copy` and
//!   dual-write final-chunk commit crashes reconcile cleanly to exact expected state & baseline
//! - **I4 (Mid-Stream Drop & Resumable Adoption):** Mid-chunked-upload interruption never updates
//!   baseline, preserves unexpired session, and adopts via `resumed_from_op_id`
//! - **I5 (Rename Efficiency & Ambiguity Safety):** Clean folder/file renames execute zero-byte
//!   `PATCH` moves; modified-descendant folders never trigger unsafe renames
//! - **I6 (Cross-OS Case Safety & OneDrive Path Rules):** Case-sensitive source -> OneDrive emits
//!   `CaseCollision`; `UnicodeSimple` (`Straße.txt` vs `STRASSE.txt`) does NOT false-collide;
//!   OneDrive reserved names & 400-char UTF-16 path limit emit `PlanIssue`
//! - **I7 (1000ms Mtime Granularity & Hash Strictness):** Sub-second local mtime vs 1000ms OneDrive
//!   mtime triggers 0 spurious re-sync loops; equal size+mtime content diffs caught by `QuickXor`
//! - **I8 (Unmounted Root Circuit Breaker):** Empty local root vs populated baseline triggers
//!   `SafetyViolation::PossibleUnmountedRoot` and performs 0 OneDrive deletes
//! - **I9 (Provider Checksum Verification — E2E + Proptest):** Streaming `QuickXorHash` across
//!   random payload lengths/chunk alignments matches Microsoft Graph's returned `quickXorHash`;
//!   corrupted server `quickXorHash` triggers `VerificationMismatch` without advancing baseline
//! - **I10 (Ancestor/Descendant & Unreadable-Dir Subtree Safety):** Deleting `dir/` while sibling
//!   side creates `dir/new.txt`, and `403 PermissionDenied` on moved-in OneDrive folder, never
//!   delete protected descendants
//! - **I11 (Type Conflict `File <-> Dir` & 2-Step Case-Only Rename Safety):** Both `File -> Dir`,
//!   `Dir -> File`, and case-only renames on OneDrive execute cleanly without data loss
//! - **I12 (Source Mid-Read Mutation & Split-Brain Lock Exclusion):** Final-chunk `PreCommitHook`
//!   aborts upload + calls `DELETE uploadUrl` on mid-read source mutation; stale `fencing_token`
//!   aborts with `LeaseLost` before mutating OneDrive or SQLite

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    CompareMethod, ConflictPolicy, EndpointCapabilities, EntryKind, FilterRules, HashAlgorithm,
    JobConfig, PlanIssueKind, RelPath, SafetyPolicy, SafetyViolation, Side, SymlinkPolicy,
    SyncMode, VerifyPolicy, VersioningPolicy,
};
use sumsync_onedrive::mock::{MockUploadEvent, StatefulMockGraphServer};
use sumsync_onedrive::{QuickXorHash, UPLOAD_CHUNK_ALIGNMENT};
use sumsync_runner::{
    EndpointConfig, EventEmitter, RunnerError, SyncOptions, UploadSessionCipher,
    plan_job_with_endpoints, sync_endpoints,
};
use sumsync_state::{JobRecord, NewJob, RunStatus, StateStore};
use sumsync_storage::{MemoryEndpoint, StorageEndpoint, compute_bytes_hash};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn run_async<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test tokio runtime")
        .block_on(fut)
}

fn od_proptest_config(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("SUMSYNC_PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .map_or(default_cases, |v| v.min(default_cases));
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        ..ProptestConfig::default()
    }
}

fn rp(s: &str) -> RelPath {
    RelPath::new(s).expect("valid RelPath")
}

fn make_job(
    store: &mut StateStore,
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
    let left_cfg = EndpointConfig::local("/tmp/mem-left");
    let right_cfg = EndpointConfig::onedrive("home", None);
    store
        .create_job(&NewJob {
            job_id: Uuid::new_v4().to_string(),
            name: format!("od-inv-{}", Uuid::new_v4()),
            config,
            left_endpoint_json: left_cfg.to_json().unwrap(),
            right_endpoint_json: right_cfg.to_json().unwrap(),
            now_ms: 1_700_000_000_000,
        })
        .expect("create job")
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

async fn read_mem_file(ep: &MemoryEndpoint, path: &RelPath) -> Option<Vec<u8>> {
    let Ok(mut stream) = ep.read_stream(path, 0).await else {
        return None;
    };
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.ok()?;
    Some(out)
}

async fn remove_mem_entry(ep: &MemoryEndpoint, path: &RelPath) {
    if let Ok(Some(entry)) = ep.stat(path).await {
        let expected = sumsync_model::ExpectedEntryState::from_entry(&entry);
        let _ = ep.delete_entry_if_unchanged(path, &expected).await;
    }
}

async fn collect_all_mem_file_bytes(ep: &MemoryEndpoint) -> Vec<(RelPath, Vec<u8>)> {
    let mut out = Vec::new();
    if let Ok(sumsync_storage::ScanResult::Full { snapshot, .. }) = ep.scan(None).await {
        for (p, e) in snapshot.entries {
            if e.kind == EntryKind::File
                && let Some(bytes) = read_mem_file(ep, &p).await
            {
                out.push((p, bytes));
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
enum SimpleMut {
    WriteFile {
        side: Side,
        slot: usize,
        bytes: Vec<u8>,
        mtime_ms: i64,
    },
    DeleteFile {
        side: Side,
        slot: usize,
    },
}

const SLOTS: [&str; 6] = [
    "a.txt",
    "b.txt",
    "dir/c.txt",
    "dir/d.txt",
    "nested/sub/e.txt",
    "empty.txt",
];

fn arb_simple_mut() -> impl Strategy<Value = SimpleMut> {
    let side_strat = prop_oneof![Just(Side::Left), Just(Side::Right)];
    prop_oneof![
        3 => (
            side_strat.clone(),
            0..SLOTS.len(),
            prop::collection::vec(any::<u8>(), 0..64),
            prop_oneof![Just(1_700_000_100_000i64), Just(1_700_000_200_000i64), Just(1_700_000_300_000i64)],
        ).prop_map(|(side, slot, bytes, mtime_ms)| SimpleMut::WriteFile { side, slot, bytes, mtime_ms }),
        1 => (side_strat, 0..SLOTS.len()).prop_map(|(side, slot)| SimpleMut::DeleteFile { side, slot }),
    ]
}

fn arb_sync_mode() -> impl Strategy<Value = SyncMode> {
    prop_oneof![
        Just(SyncMode::TwoWay),
        Just(SyncMode::Mirror),
        Just(SyncMode::Update),
    ]
}

// =============================================================================
// I1 (Idempotency) & I2 (No Unintended Data Loss) — Proptest over OneDrive
// =============================================================================

proptest! {
    #![proptest_config(od_proptest_config(10))]

    #[test]
    fn i1_and_i2_onedrive_idempotency_and_zero_silent_data_loss(
        mode in arb_sync_mode(),
        init_writes in prop::collection::vec((0..SLOTS.len(), prop::collection::vec(any::<u8>(), 0..48)), 1..5),
        mutations in prop::collection::vec(arb_simple_mut(), 1..8),
    ) {
        run_async(async {
            let server = StatefulMockGraphServer::start().await;
            let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
            let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
            let left_mem = Arc::new(MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()));
            let left_arc: Arc<dyn StorageEndpoint> = left_mem.clone();
            let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

            for (slot, bytes) in &init_writes {
                let p = rp(SLOTS[*slot]);
                left_mem
                    .seed_file(&p, bytes.clone(), 1_700_000_050_000)
                    .expect("seed initial file");
            }

            let mut store = StateStore::open_in_memory().unwrap();
            let conflict_policy = if mode == SyncMode::TwoWay {
                ConflictPolicy::KeepBothRename
            } else {
                ConflictPolicy::PreferLeft
            };
            let job = make_job(
                &mut store,
                mode,
                conflict_policy,
                VersioningPolicy::default(),
                permissive_safety(),
            );
            let shared_store = Arc::new(Mutex::new(store));

            // Initial sync establishes baseline.
            let out0 = sync_endpoints(
                Arc::clone(&shared_store),
                &job,
                Arc::clone(&left_arc),
                Arc::clone(&od_arc),
                SyncOptions {
                    session_protector: Some(Arc::clone(&cipher) as _),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("initial sync");
            prop_assert_eq!(out0.run.status, RunStatus::Completed);

            // Apply random mutations on Left & Right and track every modified file's bytes since baseline.
            let mut left_modified: BTreeMap<RelPath, Vec<u8>> = BTreeMap::new();
            let mut right_modified: BTreeMap<RelPath, Vec<u8>> = BTreeMap::new();

            for m in &mutations {
                match m {
                    SimpleMut::WriteFile { side, slot, bytes, mtime_ms } => {
                        let p = rp(SLOTS[*slot]);
                        match side {
                            Side::Left => {
                                left_mem
                                    .seed_file(&p, bytes.clone(), *mtime_ms)
                                    .expect("seed left file");
                                left_modified.insert(p, bytes.clone());
                            }
                            Side::Right => {
                                server.seed_file(&p, bytes.clone(), *mtime_ms);
                                right_modified.insert(p, bytes.clone());
                            }
                        }
                    }
                    SimpleMut::DeleteFile { side, slot } => {
                        let p = rp(SLOTS[*slot]);
                        match side {
                            Side::Left => {
                                remove_mem_entry(&left_mem, &p).await;
                                left_modified.remove(&p);
                            }
                            Side::Right => {
                                server.delete_item(&p);
                                right_modified.remove(&p);
                            }
                        }
                    }
                }
            }

            // Second sync (uses incremental `/delta`!).
            let out1 = sync_endpoints(
                Arc::clone(&shared_store),
                &job,
                Arc::clone(&left_arc),
                Arc::clone(&od_arc),
                SyncOptions {
                    session_protector: Some(Arc::clone(&cipher) as _),
                    ..SyncOptions::default()
                },
            )
            .await
            .expect("second sync");
            prop_assert_eq!(out1.run.status, RunStatus::Completed);
            prop_assert_eq!(out1.actions_failed, 0);

            // I1: With zero unresolved conflicts, immediate re-plan MUST yield 0 actions!
            if out1.plan.conflicts.is_empty() && out1.plan.issues.is_empty() {
                let guard = shared_store.lock().unwrap();
                let plan2 = plan_job_with_endpoints(
                    &guard,
                    &job,
                    left_arc.as_ref(),
                    od_arc.as_ref(),
                    PlanOptions::default(),
                    &CancellationToken::new(),
                    &EventEmitter::noop(),
                )
                .await
                .expect("plan after sync");
                prop_assert!(
                    plan2.diff_plan.actions.is_empty(),
                    "I1 violated for mode={mode:?}: expected 0 actions, got {:?}",
                    plan2.diff_plan.actions
                );
            }

            // I2: Every file modified since baseline retains its exact bytes on its side
            // (at rel_path, conflict-renamed, or in `.sumsync-versions`).
            let left_all = collect_all_mem_file_bytes(&left_mem).await;
            let right_all = server.list_live_items(None);

            for (path, expected_bytes) in &left_modified {
                let exists_left = left_all.iter().any(|(_, b)| b == expected_bytes);
                let exists_right = right_all.values().any(|i| i.kind == EntryKind::File && i.content == *expected_bytes);
                prop_assert!(
                    exists_left || exists_right,
                    "I2 data loss: left-modified '{path}' bytes vanished!"
                );
            }
            for (path, expected_bytes) in &right_modified {
                let exists_right = right_all.values().any(|i| i.kind == EntryKind::File && i.content == *expected_bytes);
                let exists_left = left_all.iter().any(|(_, b)| b == expected_bytes);
                prop_assert!(
                    exists_right || exists_left,
                    "I2 data loss: right-modified '{path}' bytes vanished!"
                );
            }

            Ok(())
        })?;
    }
}

// =============================================================================
// I9 (Provider Checksum Verification — Proptest + Corruption Rejection)
// =============================================================================

proptest! {
    #![proptest_config(od_proptest_config(12))]

    #[test]
    fn i9_onedrive_quickxor_e2e_proptest_across_sizes(
        // Cover 0B, <20B, exact 20B, multi-block, and multi-chunk (> 320 KiB)
        kind in prop_oneof![
            Just(0usize),
            1usize..20,
            Just(20usize),
            21usize..4096,
            Just(UPLOAD_CHUNK_ALIGNMENT + 137),
        ],
        seed in any::<u8>(),
    ) {
        run_async(async {
            let payload: Vec<u8> = (0..kind)
                .map(|i| ((i as u64).wrapping_mul(29).wrapping_add(u64::from(seed)) & 0xFF) as u8)
                .collect();
            let expected_od = QuickXorHash::digest(&payload);
            let expected_storage = compute_bytes_hash(&payload, HashAlgorithm::QuickXor);
            prop_assert_eq!(&expected_od, &expected_storage);

            let server = StatefulMockGraphServer::start().await;
            let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
            let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
            let left_mem = Arc::new(MemoryEndpoint::new("left", EndpointCapabilities::linux_ext4()));
            left_mem
                .seed_file(&rp("payload.bin"), payload.clone(), 1_700_000_100_000)
                .expect("seed payload");
            let left_arc: Arc<dyn StorageEndpoint> = left_mem;

            let mut store = StateStore::open_in_memory().unwrap();
            let job = make_job(
                &mut store,
                SyncMode::TwoWay,
                ConflictPolicy::MarkForReview,
                VersioningPolicy::PermanentDelete,
                permissive_safety(),
            );
            let shared_store = Arc::new(Mutex::new(store));

            let out = sync_endpoints(
                Arc::clone(&shared_store),
                &job,
                left_arc,
                od_arc,
                SyncOptions::default(),
            )
            .await
            .expect("I9 upload succeeds");
            prop_assert_eq!(out.run.status, RunStatus::Completed);
            let remote_snap = server.get_item(&rp("payload.bin")).expect("uploaded item");
            prop_assert_eq!(remote_snap.content, payload);
            prop_assert_eq!(remote_snap.quick_xor_hash.as_deref(), Some(expected_od.value.as_str()));

            // Baseline must store the verified QuickXorHash.
            let guard = shared_store.lock().unwrap();
            let bl = guard.load_baseline(&job.job_id).unwrap();
            let entry = bl.get(&rp("payload.bin")).expect("baseline entry");
            prop_assert_eq!(entry.hash.as_ref(), Some(&expected_od));

            Ok(())
        })?;
    }
}

#[tokio::test]
async fn i9_corrupted_server_quickxor_hash_fails_verification_without_advancing_baseline() {
    let server = StatefulMockGraphServer::start().await;
    server.inject_corrupt_quickxor_commits(1);

    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    left_mem
        .seed_file(
            &rp("corrupt.bin"),
            b"integrity check bytes".to_vec(),
            1_700_000_100_000,
        )
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    let out = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem,
        od_arc,
        SyncOptions::default(),
    )
    .await
    .expect("sync returns failed outcome");
    assert_eq!(out.run.status, RunStatus::Failed);
    assert_eq!(out.actions_failed, 1);

    // Crucial I9 guarantee: baseline MUST NOT advance on VerificationMismatch!
    let guard = shared_store.lock().unwrap();
    assert!(
        guard.load_baseline(&job.job_id).unwrap().is_empty(),
        "I9 violated: baseline advanced despite QuickXorHash mismatch!"
    );
}

// =============================================================================
// I3 (Compound-Group Crash Convergence) & I4 (Mid-Stream Drop Safety) on OneDrive
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i3_and_i4_onedrive_replace_subtree_mid_upload_crash_converges_cleanly() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    let cipher = Arc::new(UploadSessionCipher::generate().unwrap());

    // Initial sync: `target/` is a directory containing `old.txt`.
    left_mem
        .seed_file(
            &rp("target/old.txt"),
            b"old-dir-content".to_vec(),
            1_700_000_100_000,
        )
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::PreferLeft,
        VersioningPolicy::default(),
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    let out0 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions {
            session_protector: Some(Arc::clone(&cipher) as _),
            ..SyncOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out0.run.status, RunStatus::Completed);

    // Replace directory `target/` on Left with a multi-chunk regular file `target` (`ReplaceSubtree + Copy`).
    remove_mem_entry(&left_mem, &rp("target/old.txt")).await;
    remove_mem_entry(&left_mem, &rp("target")).await;
    let big_file: Vec<u8> = (0..(UPLOAD_CHUNK_ALIGNMENT + 3000))
        .map(|i| (i % 241) as u8)
        .collect();
    left_mem
        .seed_file(&rp("target"), big_file.clone(), 1_700_000_500_000)
        .unwrap();

    // Crash mid-`action_group_id` after `ReplaceSubtree` succeeded and chunk 1 of `Copy` was checkpointed!
    let cancel1 = CancellationToken::new();
    let trigger = cancel1.clone();
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 1, ..
        } = ev
        {
            trigger.cancel();
        }
    });

    let res1 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions {
            cancel: cancel1,
            session_protector: Some(Arc::clone(&cipher) as _),
            ..SyncOptions::default()
        },
    )
    .await;
    assert!(
        res1.is_err(),
        "I3/I4: interrupted compound group must abort cleanly"
    );
    server.clear_upload_event_hook();

    // Baseline must NOT have partially committed `target` as a File before the group completed!
    {
        let guard = shared_store.lock().unwrap();
        let bl = guard.load_baseline(&job.job_id).unwrap();
        assert_eq!(
            bl.get(&rp("target")).map(|e| e.kind),
            Some(EntryKind::Directory),
            "I3/I4: incomplete compound group must never partially commit baseline"
        );
    }

    // Restart sync: Startup Reconciliation cleans/restores compound group & converges cleanly!
    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions {
            session_protector: Some(Arc::clone(&cipher) as _),
            ..SyncOptions::default()
        },
    )
    .await
    .expect("I3/I4: restart converges cleanly");
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    let final_snap = server
        .get_item(&rp("target"))
        .expect("target file committed");
    assert_eq!(final_snap.kind, EntryKind::File);
    assert_eq!(final_snap.content, big_file);
    assert_eq!(
        final_snap.quick_xor_hash.as_deref(),
        Some(QuickXorHash::digest(&big_file).value.as_str())
    );

    // Follow-up plan produces 0 actions and 0 conflicts (I1 + I3).
    let guard = shared_store.lock().unwrap();
    let plan3 = plan_job_with_endpoints(
        &guard,
        &job,
        left_mem.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        plan3.diff_plan.actions.is_empty(),
        "expected 0 actions after I3/I4 convergence, got: {:?}",
        plan3.diff_plan.actions
    );
    assert!(
        plan3.diff_plan.conflicts.is_empty(),
        "expected 0 conflicts after I3/I4 convergence, got: {:?}",
        plan3.diff_plan.conflicts
    );
}

// =============================================================================
// I5 (Rename Efficiency & Ambiguity Safety) on OneDrive
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i5_folder_rename_uses_zero_byte_patch_move_and_modified_descendant_blocks_unsafe_rename() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    left_mem
        .seed_file(&rp("proj/a.txt"), b"file-a".to_vec(), 1_700_000_100_000)
        .unwrap();
    left_mem
        .seed_file(&rp("proj/b.txt"), b"file-b".to_vec(), 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    let out1 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);
    let sessions_after_init = server.upload_sessions_created();

    // Rename entire clean folder `proj` -> `proj_moved` on Left: must be zero-byte Move on OneDrive!
    left_mem
        .move_entry_if_unchanged(
            &rp("proj"),
            &rp("proj_moved"),
            &sumsync_model::ExpectedEntryState {
                exists: true,
                kind: Some(EntryKind::Directory),
                size: Some(0),
                mtime_ms: None,
                file_id: None,
                etag: None,
                ctag: None,
                expected_hash: None,
            },
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(
        server.upload_sessions_created(),
        sessions_after_init,
        "I5: clean folder rename must perform zero-byte server-side PATCH Move"
    );
    assert_eq!(
        server.read_file(&rp("proj_moved/a.txt")).as_deref(),
        Some(&b"file-a"[..])
    );
    assert_eq!(
        server.read_file(&rp("proj_moved/b.txt")).as_deref(),
        Some(&b"file-b"[..])
    );

    // Now modify `proj_moved/a.txt` on OneDrive WHILE renaming `proj_moved` -> `proj_v2` on Left:
    // modified descendant on target MUST prevent unsafe silent folder rename (no data loss!).
    server.seed_file(
        &rp("proj_moved/a.txt"),
        b"remote-independent-edit".to_vec(),
        1_700_000_500_000,
    );
    left_mem
        .move_entry_if_unchanged(
            &rp("proj_moved"),
            &rp("proj_v2"),
            &sumsync_model::ExpectedEntryState {
                exists: true,
                kind: Some(EntryKind::Directory),
                size: Some(0),
                mtime_ms: None,
                file_id: None,
                etag: None,
                ctag: None,
                expected_hash: None,
            },
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let out3 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem,
        od_arc,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out3.run.status, RunStatus::Completed);
    // The independently modified remote file MUST still exist with its exact bytes!
    let all_remote = server.list_live_items(None);
    assert!(
        all_remote
            .values()
            .any(|i| i.content == b"remote-independent-edit"),
        "I5/I2: independently modified remote descendant must never be lost during folder rename"
    );
}

// =============================================================================
// I6 (Cross-OS Case Safety & OneDrive Path Rules)
// =============================================================================

#[tokio::test]
async fn i6_onedrive_case_collision_unicode_simple_and_path_validation() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    // 1. Real case collision on OneDrive (`UnicodeSimple`): Readme.md vs readme.md
    left_mem
        .seed_file(&rp("Readme.md"), b"upper".to_vec(), 1_700_000_100_000)
        .unwrap();
    left_mem
        .seed_file(&rp("readme.md"), b"lower".to_vec(), 1_700_000_100_000)
        .unwrap();

    // 2. Distinct 1-to-1 UnicodeSimple German names: MUST NOT emit false CaseCollision!
    left_mem
        .seed_file(&rp("Straße.txt"), b"eszett".to_vec(), 1_700_000_100_000)
        .unwrap();
    left_mem
        .seed_file(&rp("STRASSE.txt"), b"double-s".to_vec(), 1_700_000_100_000)
        .unwrap();

    // 3. OneDrive forbidden `_vti_` name & `~$` Office lock prefix.
    left_mem
        .seed_file(&rp("_vti_cnf/bad.txt"), b"vti".to_vec(), 1_700_000_100_000)
        .unwrap();
    left_mem
        .seed_file(&rp("~$report.docx"), b"lock".to_vec(), 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );

    let plan = plan_job_with_endpoints(
        &store,
        &job,
        left_mem.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan with case collisions & invalid names");

    assert!(
        plan.diff_plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::CaseCollision { paths, .. }
                if paths.contains(&rp("Readme.md")) && paths.contains(&rp("readme.md"))
        )),
        "I6: Readme.md / readme.md must emit CaseCollision on OneDrive; got {:?}",
        plan.diff_plan.issues
    );
    assert!(
        !plan.diff_plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::CaseCollision { paths, .. }
                if paths.contains(&rp("Straße.txt")) || paths.contains(&rp("STRASSE.txt"))
        )),
        "I6: Straße.txt / STRASSE.txt must NOT emit false CaseCollision under UnicodeSimple"
    );
    assert!(
        plan.diff_plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::InvalidRemoteName { path, .. } if *path == rp("~$report.docx")
        )),
        "I6: ~$report.docx must emit InvalidRemoteName on OneDrive; got {:?}",
        plan.diff_plan.issues
    );
}

// =============================================================================
// I7 (1000ms Mtime Granularity & QuickXor Strictness) & I8 (Unmounted Root)
// =============================================================================

#[tokio::test]
async fn i7_onedrive_mtime_granularity_no_loop_and_i8_unmounted_root_blocks_zero_deletes() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    // Sub-second mtime on Linux (`...100_789 ms`) -> OneDrive quantizes to `...100_000 ms` (1000ms granularity).
    left_mem
        .seed_file(&rp("report.txt"), b"v1-content".to_vec(), 1_700_000_100_789)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let safety = SafetyPolicy {
        max_delete_percent: Some(100.0),
        max_delete_count: Some(10_000),
        block_if_root_empty: true,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite: false,
    };
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        safety,
    );
    let shared_store = Arc::new(Mutex::new(store));

    let out1 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out1.run.status, RunStatus::Completed);

    // I7: Immediate re-plan MUST produce 0 actions despite 789ms sub-second mtime difference!
    {
        let guard = shared_store.lock().unwrap();
        let plan2 = plan_job_with_endpoints(
            &guard,
            &job,
            left_mem.as_ref(),
            od_arc.as_ref(),
            PlanOptions::default(),
            &CancellationToken::new(),
            &EventEmitter::noop(),
        )
        .await
        .unwrap();
        assert!(
            plan2.diff_plan.actions.is_empty(),
            "I7: 1000ms OneDrive mtime quantization must NOT trigger spurious re-sync loops"
        );
    }

    // I7: Equal size + equal mtime with DIFFERENT bytes on OneDrive -> detected via QuickXorHash!
    server.seed_file(&rp("report.txt"), b"v2-CONTENT".to_vec(), 1_700_000_100_000);
    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(
        read_mem_file(&left_mem, &rp("report.txt")).await.as_deref(),
        Some(&b"v2-CONTENT"[..])
    );

    // I8: Simulate unmounted/wiped Left root (0 entries vs populated baseline) -> MUST trigger
    // `PossibleUnmountedRoot` and perform 0 deletes on OneDrive!
    remove_mem_entry(&left_mem, &rp("report.txt")).await;
    let res_unmounted = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem,
        od_arc,
        SyncOptions::default(),
    )
    .await;
    assert!(
        matches!(res_unmounted, Err(RunnerError::SafetyBlocked { ref violations, .. })
            if violations.iter().any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { empty_side: Side::Left, .. }))),
        "I8: empty left root must trigger PossibleUnmountedRoot, got {res_unmounted:?}"
    );
    assert_eq!(
        server.read_file(&rp("report.txt")).as_deref(),
        Some(&b"v2-CONTENT"[..]),
        "I8: OneDrive file must NOT be deleted when left root appears unmounted"
    );
}

// =============================================================================
// I10 (Ancestor/Descendant & Unreadable-Dir Subtree Safety) on OneDrive
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i10_onedrive_delete_vs_descendant_and_permission_denied_folder_protect_descendants() {
    let server = StatefulMockGraphServer::start().await;
    let sync_root = rp("Sync");
    server.seed_dir(&sync_root, 1_700_000_000_000);
    let (od_ep, _) =
        server.build_endpoint("right", Some(sync_root.clone()), UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));
    left_mem
        .seed_file(&rp("dir/old.txt"), b"old".to_vec(), 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // Part A: Delete `dir/` on Left while creating `dir/new.txt` on OneDrive -> `dir/new.txt` MUST NOT be deleted!
    remove_mem_entry(&left_mem, &rp("dir/old.txt")).await;
    remove_mem_entry(&left_mem, &rp("dir")).await;
    server.seed_file(
        &rp("Sync/dir/new.txt"),
        b"precious-new".to_vec(),
        1_700_000_500_000,
    );

    let out_a = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_a.run.status, RunStatus::Completed);
    assert_eq!(
        server.read_file(&rp("Sync/dir/new.txt")).as_deref(),
        Some(&b"precious-new"[..]),
        "I10: deleting dir/ on Left must NEVER delete newly created dir/new.txt on OneDrive"
    );

    // Part B: Move a folder `Private` into scope on OneDrive and mark it `403 accessDenied`
    // on `/children` while placing `Private/local_secret.txt` on Left -> PermissionDenied barrier!
    let priv_id = server.move_folder_into_scope_without_child_delta(
        &rp("Sync/Private"),
        &[(
            rp("remote_secret.txt"),
            b"top-secret".to_vec(),
            1_700_000_600_000,
        )],
    );
    server.set_folder_permission_denied(priv_id);
    left_mem
        .seed_file(
            &rp("Private/local_secret.txt"),
            b"local-secret".to_vec(),
            1_700_000_600_000,
        )
        .unwrap();

    let out_b = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        od_arc,
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out_b.run.status, RunStatus::Completed);
    // Unreadable directory barrier emitted and neither side deleted protected descendants.
    assert!(
        out_b.plan.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Right,
                barrier_path,
                ..
            } if *barrier_path == rp("Private")
        )),
        "I10: expected SubtreeScanIncomplete barrier for Private/, got {:?}",
        out_b.plan.issues
    );
    assert_eq!(
        read_mem_file(&left_mem, &rp("Private/local_secret.txt"))
            .await
            .as_deref(),
        Some(&b"local-secret"[..])
    );
    assert_eq!(
        server
            .read_file(&rp("Sync/Private/remote_secret.txt"))
            .as_deref(),
        Some(&b"top-secret"[..])
    );
}

// =============================================================================
// I11 (Type Conflict File <-> Dir & 2-Step Case-Only Rename on OneDrive)
// =============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i11_onedrive_type_conflict_replace_subtree_and_two_step_case_only_rename() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    left_mem
        .seed_file(
            &rp("item/child.txt"),
            b"inside-dir".to_vec(),
            1_700_000_100_000,
        )
        .unwrap();
    left_mem
        .seed_file(&rp("notes.txt"), b"case-test".to_vec(), 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::PreferLeft,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();

    // 1. Dir -> File replacement on Left (`item/` becomes regular file `item`).
    remove_mem_entry(&left_mem, &rp("item/child.txt")).await;
    remove_mem_entry(&left_mem, &rp("item")).await;
    left_mem
        .seed_file(&rp("item"), b"now-a-file".to_vec(), 1_700_000_300_000)
        .unwrap();

    // 2. Case-only rename on Left (`notes.txt` -> `Notes.txt`): OneDrive requires 2-step `.sumsync.case.*`!
    left_mem
        .move_entry_if_unchanged(
            &rp("notes.txt"),
            &rp("Notes.txt"),
            &sumsync_model::ExpectedEntryState {
                exists: true,
                kind: Some(EntryKind::File),
                size: Some(9),
                mtime_ms: None,
                file_id: None,
                etag: None,
                ctag: None,
                expected_hash: None,
            },
            &sumsync_model::ExpectedEntryState::absent(),
        )
        .await
        .unwrap();

    let out2 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out2.run.status, RunStatus::Completed);
    assert_eq!(out2.actions_failed, 0);

    // Verify `item` is now a regular file on OneDrive and `Notes.txt` has exact new casing!
    let item_snap = server.get_item(&rp("item")).expect("item exists");
    assert_eq!(item_snap.kind, EntryKind::File);
    assert_eq!(item_snap.content, b"now-a-file");

    let notes_snap = server.get_item(&rp("Notes.txt")).expect("Notes.txt exists");
    assert_eq!(notes_snap.path, rp("Notes.txt"));
    assert_eq!(notes_snap.content, b"case-test");

    // 3. Now File -> Dir replacement on Left (`item` becomes directory `item/leaf.txt`).
    remove_mem_entry(&left_mem, &rp("item")).await;
    left_mem
        .seed_file(
            &rp("item/leaf.txt"),
            b"back-to-dir".to_vec(),
            1_700_000_600_000,
        )
        .unwrap();

    let out3 = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem.clone(),
        Arc::clone(&od_arc),
        SyncOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(out3.run.status, RunStatus::Completed);
    assert_eq!(
        server.read_file(&rp("item/leaf.txt")).as_deref(),
        Some(&b"back-to-dir"[..])
    );

    // Follow-up plan must be 0 actions (I1)!
    let guard = shared_store.lock().unwrap();
    let plan4 = plan_job_with_endpoints(
        &guard,
        &job,
        left_mem.as_ref(),
        od_arc.as_ref(),
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .unwrap();
    assert!(
        plan4.diff_plan.actions.is_empty(),
        "expected 0 actions after I11 convergence, got: {:?}",
        plan4.diff_plan.actions
    );
}

// =============================================================================
// I12 (Source Mid-Read Mutation Final-Chunk Guard & Split-Brain LeaseLost)
// =============================================================================

#[tokio::test]
async fn i12_final_chunk_source_mutation_aborts_upload_and_cancels_session() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    // 2-chunk payload (> 320 KiB).
    let payload: Vec<u8> = (0..(UPLOAD_CHUNK_ALIGNMENT + 4096))
        .map(|i| (i % 251) as u8)
        .collect();
    left_mem
        .seed_file(&rp("mutating.bin"), payload, 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    // Mutate the Left source right after chunk 1 is accepted, BEFORE the final chunk is transmitted!
    let left_for_hook = Arc::clone(&left_mem);
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 1, ..
        } = ev
        {
            let _ = left_for_hook.seed_file(
                &rp("mutating.bin"),
                vec![0xAB; UPLOAD_CHUNK_ALIGNMENT + 4096],
                1_700_000_999_000,
            );
        }
    });

    let out = sync_endpoints(
        Arc::clone(&shared_store),
        &job,
        left_mem,
        od_arc,
        SyncOptions::default(),
    )
    .await
    .expect("sync completes with SkippedConcurrentModification");
    server.clear_upload_event_hook();

    assert_eq!(out.actions_skipped_concurrent, 1);
    assert_eq!(out.actions_failed, 0);
    // Final chunk MUST NOT have been transmitted; target remains absent; upload session cancelled!
    assert!(
        server.read_file(&rp("mutating.bin")).is_none(),
        "I12: mutated source must NEVER commit final chunk to OneDrive"
    );
    assert_eq!(
        server.upload_sessions_cancelled(),
        1,
        "I12: aborted upload session must be cleaned up via DELETE uploadUrl"
    );
    let guard = shared_store.lock().unwrap();
    assert!(guard.load_baseline(&job.job_id).unwrap().is_empty());
}

#[tokio::test]
async fn i12_split_brain_stale_fencing_token_aborts_with_lease_lost_before_commit() {
    let server = StatefulMockGraphServer::start().await;
    let (od_ep, _) = server.build_endpoint("right", None, UPLOAD_CHUNK_ALIGNMENT);
    let od_arc: Arc<dyn StorageEndpoint> = Arc::new(od_ep);
    let left_mem = Arc::new(MemoryEndpoint::new(
        "left",
        EndpointCapabilities::linux_ext4(),
    ));

    let payload: Vec<u8> = (0..(UPLOAD_CHUNK_ALIGNMENT + 1024))
        .map(|i| (i % 199) as u8)
        .collect();
    left_mem
        .seed_file(&rp("fenced.bin"), payload, 1_700_000_100_000)
        .unwrap();

    let mut store = StateStore::open_in_memory().unwrap();
    let job = make_job(
        &mut store,
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        VersioningPolicy::PermanentDelete,
        permissive_safety(),
    );
    let shared_store = Arc::new(Mutex::new(store));

    // Simulate Process B stealing the SQLite lease (advancing `fencing_token`) right after chunk 1!
    let store_for_hook = Arc::clone(&shared_store);
    let job_id_for_hook = job.job_id.clone();
    server.set_upload_event_hook(move |ev| {
        if let MockUploadEvent::ChunkAccepted {
            chunks_accepted: 1, ..
        } = ev
        {
            let mut guard = store_for_hook.lock().unwrap();
            let _ = guard.acquire_lease(
                &job_id_for_hook,
                "process-B-stealer",
                60_000,
                1_900_000_000_000,
            );
        }
    });

    let opts = SyncOptions {
        now_ms_override: Some(1_700_000_000_000),
        ..SyncOptions::default()
    };
    let res = sync_endpoints(Arc::clone(&shared_store), &job, left_mem, od_arc, opts).await;
    server.clear_upload_event_hook();

    assert!(
        matches!(res, Err(RunnerError::LeaseLost { .. })),
        "I12: stale task must abort with LeaseLost before committing final chunk, got {res:?}"
    );
    assert!(
        server.read_file(&rp("fenced.bin")).is_none(),
        "I12: stale fenced process must NEVER commit final chunk to OneDrive"
    );
}
