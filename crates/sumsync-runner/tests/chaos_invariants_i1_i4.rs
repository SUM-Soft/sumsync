//! Step 5f: Core `proptest` chaos invariant suite on [`MemoryEndpoint`] + in-memory [`StateStore`]
//! covering mandatory CI gate invariants **I1–I4** (`docs/SPEC.md` §10, Issue #44).
//!
//! - **I1 (Idempotency):** After any successful sync with zero unresolved conflicts across random
//!   file/dir/symlink mutation trees (`TwoWay`, `Mirror`, `Update`), immediately planning a second
//!   sync produces **0 actions**.
//! - **I2 (No Unintended / Silent Data Loss):** Across random Left & Right mutation sequences
//!   (excluding explicitly authorized deletions), every file modified on side `S` since baseline
//!   retains its exact bytes after sync (at `rel_path`, in a conflict-renamed file, or in
//!   `.sumsync-versions`).
//! - **I3 (Crash, Dual-Write & Compound-Group Convergence):** Injecting `fail_on_op_index(k)`,
//!   `crash_after_write_before_ack(k)`, chained double crashes, and mid-`action_group_id` crashes
//!   (`ReplaceSubtree + Copy`, `PreReplaceDelete + CreateDir + Copy`, `ReplaceSubtree + CreateSymlink`,
//!   `KeepBothRename`, file/dir swap cycles, 2-step `case_only` + edit) reconciles cleanly and
//!   converges to the exact same final endpoint state & `baseline_entries` as an uninterrupted
//!   oracle run, with zero stray `.sumsync.tmp.*`/`.swap.*`/`.case.*` remnants and zero false conflicts.
//! - **I4 (Mid-Stream Drop & Atomicity-Aware Safety):** Injecting `fail_after_bytes(n)` never
//!   updates `baseline_entries`, never partially overwrites atomic targets, preserves originals
//!   in `.sumsync-versions` (or blocks destructive overwrites without `allow_non_atomic_overwrite`)
//!   with clean Case C recovery on `non_atomic_webdav`, and adopts interrupted `resumable` uploads
//!   across runs via `resumed_from_op_id` (`superseded` prior row, immutable prior run history).

mod common;

use std::sync::Arc;

use proptest::prelude::*;
use sumsync_model::{
    Action, AuditOutcome, CompareMethod, ConflictPolicy, ContentHash, EndpointCapabilities,
    EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, JobConfig, JournalStatus,
    PlanIssueKind, RelPath, RootInfo, SafetyPolicy, Side, SymlinkPolicy, SyncMode, VerifyPolicy,
    VersioningPolicy,
};
use sumsync_runner::UploadSessionCipher;
use sumsync_state::RunStatus;
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt, compute_bytes_hash,
};

use common::{
    ChaosHarness, DEFAULT_BASE_NOW_MS, ResumableMemoryEndpoint, VisibleEntry,
    apply_chaos_mutations, apply_initial_tree, arb_chaos_mutations, arb_initial_tree, arb_payload,
    arb_side, chaos_proptest_config, delete_subtree_on, read_all_bytes, rp, run_async,
    symlinks_active, versioned_files,
};

// =============================================================================
// Shared Strategy Helpers
// =============================================================================

fn arb_sync_mode() -> impl Strategy<Value = SyncMode> {
    prop_oneof![
        3 => Just(SyncMode::TwoWay),
        2 => Just(SyncMode::Mirror),
        2 => Just(SyncMode::Update),
    ]
}

fn arb_conflict_policy() -> impl Strategy<Value = ConflictPolicy> {
    prop_oneof![
        Just(ConflictPolicy::MarkForReview),
        Just(ConflictPolicy::KeepBothRename),
        Just(ConflictPolicy::PreferLeft),
        Just(ConflictPolicy::PreferRight),
        Just(ConflictPolicy::PreferNewerMtime),
    ]
}

fn arb_compare_method() -> impl Strategy<Value = CompareMethod> {
    prop_oneof![
        3 => Just(CompareMethod::HashIfAvailable),
        2 => Just(CompareMethod::ContentHashAlways),
        1 => Just(CompareMethod::TimeAndSize),
    ]
}

fn arb_symlink_policy() -> impl Strategy<Value = SymlinkPolicy> {
    prop_oneof![
        Just(SymlinkPolicy::Skip),
        Just(SymlinkPolicy::PreserveIfSupported),
    ]
}

fn arb_verify_policy() -> impl Strategy<Value = VerifyPolicy> {
    prop_oneof![
        3 => Just(VerifyPolicy::StreamHash),
        2 => Just(VerifyPolicy::VerifyReadBack),
        1 => Just(VerifyPolicy::SizeOnly),
    ]
}

fn arb_versioning_policy() -> impl Strategy<Value = VersioningPolicy> {
    prop_oneof![
        3 => Just(VersioningPolicy::default()),
        2 => Just(VersioningPolicy::PermanentDelete),
    ]
}

#[derive(Debug, Clone, Copy)]
enum CapsPair {
    Ext4Ext4,
    Ext4Ntfs,
    Ext4Fat32,
    Ext4NonAtomicWebDav,
}

impl CapsPair {
    fn build(self) -> (EndpointCapabilities, EndpointCapabilities) {
        match self {
            Self::Ext4Ext4 => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            ),
            Self::Ext4Ntfs => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::windows_ntfs(),
            ),
            Self::Ext4Fat32 => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::fat32_usb(),
            ),
            Self::Ext4NonAtomicWebDav => (
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::non_atomic_webdav(),
            ),
        }
    }
}

fn arb_caps_pair() -> impl Strategy<Value = CapsPair> {
    prop_oneof![
        3 => Just(CapsPair::Ext4Ext4),
        2 => Just(CapsPair::Ext4Ntfs),
        1 => Just(CapsPair::Ext4Fat32),
        1 => Just(CapsPair::Ext4NonAtomicWebDav),
    ]
}

fn arb_atomic_caps_pair() -> impl Strategy<Value = CapsPair> {
    prop_oneof![
        3 => Just(CapsPair::Ext4Ext4),
        2 => Just(CapsPair::Ext4Ntfs),
        1 => Just(CapsPair::Ext4Fat32),
    ]
}

fn permissive_safety() -> SafetyPolicy {
    SafetyPolicy {
        max_delete_count: None,
        max_delete_percent: None,
        block_if_root_empty: false,
        allow_unattended_deletes: true,
        allow_non_atomic_overwrite: false,
    }
}

fn build_config(
    mode: SyncMode,
    conflict_policy: ConflictPolicy,
    compare_method: CompareMethod,
    symlink_policy: SymlinkPolicy,
    verify_policy: VerifyPolicy,
    versioning: VersioningPolicy,
) -> JobConfig {
    JobConfig {
        mode,
        compare_method,
        conflict_policy,
        symlink_policy,
        verify_policy,
        versioning,
        safety: permissive_safety(),
        ..JobConfig::default()
    }
}

/// Computes the exact set of modified/created file payloads on `side` since `baseline_before`.
fn collect_modified_file_payloads(
    pre_sync: &common::VisibleTree,
    baseline_before: &sumsync_engine::BaselineMap,
) -> Vec<(RelPath, Vec<u8>)> {
    let mut out = Vec::new();
    for (path, entry) in pre_sync {
        if let VisibleEntry::File(bytes) = entry {
            let hash = compute_bytes_hash(bytes, HashAlgorithm::Blake3);
            let modified = match baseline_before.get(path) {
                None => true,
                Some(b) => {
                    b.kind != EntryKind::File
                        || b.size != bytes.len() as u64
                        || b.hash.as_ref().is_none_or(|bh| *bh != hash)
                }
            };
            if modified {
                out.push((path.clone(), bytes.clone()));
            }
        }
    }
    out
}

// =============================================================================
// Invariant I1 — End-to-End Idempotency (`TwoWay`, `Mirror`, `Update`)
// =============================================================================

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I1 (Idempotency):**
    /// After any successful end-to-end `sync_endpoints` run with zero unresolved conflicts across
    /// random file/dir/symlink mutation trees (`TwoWay`, `Mirror`, `Update`), immediately planning
    /// a second sync MUST produce **0 actions**, **0 conflicts**, and zero temp remnants.
    #[test]
    fn proptest_i1_idempotency_across_modes_policies_and_trees(
        mode in arb_sync_mode(),
        conflict_policy in arb_conflict_policy(),
        compare_method in arb_compare_method(),
        symlink_policy in arb_symlink_policy(),
        verify_policy in arb_verify_policy(),
        versioning in arb_versioning_policy(),
        caps_pair in arb_caps_pair(),
        seed_baseline in any::<bool>(),
        initial_tree in arb_initial_tree(),
        mutations in arb_chaos_mutations(8),
    ) {
        run_async(async {
            let (left_caps, right_caps) = caps_pair.build();
            let config = build_config(
                mode,
                conflict_policy,
                compare_method,
                symlink_policy,
                verify_policy,
                versioning,
            );
            let allow_symlinks = left_caps.supports_symlinks;
            let mut harness = ChaosHarness::new("i1-idempotency", config, left_caps, right_caps);

            // Optionally establish an initial synced baseline before mutations.
            if seed_baseline && !initial_tree.is_empty() {
                apply_initial_tree(&harness.left, &initial_tree, harness.clock.now(), allow_symlinks).await;
                let init_ts = harness.clock.tick(20_000);
                let init_out = harness.sync_at(init_ts).await.expect("initial baseline sync");
                assert_eq!(init_out.run.status, RunStatus::Completed);
                assert_eq!(init_out.actions_failed, 0);
            }

            let mut_ts = harness.clock.tick(20_000);
            apply_chaos_mutations(
                &harness.left,
                &harness.right,
                &mutations,
                mut_ts,
                allow_symlinks,
            )
            .await;

            let sync_ts = harness.clock.tick(100_000);
            let out = harness.sync_at(sync_ts).await.expect("sync_endpoints");
            assert_eq!(out.run.status, RunStatus::Completed);
            assert_eq!(out.actions_failed, 0);
            assert_eq!(out.actions_skipped_concurrent, 0);
            harness.assert_no_temp_remnants();
            assert!(!harness.has_pending_recovery_rows());

            // `Update` mode MUST NEVER emit destructive `Delete` or `ReplaceSubtree`.
            if mode == SyncMode::Update {
                assert!(
                    !out.plan.actions.iter().any(|a| matches!(
                        a,
                        Action::Delete { .. } | Action::ReplaceSubtree { .. }
                    )),
                    "Update mode emitted destructive action: {:?}",
                    out.plan.actions
                );
            }

            // Invariant I1: When zero unresolved conflicts, blocking issues, and safety violations,
            // immediately planning a second sync MUST produce 0 actions!
            if out.plan.conflicts.is_empty()
                && out.plan.issues.is_empty()
                && out.plan.safety_violations.is_empty()
            {
                let replan_ts = harness.clock.tick(2_000);
                harness.assert_idempotent_i1(replan_ts).await;
                harness.assert_baseline_matches_live_hashes().await;

                // Also verify a real second `sync_endpoints` executes 0 actions.
                let noop_sync = harness.sync_at(replan_ts + 1_000).await.expect("second sync");
                assert_eq!(noop_sync.run.status, RunStatus::Completed);
                assert_eq!(noop_sync.plan.actions.len(), 0);
                assert_eq!(noop_sync.actions_executed, 0);
                harness.assert_no_temp_remnants();
            }
        });
    }
}

// =============================================================================
// Invariant I2 — No Unintended / Silent Data Loss
// =============================================================================

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I2 (No Unintended / Silent Data Loss):**
    /// For any random mutation sequence on Left & Right, excluding explicitly authorized deletions
    /// (`Mirror` with `PermanentDelete`, or `TwoWay` delete of an unmodified baseline entry, or
    /// losing side under destructive conflict override with `PermanentDelete`), every file modified
    /// on side `S` since baseline MUST retain its exact bytes after sync (at `rel_path`, in a
    /// conflict-renamed file, or in `.sumsync-versions`).
    #[test]
    fn proptest_i2_no_unintended_or_silent_data_loss(
        mode in arb_sync_mode(),
        conflict_policy in arb_conflict_policy(),
        versioning in arb_versioning_policy(),
        symlink_policy in arb_symlink_policy(),
        use_ntfs_right in any::<bool>(),
        initial_tree in arb_initial_tree(),
        mutations in arb_chaos_mutations(8),
    ) {
        run_async(async {
            let left_caps = EndpointCapabilities::linux_ext4();
            let right_caps = if use_ntfs_right {
                EndpointCapabilities::windows_ntfs()
            } else {
                EndpointCapabilities::linux_ext4()
            };
            let config = build_config(
                mode,
                conflict_policy,
                CompareMethod::HashIfAvailable,
                symlink_policy,
                VerifyPolicy::StreamHash,
                versioning.clone(),
            );
            let allow_symlinks = symlinks_active(&config, &left_caps, &right_caps);
            let mut harness = ChaosHarness::new("i2-no-data-loss", config, left_caps, right_caps);

            // Seed initial baseline tree (ensure at least one baseline file + dir exist so
            // baseline-relative mutations are exercised on every case).
            harness
                .left
                .seed_file(&rp("a.txt"), b"baseline-a".as_slice(), harness.clock.now())
                .unwrap();
            harness
                .left
                .seed_file(&rp("d/f1.txt"), b"baseline-df1".as_slice(), harness.clock.now())
                .unwrap();
            apply_initial_tree(&harness.left, &initial_tree, harness.clock.now(), allow_symlinks)
                .await;

            let init_ts = harness.clock.tick(20_000);
            let init_out = harness.sync_at(init_ts).await.expect("initial baseline sync");
            assert_eq!(init_out.run.status, RunStatus::Completed);

            let baseline_before = harness.baseline();

            // Apply random mutations on both Left and Right.
            let mut_ts = harness.clock.tick(20_000);
            apply_chaos_mutations(
                &harness.left,
                &harness.right,
                &mutations,
                mut_ts,
                allow_symlinks,
            )
            .await;

            // Snapshot exact pre-sync modified files on Left and Right immediately before sync.
            let pre_left = harness.left_visible().await;
            let pre_right = harness.right_visible().await;
            let left_snap_before = harness.left.snapshot().unwrap();
            let right_snap_before = harness.right.snapshot().unwrap();

            let left_modified = collect_modified_file_payloads(&pre_left, &baseline_before);
            let right_modified = collect_modified_file_payloads(&pre_right, &baseline_before);

            let sync_ts = harness.clock.tick(100_000);
            let out = harness.sync_at(sync_ts).await.expect("sync_endpoints");
            assert_eq!(out.run.status, RunStatus::Completed);
            assert_eq!(out.actions_failed, 0);
            harness.assert_no_temp_remnants();

            let preserved = harness.all_preserved_file_bytes().await;
            let has_versioning = matches!(versioning, VersioningPolicy::MoveToTrashFolder { .. });

            // 1. Under `MoveToTrashFolder` (default), ZERO modified file bytes on EITHER side
            //    may EVER vanish across ALL modes (`TwoWay`/`Mirror`/`Update`) and ALL policies!
            if has_versioning {
                for (path, bytes) in left_modified.iter().chain(right_modified.iter()) {
                    assert!(
                        preserved.contains(bytes),
                        "I2 violated (with MoveToTrashFolder, mode={mode:?}, policy={conflict_policy:?}): \
                         modified file '{path}' ({} bytes) vanished from Left, Right, and .sumsync-versions",
                        bytes.len()
                    );
                }
            } else {
                // 2. Under `PermanentDelete`, verify exact non-authorized-deletion protection:
                match mode {
                    SyncMode::Mirror => {
                        // Mirror NEVER deletes or modifies Left files.
                        for (path, bytes) in &left_modified {
                            assert!(
                                preserved.contains(bytes),
                                "I2 violated (Mirror + PermanentDelete): Left file '{path}' vanished"
                            );
                        }
                    }
                    SyncMode::Update => {
                        // Update NEVER deletes Left files, NEVER deletes Right-only files, and
                        // NEVER overwrites a Right file whose mtime >= Left.mtime - tol.
                        for (path, bytes) in &left_modified {
                            assert!(
                                preserved.contains(bytes),
                                "I2 violated (Update + PermanentDelete): Left file '{path}' vanished"
                            );
                        }
                        let tol = i64::try_from(
                            harness
                                .left
                                .capabilities()
                                .mtime_granularity_ms
                                .max(harness.right.capabilities().mtime_granularity_ms),
                        )
                        .unwrap_or(1);
                        for (path, bytes) in &right_modified {
                            let authorized_overwrite = match (
                                left_snap_before.entries.get(path),
                                right_snap_before.entries.get(path),
                            ) {
                                (Some(le), Some(re))
                                    if le.kind == EntryKind::File && re.kind == EntryKind::File =>
                                {
                                    le.mtime_ms > re.mtime_ms.saturating_add(tol)
                                }
                                _ => false,
                            };
                            if !authorized_overwrite {
                                assert!(
                                    preserved.contains(bytes),
                                    "I2 violated (Update + PermanentDelete): protected Right file '{path}' vanished"
                                );
                            }
                        }
                    }
                    SyncMode::TwoWay => {
                        let tol = i64::try_from(
                            harness
                                .left
                                .capabilities()
                                .mtime_granularity_ms
                                .max(harness.right.capabilities().mtime_granularity_ms),
                        )
                        .unwrap_or(1);

                        let side_untouched_at = |other: Side,
                                                 other_snap: &sumsync_model::EndpointSnapshot,
                                                 path: &RelPath|
                         -> bool {
                            let no_non_dir_ancestor = !path.ancestors().into_iter().any(|anc| {
                                other_snap
                                    .entries
                                    .get(&anc)
                                    .is_some_and(|e| e.kind != EntryKind::Directory)
                            });
                            if !no_non_dir_ancestor {
                                return false;
                            }
                            match (other_snap.entries.get(path), baseline_before.get(path)) {
                                (None, None) => true,
                                (Some(oe), Some(b)) => {
                                    oe.kind == b.kind
                                        && oe.etag.as_deref() == b.etag_on(other)
                                        && (oe.kind != EntryKind::File || oe.size == b.size)
                                }
                                _ => false,
                            }
                        };

                        match conflict_policy {
                            ConflictPolicy::MarkForReview | ConflictPolicy::KeepBothRename => {
                                // Neither MarkForReview nor KeepBothRename may discard modified
                                // bytes on EITHER side, even with PermanentDelete!
                                for (path, bytes) in
                                    left_modified.iter().chain(right_modified.iter())
                                {
                                    assert!(
                                        preserved.contains(bytes),
                                        "I2 violated (TwoWay + {conflict_policy:?} + PermanentDelete): \
                                         modified file '{path}' vanished"
                                    );
                                }
                            }
                            ConflictPolicy::PreferLeft => {
                                // Left always wins conflicts; no modified Left file may vanish.
                                for (path, bytes) in &left_modified {
                                    assert!(
                                        preserved.contains(bytes),
                                        "I2 violated (TwoWay + PreferLeft + PermanentDelete): \
                                         modified Left file '{path}' vanished"
                                    );
                                }
                                // Every non-conflicting modified Right file MUST also survive!
                                for (path, bytes) in &right_modified {
                                    if side_untouched_at(Side::Left, &left_snap_before, path) {
                                        assert!(
                                            preserved.contains(bytes),
                                            "I2 violated (TwoWay + PreferLeft + PermanentDelete): \
                                             non-conflicting modified Right file '{path}' vanished"
                                        );
                                    }
                                }
                            }
                            ConflictPolicy::PreferRight => {
                                // Right always wins conflicts; no modified Right file may vanish.
                                for (path, bytes) in &right_modified {
                                    assert!(
                                        preserved.contains(bytes),
                                        "I2 violated (TwoWay + PreferRight + PermanentDelete): \
                                         modified Right file '{path}' vanished"
                                    );
                                }
                                // Every non-conflicting modified Left file MUST also survive!
                                for (path, bytes) in &left_modified {
                                    if side_untouched_at(Side::Right, &right_snap_before, path) {
                                        assert!(
                                            preserved.contains(bytes),
                                            "I2 violated (TwoWay + PreferRight + PermanentDelete): \
                                             non-conflicting modified Left file '{path}' vanished"
                                        );
                                    }
                                }
                            }
                            ConflictPolicy::PreferNewerMtime => {
                                // Under PreferNewerMtime + PermanentDelete, a modified file on
                                // EITHER side `S` MUST survive unless `other` has a strictly newer
                                // entry at `path` (`other.mtime > self.mtime + tol`) OR a non-dir
                                // entry at a strict ancestor of `path` (which may replace the dir).
                                // This verifies single-sided edits on BOTH sides, `ModifyDelete`
                                // fallback to MarkForReview on BOTH sides, mtime ties within `tol`
                                // on BOTH sides, AND strictly-newer winners on BOTH sides!
                                for (side, modified, self_snap, other_snap) in [
                                    (
                                        Side::Left,
                                        &left_modified,
                                        &left_snap_before,
                                        &right_snap_before,
                                    ),
                                    (
                                        Side::Right,
                                        &right_modified,
                                        &right_snap_before,
                                        &left_snap_before,
                                    ),
                                ] {
                                    for (path, bytes) in modified {
                                        let other_has_non_dir_ancestor =
                                            path.ancestors().into_iter().any(|anc| {
                                                other_snap
                                                    .entries
                                                    .get(&anc)
                                                    .is_some_and(|e| e.kind != EntryKind::Directory)
                                            });
                                        if other_has_non_dir_ancestor {
                                            continue;
                                        }
                                        let other_strictly_newer_at_path = match (
                                            self_snap.entries.get(path),
                                            other_snap.entries.get(path),
                                        ) {
                                            (Some(se), Some(oe)) => {
                                                // If other is unmodified vs baseline, self wins
                                                // regardless of mtime; only a conflicting strictly
                                                // newer entry on `other` may overwrite `self`.
                                                !side_untouched_at(side.other(), other_snap, path)
                                                    && oe.mtime_ms
                                                        > se.mtime_ms.saturating_add(tol)
                                            }
                                            // `other` is Absent -> either brand-new create OR
                                            // `ModifyDelete` (which falls back to MarkForReview):
                                            // MUST ALWAYS survive!
                                            _ => false,
                                        };
                                        if !other_strictly_newer_at_path {
                                            assert!(
                                                preserved.contains(bytes),
                                                "I2 violated (TwoWay + PreferNewerMtime + PermanentDelete): \
                                                 protected {side:?} file '{path}' vanished"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

// =============================================================================
// Invariant I3 — Crash, Dual-Write & Compound-Group Convergence
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum CrashMode {
    FailOnOp,
    CrashAfterWriteBeforeAck,
    ChainedDoubleCrash,
}

fn arb_crash_mode() -> impl Strategy<Value = CrashMode> {
    prop_oneof![
        3 => Just(CrashMode::FailOnOp),
        3 => Just(CrashMode::CrashAfterWriteBeforeAck),
        2 => Just(CrashMode::ChainedDoubleCrash),
    ]
}

fn arm_crash(ep: &MemoryEndpoint, op_index: usize, dual_write: bool) {
    ep.reset_op_counter();
    if dual_write {
        ep.crash_after_write_before_ack(op_index);
    } else {
        ep.fail_on_op_index(op_index);
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I3 (General Crash & Dual-Write Convergence vs. Uninterrupted Oracle):**
    /// Injects mid-op crashes (`fail_on_op_index(k)`), dual-write crashes
    /// (`crash_after_write_before_ack(k)`), and chained double crashes on either Left or Right
    /// across random bidirectional mutation trees, verifying exact convergence to the uninterrupted
    /// oracle's final endpoint trees, `baseline_entries`, conflicts, zero temp remnants, and I1.
    #[test]
    fn proptest_i3_crash_and_dual_write_convergence_against_oracle(
        mode in arb_sync_mode(),
        conflict_policy in arb_conflict_policy(),
        versioning in arb_versioning_policy(),
        verify_policy in prop_oneof![Just(VerifyPolicy::StreamHash), Just(VerifyPolicy::VerifyReadBack)],
        symlink_policy in arb_symlink_policy(),
        caps_pair in arb_atomic_caps_pair(),
        crash_mode in arb_crash_mode(),
        prefer_crash_side in arb_side(),
        crash_seed_1 in 0usize..64,
        crash_seed_2 in 0usize..64,
        dual_write_second in any::<bool>(),
        initial_tree in arb_initial_tree(),
        mutations in arb_chaos_mutations(7),
    ) {
        run_async(async {
            let (left_caps, right_caps) = caps_pair.build();
            let config = build_config(
                mode,
                conflict_policy,
                CompareMethod::HashIfAvailable,
                symlink_policy,
                verify_policy,
                versioning,
            );
            let allow_symlinks = symlinks_active(&config, &left_caps, &right_caps);
            let (mut oracle, mut subject) =
                ChaosHarness::pair("i3-general", config, left_caps, right_caps);

            // Seed identical initial baseline tree on both oracle and subject.
            let base_ts = oracle.clock.now();
            for h in [&oracle, &subject] {
                h.left
                    .seed_file(&rp("a.txt"), b"init-a".as_slice(), base_ts)
                    .unwrap();
                h.left
                    .seed_file(&rp("d/f1.txt"), b"init-df1".as_slice(), base_ts)
                    .unwrap();
                apply_initial_tree(&h.left, &initial_tree, base_ts, allow_symlinks).await;
            }
            let init_ts = oracle.clock.tick(20_000);
            subject.clock.advance_to(init_ts);
            let o_init = oracle.sync_at(init_ts).await.expect("oracle init sync");
            let s_init = subject.sync_at(init_ts).await.expect("subject init sync");
            assert_eq!(o_init.run.status, RunStatus::Completed);
            assert_eq!(s_init.run.status, RunStatus::Completed);

            // Apply identical random mutations to both oracle and subject.
            let mut_ts = oracle.clock.tick(20_000);
            subject.clock.advance_to(mut_ts);
            apply_chaos_mutations(&oracle.left, &oracle.right, &mutations, mut_ts, allow_symlinks)
                .await;
            apply_chaos_mutations(
                &subject.left,
                &subject.right,
                &mutations,
                mut_ts,
                allow_symlinks,
            )
            .await;

            // Measure exact mutating op counts during uninterrupted oracle execution so our
            // fault injection ALWAYS targets an actual mutating operation when one exists.
            oracle.left.reset_op_counter();
            oracle.right.reset_op_counter();
            let sync_ts = oracle.clock.tick(100_000);
            subject.clock.advance_to(sync_ts);
            let o_out = oracle.sync_at(sync_ts).await.expect("oracle sync");
            assert_eq!(o_out.run.status, RunStatus::Completed);
            let left_ops = oracle.left.op_count();
            let right_ops = oracle.right.op_count();

            // Select a side that actually performs at least one mutating endpoint op.
            let chosen = if prefer_crash_side == Side::Left && left_ops > 0 {
                Some((Side::Left, left_ops))
            } else if prefer_crash_side == Side::Right && right_ops > 0 {
                Some((Side::Right, right_ops))
            } else if left_ops > 0 {
                Some((Side::Left, left_ops))
            } else if right_ops > 0 {
                Some((Side::Right, right_ops))
            } else {
                None
            };

            if let Some((crash_side, total_ops)) = chosen {
                let k1 = crash_seed_1 % total_ops;
                let first_dual = matches!(crash_mode, CrashMode::CrashAfterWriteBeforeAck);
                arm_crash(subject.endpoint(crash_side), k1, first_dual);

                let _run1 = subject.sync_at(sync_ts).await.expect("crashed run 1 returns SyncOutcome");
                subject.left.clear_faults();
                subject.right.clear_faults();

                // Optional second crash during recovery run (ChainedDoubleCrash) to verify
                // Startup Reconciliation itself is idempotent and crash-safe across restarts.
                // Note: if the second injected fault fires inside Startup Reconciliation itself,
                // `sync_at` legitimately returns `Err(RunnerError::Storage(Transient(..)))` so
                // Phase 2 SQLite transitions wait for Run 3 to retry cleanly!
                if matches!(crash_mode, CrashMode::ChainedDoubleCrash) {
                    let k2 = crash_seed_2 % total_ops.max(1);
                    arm_crash(subject.endpoint(crash_side), k2, dual_write_second);
                    let _run2 = subject.sync_at(sync_ts + 150).await;
                    subject.left.clear_faults();
                    subject.right.clear_faults();
                }
            }

            // Final clean recovery run within the same UTC second (+300 ms) so KeepBothRename
            // conflict timestamps remain identical to the uninterrupted oracle run.
            let recover_ts = sync_ts + 300;
            let s_out = subject.sync_at(recover_ts).await.expect("recovery sync");
            assert_eq!(
                s_out.run.status,
                RunStatus::Completed,
                "I3 violated: recovery run did not complete cleanly"
            );
            assert_eq!(s_out.actions_failed, 0);

            // Zero false conflicts: recovered conflicts MUST match oracle's exact conflicts.
            let o_conflicts: Vec<_> = o_out
                .plan
                .conflicts
                .iter()
                .map(|c| (c.path.clone(), c.kind.clone()))
                .collect();
            let s_conflicts: Vec<_> = s_out
                .plan
                .conflicts
                .iter()
                .map(|c| (c.path.clone(), c.kind.clone()))
                .collect();
            assert_eq!(
                s_conflicts, o_conflicts,
                "I3 violated: false or mismatched conflicts after crash recovery"
            );

            // Exact endpoint state, baseline parity, zero temp remnants, zero recovery rows!
            subject.assert_oracle_parity(&oracle).await;

            // Invariant I1 after recovery when oracle converged conflict-free.
            if o_out.plan.conflicts.is_empty()
                && o_out.plan.issues.is_empty()
                && o_out.plan.safety_violations.is_empty()
            {
                subject.assert_idempotent_i1(recover_ts + 2_000).await;
            }
        });
    }
}

/// Targeted compound `action_group_id` scenarios exercising every multi-step atomic group
/// handled by Startup Reconciliation (`docs/specs/state.md` §7.4).
#[derive(Debug, Clone)]
enum CompoundGroupScenario {
    /// `ReplaceSubtree + Copy`: existing directory subtree replaced by a regular file
    /// (exercises both `supports_dir_move = true` fast path and `supports_dir_move = false`
    /// leaf-by-leaf fallback path).
    ReplaceSubtreeDirToFile {
        source_side: Side,
        no_dir_move: bool,
        file_payload: Vec<u8>,
        child_a: Vec<u8>,
        child_b: Vec<u8>,
    },
    /// `PreReplaceDelete + CreateDir + Copy`: existing file replaced by a directory + nested files.
    PreReplaceFileToDir {
        source_side: Side,
        orig_file: Vec<u8>,
        child_a: Vec<u8>,
        child_b: Vec<u8>,
    },
    /// `ReplaceSubtree + CreateSymlink`: existing directory subtree replaced by a symlink.
    ReplaceSubtreeDirToSymlink {
        source_side: Side,
        target_idx: usize,
        child_a: Vec<u8>,
    },
    /// `KeepBothRename` conflict group: concurrent file edits OR nested dir-vs-file type mismatch
    /// with loser on either Left or Right.
    KeepBothConflict {
        is_dir_vs_file: bool,
        loser_side: Side,
        left_payload: Vec<u8>,
        right_payload: Vec<u8>,
        nested_payload: Vec<u8>,
    },
    /// 4-op Swap Cycle (case-fold file swap `a.txt -> B.txt` & `b.txt -> A.txt`, OR
    /// case-fold directory swap `d -> E` & `e -> D` with nested files, on `linux_ext4 -> windows_ntfs`).
    SwapCycle {
        swap_dirs: bool,
        payload_a: Vec<u8>,
        payload_b: Vec<u8>,
    },
    /// Grouped 2-step `case_only` rename + edit on `windows_ntfs` (`supports_case_only_rename = false`).
    CaseOnlyRenamePlusEdit {
        initial_payload: Vec<u8>,
        edited_payload: Vec<u8>,
    },
}

fn arb_compound_group_scenario() -> impl Strategy<Value = CompoundGroupScenario> {
    prop_oneof![
        3 => (arb_side(), any::<bool>(), arb_payload(), arb_payload(), arb_payload()).prop_map(
            |(source_side, no_dir_move, file_payload, child_a, child_b)| {
                CompoundGroupScenario::ReplaceSubtreeDirToFile {
                    source_side,
                    no_dir_move,
                    file_payload,
                    child_a,
                    child_b,
                }
            },
        ),
        2 => (arb_side(), arb_payload(), arb_payload(), arb_payload()).prop_map(
            |(source_side, orig_file, child_a, child_b)| {
                CompoundGroupScenario::PreReplaceFileToDir {
                    source_side,
                    orig_file,
                    child_a,
                    child_b,
                }
            },
        ),
        2 => (arb_side(), 0usize..5, arb_payload()).prop_map(
            |(source_side, target_idx, child_a)| {
                CompoundGroupScenario::ReplaceSubtreeDirToSymlink {
                    source_side,
                    target_idx,
                    child_a,
                }
            },
        ),
        3 => (any::<bool>(), arb_side(), arb_payload(), arb_payload(), arb_payload()).prop_map(
            |(is_dir_vs_file, loser_side, left_payload, right_payload, nested_payload)| {
                CompoundGroupScenario::KeepBothConflict {
                    is_dir_vs_file,
                    loser_side,
                    left_payload,
                    right_payload,
                    nested_payload,
                }
            },
        ),
        2 => (any::<bool>(), arb_payload(), arb_payload()).prop_map(
            |(swap_dirs, payload_a, payload_b)| CompoundGroupScenario::SwapCycle {
                swap_dirs,
                payload_a,
                payload_b,
            },
        ),
        2 => (arb_payload(), arb_payload()).prop_map(|(initial_payload, edited_payload)| {
            CompoundGroupScenario::CaseOnlyRenamePlusEdit {
                initial_payload,
                edited_payload,
            }
        }),
    ]
}

#[allow(clippy::too_many_lines)]
async fn setup_compound_scenario(
    h: &ChaosHarness,
    scenario: &CompoundGroupScenario,
    init_ts: i64,
    mut_ts: i64,
) -> Side {
    match scenario {
        CompoundGroupScenario::ReplaceSubtreeDirToFile {
            source_side,
            no_dir_move: _,
            file_payload,
            child_a,
            child_b,
        } => {
            h.left
                .seed_file(&rp("d/f1.txt"), child_a.clone(), init_ts)
                .unwrap();
            h.left
                .seed_file(&rp("d/sub/g.txt"), child_b.clone(), init_ts)
                .unwrap();
            let init = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(init.run.status, RunStatus::Completed);

            let src_ep = h.endpoint(*source_side);
            delete_subtree_on(src_ep, &rp("d")).await;
            src_ep
                .seed_file(&rp("d"), file_payload.clone(), mut_ts)
                .unwrap();
            source_side.other()
        }
        CompoundGroupScenario::PreReplaceFileToDir {
            source_side,
            orig_file,
            child_a,
            child_b,
        } => {
            h.left
                .seed_file(&rp("d"), orig_file.clone(), init_ts)
                .unwrap();
            let init = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(init.run.status, RunStatus::Completed);

            let src_ep = h.endpoint(*source_side);
            delete_subtree_on(src_ep, &rp("d")).await;
            src_ep
                .seed_file(&rp("d/f1.txt"), child_a.clone(), mut_ts)
                .unwrap();
            src_ep
                .seed_file(&rp("d/sub/g.txt"), child_b.clone(), mut_ts)
                .unwrap();
            source_side.other()
        }
        CompoundGroupScenario::ReplaceSubtreeDirToSymlink {
            source_side,
            target_idx,
            child_a,
        } => {
            h.left
                .seed_file(&rp("d/f1.txt"), child_a.clone(), init_ts)
                .unwrap();
            let init = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(init.run.status, RunStatus::Completed);

            let src_ep = h.endpoint(*source_side);
            delete_subtree_on(src_ep, &rp("d")).await;
            let target = common::SYMLINK_TARGETS[*target_idx % common::SYMLINK_TARGETS.len()];
            src_ep
                .create_symlink(&rp("d"), target, &ExpectedEntryState::absent())
                .await
                .unwrap();
            source_side.other()
        }
        CompoundGroupScenario::KeepBothConflict {
            is_dir_vs_file,
            loser_side,
            left_payload,
            right_payload,
            nested_payload,
        } => {
            if *is_dir_vs_file {
                // Seed an unrelated baseline file first so baseline is non-empty, then create a
                // fresh AddAdd TypeMismatch at `d` (winner = newer File, loser = nested Directory)
                // which `KeepBothRename` resolves via a compound `Move(Dir) + CreateDir + Copy`
                // group across BOTH sides.
                h.left
                    .seed_file(&rp("keep.txt"), nested_payload.clone(), init_ts)
                    .unwrap();
                let init = h.sync_at(init_ts + 2_000).await.unwrap();
                assert_eq!(init.run.status, RunStatus::Completed);

                let winner_ep = h.endpoint(loser_side.other());
                let loser_ep = h.endpoint(*loser_side);
                winner_ep
                    .seed_file(&rp("d"), left_payload.clone(), mut_ts + 6_000)
                    .unwrap();
                loser_ep
                    .seed_file(&rp("d/f1.txt"), right_payload.clone(), mut_ts)
                    .unwrap();
                loser_ep
                    .seed_file(&rp("d/sub/g.txt"), nested_payload.clone(), mut_ts)
                    .unwrap();
                *loser_side
            } else {
                h.left
                    .seed_file(&rp("a.txt"), b"common-base".as_slice(), init_ts)
                    .unwrap();
                let init = h.sync_at(init_ts + 2_000).await.unwrap();
                assert_eq!(init.run.status, RunStatus::Completed);

                let mut lp = left_payload.clone();
                let mut rp_bytes = right_payload.clone();
                if lp == rp_bytes {
                    rp_bytes.push(0xFF);
                }
                if lp == b"common-base" {
                    lp.push(0x01);
                }
                if rp_bytes == b"common-base" {
                    rp_bytes.push(0x02);
                }
                let winner_ep = h.endpoint(loser_side.other());
                let loser_ep = h.endpoint(*loser_side);
                winner_ep
                    .seed_file(&rp("a.txt"), lp, mut_ts + 6_000)
                    .unwrap();
                loser_ep.seed_file(&rp("a.txt"), rp_bytes, mut_ts).unwrap();
                *loser_side
            }
        }
        CompoundGroupScenario::SwapCycle {
            swap_dirs,
            payload_a,
            payload_b,
        } => {
            let mut pb = payload_b.clone();
            if pb == *payload_a {
                pb.push(0xAA);
            }
            if *swap_dirs {
                // Case-fold directory swap cycle (`d -> E` & `e -> D`) from case-sensitive
                // `linux_ext4` -> case-insensitive `windows_ntfs` emits a genuine 4-op
                // `.sumsync.swap.*` directory swap group!
                h.left
                    .seed_file(&rp("d/f1.txt"), payload_a.clone(), init_ts)
                    .unwrap();
                h.left.seed_file(&rp("e/x.txt"), pb, init_ts).unwrap();
                let init = h.sync_at(init_ts + 2_000).await.unwrap();
                assert_eq!(init.run.status, RunStatus::Completed);

                let ld = h.left.stat(&rp("d")).await.unwrap().unwrap();
                let le = h.left.stat(&rp("e")).await.unwrap().unwrap();
                h.left
                    .move_entry_if_unchanged(
                        &rp("d"),
                        &rp("E"),
                        &ExpectedEntryState::from_entry(&ld),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                    .unwrap();
                h.left
                    .move_entry_if_unchanged(
                        &rp("e"),
                        &rp("D"),
                        &ExpectedEntryState::from_entry(&le),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                    .unwrap();
                Side::Right
            } else {
                // Case-fold file swap cycle (`a.txt -> B.txt` & `b.txt -> A.txt`) from case-sensitive
                // `linux_ext4` -> case-insensitive `windows_ntfs` emits a genuine 4-op `.sumsync.swap.*`
                // file swap group!
                h.left
                    .seed_file(&rp("a.txt"), payload_a.clone(), init_ts)
                    .unwrap();
                h.left.seed_file(&rp("b.txt"), pb, init_ts).unwrap();
                let init = h.sync_at(init_ts + 2_000).await.unwrap();
                assert_eq!(init.run.status, RunStatus::Completed);

                let la = h.left.stat(&rp("a.txt")).await.unwrap().unwrap();
                let lb = h.left.stat(&rp("b.txt")).await.unwrap().unwrap();
                h.left
                    .move_entry_if_unchanged(
                        &rp("a.txt"),
                        &rp("B.txt"),
                        &ExpectedEntryState::from_entry(&la),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                    .unwrap();
                h.left
                    .move_entry_if_unchanged(
                        &rp("b.txt"),
                        &rp("A.txt"),
                        &ExpectedEntryState::from_entry(&lb),
                        &ExpectedEntryState::absent(),
                    )
                    .await
                    .unwrap();
                Side::Right
            }
        }
        CompoundGroupScenario::CaseOnlyRenamePlusEdit {
            initial_payload,
            edited_payload,
        } => {
            let mut edited = edited_payload.clone();
            if edited == *initial_payload {
                edited.push(0x42);
            }
            h.left
                .seed_file(&rp("readme.txt"), initial_payload.clone(), init_ts)
                .unwrap();
            let init = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(init.run.status, RunStatus::Completed);

            // On case-insensitive `windows_ntfs` Left, perform a 2-step case-only rename
            // `readme.txt -> .hop_case_tmp -> README.txt` + edit so Pass 3.2B emits a genuine
            // grouped `Move { case_only: true, action_group_id: Some(gid) } + Copy { action_group_id: Some(gid) }`
            // on Right (`windows_ntfs`, `supports_case_only_rename = false`)!
            let e = h.left.stat(&rp("readme.txt")).await.unwrap().unwrap();
            let hop = rp("hop_case_stage_tmp");
            let moved = h
                .left
                .move_entry_if_unchanged(
                    &rp("readme.txt"),
                    &hop,
                    &ExpectedEntryState::from_entry(&e),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
            h.left
                .move_entry_if_unchanged(
                    &hop,
                    &rp("README.txt"),
                    &ExpectedEntryState::from_entry(&moved),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
            h.left.seed_file(&rp("README.txt"), edited, mut_ts).unwrap();
            Side::Right
        }
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(40))]

    /// **Invariant I3 (Compound `action_group_id` Mid-Group Crash Convergence):**
    /// Exercises every compound `action_group_id` transaction (`ReplaceSubtree + Copy`,
    /// `PreReplaceDelete + CreateDir + Copy`, `ReplaceSubtree + CreateSymlink`, `KeepBothRename`,
    /// file/directory swap cycles, and 2-step `case_only` rename + edit) with crashes injected at
    /// EVERY step index (`fail_on_op_index` & `crash_after_write_before_ack`), asserting:
    /// 1. No partial baseline commits when a group fails mid-group;
    /// 2. Exact final endpoint state & `baseline_entries` parity with an uninterrupted oracle;
    /// 3. Zero stray `.sumsync.tmp.*` / `.swap.*` / `.case.*` remnants and zero false conflicts;
    /// 4. Immediate re-plan produces 0 actions (**I1**).
    #[test]
    fn proptest_i3_compound_action_group_mid_group_crash_convergence(
        scenario in arb_compound_group_scenario(),
        versioning in arb_versioning_policy(),
        dual_write in any::<bool>(),
        crash_winner_side in any::<bool>(),
        crash_op_seed in 0usize..32,
    ) {
        run_async(async {
            let (left_caps, right_caps) = match &scenario {
                CompoundGroupScenario::CaseOnlyRenamePlusEdit { .. } => (
                    EndpointCapabilities::windows_ntfs(),
                    EndpointCapabilities::windows_ntfs(),
                ),
                CompoundGroupScenario::SwapCycle { .. } => (
                    EndpointCapabilities::linux_ext4(),
                    EndpointCapabilities::windows_ntfs(),
                ),
                CompoundGroupScenario::ReplaceSubtreeDirToFile {
                    source_side,
                    no_dir_move: true,
                    ..
                } => {
                    let mut no_dir = EndpointCapabilities::linux_ext4();
                    no_dir.supports_dir_move = false;
                    match source_side {
                        Side::Left => (EndpointCapabilities::linux_ext4(), no_dir),
                        Side::Right => (no_dir, EndpointCapabilities::linux_ext4()),
                    }
                }
                _ => (
                    EndpointCapabilities::linux_ext4(),
                    EndpointCapabilities::linux_ext4(),
                ),
            };
            let conflict_policy = match scenario {
                CompoundGroupScenario::KeepBothConflict { .. } => ConflictPolicy::KeepBothRename,
                _ => ConflictPolicy::MarkForReview,
            };
            let config = build_config(
                SyncMode::TwoWay,
                conflict_policy,
                CompareMethod::HashIfAvailable,
                SymlinkPolicy::PreserveIfSupported,
                VerifyPolicy::StreamHash,
                versioning,
            );

            let (oracle, subject) =
                ChaosHarness::pair("i3-group", config, left_caps, right_caps);

            let init_ts = DEFAULT_BASE_NOW_MS;
            let mut_ts = init_ts + 20_000;
            let sync_ts = init_ts + 60_000;

            let default_target_side = setup_compound_scenario(&oracle, &scenario, init_ts, mut_ts).await;
            let subj_target_side = setup_compound_scenario(&subject, &scenario, init_ts, mut_ts).await;
            assert_eq!(default_target_side, subj_target_side);

            let baseline_before_crash = subject.baseline();

            // Run uninterrupted oracle and count mutating ops on BOTH sides.
            oracle.left.reset_op_counter();
            oracle.right.reset_op_counter();
            let o_out = oracle.sync_at(sync_ts).await.expect("oracle compound sync");
            assert_eq!(o_out.run.status, RunStatus::Completed);
            // Verify EVERY compound-group scenario genuinely emits an `action_group_id` of the
            // expected shape (never silently degrading to ungrouped ops!).
            assert!(
                o_out.plan.actions.iter().any(|a| a.action_group_id().is_some()),
                "compound group scenario {scenario:?} failed to emit any action_group_id: {:?}",
                o_out.plan.actions
            );
            match &scenario {
                CompoundGroupScenario::ReplaceSubtreeDirToFile { .. }
                | CompoundGroupScenario::ReplaceSubtreeDirToSymlink { .. } => {
                    assert!(
                        o_out.plan.actions.iter().any(|a| matches!(a, Action::ReplaceSubtree { .. })),
                        "expected Action::ReplaceSubtree for {scenario:?}, got {:?}",
                        o_out.plan.actions
                    );
                }
                CompoundGroupScenario::PreReplaceFileToDir { .. } => {
                    assert!(
                        o_out.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Delete {
                                pre_replace: true,
                                action_group_id: Some(_),
                                ..
                            }
                        )),
                        "expected grouped PreReplaceDelete for {scenario:?}, got {:?}",
                        o_out.plan.actions
                    );
                }
                CompoundGroupScenario::KeepBothConflict { .. } => {
                    assert!(
                        o_out.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move {
                                action_group_id: Some(_),
                                ..
                            }
                        )),
                        "expected grouped Move for KeepBothConflict, got {:?}",
                        o_out.plan.actions
                    );
                }
                CompoundGroupScenario::SwapCycle { .. } => {
                    let swap_moves = o_out
                        .plan
                        .actions
                        .iter()
                        .filter(|a| {
                            matches!(
                                a,
                                Action::Move {
                                    from,
                                    to,
                                    action_group_id: Some(_),
                                    ..
                                } if from.as_str().contains(".sumsync.swap.")
                                    || to.as_str().contains(".sumsync.swap.")
                            )
                        })
                        .count();
                    assert!(
                        swap_moves >= 4,
                        "expected >= 4 grouped .sumsync.swap.* Moves for SwapCycle, got {:?}",
                        o_out.plan.actions
                    );
                }
                CompoundGroupScenario::CaseOnlyRenamePlusEdit { .. } => {
                    assert!(
                        o_out.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Move {
                                case_only: true,
                                action_group_id: Some(_),
                                ..
                            }
                        )) && o_out.plan.actions.iter().any(|a| matches!(
                            a,
                            Action::Copy {
                                action_group_id: Some(_),
                                ..
                            }
                        )),
                        "expected grouped Move(case_only: true) + Copy for CaseOnlyRenamePlusEdit, got {:?}",
                        o_out.plan.actions
                    );
                }
            }
            let default_ops = oracle.endpoint(default_target_side).op_count();
            let other_side = default_target_side.other();
            let other_ops = oracle.endpoint(other_side).op_count();

            let (crash_side, target_ops) = if crash_winner_side && other_ops > 0 {
                (other_side, other_ops)
            } else {
                (default_target_side, default_ops)
            };
            assert!(
                target_ops > 0,
                "compound group scenario {scenario:?} must execute mutating ops on {crash_side:?}"
            );

            // Inject crash on the selected endpoint at `k = crash_op_seed % target_ops`.
            let k = crash_op_seed % target_ops;
            arm_crash(subject.endpoint(crash_side), k, dual_write);
            let crashed = subject.sync_at(sync_ts).await.expect("crashed compound run");
            subject.left.clear_faults();
            subject.right.clear_faults();

            // Verify compound-group baseline atomicity: if a single-group plan failed BEFORE
            // completing the final step (`!dual_write` and `k < target_ops`), no partial baseline
            // update may have committed for the incomplete group.
            if crashed.run.status == RunStatus::Failed {
                let journal_rows = subject.journal_for_run(&crashed.run.run_id);
                let mut distinct_groups: Vec<String> = journal_rows
                    .iter()
                    .filter_map(|r| r.action_group_id.clone())
                    .collect();
                distinct_groups.sort();
                distinct_groups.dedup();
                if distinct_groups.len() == 1
                    && journal_rows.iter().all(|r| r.action_group_id.is_some())
                    && journal_rows.iter().any(|r| r.status != JournalStatus::Done)
                {
                    assert_eq!(
                        subject.baseline(),
                        baseline_before_crash,
                        "I3 violated: incomplete compound action_group_id partially mutated baseline_entries"
                    );
                }
            }

            // Recovery run within same UTC second (+200ms) for exact KeepBothRename parity.
            let recover_ts = sync_ts + 200;
            let s_out = subject.sync_at(recover_ts).await.expect("compound recovery sync");
            assert_eq!(s_out.run.status, RunStatus::Completed);
            assert_eq!(s_out.actions_failed, 0);
            assert_eq!(
                s_out.plan.conflicts.len(),
                o_out.plan.conflicts.len(),
                "I3 violated: false conflicts after compound-group crash recovery"
            );

            subject.assert_oracle_parity(&oracle).await;
            if o_out.plan.conflicts.is_empty() && o_out.plan.issues.is_empty() {
                subject.assert_idempotent_i1(recover_ts + 2_000).await;
            }
        });
    }

    /// **Invariant I3 (Dual-Write Case A + Post-Crash Source Edit / Deletion):**
    /// When a `Copy` commits on target and crashes before acknowledgement
    /// (`crash_after_write_before_ack`), modifying OR deleting the source file before restart
    /// MUST still reconcile Case A cleanly using persisted `expected_hash` + `source_pre_state`
    /// without losing the post-crash source edit or triggering false conflicts.
    #[test]
    fn proptest_i3_dual_write_case_a_preserves_post_crash_source_edit_or_delete(
        initial_payload in prop::collection::vec(any::<u8>(), 8..=96),
        first_update in prop::collection::vec(any::<u8>(), 8..=128),
        second_update in prop::collection::vec(any::<u8>(), 8..=128),
        delete_source_after_crash in any::<bool>(),
    ) {
        prop_assume!(initial_payload != first_update);
        prop_assume!(first_update != second_update);
        run_async(async {
            let config = build_config(
                SyncMode::TwoWay,
                ConflictPolicy::MarkForReview,
                CompareMethod::HashIfAvailable,
                SymlinkPolicy::Skip,
                VerifyPolicy::StreamHash,
                VersioningPolicy::default(),
            );
            let mut harness = ChaosHarness::new(
                "i3-dual-write-post-edit",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            );
            let p = rp("doc.bin");
            harness.left.seed_file(&p, initial_payload, harness.clock.now()).unwrap();
            let t0 = harness.clock.tick(2_000);
            let r0 = harness.sync_at(t0).await.unwrap();
            assert_eq!(r0.run.status, RunStatus::Completed);

            // Edit Left to `first_update`; dual-write crash on Right's `write_stream`!
            // Under MoveToTrashFolder, Right performs:
            //   op 0 = create_dir_all(.sumsync-versions/<bucket>/<op_id>)
            //   op 1 = move_entry_if_unchanged(doc.bin -> .sumsync-versions/.../doc.bin)
            //   op 2 = write_stream(doc.bin) (commits `first_update`, then crashes before ack!)
            let t1 = harness.clock.tick(4_000);
            harness.left.seed_file(&p, first_update.clone(), t1).unwrap();
            harness.right.reset_op_counter();
            harness.right.crash_after_write_before_ack(2);
            let r1 = harness.sync_at(t1 + 1_000).await.unwrap();
            assert_eq!(r1.run.status, RunStatus::Failed);
            harness.right.clear_faults();

            // Confirm the dual-write actually committed `first_update` on Right before the crash!
            assert_eq!(
                read_all_bytes(harness.right.as_ref(), &p).await,
                first_update,
                "dual-write crash must commit first_update on Right before failing ack"
            );

            // Mutate or delete source AFTER crash, BEFORE recovery run!
            let t2 = harness.clock.tick(10_000);
            if delete_source_after_crash {
                let le = harness.left.stat(&p).await.unwrap().unwrap();
                harness
                    .left
                    .delete_entry_if_unchanged(&p, &ExpectedEntryState::from_entry(&le))
                    .await
                    .unwrap();
            } else {
                harness.left.seed_file(&p, second_update.clone(), t2).unwrap();
            }

            let r2 = harness.sync_at(t2 + 1_000).await.unwrap();
            assert_eq!(r2.run.status, RunStatus::Completed);
            assert_eq!(
                r2.plan.conflicts.len(),
                0,
                "I3 violated: dual-write Case A caused false conflict on post-crash source mutation"
            );
            // Verify Run 1's dual-write op genuinely reconciled via Case A!
            let r1_rows = harness.journal_for_run(&r1.run.run_id);
            assert_eq!(r1_rows.len(), 1);
            assert_eq!(
                r1_rows[0].status,
                JournalStatus::Reconciled,
                "dual-write op must reconcile via Case A"
            );
            harness.assert_no_temp_remnants();

            if delete_source_after_crash {
                // Case A recorded `first_update` in baseline, so post-crash delete propagated cleanly!
                assert!(harness.left.stat(&p).await.unwrap().is_none());
                assert!(harness.right.stat(&p).await.unwrap().is_none());
                // And `first_update` is safely archived in Right's `.sumsync-versions`.
                let ver = versioned_files(&harness.right, harness.version_folder()).await;
                assert!(
                    ver.values().any(|b| b == &first_update),
                    "deleted first_update bytes should be preserved in Right .sumsync-versions"
                );
            } else {
                // Case A recorded `first_update` in baseline, so post-crash `second_update` won cleanly!
                assert_eq!(read_all_bytes(harness.left.as_ref(), &p).await, second_update);
                assert_eq!(read_all_bytes(harness.right.as_ref(), &p).await, second_update);
            }

            harness.assert_idempotent_i1(t2 + 3_000).await;
        });
    }
}

// =============================================================================
// Invariant I4 — Mid-Stream Drop & Atomicity-Aware Safety (I4a, I4b, I4c, I4d)
// =============================================================================

#[derive(Debug, Clone, Copy)]
enum DropTargetKind {
    AtomicExt4,
    AtomicNtfs,
    NonAtomicWebDav,
    NonAtomicHashed,
}

impl DropTargetKind {
    fn caps(self) -> EndpointCapabilities {
        match self {
            Self::AtomicExt4 => EndpointCapabilities::linux_ext4(),
            Self::AtomicNtfs => EndpointCapabilities::windows_ntfs(),
            Self::NonAtomicWebDav => EndpointCapabilities::non_atomic_webdav(),
            Self::NonAtomicHashed => {
                let mut c = EndpointCapabilities::linux_ext4();
                c.supports_atomic_rename = false;
                c
            }
        }
    }

    const fn is_atomic(self) -> bool {
        matches!(self, Self::AtomicExt4 | Self::AtomicNtfs)
    }
}

fn arb_drop_target_kind() -> impl Strategy<Value = DropTargetKind> {
    prop_oneof![
        2 => Just(DropTargetKind::AtomicExt4),
        1 => Just(DropTargetKind::AtomicNtfs),
        3 => Just(DropTargetKind::NonAtomicWebDav),
        2 => Just(DropTargetKind::NonAtomicHashed),
    ]
}

#[derive(Debug, Clone, Copy)]
enum NonAtomicOverwriteRegime {
    /// Default versioning active (`MoveToTrashFolder`): backup preserved, Case C restores cleanly.
    VersionedCaseC,
    /// `PermanentDelete` + `allow_non_atomic_overwrite = false`: overwrite blocked pre-execution.
    BlockedWithoutOptIn,
    /// `PermanentDelete` + `allow_non_atomic_overwrite = true`: Case C fails closed with audit event.
    OptedInNoBackupCaseC,
}

fn arb_non_atomic_regime() -> impl Strategy<Value = NonAtomicOverwriteRegime> {
    prop_oneof![
        3 => Just(NonAtomicOverwriteRegime::VersionedCaseC),
        2 => Just(NonAtomicOverwriteRegime::BlockedWithoutOptIn),
        2 => Just(NonAtomicOverwriteRegime::OptedInNoBackupCaseC),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(48))]

    /// **Invariant I4 (I4a, I4b, I4c — Mid-Stream Drop & Atomicity-Aware Safety):**
    /// Injects `fail_after_bytes(n)` (including `n = 0`, `n = 1`, mid-stream, `n = len - 1`) across
    /// atomic (`linux_ext4`, `windows_ntfs`) and non-atomic (`non_atomic_webdav`, non-atomic hashed)
    /// endpoints for both new files and overwrites, verifying:
    /// - (I4a) Incomplete transfers NEVER mutate `baseline_entries` or mark partial files synced.
    /// - (I4b) Atomic endpoints NEVER partially overwrite or corrupt targets.
    /// - (I4c) Non-atomic endpoints preserve originals in `.sumsync-versions` with clean Case C
    ///   recovery on restart, block unversioned destructive overwrites unless
    ///   `allow_non_atomic_overwrite` is opted in, and fail closed with an explicit audit event
    ///   when opted in without a backup.
    #[test]
    fn proptest_i4_mid_stream_drop_atomic_and_non_atomic_webdav(
        initial_payload in prop::collection::vec(any::<u8>(), 16..=192),
        updated_payload in prop::collection::vec(any::<u8>(), 24..=320),
        drop_kind in 0u8..4,
        drop_ratio in 1u64..10u64,
        is_overwrite in any::<bool>(),
        target_kind in arb_drop_target_kind(),
        verify_policy in arb_verify_policy(),
        non_atomic_regime in arb_non_atomic_regime(),
        revert_source_before_case_c in any::<bool>(),
    ) {
        prop_assume!(initial_payload != updated_payload);
        run_async(async {
            let left_caps = EndpointCapabilities::linux_ext4();
            let right_caps = target_kind.caps();
            let atomic = target_kind.is_atomic();

            let (versioning, allow_non_atomic_overwrite) = if atomic || !is_overwrite {
                (VersioningPolicy::default(), false)
            } else {
                match non_atomic_regime {
                    NonAtomicOverwriteRegime::VersionedCaseC => (VersioningPolicy::default(), false),
                    NonAtomicOverwriteRegime::BlockedWithoutOptIn => {
                        (VersioningPolicy::PermanentDelete, false)
                    }
                    NonAtomicOverwriteRegime::OptedInNoBackupCaseC => {
                        (VersioningPolicy::PermanentDelete, true)
                    }
                }
            };

            let mut safety = permissive_safety();
            safety.allow_non_atomic_overwrite = allow_non_atomic_overwrite;
            let config = JobConfig {
                mode: SyncMode::TwoWay,
                compare_method: CompareMethod::HashIfAvailable,
                conflict_policy: ConflictPolicy::MarkForReview,
                symlink_policy: SymlinkPolicy::Skip,
                verify_policy,
                versioning,
                safety,
                ..JobConfig::default()
            };

            let mut harness = ChaosHarness::new("i4-drop", config, left_caps, right_caps);
            let path = rp("payload.bin");

            // For overwrite scenarios, establish baseline with `initial_payload` first.
            if is_overwrite {
                harness
                    .left
                    .seed_file(&path, initial_payload.clone(), harness.clock.now())
                    .unwrap();
                let t0 = harness.clock.tick(2_000);
                let r0 = harness.sync_at(t0).await.unwrap();
                assert_eq!(r0.run.status, RunStatus::Completed);
                assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, initial_payload);
            }

            let baseline_before = harness.baseline();

            // Stage `updated_payload` on Left.
            let t1 = harness.clock.tick(4_000);
            harness
                .left
                .seed_file(&path, updated_payload.clone(), t1)
                .unwrap();

            let len = updated_payload.len() as u64;
            let drop_after = match drop_kind {
                0 => 0,
                1 => 1,
                2 => (len * drop_ratio / 10).clamp(1, len - 1),
                _ => len - 1,
            };

            // Regime 2: Non-atomic overwrite WITHOUT versioning and WITHOUT opt-in MUST BE BLOCKED!
            if !atomic
                && is_overwrite
                && matches!(non_atomic_regime, NonAtomicOverwriteRegime::BlockedWithoutOptIn)
            {
                harness.right.fail_after_bytes(drop_after);
                let r1 = harness.sync_at(t1 + 1_000).await.unwrap();
                assert_eq!(r1.run.status, RunStatus::Completed);
                assert_eq!(r1.actions_executed, 0, "blocked non-atomic overwrite must execute 0 actions");
                assert!(
                    r1.plan
                        .issues
                        .iter()
                        .any(|i| matches!(i.kind, PlanIssueKind::NonAtomicOverwriteBlocked { .. })),
                    "I4c violated: expected NonAtomicOverwriteBlocked issue, got {:?}",
                    r1.plan.issues
                );
                assert_eq!(
                    read_all_bytes(harness.right.as_ref(), &path).await,
                    initial_payload,
                    "I4c violated: blocked non-atomic target was modified"
                );
                assert_eq!(harness.baseline(), baseline_before);
                harness.assert_no_temp_remnants();
                return;
            }

            // Inject mid-stream drop on Right.
            harness.right.fail_after_bytes(drop_after);
            let r1 = harness.sync_at(t1 + 1_000).await.unwrap();
            assert_eq!(
                r1.run.status,
                RunStatus::Failed,
                "mid-stream drop after {drop_after}/{len} bytes must fail Run 1"
            );
            harness.right.clear_faults();

            // I4a: Incomplete transfer MUST NEVER update `baseline_entries` or mark op Done/Reconciled!
            assert_eq!(
                harness.baseline(),
                baseline_before,
                "I4a violated: incomplete transfer mutated baseline_entries"
            );
            let run1_journal = harness.journal_for_run(&r1.run.run_id);
            assert!(
                !run1_journal.is_empty(),
                "expected transfer_journal entry for dropped Copy"
            );
            for row in &run1_journal {
                assert!(
                    !matches!(row.status, JournalStatus::Done | JournalStatus::Reconciled),
                    "I4a violated: incomplete transfer marked {:?}",
                    row.status
                );
            }

            if atomic {
                // I4b: On atomic endpoints, target is NEVER partially overwritten or corrupted!
                if is_overwrite {
                    assert_eq!(
                        read_all_bytes(harness.right.as_ref(), &path).await,
                        initial_payload,
                        "I4b violated: atomic target overwritten/corrupted on mid-stream drop"
                    );
                } else {
                    assert!(
                        harness.right.stat(&path).await.unwrap().is_none(),
                        "I4b violated: atomic endpoint exposed partial new file at target path"
                    );
                }

                // Recovery run converges cleanly, removes `.sumsync.tmp.*`, and satisfies I1.
                let t2 = harness.clock.tick(4_000);
                let r2 = harness.sync_at(t2).await.unwrap();
                assert_eq!(r2.run.status, RunStatus::Completed);
                assert_eq!(r2.plan.conflicts.len(), 0);
                assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, updated_payload);
                harness.assert_no_temp_remnants();
                harness.assert_idempotent_i1(t2 + 2_000).await;
            } else if is_overwrite {
                match non_atomic_regime {
                    NonAtomicOverwriteRegime::VersionedCaseC => {
                        // I4c: Original target MUST be preserved in `.sumsync-versions`!
                        let ver = versioned_files(&harness.right, harness.version_folder()).await;
                        assert!(
                            ver.values().any(|b| b == &initial_payload),
                            "I4c violated: original target bytes missing from .sumsync-versions after non-atomic mid-stream drop"
                        );

                        if revert_source_before_case_c {
                            // Revert Left back to `initial_payload` (at original baseline metadata or
                            // fresh write) to prove Case C explicitly restores `initial_payload` from
                            // `.sumsync-versions` so the corrupt partial target NEVER leaks or conflicts!
                            let t_rev = harness.clock.tick(4_000);
                            harness
                                .left
                                .seed_file(&path, initial_payload.clone(), t_rev)
                                .unwrap();
                            let r2 = harness.sync_at(t_rev + 1_000).await.unwrap();
                            assert_eq!(r2.run.status, RunStatus::Completed);
                            assert_eq!(
                                read_all_bytes(harness.right.as_ref(), &path).await,
                                initial_payload,
                                "I4c violated: Case C did not preserve/restore initial_payload"
                            );
                            harness.assert_no_temp_remnants();
                            if r2.plan.conflicts.is_empty() && r2.plan.issues.is_empty() {
                                harness.assert_idempotent_i1(t_rev + 3_000).await;
                            }
                        } else {
                            // Keep Left at `updated_payload`: Case C restores backup, then fresh
                            // plan retries cleanly and converges with 0 conflicts!
                            let t2 = harness.clock.tick(4_000);
                            let r2 = harness.sync_at(t2).await.unwrap();
                            assert_eq!(r2.run.status, RunStatus::Completed);
                            assert_eq!(
                                r2.plan.conflicts.len(),
                                0,
                                "I4c violated: Case C recovery produced false conflict"
                            );
                            assert_eq!(
                                read_all_bytes(harness.right.as_ref(), &path).await,
                                updated_payload
                            );
                            harness.assert_no_temp_remnants();
                            harness.assert_idempotent_i1(t2 + 2_000).await;
                        }
                    }
                    NonAtomicOverwriteRegime::OptedInNoBackupCaseC => {
                        // I4c (no backup): Case C MUST NOT guess or silently mutate target/baseline;
                        // marks prior journal row `Failed` and emits an explicit recovery audit event.
                        let partial_bytes_after_r1 = read_all_bytes(harness.right.as_ref(), &path).await;
                        let t2 = harness.clock.tick(4_000);
                        let r2 = harness.sync_at(t2).await.unwrap();
                        assert_eq!(r2.run.status, RunStatus::Completed);
                        assert_eq!(
                            harness.baseline(),
                            baseline_before,
                            "I4c no-backup Case C must keep baseline untouched"
                        );
                        // Prior journal op MUST be marked `Failed` (not Aborted/Reconciled).
                        let r1_rows_after = harness.journal_for_run(&r1.run.run_id);
                        assert!(
                            r1_rows_after.iter().any(|r| r.status == JournalStatus::Failed),
                            "I4c no-backup Case C must mark interrupted row Failed: {r1_rows_after:?}"
                        );
                        // Explicit recovery audit event MUST be recorded on Run 2.
                        let r2_audits = harness.audit_events_for_run(&r2.run.run_id);
                        assert!(
                            r2_audits.iter().any(|ev| {
                                ev.outcome == AuditOutcome::Failed
                                    && ev
                                        .action_summary
                                        .as_deref()
                                        .is_some_and(|s| s.contains("case_c"))
                            }),
                            "I4c no-backup Case C must emit explicit recovery audit event: {r2_audits:?}"
                        );
                        // Under MarkForReview, target is left untouched and conflict surfaces.
                        assert_eq!(
                            read_all_bytes(harness.right.as_ref(), &path).await,
                            partial_bytes_after_r1
                        );
                        assert!(
                            !r2.plan.conflicts.is_empty(),
                            "I4c no-backup Case C must surface conflict rather than guessing winner"
                        );
                    }
                    NonAtomicOverwriteRegime::BlockedWithoutOptIn => unreachable!(),
                }
            } else {
                // Non-atomic NEW file drop (`!is_overwrite`): baseline MUST remain empty (I4a),
                // and Run 2 Startup Reconciliation fails closed without silently deleting an
                // ambiguous file on target (marking Run 1 row Failed with explicit audit event).
                let t2 = harness.clock.tick(4_000);
                let r2 = harness.sync_at(t2).await.unwrap();
                assert_eq!(r2.run.status, RunStatus::Completed);
                assert_eq!(harness.baseline(), baseline_before);
                let r1_rows_after = harness.journal_for_run(&r1.run.run_id);
                assert!(
                    r1_rows_after.iter().any(|r| r.status == JournalStatus::Failed),
                    "non-atomic new-file drop with no backup must mark interrupted row Failed"
                );
            }
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum ResumableScenario {
    /// Unexpired session, unchanged source -> adopts cleanly via `resumed_from_op_id`.
    ValidAdoption,
    /// Two consecutive drops across 3 runs -> chained `op1 <- op2 <- op3` adoption.
    ChainedDoubleAdoption,
    /// Clock advances past `session_expires_ms` -> Startup Reconciliation aborts & Run 2 uploads fresh.
    ExpiredSessionFallback,
    /// Source file modified before Run 2 -> stale `resumable` row aborted & Run 2 uploads new bytes.
    SourceChangedFallback,
}

fn arb_resumable_scenario() -> impl Strategy<Value = ResumableScenario> {
    prop_oneof![
        4 => Just(ResumableScenario::ValidAdoption),
        3 => Just(ResumableScenario::ChainedDoubleAdoption),
        2 => Just(ResumableScenario::ExpiredSessionFallback),
        2 => Just(ResumableScenario::SourceChangedFallback),
    ]
}

proptest! {
    #![proptest_config(chaos_proptest_config(32))]

    /// **Invariant I4d (Resumable Session Adoption, `Superseded` Transition & Immutable History):**
    /// Exercises interrupted chunked uploads sealed with real ChaCha20-Poly1305 AEAD
    /// [`UploadSessionCipher`] across single-drop adoption, chained double-drop adoption,
    /// expired-session abort fallback, and post-drop source-change fallback.
    #[test]
    fn proptest_i4d_resumable_upload_adoption_and_immutable_history(
        payload in prop::collection::vec(any::<u8>(), 96..=768),
        alt_payload in prop::collection::vec(any::<u8>(), 48..=512),
        initial_payload in prop::collection::vec(any::<u8>(), 16..=128),
        is_overwrite in any::<bool>(),
        chunk_size in prop_oneof![Just(32usize), Just(64usize), Just(128usize)],
        drop_pct_1 in 15u64..=45u64,
        drop_pct_2 in 15u64..=40u64,
        verify_policy in prop_oneof![Just(VerifyPolicy::StreamHash), Just(VerifyPolicy::VerifyReadBack)],
        scenario in arb_resumable_scenario(),
    ) {
        prop_assume!(payload != initial_payload);
        prop_assume!(payload != alt_payload);
        run_async(async {
            let cipher = Arc::new(UploadSessionCipher::generate().expect("generate AEAD cipher"));
            let config = build_config(
                SyncMode::TwoWay,
                ConflictPolicy::MarkForReview,
                CompareMethod::HashIfAvailable,
                SymlinkPolicy::Skip,
                verify_policy,
                VersioningPolicy::default(),
            );
            let mut harness = ChaosHarness::new(
                "i4d-resumable",
                config,
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            )
            .with_protector(cipher);

            let path = rp("large.bin");
            let session_expires_ms = harness.clock.now() + 300_000;
            let resumable_right = Arc::new(ResumableMemoryEndpoint::new(
                Arc::clone(&harness.right),
                chunk_size,
                session_expires_ms,
            ));

            // Optional initial baseline sync so we test both new uploads AND overwrites.
            if is_overwrite {
                harness
                    .left
                    .seed_file(&path, initial_payload.clone(), harness.clock.now())
                    .unwrap();
                let t0 = harness.clock.tick(2_000);
                let r0 = harness
                    .sync_with_endpoints(
                        Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                        Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                        harness.options_at(t0),
                    )
                    .await
                    .unwrap();
                assert_eq!(r0.run.status, RunStatus::Completed);
                assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, initial_payload);
            }

            let baseline_before = harness.baseline();

            // Write target payload on Left and arm first mid-stream drop.
            let t1 = harness.clock.tick(4_000);
            harness.left.seed_file(&path, payload.clone(), t1).unwrap();
            let total_len = payload.len() as u64;
            let drop1 = (total_len * drop_pct_1 / 100).clamp(1, total_len - 2);
            resumable_right.arm_fail_after_bytes(drop1);

            let r1 = harness
                .sync_with_endpoints(
                    Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                    Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                    harness.options_at(t1 + 1_000),
                )
                .await
                .unwrap();
            assert_eq!(r1.run.status, RunStatus::Failed);

            // I4a: Baseline MUST remain untouched after interrupted resumable transfer.
            assert_eq!(harness.baseline(), baseline_before);
            assert!(resumable_right.checkpoint_call_count() >= 1);

            // Capture immutable Run 1 history snapshot & journal op before Run 2!
            let r1_snapshot = harness.run_record(&r1.run.run_id);
            let r1_rows = harness.journal_for_run(&r1.run.run_id);
            assert_eq!(r1_rows.len(), 1);
            let op1 = &r1_rows[0];
            assert_eq!(op1.status, JournalStatus::ReconcileRequired);
            assert_eq!(op1.bytes_transferred, drop1);
            let env1 = op1
                .upload_session_url_enc
                .as_ref()
                .expect("checkpoint must seal upload_session_url_enc");
            // Secret hygiene: plaintext upload session URL MUST NEVER appear in SQLite blob!
            assert!(
                !env1.windows(b"resumable.sumsync.test".len()).any(|w| w == b"resumable.sumsync.test"),
                "plaintext upload session URL leaked into transfer_journal.upload_session_url_enc"
            );
            assert!(
                !env1.windows(b"secret-upload-".len()).any(|w| w == b"secret-upload-"),
                "plaintext upload session token leaked into transfer_journal.upload_session_url_enc"
            );

            match scenario {
                ResumableScenario::ValidAdoption => {
                    let t2 = harness.clock.tick(5_000);
                    let r2 = harness
                        .sync_with_endpoints(
                            Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                            Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                            harness.options_at(t2),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r2.run.status, RunStatus::Completed);
                    assert_eq!(r2.plan.conflicts.len(), 0);
                    assert_eq!(resumable_right.resumed_call_count(), 1);
                    assert_eq!(resumable_right.active_session_count(), 0);
                    assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, payload);

                    // Prior row -> Superseded + envelope cleared; Run 1 history strictly immutable!
                    let r1_after = harness.run_record(&r1.run.run_id);
                    assert_eq!(r1_after, r1_snapshot, "I4d violated: prior SyncRun record mutated");
                    let op1_after = &harness.journal_for_run(&r1.run.run_id)[0];
                    assert_eq!(op1_after.status, JournalStatus::Superseded);
                    assert!(op1_after.upload_session_url_enc.is_none());
                    assert_eq!(op1_after.fencing_token, op1.fencing_token);

                    // New row in Run 2 links `resumed_from_op_id == Some(op1.op_id)`!
                    let r2_rows = harness.journal_for_run(&r2.run.run_id);
                    assert_eq!(r2_rows.len(), 1);
                    let op2 = &r2_rows[0];
                    assert_eq!(op2.status, JournalStatus::Done);
                    assert_eq!(op2.resumed_from_op_id.as_deref(), Some(op1.op_id.as_str()));
                    assert_ne!(op2.op_id, op1.op_id);
                    assert!(op2.fencing_token > op1.fencing_token);
                    assert!(op2.upload_session_url_enc.is_none());

                    harness.assert_no_temp_remnants();
                    harness.assert_idempotent_i1(t2 + 2_000).await;
                }
                ResumableScenario::ChainedDoubleAdoption => {
                    // Run 2 adopts Run 1's session, then drops AGAIN mid-stream!
                    let remaining = total_len - drop1;
                    let drop2 = (remaining * drop_pct_2 / 100).clamp(1, remaining - 1);
                    resumable_right.arm_fail_after_bytes(drop2);
                    let t2 = harness.clock.tick(5_000);
                    let r2 = harness
                        .sync_with_endpoints(
                            Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                            Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                            harness.options_at(t2),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r2.run.status, RunStatus::Failed);
                    assert_eq!(harness.baseline(), baseline_before);
                    assert_eq!(resumable_right.resumed_call_count(), 1);

                    let r2_snapshot = harness.run_record(&r2.run.run_id);
                    let op2 = &harness.journal_for_run(&r2.run.run_id)[0];
                    assert_eq!(op2.resumed_from_op_id.as_deref(), Some(op1.op_id.as_str()));
                    assert_eq!(op2.bytes_transferred, drop1 + drop2);
                    assert!(op2.upload_session_url_enc.is_some());

                    // Run 3 adopts Run 2's session and completes cleanly!
                    let t3 = harness.clock.tick(5_000);
                    let r3 = harness
                        .sync_with_endpoints(
                            Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                            Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                            harness.options_at(t3),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r3.run.status, RunStatus::Completed);
                    assert_eq!(r3.plan.conflicts.len(), 0);
                    assert_eq!(resumable_right.resumed_call_count(), 2);
                    assert_eq!(resumable_right.active_session_count(), 0);
                    assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, payload);

                    // Both prior runs remain strictly immutable and both prior rows are Superseded!
                    assert_eq!(harness.run_record(&r1.run.run_id), r1_snapshot);
                    assert_eq!(harness.run_record(&r2.run.run_id), r2_snapshot);
                    let op1_final = &harness.journal_for_run(&r1.run.run_id)[0];
                    let op2_final = &harness.journal_for_run(&r2.run.run_id)[0];
                    let op3_final = &harness.journal_for_run(&r3.run.run_id)[0];
                    assert_eq!(op1_final.status, JournalStatus::Superseded);
                    assert!(op1_final.upload_session_url_enc.is_none());
                    assert_eq!(op2_final.status, JournalStatus::Superseded);
                    assert!(op2_final.upload_session_url_enc.is_none());
                    assert_eq!(op3_final.status, JournalStatus::Done);
                    assert_eq!(op3_final.resumed_from_op_id.as_deref(), Some(op2.op_id.as_str()));
                    assert!(op3_final.upload_session_url_enc.is_none());

                    harness.assert_no_temp_remnants();
                    harness.assert_idempotent_i1(t3 + 2_000).await;
                }
                ResumableScenario::ExpiredSessionFallback => {
                    // Advance logical clock strictly past `session_expires_ms`.
                    let t_expired = session_expires_ms + 10_000;
                    harness.clock.advance_to(t_expired);
                    let r2 = harness
                        .sync_with_endpoints(
                            Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                            Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                            harness.options_at(t_expired),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r2.run.status, RunStatus::Completed);
                    assert_eq!(resumable_right.resumed_call_count(), 0);
                    assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, payload);

                    assert_eq!(harness.run_record(&r1.run.run_id), r1_snapshot);
                    let op1_after = &harness.journal_for_run(&r1.run.run_id)[0];
                    assert_eq!(op1_after.status, JournalStatus::Aborted);
                    assert!(op1_after.upload_session_url_enc.is_none());

                    let op2 = &harness.journal_for_run(&r2.run.run_id)[0];
                    assert_eq!(op2.status, JournalStatus::Done);
                    assert!(op2.resumed_from_op_id.is_none());

                    harness.assert_no_temp_remnants();
                    harness.assert_idempotent_i1(t_expired + 2_000).await;
                }
                ResumableScenario::SourceChangedFallback => {
                    // Mutate Left before Run 2 so stale session is NOT adopted with mismatched source.
                    let t_mod = harness.clock.tick(6_000);
                    harness.left.seed_file(&path, alt_payload.clone(), t_mod).unwrap();
                    let r2 = harness
                        .sync_with_endpoints(
                            Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                            Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                            harness.options_at(t_mod + 1_000),
                        )
                        .await
                        .unwrap();
                    assert_eq!(r2.run.status, RunStatus::Completed);
                    assert_eq!(resumable_right.resumed_call_count(), 0);
                    assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, alt_payload);

                    assert_eq!(harness.run_record(&r1.run.run_id), r1_snapshot);
                    let op1_after = &harness.journal_for_run(&r1.run.run_id)[0];
                    assert_eq!(op1_after.status, JournalStatus::Aborted);
                    assert!(op1_after.upload_session_url_enc.is_none());

                    let op2 = &harness.journal_for_run(&r2.run.run_id)[0];
                    assert_eq!(op2.status, JournalStatus::Done);
                    assert!(op2.resumed_from_op_id.is_none());

                    harness.assert_no_temp_remnants();
                    harness.assert_idempotent_i1(t_mod + 3_000).await;
                }
            }
        });
    }
}

// =============================================================================
// Harness Determinism & Regression Tests for Chaos-Discovered Bugs (I1–I3)
// =============================================================================

#[test]
fn chaos_proptest_config_uses_bounded_default_and_disables_file_persistence() {
    let cfg = chaos_proptest_config(37);
    assert!(cfg.failure_persistence.is_none());
    if std::env::var_os("PROPTEST_CASES").is_none() {
        assert_eq!(cfg.cases, 37);
    } else {
        assert!(cfg.cases > 0);
    }
}

/// Regression test (discovered by chaos I3): Under `VersioningPolicy::PermanentDelete`,
/// crashing AFTER `PreReplaceDelete` or `ReplaceSubtree` irreversibly deleted target entries
/// and BEFORE the follow-up replacement step landed MUST forget those permanently removed old
/// baseline rows during Startup Reconciliation so Run 2 never surfaces a false `ModifyDelete`
/// conflict (I3) or deletes the source's replacement under `PreferRight` (I2).
#[tokio::test]
async fn regression_i2_i3_unversioned_pre_replace_and_replace_subtree_crash_converges() {
    let init_ts = DEFAULT_BASE_NOW_MS;
    let mut_ts = init_ts + 20_000;
    let sync_ts = init_ts + 60_000;

    // Subcase A: `File -> Symlink` (`PreReplaceDelete + CreateSymlink`) under `PermanentDelete + PreferRight`.
    {
        let cfg = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::PreferRight,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::PreserveIfSupported,
            VerifyPolicy::StreamHash,
            VersioningPolicy::PermanentDelete,
        );
        let (oracle, subject) = ChaosHarness::pair(
            "reg-unver-sym",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::linux_ext4(),
        );
        for h in [&oracle, &subject] {
            h.left
                .seed_file(&rp("d/f1.txt"), b"old-file".as_slice(), init_ts)
                .unwrap();
            let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(r0.run.status, RunStatus::Completed);
            let old = h.left.stat(&rp("d/f1.txt")).await.unwrap().unwrap();
            h.left
                .create_symlink(
                    &rp("d/f1.txt"),
                    "a.txt",
                    &ExpectedEntryState::from_entry(&old),
                )
                .await
                .unwrap();
        }
        let o_out = oracle.sync_at(sync_ts).await.unwrap();
        assert_eq!(o_out.run.status, RunStatus::Completed);

        // Op 0 = PreReplaceDelete (`Done`, permanently deletes Right/d/f1.txt),
        // Op 1 = CreateSymlink (fails!).
        subject.right.reset_op_counter();
        subject.right.fail_on_op_index(1);
        let r1 = subject.sync_at(sync_ts).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        subject.right.clear_faults();

        let r2 = subject.sync_at(sync_ts + 300).await.unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        subject.assert_oracle_parity(&oracle).await;
        subject.assert_idempotent_i1(sync_ts + 2_000).await;
    }

    // Subcase B: `Dir -> File` (`ReplaceSubtree + Copy`) under `PermanentDelete + PreferRight`.
    {
        let cfg = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::PreferRight,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::PermanentDelete,
        );
        let (oracle, subject) = ChaosHarness::pair(
            "reg-unver-sub",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::linux_ext4(),
        );
        for h in [&oracle, &subject] {
            h.left
                .seed_file(&rp("d/f1.txt"), b"child-1".as_slice(), init_ts)
                .unwrap();
            h.left
                .seed_file(&rp("d/sub/g.txt"), b"child-2".as_slice(), init_ts)
                .unwrap();
            let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(r0.run.status, RunStatus::Completed);
            delete_subtree_on(&h.left, &rp("d")).await;
            h.left
                .seed_file(&rp("d"), b"replacement-file".as_slice(), mut_ts)
                .unwrap();
        }
        oracle.right.reset_op_counter();
        let o_out = oracle.sync_at(sync_ts).await.unwrap();
        assert_eq!(o_out.run.status, RunStatus::Completed);
        let copy_op_idx = oracle.right.op_count() - 1;

        subject.right.reset_op_counter();
        subject.right.fail_on_op_index(copy_op_idx);
        let r1 = subject.sync_at(sync_ts).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        subject.right.clear_faults();

        let r2 = subject.sync_at(sync_ts + 300).await.unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        subject.assert_oracle_parity(&oracle).await;
        subject.assert_idempotent_i1(sync_ts + 2_000).await;
    }
}

/// Regression test (discovered by chaos I3): When a nested `KeepBothRename` directory conflict
/// group crashes after `CreateDir(winner, conflict_dir)` and `CreateDir(winner, conflict_dir/sub)`
/// succeeded on the winner side, Startup Reconciliation MUST remove those newly created empty
/// directories deepest-first BEFORE rolling back the loser `Move` so no orphan conflict directory
/// or `-2` disambiguated duplicate appears on restart.
#[tokio::test]
async fn regression_i3_incomplete_keep_both_nested_dir_conflict_rolls_back_empty_created_dirs() {
    let init_ts = DEFAULT_BASE_NOW_MS;
    let mut_ts = init_ts + 20_000;
    let sync_ts = init_ts + 60_000;

    for fail_op_idx in [0usize, 1usize] {
        let cfg = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::KeepBothRename,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::default(),
        );
        let (oracle, subject) = ChaosHarness::pair(
            "reg-kbr-nested-dir",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::linux_ext4(),
        );
        for h in [&oracle, &subject] {
            h.left
                .seed_file(&rp("keep.txt"), b"k".as_slice(), init_ts)
                .unwrap();
            let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(r0.run.status, RunStatus::Completed);
            h.left
                .seed_file(&rp("d"), b"winner-file".as_slice(), mut_ts + 6_000)
                .unwrap();
            h.right
                .seed_file(&rp("d/f1.txt"), b"loser-1".as_slice(), mut_ts)
                .unwrap();
            h.right
                .seed_file(&rp("d/sub/g.txt"), b"loser-2".as_slice(), mut_ts)
                .unwrap();
        }
        let o_out = oracle.sync_at(sync_ts).await.unwrap();
        assert_eq!(o_out.run.status, RunStatus::Completed);

        // Op 0 on Right = Move(d -> conflict_dir), Op 1 on Right = Copy(Left->Right, d).
        // Left's Stage 2 CreateDir(conflict_dir) + CreateDir(conflict_dir/sub) ALREADY completed!
        subject.right.reset_op_counter();
        subject.right.fail_on_op_index(fail_op_idx);
        let r1 = subject.sync_at(sync_ts).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        subject.right.clear_faults();

        let r2 = subject.sync_at(sync_ts + 200).await.unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        subject.assert_oracle_parity(&oracle).await;
        subject.assert_idempotent_i1(sync_ts + 2_000).await;
    }
}

/// Regression test (discovered by chaos I1): `CompareMethod::ContentHashAlways` paired with
/// `VerifyPolicy::SizeOnly` MUST still populate `baseline_entries.hash` from the streaming source
/// hash during `Copy` so immediately planning a second sync produces 0 actions (`TwoWay`, `Mirror`,
/// `Update`) instead of emitting spurious `RecordBaselineOnly`.
#[tokio::test]
async fn regression_i1_content_hash_always_with_size_only_verify_is_idempotent() {
    for mode in [SyncMode::TwoWay, SyncMode::Mirror, SyncMode::Update] {
        let cfg = build_config(
            mode,
            ConflictPolicy::MarkForReview,
            CompareMethod::ContentHashAlways,
            SymlinkPolicy::Skip,
            VerifyPolicy::SizeOnly,
            VersioningPolicy::default(),
        );
        let harness = ChaosHarness::new(
            "reg-hash-sizeonly",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::linux_ext4(),
        );
        harness
            .left
            .seed_file(
                &rp("a.txt"),
                b"deterministic-bytes".as_slice(),
                DEFAULT_BASE_NOW_MS,
            )
            .unwrap();
        let r1 = harness.sync_at(DEFAULT_BASE_NOW_MS + 2_000).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert!(
            harness.baseline().get(&rp("a.txt")).unwrap().hash.is_some(),
            "mode={mode:?}: ContentHashAlways + SizeOnly must record baseline.hash"
        );
        harness
            .assert_idempotent_i1(DEFAULT_BASE_NOW_MS + 4_000)
            .await;
    }
}

/// Regression test (discovered by chaos I3): On endpoints with `supports_dir_move == false`,
/// `restore_replace_subtree_no_clobber` MUST NOT attempt the `supports_dir_move` fast-path
/// directory rename (which fails with `StorageError::Unsupported { op: "move_directory" }`) and
/// MUST restore leaf backups cleanly (and forget unversioned empty directories cleanly).
#[tokio::test]
async fn regression_i3_replace_subtree_recovery_respects_supports_dir_move_false() {
    let init_ts = DEFAULT_BASE_NOW_MS;
    let mut_ts = init_ts + 20_000;
    let sync_ts = init_ts + 60_000;

    let mut no_dir_caps = EndpointCapabilities::linux_ext4();
    no_dir_caps.supports_dir_move = false;

    let cfg = build_config(
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        CompareMethod::HashIfAvailable,
        SymlinkPolicy::Skip,
        VerifyPolicy::StreamHash,
        VersioningPolicy::default(),
    );
    let (oracle, subject) = ChaosHarness::pair(
        "reg-no-dir-move-sub",
        cfg,
        EndpointCapabilities::linux_ext4(),
        no_dir_caps,
    );
    for h in [&oracle, &subject] {
        h.left
            .seed_file(&rp("d/f1.txt"), b"leaf-a".as_slice(), init_ts)
            .unwrap();
        h.left
            .seed_file(&rp("d/sub/g.txt"), b"leaf-b".as_slice(), init_ts)
            .unwrap();
        let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
        assert_eq!(r0.run.status, RunStatus::Completed);
        delete_subtree_on(&h.left, &rp("d")).await;
        h.left
            .seed_file(&rp("d"), b"replacement-file".as_slice(), mut_ts)
            .unwrap();
    }
    oracle.right.reset_op_counter();
    let o_out = oracle.sync_at(sync_ts).await.unwrap();
    assert_eq!(o_out.run.status, RunStatus::Completed);
    let copy_op_idx = oracle.right.op_count() - 1;

    // Crash right on the follow-up Copy AFTER `ReplaceSubtree` moved leaves into `.sumsync-versions/d/...`.
    subject.right.reset_op_counter();
    subject.right.fail_on_op_index(copy_op_idx);
    let r1 = subject.sync_at(sync_ts).await.unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    subject.right.clear_faults();

    let r2 = subject.sync_at(sync_ts + 200).await.unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    subject.assert_oracle_parity(&oracle).await;
    subject.assert_idempotent_i1(sync_ts + 2_000).await;
}

/// Regression test (discovered by chaos I1): In `Mirror` and `Update` modes with
/// `CompareMethod::TimeAndSize` against an endpoint with `preserves_mtime == false`
/// (e.g. `non_atomic_webdav`), `fast_path_matches_both_sides` MUST recognize that both sides
/// still match `baseline` (`left_mtime_ms` and `right_mtime_ms` individually) rather than
/// entering an infinite re-copy loop.
#[tokio::test]
async fn regression_i1_time_and_size_mirror_and_update_on_non_mtime_preserving_endpoint() {
    for mode in [SyncMode::Mirror, SyncMode::Update] {
        let cfg = build_config(
            mode,
            ConflictPolicy::MarkForReview,
            CompareMethod::TimeAndSize,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::default(),
        );
        let harness = ChaosHarness::new(
            "reg-time-size-webdav",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::non_atomic_webdav(),
        );
        // Seed Left with an mtime strictly different from Right's server clock.
        harness
            .left
            .seed_file(
                &rp("a.txt"),
                b"webdav-payload".as_slice(),
                DEFAULT_BASE_NOW_MS + 60_000,
            )
            .unwrap();
        let r1 = harness.sync_at(DEFAULT_BASE_NOW_MS + 70_000).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Completed);
        assert_eq!(r1.actions_failed, 0);
        harness
            .assert_idempotent_i1(DEFAULT_BASE_NOW_MS + 72_000)
            .await;
    }
}

/// Regression test (Review Cycle 1, Blocker 1): When `supports_dir_move == true`,
/// `restore_replace_subtree_no_clobber` MUST return directly after `restore_versioned_victim_no_clobber`
/// and NEVER fall through into leaf-by-leaf restoration if an external directory now occupies `path`
/// (which would pull archived snapshot files out of `.sumsync-versions` into the user's directory).
#[tokio::test]
async fn regression_r1_b1_supports_dir_move_replace_subtree_never_falls_through_into_external_dir()
{
    let init_ts = DEFAULT_BASE_NOW_MS;
    let mut_ts = init_ts + 20_000;
    let sync_ts = init_ts + 60_000;

    let cfg = build_config(
        SyncMode::TwoWay,
        ConflictPolicy::MarkForReview,
        CompareMethod::HashIfAvailable,
        SymlinkPolicy::Skip,
        VerifyPolicy::StreamHash,
        VersioningPolicy::default(),
    );
    let harness = ChaosHarness::new(
        "reg-r1-b1-ext-dir",
        cfg,
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::linux_ext4(),
    );
    harness
        .left
        .seed_file(&rp("d/old.txt"), b"archived-old-file".as_slice(), init_ts)
        .unwrap();
    let r0 = harness.sync_at(init_ts + 2_000).await.unwrap();
    assert_eq!(r0.run.status, RunStatus::Completed);

    // Left replaces `d/` with regular file `d`.
    delete_subtree_on(&harness.left, &rp("d")).await;
    harness
        .left
        .seed_file(&rp("d"), b"replacement-file".as_slice(), mut_ts)
        .unwrap();

    // On Right (`supports_dir_move == true`):
    // op 0 = create_dir_all(.sumsync-versions/...), op 1 = move d/ -> .sumsync-versions/.../d,
    // op 2 = write_stream(d) -> inject failure on op 2!
    harness.right.reset_op_counter();
    harness.right.fail_on_op_index(2);
    let r1 = harness.sync_at(sync_ts).await.unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    harness.right.clear_faults();

    // Before Run 2, an external user creates a brand-new directory `d/` with `d/external.txt`!
    harness
        .right
        .seed_file(
            &rp("d/external.txt"),
            b"user-external-file".as_slice(),
            sync_ts + 100,
        )
        .unwrap();

    // Run 2 Startup Reconciliation MUST NOT pull `old.txt` out of `.sumsync-versions` into `d/`.
    let r2 = harness.sync_at(sync_ts + 2_000).await.unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert!(
        harness
            .right
            .stat(&rp("d/old.txt"))
            .await
            .unwrap()
            .is_none(),
        "archived d/old.txt must NOT be pulled out of .sumsync-versions into external dir d/"
    );
    assert_eq!(
        read_all_bytes(harness.right.as_ref(), &rp("d/external.txt")).await,
        b"user-external-file"
    );
    let ver = versioned_files(&harness.right, harness.version_folder()).await;
    assert!(
        ver.values().any(|b| b == b"archived-old-file"),
        "archived d/old.txt must remain safely preserved inside .sumsync-versions"
    );
}

/// Regression test (Review Cycle 1, Blocker 2): On `!supports_dir_move` endpoints with
/// `MoveToTrashFolder`, if `ReplaceSubtree` deletes deeper empty subdirectories (`d/empty_sub/deep`)
/// and crashes BEFORE versioning any leaf file (`d/f1.txt`), Startup Reconciliation MUST forget
/// those permanently deleted empty directories from `baseline_entries` so no stale baseline rows
/// trigger false conflicts or data loss on restart.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn regression_r1_b2_no_dir_move_replace_subtree_forgets_deleted_empty_subdirs_before_leaf_backup()
 {
    let init_ts = DEFAULT_BASE_NOW_MS;
    let mut_ts = init_ts + 20_000;
    let sync_ts = init_ts + 60_000;

    let mut no_dir_caps = EndpointCapabilities::linux_ext4();
    no_dir_caps.supports_dir_move = false;

    let cfg = build_config(
        SyncMode::TwoWay,
        ConflictPolicy::PreferRight,
        CompareMethod::HashIfAvailable,
        SymlinkPolicy::Skip,
        VerifyPolicy::StreamHash,
        VersioningPolicy::default(),
    );
    let (oracle, subject) = ChaosHarness::pair(
        "reg-r1-b2-empty-subdirs",
        cfg,
        EndpointCapabilities::linux_ext4(),
        no_dir_caps,
    );
    for h in [&oracle, &subject] {
        h.left
            .create_dir_all(&rp("d/empty_sub/deep_empty"))
            .await
            .unwrap();
        h.left
            .seed_file(&rp("d/f1.txt"), b"leaf-content".as_slice(), init_ts)
            .unwrap();
        let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
        assert_eq!(r0.run.status, RunStatus::Completed);
        delete_subtree_on(&h.left, &rp("d")).await;
        h.left
            .seed_file(&rp("d"), b"replacement-file".as_slice(), mut_ts)
            .unwrap();
    }
    let o_out = oracle.sync_at(sync_ts).await.unwrap();
    assert_eq!(o_out.run.status, RunStatus::Completed);

    // On Right (`!supports_dir_move`, `descendants_deepest_first`):
    //   op 0 = delete d/empty_sub/deep_empty (depth 3, Directory)
    //   op 1 = delete d/empty_sub (depth 2, Directory)
    //   op 2 = create_dir_all(.sumsync-versions/.../d) before moving d/f1.txt -> CRASH HERE!
    subject.right.reset_op_counter();
    subject.right.fail_on_op_index(2);
    let r1 = subject.sync_at(sync_ts).await.unwrap();
    assert_eq!(r1.run.status, RunStatus::Failed);
    subject.right.clear_faults();

    // Confirm empty subdirs are gone while leaf `d/f1.txt` is still untouched (no leaf backup!).
    assert!(
        subject
            .right
            .stat(&rp("d/empty_sub/deep_empty"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        subject
            .right
            .stat(&rp("d/empty_sub"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(subject.right.stat(&rp("d/f1.txt")).await.unwrap().is_some());

    // Even if Left's user re-creates a file inside `d/empty_sub` OR keeps `File("d")`,
    // Run 2 MUST reconcile cleanly without stale `d/empty_sub` baseline entries!
    let r2 = subject.sync_at(sync_ts + 200).await.unwrap();
    assert_eq!(r2.run.status, RunStatus::Completed);
    assert_eq!(r2.plan.conflicts.len(), 0);
    subject.assert_oracle_parity(&oracle).await;
    subject.assert_idempotent_i1(sync_ts + 2_000).await;

    // Subcase B: Directly verify `baseline["d/empty_sub"]` and `baseline["d/empty_sub/deep_empty"]`
    // are forgotten during Startup Reconciliation so a post-crash edit creating `d/empty_sub/new.txt`
    // on Left does NOT trigger a false `DeleteModifySubtree` conflict or lose data under `PreferRight`!
    {
        let mut no_dir_caps_b = EndpointCapabilities::linux_ext4();
        no_dir_caps_b.supports_dir_move = false;
        let cfg_b = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::PreferRight,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::default(),
        );
        let subj_b = ChaosHarness::new(
            "reg-r1-b2-empty-subdirs-post-edit",
            cfg_b,
            EndpointCapabilities::linux_ext4(),
            no_dir_caps_b,
        );
        subj_b
            .left
            .create_dir_all(&rp("d/empty_sub/deep_empty"))
            .await
            .unwrap();
        subj_b
            .left
            .seed_file(&rp("d/f1.txt"), b"leaf-content".as_slice(), init_ts)
            .unwrap();
        let r0 = subj_b.sync_at(init_ts + 2_000).await.unwrap();
        assert_eq!(r0.run.status, RunStatus::Completed);

        delete_subtree_on(&subj_b.left, &rp("d")).await;
        subj_b
            .left
            .seed_file(&rp("d"), b"replacement-file".as_slice(), mut_ts)
            .unwrap();

        subj_b.right.reset_op_counter();
        subj_b.right.fail_on_op_index(2);
        let r1 = subj_b.sync_at(sync_ts).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        subj_b.right.clear_faults();

        // Post-crash user on Left restores `d/` and writes a brand-new file inside `d/empty_sub/`!
        delete_subtree_on(&subj_b.left, &rp("d")).await;
        subj_b
            .left
            .seed_file(&rp("d/f1.txt"), b"leaf-content".as_slice(), sync_ts + 100)
            .unwrap();
        subj_b
            .left
            .seed_file(
                &rp("d/empty_sub/new.txt"),
                b"fresh-file-in-subdir".as_slice(),
                sync_ts + 100,
            )
            .unwrap();

        let r2 = subj_b.sync_at(sync_ts + 500).await.unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        assert_eq!(
            read_all_bytes(subj_b.right.as_ref(), &rp("d/empty_sub/new.txt")).await,
            b"fresh-file-in-subdir"
        );
        assert!(
            !subj_b
                .baseline()
                .contains_key(&rp("d/empty_sub/deep_empty"))
        );
        subj_b.assert_idempotent_i1(sync_ts + 2_500).await;
    }
}

/// Regression test (discovered by chaos I3): On a case-insensitive endpoint (`windows_ntfs`),
/// if Swap Leg 1 #1 (`a.txt -> .sumsync.swap.*`) hits `crash_after_write_before_ack(0)` while
/// sibling swap group #2 (`b.txt -> .sumsync.swap.* -> A.txt`) completes, `A.txt` now occupies
/// `a.txt`'s case-folded slot (`stat("a.txt") == None`, but moving back to `a.txt` fails with
/// `PreconditionFailed`). Startup Reconciliation Case 2 MUST fall through to complete
/// `.sumsync.swap.* -> B.txt` no-clobber rather than leaving `.sumsync.swap.*` stranded forever!
#[tokio::test]
async fn regression_i3_case_fold_swap_leg1_dual_write_crash_completes_into_vacant_dest() {
    let init_ts = DEFAULT_BASE_NOW_MS;
    let sync_ts = init_ts + 60_000;

    for swap_dirs in [false, true] {
        let cfg = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::MarkForReview,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::default(),
        );
        let (oracle, subject) = ChaosHarness::pair(
            "reg-swap-case-alias",
            cfg,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::windows_ntfs(),
        );
        for h in [&oracle, &subject] {
            if swap_dirs {
                h.left
                    .seed_file(&rp("d/f1.txt"), b"dir-d-bytes".as_slice(), init_ts)
                    .unwrap();
                h.left
                    .seed_file(&rp("e/x.txt"), b"dir-e-bytes".as_slice(), init_ts)
                    .unwrap();
            } else {
                h.left
                    .seed_file(&rp("a.txt"), b"file-a-bytes".as_slice(), init_ts)
                    .unwrap();
                h.left
                    .seed_file(&rp("b.txt"), b"file-b-bytes".as_slice(), init_ts)
                    .unwrap();
            }
            let r0 = h.sync_at(init_ts + 2_000).await.unwrap();
            assert_eq!(r0.run.status, RunStatus::Completed);

            let (p1, dst1, p2, dst2) = if swap_dirs {
                (rp("d"), rp("E"), rp("e"), rp("D"))
            } else {
                (rp("a.txt"), rp("B.txt"), rp("b.txt"), rp("A.txt"))
            };
            let e1 = h.left.stat(&p1).await.unwrap().unwrap();
            let e2 = h.left.stat(&p2).await.unwrap().unwrap();
            h.left
                .move_entry_if_unchanged(
                    &p1,
                    &dst1,
                    &ExpectedEntryState::from_entry(&e1),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
            h.left
                .move_entry_if_unchanged(
                    &p2,
                    &dst2,
                    &ExpectedEntryState::from_entry(&e2),
                    &ExpectedEntryState::absent(),
                )
                .await
                .unwrap();
        }
        let o_out = oracle.sync_at(sync_ts).await.unwrap();
        assert_eq!(o_out.run.status, RunStatus::Completed);

        // Dual-write crash on Op 0 (Leg 1 #1): evacuates p1 to `.sumsync.swap.*`, returns Transient,
        // while sibling swap group #2 completes (`p2 -> swap2 -> dst2`, occupying p1's case-folded slot!).
        subject.right.reset_op_counter();
        subject.right.crash_after_write_before_ack(0);
        let r1 = subject.sync_at(sync_ts).await.unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        subject.right.clear_faults();

        let r2 = subject.sync_at(sync_ts + 200).await.unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(r2.plan.conflicts.len(), 0);
        subject.assert_oracle_parity(&oracle).await;
        subject.assert_idempotent_i1(sync_ts + 2_000).await;
    }
}

/// Wrapper that strips volatile/endpoint-specific metadata (`file_id`, `etag`, `ctag`) from
/// `scan`/`stat` so same-size/same-mtime external source edits look identical by metadata alone
/// and MUST be caught via `source_pre_state.expected_hash` during resumable upload adoption.
struct VolatileMetadataWrapper {
    inner: Arc<MemoryEndpoint>,
}

#[async_trait::async_trait]
impl StorageEndpoint for VolatileMetadataWrapper {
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
        match self.inner.scan(cursor).await? {
            ScanResult::Full {
                mut snapshot,
                new_cursor,
            } => {
                for entry in snapshot.entries.values_mut() {
                    entry.file_id = None;
                    entry.etag = None;
                    entry.ctag = None;
                }
                Ok(ScanResult::Full {
                    snapshot,
                    new_cursor,
                })
            }
            other @ ScanResult::Delta(_) => Ok(other),
        }
    }
    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        Ok(self.inner.stat(path).await?.map(|mut entry| {
            entry.file_id = None;
            entry.etag = None;
            entry.ctag = None;
            entry
        }))
    }
    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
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
    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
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

/// Deterministic regression for same-size overwrite resumable upload adoption (I4d + I12):
/// When two-pass planning hashes the source in Run 1, `source_pre_state.expected_hash` is `Some(h)`
/// while `stat()` in Run 2 returns `hash: None`.
/// 1. Unchanged source MUST still adopt Run 1 -> Run 2 -> Run 3 cleanly (preserving `expected_hash`).
/// 2. Same-size/same-mtime externally modified source (identical metadata) MUST refuse adoption,
///    abort the stale resumable session, and upload the new bytes cleanly.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn i4d_same_size_overwrite_resumable_adoption_verifies_expected_hash() {
    let path = rp("same_size.bin");
    let v1 = vec![b'A'; 128];
    let v2 = vec![b'B'; 128];
    let v2_tampered = vec![b'C'; 128];

    // Part 1: Unchanged source adopts across ChainedDoubleAdoption (Run 1 -> Run 2 -> Run 3).
    {
        let config = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::MarkForReview,
            CompareMethod::HashIfAvailable,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::PermanentDelete,
        );
        let cipher = Arc::new(UploadSessionCipher::generate().expect("generate AEAD cipher"));
        let mut harness = ChaosHarness::new(
            "i4d-same-size-adopt",
            config,
            EndpointCapabilities::linux_ext4(),
            EndpointCapabilities::linux_ext4(),
        )
        .with_protector(cipher);

        let session_expires_ms = harness.clock.now() + 300_000;
        let resumable_right = Arc::new(ResumableMemoryEndpoint::new(
            Arc::clone(&harness.right),
            32,
            session_expires_ms,
        ));

        harness
            .left
            .seed_file(&path, v1.clone(), harness.clock.now())
            .unwrap();
        let t0 = harness.clock.tick(2_000);
        let r0 = harness
            .sync_with_endpoints(
                Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t0),
            )
            .await
            .unwrap();
        assert_eq!(r0.run.status, RunStatus::Completed);

        // Overwrite with exact same size (128 bytes) -> triggers two-pass hashing so
        // `op1.source_pre_state.expected_hash` is `Some(blake3(v2))`.
        let t1 = harness.clock.tick(4_000);
        harness.left.seed_file(&path, v2.clone(), t1).unwrap();
        resumable_right.arm_fail_after_bytes(44);
        let r1 = harness
            .sync_with_endpoints(
                Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t1 + 1_000),
            )
            .await
            .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        let op1 = &harness.journal_for_run(&r1.run.run_id)[0];
        let op1_hash = op1
            .source_pre_state
            .as_ref()
            .and_then(|s| s.expected_hash.clone())
            .expect(
                "same-size overwrite two-pass scan must populate source_pre_state.expected_hash",
            );

        // Run 2 adopts Run 1 and drops again mid-stream.
        resumable_right.arm_fail_after_bytes(32);
        let t2 = harness.clock.tick(5_000);
        let r2 = harness
            .sync_with_endpoints(
                Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t2),
            )
            .await
            .unwrap();
        assert_eq!(r2.run.status, RunStatus::Failed);
        assert_eq!(
            resumable_right.resumed_call_count(),
            1,
            "Run 2 must adopt Run 1's resumable session after verifying live source hash"
        );
        let op2 = &harness.journal_for_run(&r2.run.run_id)[0];
        assert_eq!(op2.resumed_from_op_id.as_deref(), Some(op1.op_id.as_str()));
        assert_eq!(
            op2.source_pre_state
                .as_ref()
                .and_then(|s| s.expected_hash.as_ref()),
            Some(&op1_hash),
            "Run 2 must preserve verified expected_hash on source_pre_state for Run 3 adoption"
        );

        // Run 3 adopts Run 2 and completes cleanly.
        let t3 = harness.clock.tick(5_000);
        let r3 = harness
            .sync_with_endpoints(
                Arc::clone(&harness.left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t3),
            )
            .await
            .unwrap();
        assert_eq!(r3.run.status, RunStatus::Completed);
        assert_eq!(resumable_right.resumed_call_count(), 2);
        assert_eq!(read_all_bytes(harness.right.as_ref(), &path).await, v2);
    }

    // Part 2: Same-size, same-mtime external source modification with identical metadata MUST
    // refuse adoption (via `expected_hash` verification) and upload the fresh bytes cleanly.
    {
        let config = build_config(
            SyncMode::TwoWay,
            ConflictPolicy::MarkForReview,
            CompareMethod::ContentHashAlways,
            SymlinkPolicy::Skip,
            VerifyPolicy::StreamHash,
            VersioningPolicy::PermanentDelete,
        );
        let cipher = Arc::new(UploadSessionCipher::generate().expect("generate AEAD cipher"));
        let mut harness = ChaosHarness::new(
            "i4d-same-size-tamper",
            config,
            EndpointCapabilities::fat32_usb(),
            EndpointCapabilities::linux_ext4(),
        )
        .with_protector(cipher);

        let volatile_left = Arc::new(VolatileMetadataWrapper {
            inner: Arc::clone(&harness.left),
        });
        let session_expires_ms = harness.clock.now() + 300_000;
        let resumable_right = Arc::new(ResumableMemoryEndpoint::new(
            Arc::clone(&harness.right),
            32,
            session_expires_ms,
        ));

        harness
            .left
            .seed_file(&path, v1.clone(), harness.clock.now())
            .unwrap();
        let t0 = harness.clock.tick(2_000);
        let r0 = harness
            .sync_with_endpoints(
                Arc::clone(&volatile_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t0),
            )
            .await
            .unwrap();
        assert_eq!(r0.run.status, RunStatus::Completed);

        let t1 = harness.clock.tick(4_000);
        harness.left.seed_file(&path, v2.clone(), t1).unwrap();
        resumable_right.arm_fail_after_bytes(44);
        let r1 = harness
            .sync_with_endpoints(
                Arc::clone(&volatile_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t1 + 1_000),
            )
            .await
            .unwrap();
        assert_eq!(r1.run.status, RunStatus::Failed);
        let op1 = &harness.journal_for_run(&r1.run.run_id)[0];
        assert!(
            op1.source_pre_state
                .as_ref()
                .and_then(|s| s.expected_hash.as_ref())
                .is_some()
        );

        // External same-size, same-mtime replacement (exact same `size` and `mtime_ms`, and
        // `file_id`/`etag`/`ctag` are all `None` on `VolatileMetadataWrapper`!).
        harness
            .left
            .seed_file(&path, v2_tampered.clone(), t1)
            .unwrap();

        let t2 = harness.clock.tick(5_000);
        let r2 = harness
            .sync_with_endpoints(
                Arc::clone(&volatile_left) as Arc<dyn StorageEndpoint>,
                Arc::clone(&resumable_right) as Arc<dyn StorageEndpoint>,
                harness.options_at(t2),
            )
            .await
            .unwrap();
        assert_eq!(r2.run.status, RunStatus::Completed);
        assert_eq!(
            resumable_right.resumed_call_count(),
            0,
            "same-size/same-mtime external source modification MUST refuse resumable adoption"
        );
        let op1_after = &harness.journal_for_run(&r1.run.run_id)[0];
        assert_eq!(op1_after.status, JournalStatus::Aborted);
        let op2 = &harness.journal_for_run(&r2.run.run_id)[0];
        assert!(op2.resumed_from_op_id.is_none());
        assert_eq!(
            read_all_bytes(harness.right.as_ref(), &path).await,
            v2_tampered
        );
    }
}
