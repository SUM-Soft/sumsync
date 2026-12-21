//! Runner-level scan pruning tests (issue #104, `docs/specs/runner.md` §8.7).
//!
//! Runner-driven planning scans prune directory subtrees the job's filters exclude
//! wholesale. These tests verify, end to end on [`MemoryEndpoint`]s, that pruning changes
//! neither plans nor safety (**I2/I10**), that delta-capable endpoints keep a complete
//! `remote_item_index`, and that excluded subtrees are never traversed.

// The shared chaos `common` harness exposes many helpers unused by this focused
// test binary; suppress their dead-code warnings for this compilation unit.
#![allow(dead_code)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use common::{ChaosHarness, DEFAULT_BASE_NOW_MS, chaos_proptest_config, rp, run_async};
use proptest::prelude::*;
use sumsync_engine::PlanOptions;
use sumsync_model::{
    Action, CompiledFilterRules, ConflictPolicy, ContentHash, DecisionReason, DeltaBatch,
    DeltaItem, EndpointCapabilities, EntryKind, ExpectedEntryState, FileEntry, FilterRules,
    HashAlgorithm, JobConfig, RelPath, RemoteItemMetadata, RootInfo, SafetyPolicy, Side, SyncMode,
    VerifyPolicy,
};
use sumsync_runner::{
    EventEmitter, PlanOutcome, plan_endpoints, prepare_delta_merge, sync_endpoints,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, MemoryEndpoint, PreCommitHook, ResumeContext, ScanResult,
    StorageEndpoint, StorageError, WriteReceipt,
};
use tokio_util::sync::CancellationToken;

const T0: i64 = DEFAULT_BASE_NOW_MS;

fn excluding(globs: &[&str]) -> JobConfig {
    JobConfig {
        filters: FilterRules {
            exclude_globs: globs.iter().map(|g| (*g).to_owned()).collect(),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    }
}

fn seed(ep: &MemoryEndpoint, path: &str, bytes: &[u8], mtime_ms: i64) {
    ep.seed_file(&rp(path), bytes.to_vec(), mtime_ms)
        .unwrap_or_else(|e| panic!("seed '{path}': {e}"));
}

fn paths(set: &[&str]) -> BTreeSet<RelPath> {
    set.iter().map(|p| rp(p)).collect()
}

/// Wraps a [`MemoryEndpoint`] WITHOUT overriding `scan_with_options`, so the trait default
/// applies and every runner-driven scan is a full, unpruned scan. Used as the reference
/// side of full-vs-pruned plan equivalence checks.
#[derive(Debug)]
struct UnprunedEndpoint(Arc<MemoryEndpoint>);

#[async_trait]
impl StorageEndpoint for UnprunedEndpoint {
    fn id(&self) -> &str {
        self.0.id()
    }

    fn capabilities(&self) -> EndpointCapabilities {
        self.0.capabilities()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        self.0.probe_root().await
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.0.scan(cursor).await
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        self.0.stat(path).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        self.0.read_stream(path, offset).await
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
        self.0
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
        self.0.create_dir_all(path).await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.0.create_symlink(path, target, expected_target).await
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        self.0
            .move_entry_if_unchanged(from, to, expected_source, expected_target)
            .await
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        self.0.delete_entry_if_unchanged(path, expected).await
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        self.0.cleanup_temp_files(op_id_filter).await
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.0.compute_hash(path, alg).await
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        self.0.compute_temp_hash(op_id, path, alg).await
    }
}

async fn plan_with(
    h: &ChaosHarness,
    left: &dyn StorageEndpoint,
    right: &dyn StorageEndpoint,
    config: &JobConfig,
    now_ms: i64,
) -> PlanOutcome {
    plan_endpoints(
        left,
        right,
        h.baseline(),
        config,
        now_ms,
        PlanOptions::default(),
        &CancellationToken::new(),
        &EventEmitter::noop(),
    )
    .await
    .expect("plan_endpoints")
}

// ---------------------------------------------------------------------------
// I2 / I10: files inside a pruned excluded directory survive a parent delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn deleting_parent_never_destroys_files_inside_pruned_excluded_dir() {
    let h = ChaosHarness::new(
        "prune-ancestor",
        excluding(&["**/node_modules/**"]),
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::linux_ext4(),
    );
    for ep in [&h.left, &h.right] {
        seed(ep, "keep.txt", b"keep", T0);
        seed(ep, "app/main.rs", b"fn main() {}", T0);
    }
    // Local-only dependency tree on Right; never synchronized because it is excluded.
    seed(&h.right, "app/node_modules/pkg/index.js", b"dependency", T0);

    let first = h.sync_at(T0 + 1_000).await.unwrap();
    assert!(first.plan.conflicts.is_empty() && first.plan.issues.is_empty());
    assert!(
        h.left
            .stat(&rp("app/node_modules"))
            .await
            .unwrap()
            .is_none()
    );

    // Left deletes the whole `app` directory.
    common::delete_subtree_on(&h.left, &rp("app")).await;
    let second = h.sync_at(T0 + 2_000).await.unwrap();

    assert!(
        !second.plan.actions.iter().any(|a| matches!(
            a,
            Action::Delete { path, .. } | Action::ReplaceSubtree { path, .. }
                if path.as_str() == "app" || path.as_str().starts_with("app/node_modules")
        )),
        "{:?}",
        second.plan.actions
    );
    assert!(
        second
            .plan
            .decisions
            .iter()
            .any(|d| d.path == rp("app") && d.reason == DecisionReason::PreservedNonEmptyAncestor)
    );
    // The in-scope file is propagated as deleted; the excluded subtree is untouched.
    assert!(h.right.stat(&rp("app/main.rs")).await.unwrap().is_none());
    assert_eq!(
        common::read_all_bytes(h.right.as_ref(), &rp("app/node_modules/pkg/index.js")).await,
        b"dependency"
    );

    // The planning scan reports the bare excluded directory and never enters it.
    let outcome = h.plan_at(T0 + 3_000).await.unwrap();
    assert_eq!(
        outcome.right_snapshot.pruned_excluded_dirs,
        paths(&["app/node_modules"])
    );
    assert!(
        !outcome
            .right_snapshot
            .entries
            .keys()
            .any(|p| p.is_descendant_of(&rp("app/node_modules")))
    );
    // Root + `app` only.
    assert_eq!(h.right.scanned_dir_count(), 2);
}

// ---------------------------------------------------------------------------
// Scale regression: snapshot size is O(in-scope + pruned roots)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn large_excluded_subtree_is_never_traversed_or_materialized() {
    let h = ChaosHarness::new(
        "prune-scale",
        excluding(&["**/node_modules/**", "**/vendor"]),
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::linux_ext4(),
    );
    seed(&h.left, "src/main.rs", b"fn main() {}", T0);
    seed(&h.left, "README.md", b"readme", T0);
    for pkg in 0..200 {
        for file in 0..25 {
            seed(
                &h.left,
                &format!("node_modules/pkg{pkg:03}/lib/f{file:02}.js"),
                b"x",
                T0,
            );
        }
    }
    seed(&h.left, "src/vendor/deep/a/b/c.rs", b"vendored", T0);

    let full = h.left.snapshot().unwrap();
    assert!(full.entries.len() > 5_000);
    let full_dirs = h.left.scanned_dir_count();
    assert!(full_dirs > 400);

    let outcome = h.plan_at(T0 + 1_000).await.unwrap();
    let scanned: Vec<&str> = outcome
        .left_snapshot
        .entries
        .keys()
        .map(RelPath::as_str)
        .collect();
    assert_eq!(
        scanned,
        vec![
            "README.md",
            "node_modules",
            "src",
            "src/main.rs",
            "src/vendor"
        ]
    );
    assert_eq!(
        outcome.left_snapshot.pruned_excluded_dirs,
        paths(&["node_modules", "src/vendor"])
    );
    // Root + `src`: none of the 400+ excluded directories was listed.
    assert_eq!(h.left.scanned_dir_count(), 2);
    assert_eq!(outcome.left_scan_counts.entries_scanned, 5);
    assert_eq!(outcome.left_scan_counts.entries_excluded, 2);

    // Only the in-scope entries are planned.
    let planned: BTreeSet<&str> = outcome
        .diff_plan
        .actions
        .iter()
        .map(|a| a.primary_path().as_str())
        .collect();
    assert_eq!(planned, ["README.md", "src", "src/main.rs"].into());
}

// ---------------------------------------------------------------------------
// Delta endpoints: `remote_item_index` stays complete, only the snapshot is pruned
// ---------------------------------------------------------------------------

fn delta_item(id: &str, parent: &str, name: &str, kind: EntryKind) -> DeltaItem {
    DeltaItem {
        item_id: id.to_owned(),
        parent_id: Some(parent.to_owned()),
        name: name.to_owned(),
        deleted: false,
        metadata: Some(RemoteItemMetadata {
            kind,
            size: u64::from(kind == EntryKind::File) * 7,
            mtime_ms: T0,
            file_id: Some(id.to_owned()),
            etag: Some(format!("etag-{id}")),
            ctag: None,
            hash: None,
            symlink_target: None,
            unix_mode: None,
        }),
    }
}

fn compiled(globs: &[&str]) -> CompiledFilterRules {
    excluding(globs).validate().unwrap()
}

#[test]
fn delta_merge_prunes_snapshot_but_keeps_every_item_in_the_index() {
    use EntryKind::{Directory, File};
    let batch = || DeltaBatch {
        items: vec![
            delta_item("keep", "root", "keep.txt", File),
            delta_item("app", "root", "app", Directory),
            delta_item("nm", "app", "node_modules", Directory),
            delta_item("pkg", "nm", "pkg", Directory),
            delta_item("idx", "pkg", "index.js", File),
            // NFC/NFD collision INSIDE the excluded directory: not reported when pruned.
            delta_item("nfc", "nm", "caf\u{00e9}.js", File),
            delta_item("nfd", "nm", "cafe\u{0301}.js", File),
            delta_item("ver", "root", ".sumsync-versions", Directory),
            delta_item("old", "ver", "old.txt", File),
            // A file literally named like the excluded directory is not a directory prune.
            delta_item("vendor-file", "root", "vendor", File),
        ],
        issues: Vec::new(),
        new_cursor: "1".to_owned(),
        is_full_reset: true,
    };
    let rules = compiled(&["**/node_modules/**", "**/vendor"]);

    let full = prepare_delta_merge(&[], "root", batch()).finalize(Vec::new());
    let pruned = prepare_delta_merge(&[], "root", batch()).finalize_pruned(
        Vec::new(),
        Vec::new(),
        Some(&rules),
    );

    // Unpruned reconstruction materializes everything and reports the nested collision.
    assert!(
        full.snapshot
            .entries
            .contains_key(&rp("app/node_modules/pkg/index.js"))
    );
    assert_eq!(full.snapshot.issues.len(), 1);
    assert!(full.snapshot.pruned_excluded_dirs.is_empty());

    let pruned_paths: Vec<&str> = pruned
        .snapshot
        .entries
        .keys()
        .map(RelPath::as_str)
        .collect();
    assert_eq!(
        pruned_paths,
        vec![
            ".sumsync-versions",
            "app",
            "app/node_modules",
            "keep.txt",
            "vendor"
        ]
    );
    assert_eq!(
        pruned.snapshot.pruned_excluded_dirs,
        paths(&["app/node_modules"])
    );
    assert!(
        pruned.snapshot.issues.is_empty(),
        "{:?}",
        pruned.snapshot.issues
    );

    // The index diff is identical with and without pruning: every item is retained with
    // its reconstructed path, so a later filter change needs no re-enumeration.
    assert_eq!(pruned.upserts, full.upserts);
    assert_eq!(pruned.deleted_item_ids, full.deleted_item_ids);
    let indexed: BTreeSet<Option<&str>> = pruned
        .upserts
        .iter()
        .map(|u| u.rel_path.as_ref().map(RelPath::as_str))
        .collect();
    for path in [
        "app/node_modules/pkg/index.js",
        ".sumsync-versions/old.txt",
        "app/node_modules/pkg",
    ] {
        assert!(indexed.contains(&Some(path)), "index lost '{path}'");
    }
}

#[test]
fn delta_merge_ignores_unrepresentable_names_inside_pruned_dirs_only() {
    use EntryKind::{Directory, File};
    // `..` can never become a `RelPath` segment. Inside a pruned directory (user-excluded
    // or system-excluded, at any depth) a full scan would never list it, so it must not
    // block planning on a delta endpoint either. Outside, it still must.
    let batch = || DeltaBatch {
        items: vec![
            delta_item("docs", "root", "docs", Directory),
            delta_item("bad-in-scope", "docs", "..", File),
            delta_item("nm", "root", "node_modules", Directory),
            delta_item("bad-direct", "nm", "..", File),
            delta_item("pkg", "nm", "pkg", Directory),
            delta_item("bad-nested", "pkg", "..", File),
            delta_item("ver", "root", ".sumsync-versions", Directory),
            delta_item("bad-system", "ver", "..", File),
        ],
        issues: Vec::new(),
        new_cursor: "1".to_owned(),
        is_full_reset: true,
    };
    let invalid_paths = |snapshot: &sumsync_model::EndpointSnapshot| -> Vec<String> {
        let mut out: Vec<String> = snapshot
            .issues
            .iter()
            .filter_map(|issue| match issue {
                sumsync_model::ScanIssue::InvalidLocalPath { raw_path, .. } => {
                    Some(raw_path.clone())
                }
                _ => None,
            })
            .collect();
        out.sort();
        out
    };

    let full = prepare_delta_merge(&[], "root", batch()).finalize(Vec::new());
    assert_eq!(
        invalid_paths(&full.snapshot),
        vec![
            ".sumsync-versions/..",
            "docs/..",
            "node_modules/..",
            "node_modules/pkg/.."
        ]
    );

    let rules = compiled(&["**/node_modules/**"]);
    let pruned = prepare_delta_merge(&[], "root", batch()).finalize_pruned(
        Vec::new(),
        Vec::new(),
        Some(&rules),
    );
    assert_eq!(invalid_paths(&pruned.snapshot), vec!["docs/.."]);
    // The index is unaffected: unrepresentable items stay out of scope either way.
    assert_eq!(pruned.upserts, full.upserts);
}

#[tokio::test]
async fn removing_an_exclude_immediately_sees_previously_excluded_remote_files() {
    // Right is a delta-capable (OneDrive-like) endpoint. Run 1 excludes `node_modules`;
    // run 2 removes the exclude. Incremental `/delta` does not re-send unchanged items, so
    // run 2 can only see the files if run 1 kept them in `remote_item_index`.
    let h = ChaosHarness::new(
        "prune-delta",
        excluding(&["**/node_modules/**"]),
        EndpointCapabilities::linux_ext4(),
        EndpointCapabilities::onedrive_business(),
    );
    seed(&h.right, "keep.txt", b"keep", T0);
    seed(&h.right, "node_modules/pkg/index.js", b"dependency", T0);

    let first = h.sync_at(T0 + 1_000).await.unwrap();
    assert!(first.plan.conflicts.is_empty() && first.plan.issues.is_empty());
    assert_eq!(
        common::read_all_bytes(h.left.as_ref(), &rp("keep.txt")).await,
        b"keep"
    );
    assert!(h.left.stat(&rp("node_modules")).await.unwrap().is_none());

    let indexed: BTreeSet<String> = h
        .store
        .lock()
        .unwrap()
        .load_remote_item_index(&h.job.job_id, Side::Right)
        .unwrap()
        .into_iter()
        .filter_map(|rec| rec.rel_path.map(|p| p.as_str().to_owned()))
        .collect();
    for path in [
        "keep.txt",
        "node_modules",
        "node_modules/pkg",
        "node_modules/pkg/index.js",
    ] {
        assert!(
            indexed.contains(path),
            "remote_item_index lost '{path}': {indexed:?}"
        );
    }

    // Run 2: same job with the exclude removed (persisted via update_job), driven by an
    // incremental delta scan.
    let mut unfiltered = h.job.clone();
    unfiltered.config.filters = FilterRules::default();
    h.store
        .lock()
        .unwrap()
        .update_job(
            &unfiltered.job_id,
            &unfiltered.name,
            &unfiltered.config,
            &unfiltered.left_endpoint_json,
            &unfiltered.right_endpoint_json,
            T0 + 2_000,
        )
        .unwrap();
    let second = sync_endpoints(
        Arc::clone(&h.store),
        &unfiltered,
        Arc::clone(&h.left) as Arc<dyn StorageEndpoint>,
        Arc::clone(&h.right) as Arc<dyn StorageEndpoint>,
        h.options_at(T0 + 2_000),
    )
    .await
    .unwrap();
    assert!(second.plan.conflicts.is_empty() && second.plan.issues.is_empty());
    assert_eq!(
        common::read_all_bytes(h.left.as_ref(), &rp("node_modules/pkg/index.js")).await,
        b"dependency"
    );
}

// ---------------------------------------------------------------------------
// Full-scan vs pruned-scan plan equivalence through the runner (property test)
// ---------------------------------------------------------------------------

const SLOTS: &[&str] = &[
    "a.txt",
    "tool.exe",
    "app/main.rs",
    "app/node_modules/x.js",
    "app/node_modules/pkg/y.rs",
    "vendor/v.txt",
    "lib/l.rs",
    "lib/vendor/z.bin",
    "lib/vendor/node_modules/q.js",
];

#[derive(Debug, Clone, Copy)]
enum Mutation {
    Keep,
    Delete,
    Write(u8),
}

fn arb_mutations() -> impl Strategy<Value = Vec<Mutation>> {
    prop::collection::vec(
        prop_oneof![
            3 => Just(Mutation::Keep),
            1 => Just(Mutation::Delete),
            2 => (1u8..4).prop_map(Mutation::Write),
        ],
        SLOTS.len(),
    )
}

async fn apply(ep: &MemoryEndpoint, mutations: &[Mutation], mtime_ms: i64) {
    for (slot, mutation) in mutations.iter().enumerate() {
        match mutation {
            Mutation::Keep => {}
            Mutation::Delete => common::delete_subtree_on(ep, &rp(SLOTS[slot])).await,
            Mutation::Write(tag) => seed(
                ep,
                SLOTS[slot],
                &vec![*tag; usize::from(*tag) * 40],
                mtime_ms + i64::from(*tag) * 1_000,
            ),
        }
    }
}

proptest! {
    #![proptest_config(chaos_proptest_config(96))]

    #[test]
    fn proptest_runner_pruned_plan_equals_full_scan_plan(
        seeded in prop::collection::vec(any::<bool>(), SLOTS.len()),
        left_muts in arb_mutations(),
        right_muts in arb_mutations(),
        delete_app_on_left in any::<bool>(),
        excludes in prop::collection::vec(any::<bool>(), 3),
        include_rs_only in any::<bool>(),
        max_size in prop::option::of(Just(100u64)),
        mode_idx in 0usize..3,
        policy_idx in 0usize..5,
    ) {
        run_async(async {
            let globs = ["**/node_modules/**", "**/vendor", "*.exe"];
            let filtered = JobConfig {
                mode: [SyncMode::TwoWay, SyncMode::Mirror, SyncMode::Update][mode_idx],
                conflict_policy: [
                    ConflictPolicy::MarkForReview,
                    ConflictPolicy::KeepBothRename,
                    ConflictPolicy::PreferLeft,
                    ConflictPolicy::PreferRight,
                    ConflictPolicy::PreferNewerMtime,
                ][policy_idx],
                safety: SafetyPolicy { block_if_root_empty: false, ..SafetyPolicy::default() },
                filters: FilterRules {
                    exclude_globs: globs
                        .iter()
                        .zip(&excludes)
                        .filter(|(_, on)| **on)
                        .map(|(g, _)| (*g).to_owned())
                        .collect(),
                    include_globs: if include_rs_only { vec!["**/*.rs".to_owned()] } else { Vec::new() },
                    max_size,
                    ..FilterRules::default()
                },
                ..JobConfig::default()
            };

            // Establish a baseline WITHOUT filters so the filtered plan below also covers
            // baseline entries under newly excluded directories.
            let h = ChaosHarness::new(
                "prune-equivalence",
                JobConfig::default(),
                EndpointCapabilities::linux_ext4(),
                EndpointCapabilities::linux_ext4(),
            );
            for (slot, present) in seeded.iter().enumerate() {
                if *present {
                    seed(&h.left, SLOTS[slot], b"initial-content", T0);
                }
            }
            h.sync_at(T0 + 1_000).await.unwrap();

            apply(&h.left, &left_muts, T0 + 10_000).await;
            apply(&h.right, &right_muts, T0 + 20_000).await;
            if delete_app_on_left {
                common::delete_subtree_on(&h.left, &rp("app")).await;
            }

            let now = T0 + 60_000;
            let pruned = plan_with(&h, h.left.as_ref(), h.right.as_ref(), &filtered, now).await;
            let full = plan_with(
                &h,
                &UnprunedEndpoint(Arc::clone(&h.left)),
                &UnprunedEndpoint(Arc::clone(&h.right)),
                &filtered,
                now,
            )
            .await;

            assert!(full.left_snapshot.pruned_excluded_dirs.is_empty());
            assert_eq!(pruned.diff_plan.actions, full.diff_plan.actions);
            assert_eq!(pruned.diff_plan.hash_requests, full.diff_plan.hash_requests);
            assert_eq!(pruned.diff_plan.conflicts, full.diff_plan.conflicts);
            assert_eq!(pruned.diff_plan.issues, full.diff_plan.issues);
            assert_eq!(pruned.diff_plan.safety_violations, full.diff_plan.safety_violations);
            assert_eq!(pruned.diff_plan.unchanged_count, full.diff_plan.unchanged_count);

            // Pruned snapshots hold nothing below a pruned directory.
            for snapshot in [&pruned.left_snapshot, &pruned.right_snapshot] {
                for root in &snapshot.pruned_excluded_dirs {
                    assert!(!snapshot.entries.keys().any(|p| p.is_descendant_of(root)));
                }
            }
        });
    }
}
