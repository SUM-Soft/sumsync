//! Scan-pruning safety tests (issue #104, `docs/specs/engine.md` §6.1.5).
//!
//! A pruned scan keeps the bare user-excluded directory entry, drops everything below it,
//! and records the directory in `EndpointSnapshot::pruned_excluded_dirs`. These tests pin
//! down that planning on such snapshots is as safe as planning on a full scan.

#![allow(clippy::too_many_lines)]

use proptest::prelude::*;
use sumsync_engine::{BaselineMap, PlanInput, PlanOptions, plan};
use sumsync_model::{
    Action, BaselineEntry, CompiledFilterRules, ConflictKind, ConflictPolicy, ContentHash,
    DecisionReason, DiffPlan, DirectoryPruneDecision, EndpointCapabilities, EndpointSnapshot,
    EntryKind, FileEntry, FilterRules, HashAlgorithm, JobConfig, PlanIssueKind, RelPath,
    SafetyPolicy, SafetyViolation, Side, SyncMode,
};

const NOW_MS: i64 = 1_796_312_682_000;

fn rp(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn b3(tag: u8) -> ContentHash {
    ContentHash::new(HashAlgorithm::Blake3, format!("{tag:02x}").repeat(32)).unwrap()
}

fn entry(path: &str, kind: EntryKind, tag: u8, file_id: &str) -> FileEntry {
    let is_file = kind == EntryKind::File;
    FileEntry {
        path: rp(path),
        kind,
        size: if is_file { u64::from(tag) * 40 } else { 0 },
        mtime_ms: 1000 + i64::from(tag) * 5000,
        file_id: Some(file_id.to_owned()),
        etag: None,
        ctag: None,
        hash: is_file.then(|| b3(tag)),
        symlink_target: None,
        unix_mode: None,
    }
}

fn file(path: &str, tag: u8, file_id: &str) -> FileEntry {
    entry(path, EntryKind::File, tag, file_id)
}

fn dir(path: &str, file_id: &str) -> FileEntry {
    entry(path, EntryKind::Directory, 0, file_id)
}

fn base(path: &str, kind: EntryKind, tag: u8, left_id: &str, right_id: &str) -> BaselineEntry {
    let live = entry(path, kind, tag, left_id);
    BaselineEntry {
        path: live.path,
        kind,
        size: live.size,
        left_file_id: Some(left_id.to_owned()),
        right_file_id: Some(right_id.to_owned()),
        left_mtime_ms: live.mtime_ms,
        right_mtime_ms: live.mtime_ms,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: live.hash,
        symlink_target: None,
        synced_at_ms: live.mtime_ms,
    }
}

fn snap(entries: Vec<FileEntry>) -> EndpointSnapshot {
    EndpointSnapshot {
        entries: entries.into_iter().map(|e| (e.path.clone(), e)).collect(),
        ..EndpointSnapshot::default()
    }
}

fn base_map(entries: Vec<BaselineEntry>) -> BaselineMap {
    entries.into_iter().map(|b| (b.path.clone(), b)).collect()
}

/// Reference model of a pruning scanner: applies `classify_directory_prune` top-down
/// exactly like `StorageEndpoint::scan_with_options` (`docs/specs/storage.md` §4).
fn prune_like_scanner(full: &EndpointSnapshot, filters: &CompiledFilterRules) -> EndpointSnapshot {
    let mut out = EndpointSnapshot {
        issues: full.issues.clone(),
        ..EndpointSnapshot::default()
    };
    let mut pruned_roots: Vec<RelPath> = Vec::new();
    // `BTreeMap` order is not strictly parent-first (`a.b` sorts before `a/b`), so walk
    // shallowest-first to guarantee every directory is classified before its descendants.
    let mut ordered: Vec<&FileEntry> = full.entries.values().collect();
    ordered.sort_by_key(|e| e.path.depth());
    for e in ordered {
        if pruned_roots.iter().any(|r| e.path.is_descendant_of(r)) {
            continue;
        }
        out.entries.insert(e.path.clone(), e.clone());
        if e.kind != EntryKind::Directory {
            continue;
        }
        match filters.classify_directory_prune(&e.path) {
            DirectoryPruneDecision::Traverse => {}
            DirectoryPruneDecision::PruneSystemExcluded => pruned_roots.push(e.path.clone()),
            DirectoryPruneDecision::PruneUserExcluded => {
                out.pruned_excluded_dirs.insert(e.path.clone());
                pruned_roots.push(e.path.clone());
            }
        }
    }
    out
}

fn run_plan(
    left: &EndpointSnapshot,
    right: &EndpointSnapshot,
    baseline: &BaselineMap,
    left_caps: &EndpointCapabilities,
    right_caps: &EndpointCapabilities,
    config: &JobConfig,
) -> DiffPlan {
    plan(&PlanInput {
        left,
        right,
        baseline,
        left_caps,
        right_caps,
        config,
        plan_now_ms: NOW_MS,
        options: PlanOptions::default(),
    })
    .expect("plan should succeed with valid config")
}

/// Plans on pruned snapshots, asserting the outcome is identical to planning on the full
/// scan, and returns the pruned plan for scenario-specific safety assertions.
fn plan_pruned_matching_full(
    left: &EndpointSnapshot,
    right: &EndpointSnapshot,
    baseline: &BaselineMap,
    left_caps: &EndpointCapabilities,
    right_caps: &EndpointCapabilities,
    config: &JobConfig,
) -> DiffPlan {
    let filters = config.validate().unwrap();
    let left_pruned = prune_like_scanner(left, &filters);
    let right_pruned = prune_like_scanner(right, &filters);
    let full = run_plan(left, right, baseline, left_caps, right_caps, config);
    let pruned = run_plan(
        &left_pruned,
        &right_pruned,
        baseline,
        left_caps,
        right_caps,
        config,
    );
    assert_eq!(pruned.actions, full.actions);
    assert_eq!(pruned.conflicts, full.conflicts);
    assert_eq!(pruned.issues, full.issues);
    assert_eq!(pruned.safety_violations, full.safety_violations);
    pruned
}

fn exclude_node_modules() -> JobConfig {
    JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/node_modules/**".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    }
}

fn decision_reason(p: &DiffPlan, path: &str) -> DecisionReason {
    let target = rp(path);
    p.decisions
        .iter()
        .find(|d| d.path == target)
        .unwrap_or_else(|| panic!("expected PathDecision for '{path}'"))
        .reason
        .clone()
}

fn deletes_dir(p: &DiffPlan, path: &str) -> bool {
    p.actions.iter().any(|a| match a {
        Action::Delete { path: d, .. } | Action::ReplaceSubtree { path: d, .. } => {
            d.as_str() == path
        }
        _ => false,
    })
}

#[test]
fn pruned_excluded_dir_preserves_deleted_parent_i2_i10() {
    // Left deleted `app/`; Right still holds un-synced files inside the pruned
    // `app/node_modules`. The parent directory must survive on Right.
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base("keep.txt", EntryKind::File, 1, "L1", "R1"),
        base("app", EntryKind::Directory, 0, "L2", "R2"),
        base("app/main.rs", EntryKind::File, 2, "L3", "R3"),
    ]);
    let left = snap(vec![file("keep.txt", 1, "L1")]);
    let right = snap(vec![
        file("keep.txt", 1, "R1"),
        dir("app", "R2"),
        file("app/main.rs", 2, "R3"),
        dir("app/node_modules", "R4"),
        file("app/node_modules/pkg.js", 3, "R5"),
    ]);

    let res = plan_pruned_matching_full(
        &left,
        &right,
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(!deletes_dir(&res, "app"), "{:?}", res.actions);
    assert_eq!(
        decision_reason(&res, "app"),
        DecisionReason::PreservedNonEmptyAncestor
    );
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, .. } if path.as_str() == "app/main.rs"
    )));
}

#[test]
fn pruned_excluded_dir_vetoes_dir_to_file_replacement() {
    // Left replaced directory `app` with a file; replacing it on Right would destroy the
    // hidden contents of the pruned `app/node_modules`.
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base("app", EntryKind::Directory, 0, "L1", "R1"),
        base("app/main.rs", EntryKind::File, 2, "L2", "R2"),
    ]);
    let left = snap(vec![file("app", 5, "L9")]);
    let right = snap(vec![
        dir("app", "R1"),
        file("app/main.rs", 2, "R2"),
        dir("app/node_modules", "R3"),
        file("app/node_modules/pkg.js", 3, "R4"),
    ]);

    let res = plan_pruned_matching_full(
        &left,
        &right,
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(!deletes_dir(&res, "app"), "{:?}", res.actions);
    assert!(
        res.conflicts.iter().any(|c| c.path.as_str() == "app"
            && matches!(c.kind, ConflictKind::DeleteModifySubtree { .. }))
    );
}

#[test]
fn pruned_excluded_dir_vetoes_atomic_directory_move() {
    // Left renamed `old` -> `new` (stable `file_id`). An atomic directory move on Right
    // would drag the pruned `old/node_modules` along, so it must be vetoed.
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base("old", EntryKind::Directory, 0, "L1", "R1"),
        base("old/a.txt", EntryKind::File, 2, "L2", "R2"),
    ]);
    let left = snap(vec![dir("new", "L1"), file("new/a.txt", 2, "L2")]);
    let right_with = snap(vec![
        dir("old", "R1"),
        file("old/a.txt", 2, "R2"),
        dir("old/node_modules", "R3"),
        file("old/node_modules/pkg.js", 3, "R4"),
    ]);
    let is_dir_move = |a: &Action| {
        matches!(
            a,
            Action::Move {
                kind: EntryKind::Directory,
                ..
            }
        )
    };

    let res = plan_pruned_matching_full(
        &left,
        &right_with,
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(!res.actions.iter().any(is_dir_move), "{:?}", res.actions);
    assert!(!deletes_dir(&res, "old"), "{:?}", res.actions);

    // Control: without the excluded directory the atomic move is promoted.
    let right_without = snap(vec![dir("old", "R1"), file("old/a.txt", 2, "R2")]);
    let control = run_plan(
        &left,
        &right_without,
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(control.actions.iter().any(is_dir_move));
}

#[test]
fn keep_both_rename_vetoed_when_loser_dir_hides_pruned_paths_under_length_limit() {
    // `TypeMismatch` at `p`: Left file (newer) vs Right directory (loser). Renaming the
    // loser directory moves the un-scanned contents of `p/node_modules`, which cannot be
    // validated against `max_path_len`.
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..exclude_node_modules()
    };
    let filters = cfg.validate().unwrap();
    let left = snap(vec![file("p", 9, "L1")]);
    let right = prune_like_scanner(
        &snap(vec![
            dir("p", "R1"),
            file("p/a.txt", 1, "R2"),
            dir("p/node_modules", "R3"),
            file("p/node_modules/pkg.js", 3, "R4"),
        ]),
        &filters,
    );
    assert!(right.pruned_excluded_dirs.contains(&rp("p/node_modules")));
    let is_dir_move = |a: &Action| {
        matches!(
            a,
            Action::Move {
                kind: EntryKind::Directory,
                ..
            }
        )
    };

    // Length-limited loser endpoint: fall back to `MarkForReview`.
    let limited = run_plan(&left, &right, &BaselineMap::new(), &linux, &onedrive, &cfg);
    assert!(limited.actions.is_empty(), "{:?}", limited.actions);
    assert!(limited.conflicts.iter().any(|c| c.path.as_str() == "p"));

    // Unlimited loser endpoint: the rename proceeds as before.
    let unlimited = run_plan(&left, &right, &BaselineMap::new(), &linux, &linux, &cfg);
    assert!(unlimited.actions.iter().any(is_dir_move));
}

#[test]
fn mismatched_pruned_dir_fails_closed_as_subtree_barrier() {
    // The scan pruned `data` but the planning filters do not exclude it (mismatched
    // scan/plan filters). Hidden descendants must never be planned as deletions.
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base("data", EntryKind::Directory, 0, "L1", "R1"),
        base("data/x.txt", EntryKind::File, 2, "L2", "R2"),
    ]);
    let left = snap(vec![dir("data", "L1"), file("data/x.txt", 2, "L2")]);
    let mut right = snap(vec![dir("data", "R1")]);
    right.pruned_excluded_dirs.insert(rp("data"));

    let res = run_plan(
        &left,
        &right,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert!(res.actions.is_empty(), "{:?}", res.actions);
    for affected in ["data", "data/x.txt"] {
        assert!(res.issues.iter().any(|i| matches!(
            &i.kind,
            PlanIssueKind::SubtreeScanIncomplete { side: Side::Right, barrier_path, affected_path, .. }
                if barrier_path.as_str() == "data" && affected_path.as_str() == affected
        )));
        assert_eq!(
            decision_reason(&res, affected),
            DecisionReason::BlockedByUnreadableAncestor
        );
    }

    // A pruned path that is not a directory entry in `entries` is equally untrustworthy,
    // even when the filters do exclude it.
    let mut missing = snap(vec![file("keep.txt", 1, "R9")]);
    missing.pruned_excluded_dirs.insert(rp("node_modules"));
    let res_missing = run_plan(
        &snap(vec![file("keep.txt", 1, "L9")]),
        &missing,
        &base_map(vec![base(
            "node_modules/pkg.js",
            EntryKind::File,
            3,
            "L3",
            "R3",
        )]),
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(res_missing.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::SubtreeScanIncomplete { barrier_path, .. }
            if barrier_path.as_str() == "node_modules"
    )));
    assert!(
        !res_missing
            .actions
            .iter()
            .any(|a| matches!(a, Action::Delete { .. }))
    );

    // The two failure modes are reported with distinct diagnostics.
    let barrier_message = |plan: &DiffPlan, barrier: &str| {
        plan.issues
            .iter()
            .find_map(|i| match &i.kind {
                PlanIssueKind::SubtreeScanIncomplete {
                    barrier_path,
                    message,
                    ..
                } if barrier_path.as_str() == barrier => Some(message.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected barrier at '{barrier}'"))
    };
    assert!(barrier_message(&res, "data").contains("planning filters do not exclude it"));
    assert!(barrier_message(&res_missing, "node_modules").contains("no directory entry"));

    // A pruned path that exists in `entries` as a FILE fails closed the same way, even
    // though `**/vendor` excludes it.
    let exclude_vendor = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/vendor".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let mut file_kind = snap(vec![file("vendor", 1, "R1")]);
    file_kind.pruned_excluded_dirs.insert(rp("vendor"));
    let res_file = run_plan(
        &snap(vec![file("keep.txt", 1, "L9")]),
        &file_kind,
        &base_map(vec![base("vendor/lib.rs", EntryKind::File, 3, "L3", "R3")]),
        &linux,
        &linux,
        &exclude_vendor,
    );
    assert!(barrier_message(&res_file, "vendor").contains("no directory entry"));
    assert!(
        !res_file
            .actions
            .iter()
            .any(|a| matches!(a, Action::Delete { .. }))
    );
}

#[test]
fn pruned_dir_nested_under_another_excluded_dir_is_accepted() {
    // The guard is ancestor-aware: `vendor/inner` is not matched by `**/vendor` itself, but
    // its whole subtree is excluded through its ancestor, so pruning it hides nothing the
    // planner would act on and must not raise a barrier.
    let linux = EndpointCapabilities::linux_ext4();
    let config = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/vendor".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let mut left = snap(vec![
        file("keep.txt", 1, "L1"),
        dir("vendor", "L2"),
        dir("vendor/inner", "L3"),
    ]);
    left.pruned_excluded_dirs.insert(rp("vendor/inner"));
    let right = snap(vec![file("keep.txt", 1, "R1")]);
    let baseline = base_map(vec![base("keep.txt", EntryKind::File, 1, "L1", "R1")]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &config);
    assert!(res.issues.is_empty(), "{:?}", res.issues);
    assert!(res.actions.is_empty(), "{:?}", res.actions);
    assert_eq!(
        decision_reason(&res, "vendor/inner"),
        DecisionReason::ExcludedByUserFilter
    );
}

#[test]
fn root_holding_only_a_pruned_excluded_dir_is_not_unmounted_i8() {
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![base("a.txt", EntryKind::File, 1, "L1", "R1")]);
    let left = snap(vec![
        dir("node_modules", "L2"),
        file("node_modules/pkg.js", 3, "L3"),
    ]);
    let right = snap(vec![file("a.txt", 1, "R1")]);

    let res = plan_pruned_matching_full(
        &left,
        &right,
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(
        !res.safety_violations
            .iter()
            .any(|v| matches!(v, SafetyViolation::PossibleUnmountedRoot { .. })),
        "{:?}",
        res.safety_violations
    );
}

#[test]
fn baseline_entries_under_newly_excluded_pruned_dir_are_never_deleted() {
    // `**/node_modules/**` was added after the subtree had been synced; both scans now
    // prune it, so baseline descendants have no live entries on either side.
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base("node_modules", EntryKind::Directory, 0, "L1", "R1"),
        base("node_modules/pkg", EntryKind::Directory, 0, "L2", "R2"),
        base("node_modules/pkg/index.js", EntryKind::File, 3, "L3", "R3"),
    ]);
    let side = |p: &str| {
        snap(vec![
            dir("node_modules", &format!("{p}1")),
            dir("node_modules/pkg", &format!("{p}2")),
            file("node_modules/pkg/index.js", 3, &format!("{p}3")),
        ])
    };

    let res = plan_pruned_matching_full(
        &side("L"),
        &side("R"),
        &baseline,
        &linux,
        &linux,
        &exclude_node_modules(),
    );
    assert!(res.actions.is_empty(), "{:?}", res.actions);
    for path in [
        "node_modules",
        "node_modules/pkg",
        "node_modules/pkg/index.js",
    ] {
        assert_eq!(
            decision_reason(&res, path),
            DecisionReason::ExcludedByUserFilter
        );
    }
}

#[test]
fn pruned_excluded_dir_still_case_collides_with_incoming_dir_i6() {
    // `app/NODE_MODULES` is not matched by the case-sensitive glob, so Left wants to
    // create it on case-insensitive Right, where the pruned `app/node_modules` survives.
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let baseline = base_map(vec![base("app", EntryKind::Directory, 0, "L1", "R1")]);
    let left = snap(vec![
        dir("app", "L1"),
        dir("app/NODE_MODULES", "L2"),
        file("app/NODE_MODULES/new.js", 4, "L3"),
    ]);
    let right = snap(vec![
        dir("app", "R1"),
        dir("app/node_modules", "R2"),
        file("app/node_modules/pkg.js", 3, "R3"),
    ]);

    let res = plan_pruned_matching_full(
        &left,
        &right,
        &baseline,
        &linux,
        &ntfs,
        &exclude_node_modules(),
    );
    assert!(res.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision {
            target_side: Side::Right,
            ..
        }
    )));
    assert!(
        !res.actions
            .iter()
            .any(|a| a.primary_path().as_str().starts_with("app/NODE_MODULES")),
        "{:?}",
        res.actions
    );
}

// ---------------------------------------------------------------------------
// Full-scan vs pruned-scan plan equivalence (property test)
// ---------------------------------------------------------------------------

/// Candidate file paths. Ordered so that a path which may also be a parent directory of a
/// later candidate (`app/node_modules`, `tool.exe`) comes first: when it is picked as a
/// file, its would-be descendants are skipped.
const FILE_SLOTS: &[&str] = &[
    "a.txt",
    "tool.exe",
    "tool.exe/inner.txt",
    "app/main.rs",
    "app/big.exe",
    "app/node_modules",
    "app/node_modules/x.js",
    "app/node_modules/pkg/y.rs",
    "app/NODE_MODULES/z.txt",
    "vendor/v.txt",
    "vendor/deep/w.rs",
    "lib/l.rs",
    "lib/vendor/z.bin",
    "lib/vendor/node_modules/q.js",
];

/// Extra directories that may exist without any file inside.
const DIR_SLOTS: &[&str] = &["app/node_modules", "vendor", "lib/vendor", "empty", "app"];

type SidePick = (Vec<Option<u8>>, Vec<bool>, usize);

fn arb_side() -> impl Strategy<Value = SidePick> {
    (
        prop::collection::vec(prop::option::weighted(0.6, 1u8..4), FILE_SLOTS.len()),
        prop::collection::vec(any::<bool>(), DIR_SLOTS.len()),
        // `file_id` rotation: 0 keeps ids aligned with the baseline, anything else makes
        // entries look moved so the rename detector is exercised too.
        prop_oneof![3 => Just(0usize), 1 => 1usize..FILE_SLOTS.len()],
    )
}

/// Materializes `(path, kind, tag, slot)` rows with implied ancestor directories.
fn materialize(pick: &SidePick) -> Vec<(RelPath, EntryKind, u8, usize)> {
    let (files, dirs, _) = pick;
    let mut rows: Vec<(RelPath, EntryKind, u8, usize)> = Vec::new();
    let add_dir = |rows: &mut Vec<(RelPath, EntryKind, u8, usize)>, p: &RelPath| {
        if !rows.iter().any(|(q, ..)| q == p) {
            rows.push((p.clone(), EntryKind::Directory, 0, usize::MAX));
        }
    };
    for (slot, tag) in files.iter().enumerate() {
        let Some(tag) = tag else { continue };
        let path = rp(FILE_SLOTS[slot]);
        let blocked = rows
            .iter()
            .any(|(q, k, ..)| *k == EntryKind::File && path.is_descendant_of(q));
        if blocked {
            continue;
        }
        for anc in path.ancestors() {
            add_dir(&mut rows, &anc);
        }
        rows.push((path, EntryKind::File, *tag, slot));
    }
    for (slot, present) in dirs.iter().enumerate() {
        let path = rp(DIR_SLOTS[slot]);
        let clashes = rows
            .iter()
            .any(|(q, k, ..)| *k == EntryKind::File && (*q == path || path.is_descendant_of(q)));
        if *present && !clashes {
            for anc in path.ancestors() {
                add_dir(&mut rows, &anc);
            }
            add_dir(&mut rows, &path);
        }
    }
    rows
}

fn side_snapshot(pick: &SidePick, prefix: &str) -> EndpointSnapshot {
    let shift = pick.2;
    snap(
        materialize(pick)
            .into_iter()
            .map(|(path, kind, tag, slot)| {
                let id = if kind == EntryKind::File {
                    format!("{prefix}{}", (slot + shift) % FILE_SLOTS.len())
                } else {
                    format!("{prefix}d-{path}")
                };
                entry(path.as_str(), kind, tag, &id)
            })
            .collect(),
    )
}

fn baseline_map(pick: &SidePick) -> BaselineMap {
    base_map(
        materialize(pick)
            .into_iter()
            .map(|(path, kind, tag, slot)| {
                let (l, r) = if kind == EntryKind::File {
                    (format!("L{slot}"), format!("R{slot}"))
                } else {
                    (format!("Ld-{path}"), format!("Rd-{path}"))
                };
                base(path.as_str(), kind, tag, &l, &r)
            })
            .collect(),
    )
}

fn arb_filters() -> impl Strategy<Value = FilterRules> {
    (
        prop::collection::vec(any::<bool>(), 3),
        0usize..3,
        prop::option::of(Just(50u64)),
        prop::option::of(Just(100u64)),
    )
        .prop_map(|(excludes, include_idx, min_size, max_size)| {
            let all = ["**/node_modules/**", "**/vendor", "*.exe"];
            FilterRules {
                exclude_globs: all
                    .iter()
                    .zip(excludes)
                    .filter(|(_, on)| *on)
                    .map(|(g, _)| (*g).to_owned())
                    .collect(),
                include_globs: match include_idx {
                    0 => Vec::new(),
                    1 => vec!["**/*.rs".to_owned()],
                    _ => vec!["**/*.rs".to_owned(), "**/*.txt".to_owned()],
                },
                min_size,
                max_size,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2048,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_pruned_scan_plan_equals_full_scan_plan(
        left_pick in arb_side(),
        right_pick in arb_side(),
        base_pick in arb_side(),
        filters in arb_filters(),
        mode_idx in 0usize..3,
        policy_idx in 0usize..5,
        right_case_insensitive in any::<bool>(),
        block_if_root_empty in any::<bool>(),
    ) {
        let config = JobConfig {
            mode: [SyncMode::TwoWay, SyncMode::Mirror, SyncMode::Update][mode_idx],
            conflict_policy: [
                ConflictPolicy::MarkForReview,
                ConflictPolicy::KeepBothRename,
                ConflictPolicy::PreferLeft,
                ConflictPolicy::PreferRight,
                ConflictPolicy::PreferNewerMtime,
            ][policy_idx],
            safety: SafetyPolicy { block_if_root_empty, ..SafetyPolicy::default() },
            filters,
            ..JobConfig::default()
        };
        let compiled = config.validate().unwrap();
        let left_caps = EndpointCapabilities::linux_ext4();
        // Neither endpoint has a `max_path_len`, so the conservative `KeepBothRename`
        // length-limit veto (the one intentional full-vs-pruned difference) never applies.
        let right_caps = if right_case_insensitive {
            EndpointCapabilities::macos_apfs()
        } else {
            EndpointCapabilities::linux_ext4()
        };

        let left = side_snapshot(&left_pick, "L");
        let right = side_snapshot(&right_pick, "R");
        let baseline = baseline_map(&base_pick);
        let left_pruned = prune_like_scanner(&left, &compiled);
        let right_pruned = prune_like_scanner(&right, &compiled);

        let full = run_plan(&left, &right, &baseline, &left_caps, &right_caps, &config);
        let pruned = run_plan(
            &left_pruned, &right_pruned, &baseline, &left_caps, &right_caps, &config,
        );

        prop_assert_eq!(&pruned.actions, &full.actions);
        prop_assert_eq!(&pruned.hash_requests, &full.hash_requests);
        prop_assert_eq!(&pruned.conflicts, &full.conflicts);
        prop_assert_eq!(&pruned.issues, &full.issues);
        prop_assert_eq!(&pruned.safety_violations, &full.safety_violations);
        prop_assert_eq!(pruned.unchanged_count, full.unchanged_count);

        // The pruned snapshot never holds anything below a pruned directory.
        for root in &left_pruned.pruned_excluded_dirs {
            prop_assert!(!left_pruned.entries.keys().any(|p| p.is_descendant_of(root)));
        }
    }
}
