#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use sumsync_engine::{
    BaselineMap, CompareContext, PlanInput, PlanOptions, compare_entries, compare_with_baseline,
    plan, validate_remote_path,
};
use sumsync_model::{
    Action, BaselineEntry, CompareMethod, CompareOutcome, ConfigError, ConflictKind,
    ConflictPolicy, ContentHash, DecisionReason, DiffPlan, EndpointCapabilities, EndpointSnapshot,
    EntryKind, ExpectedEntryState, FileEntry, FilterRules, HashAlgorithm, IssueScope,
    IssueSeverity, JobConfig, OverrideRequirement, PlanIssueKind, RelPath, SafetyPolicy,
    SafetyViolation, ScanIssue, Side, SymlinkPolicy, SyncMode, VersioningPolicy,
};

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

const DEFAULT_NOW_MS: i64 = 1_796_312_682_000; // 2026-12-03 15:44:42 UTC

fn rp(s: &str) -> RelPath {
    RelPath::new(s).unwrap()
}

fn b3(tag: u8) -> ContentHash {
    ContentHash::new(HashAlgorithm::Blake3, format!("{tag:02x}").repeat(32)).unwrap()
}

fn qx(ch: char) -> ContentHash {
    let mut s = String::with_capacity(28);
    for _ in 0..27 {
        s.push(ch);
    }
    s.push('=');
    ContentHash::new(HashAlgorithm::QuickXor, s).unwrap()
}

fn file_entry(
    path: &str,
    size: u64,
    mtime_ms: i64,
    file_id: Option<&str>,
    hash: Option<ContentHash>,
) -> FileEntry {
    FileEntry {
        path: rp(path),
        kind: EntryKind::File,
        size,
        mtime_ms,
        file_id: file_id.map(str::to_owned),
        etag: None,
        ctag: None,
        hash,
        symlink_target: None,
        unix_mode: Some(0o644),
    }
}

fn dir_entry(path: &str, mtime_ms: i64, file_id: Option<&str>) -> FileEntry {
    FileEntry {
        path: rp(path),
        kind: EntryKind::Directory,
        size: 0,
        mtime_ms,
        file_id: file_id.map(str::to_owned),
        etag: None,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: Some(0o755),
    }
}

fn symlink_entry(path: &str, target: &str, mtime_ms: i64, file_id: Option<&str>) -> FileEntry {
    FileEntry {
        path: rp(path),
        kind: EntryKind::Symlink,
        size: 0,
        mtime_ms,
        file_id: file_id.map(str::to_owned),
        etag: None,
        ctag: None,
        hash: None,
        symlink_target: Some(target.to_owned()),
        unix_mode: Some(0o777),
    }
}

fn base_file(
    path: &str,
    size: u64,
    mtime_ms: i64,
    left_id: Option<&str>,
    right_id: Option<&str>,
    hash: Option<ContentHash>,
) -> BaselineEntry {
    BaselineEntry {
        path: rp(path),
        kind: EntryKind::File,
        size,
        left_file_id: left_id.map(str::to_owned),
        right_file_id: right_id.map(str::to_owned),
        left_mtime_ms: mtime_ms,
        right_mtime_ms: mtime_ms,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash,
        symlink_target: None,
        synced_at_ms: mtime_ms,
    }
}

fn base_dir(
    path: &str,
    mtime_ms: i64,
    left_id: Option<&str>,
    right_id: Option<&str>,
) -> BaselineEntry {
    BaselineEntry {
        path: rp(path),
        kind: EntryKind::Directory,
        size: 0,
        left_file_id: left_id.map(str::to_owned),
        right_file_id: right_id.map(str::to_owned),
        left_mtime_ms: mtime_ms,
        right_mtime_ms: mtime_ms,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: None,
        synced_at_ms: mtime_ms,
    }
}

fn base_symlink(
    path: &str,
    target: &str,
    mtime_ms: i64,
    left_id: Option<&str>,
    right_id: Option<&str>,
) -> BaselineEntry {
    BaselineEntry {
        path: rp(path),
        kind: EntryKind::Symlink,
        size: 0,
        left_file_id: left_id.map(str::to_owned),
        right_file_id: right_id.map(str::to_owned),
        left_mtime_ms: mtime_ms,
        right_mtime_ms: mtime_ms,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: Some(target.to_owned()),
        synced_at_ms: mtime_ms,
    }
}

fn snap(entries: Vec<FileEntry>) -> EndpointSnapshot {
    EndpointSnapshot {
        entries: entries.into_iter().map(|e| (e.path.clone(), e)).collect(),
        issues: Vec::new(),
        ..EndpointSnapshot::default()
    }
}

fn base_map(entries: Vec<BaselineEntry>) -> BaselineMap {
    entries.into_iter().map(|b| (b.path.clone(), b)).collect()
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
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions::default(),
    })
    .expect("plan should succeed with valid config")
}

fn run_plan_verbose(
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
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions {
            verbose_decisions: true,
            ..PlanOptions::default()
        },
    })
    .expect("plan should succeed with valid config")
}

fn decision_for<'a>(p: &'a DiffPlan, path: &str) -> &'a sumsync_model::PathDecision {
    let target = rp(path);
    p.decisions
        .iter()
        .find(|d| d.path == target)
        .unwrap_or_else(|| panic!("expected PathDecision for '{path}'"))
}

fn assert_empty<T: std::fmt::Debug>(items: &[T]) {
    assert!(items.is_empty(), "expected empty slice, got {items:?}");
}

// ---------------------------------------------------------------------------
// 1. Config Validation & Determinism
// ---------------------------------------------------------------------------

#[test]
fn plan_rejects_invalid_config_early() {
    let empty = EndpointSnapshot::default();
    let baseline = BaselineMap::new();
    let caps = EndpointCapabilities::linux_ext4();

    let bad_cfg = JobConfig {
        safety: SafetyPolicy {
            max_delete_percent: Some(f32::NAN),
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };

    let err = plan(&PlanInput {
        left: &empty,
        right: &empty,
        baseline: &baseline,
        left_caps: &caps,
        right_caps: &caps,
        config: &bad_cfg,
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions::default(),
    })
    .unwrap_err();
    assert!(matches!(err, ConfigError::InvalidDeletePercent(_)));
}

#[test]
fn plan_is_fully_deterministic_across_repeated_invocations() {
    let left = snap(vec![
        file_entry("a.txt", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("conflict.txt", 20, 2000, Some("L2"), Some(b3(2))),
    ]);
    let right = snap(vec![
        file_entry("conflict.txt", 25, 1000, Some("R2"), Some(b3(3))),
        file_entry("b.txt", 15, 1500, Some("R3"), Some(b3(4))),
    ]);
    let baseline = BaselineMap::new();
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    let p1 = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    let p2 = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert_eq!(p1, p2);
}

// ---------------------------------------------------------------------------
// 2. Step 0 — System Exclusions, User Filters, Size Boundaries, Subtree Barriers, Symlinks
// ---------------------------------------------------------------------------

#[test]
fn step0_hard_system_exclusions_are_non_overridable() {
    let left = snap(vec![
        file_entry(
            ".sumsync-versions/2026-12-03/op1/old.txt",
            10,
            1000,
            Some("L1"),
            Some(b3(1)),
        ),
        file_entry(
            "sub/.custom-trash/old.txt",
            10,
            1000,
            Some("L2"),
            Some(b3(2)),
        ),
        file_entry(
            "dir/.sumsync.tmp.1a2b3c4d.op1",
            10,
            1000,
            Some("L3"),
            Some(b3(3)),
        ),
        file_entry(
            ".sumsync.case.1a2b3c4d.op2",
            10,
            1000,
            Some("L4"),
            Some(b3(4)),
        ),
        file_entry(
            "a/.sumsync.swap.1a2b3c4d.op3",
            10,
            1000,
            Some("L5"),
            Some(b3(5)),
        ),
        file_entry("keep.txt", 10, 1000, Some("L6"), Some(b3(6))),
    ]);
    let right = EndpointSnapshot::default();
    let baseline = base_map(vec![base_file(
        ".sumsync-versions/2026-12-03/op1/old.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        versioning: VersioningPolicy::MoveToTrashFolder {
            folder_name: ".custom-trash".to_owned(),
            retention_days: 30,
        },
        filters: FilterRules {
            include_globs: vec!["**/*".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan_verbose(&left, &right, &baseline, &caps, &caps, &cfg);
    assert_eq!(res.actions.len(), 1);
    assert!(matches!(
        &res.actions[0],
        Action::Copy { path, .. } if path.as_str() == "keep.txt"
    ));

    for sys in [
        ".sumsync-versions/2026-12-03/op1/old.txt",
        "sub/.custom-trash/old.txt",
        "dir/.sumsync.tmp.1a2b3c4d.op1",
        ".sumsync.case.1a2b3c4d.op2",
        "a/.sumsync.swap.1a2b3c4d.op3",
    ] {
        let dec = decision_for(&res, sys);
        assert_eq!(dec.reason, DecisionReason::ExcludedBySystemRule);
        assert_empty(&dec.action_indices);
    }
}

#[test]
fn step0_plain_system_excluded_decisions_omitted_unless_verbose() {
    // `docs/specs/engine.md` §6.1 + `docs/SPEC.md` §13: plain `ExcludedBySystemRule` records
    // (SumSync's own `.sumsync-versions` / reserved temp artifacts, never carrying actions,
    // conflicts, or issues) are omitted from `DiffPlan.decisions` unless verbose diagnostics
    // are requested — mirroring `UnchangedBothSides`.
    let left = snap(vec![
        file_entry(
            ".sumsync-versions/2026-12-03/op1/old.txt",
            10,
            1000,
            Some("L1"),
            Some(b3(1)),
        ),
        file_entry(
            ".sumsync-versions/2026-12-03/op1/nested",
            0,
            1000,
            Some("L2"),
            None,
        ),
        file_entry("keep.txt", 10, 1000, Some("L3"), Some(b3(3))),
    ]);
    let right = EndpointSnapshot::default();
    let baseline = BaselineMap::new();
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    // Non-verbose (default): zero `ExcludedBySystemRule` rows materialized.
    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert_eq!(res.actions.len(), 1, "keep.txt must still be copied");
    assert!(
        !res.decisions
            .iter()
            .any(|d| d.reason == DecisionReason::ExcludedBySystemRule),
        "non-verbose plan must omit plain ExcludedBySystemRule rows, got {:?}",
        res.decisions
    );
    assert!(
        !res.decisions
            .iter()
            .any(|d| d.path.as_str().starts_with(".sumsync-versions")),
        "version-tree paths must not appear in non-verbose decisions: {:?}",
        res.decisions
    );

    // Verbose: the rows materialize with no actions, conflicts, or issues.
    let verbose = run_plan_verbose(&left, &right, &baseline, &caps, &caps, &cfg);
    for sys in [
        ".sumsync-versions/2026-12-03/op1/old.txt",
        ".sumsync-versions/2026-12-03/op1/nested",
    ] {
        let dec = decision_for(&verbose, sys);
        assert_eq!(dec.reason, DecisionReason::ExcludedBySystemRule);
        assert_empty(&dec.action_indices);
        assert!(dec.conflict.is_none());
        assert_empty(&dec.issue_indices);
    }
}

#[test]
fn step0_post_baseline_user_filter_never_deletes() {
    let left = snap(vec![file_entry(
        "keep.rs",
        10,
        1000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right = snap(vec![
        file_entry("keep.rs", 10, 1000, Some("R1"), Some(b3(1))),
        file_entry("debug.log", 50, 1000, Some("R2"), Some(b3(2))),
        file_entry("ignored_dir/sub.rs", 50, 1000, Some("R3"), Some(b3(3))),
    ]);
    let baseline = base_map(vec![
        base_file("keep.rs", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file("debug.log", 50, 1000, Some("L2"), Some("R2"), Some(b3(2))),
        base_file(
            "ignored_dir/sub.rs",
            50,
            1000,
            Some("L3"),
            Some("R3"),
            Some(b3(3)),
        ),
    ]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/*.log".to_owned(), "ignored_dir".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert!(
        res.actions.is_empty(),
        "excluded baseline items must never generate Delete"
    );
    assert_eq!(res.unchanged_count, 1);
    assert_eq!(
        decision_for(&res, "debug.log").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert_eq!(
        decision_for(&res, "ignored_dir/sub.rs").reason,
        DecisionReason::ExcludedByUserFilter
    );
}

#[test]
fn step0_slash_suffix_exclude_never_creates_empty_excluded_directory() {
    // Issue #88: `**/node_modules/**` must exclude the bare `node_modules` directory
    // itself, so no empty `CreateDir` leaks onto the target even when the subtree holds
    // only excluded files.
    let left = snap(vec![
        dir_entry("node_modules", 1000, Some("L1")),
        file_entry(
            "node_modules/pkg/index.js",
            20,
            1000,
            Some("L2"),
            Some(b3(1)),
        ),
        file_entry("keep.txt", 10, 1000, Some("L3"), Some(b3(2))),
    ]);
    let right = snap(vec![]);
    let baseline = base_map(vec![]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/node_modules/**".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert_eq!(
        decision_for(&res, "node_modules").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert_eq!(
        decision_for(&res, "node_modules/pkg/index.js").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert!(
        res.actions
            .iter()
            .all(|a| !a.primary_path().as_str().starts_with("node_modules")),
        "no action may target the excluded subtree"
    );
    assert!(
        res.actions
            .iter()
            .all(|a| !matches!(a, Action::CreateDir { .. })),
        "no directory may be created for the excluded subtree"
    );
    // Only `keep.txt` is copied.
    assert_eq!(res.actions.len(), 1);
    assert!(matches!(
        &res.actions[0],
        Action::Copy { path, .. } if path.as_str() == "keep.txt"
    ));
}

#[test]
fn step0_post_baseline_dir_subtree_exclude_protects_baseline_dirs() {
    // Adding `**/node_modules/**` post-baseline must protect the already-synced
    // `node_modules` directory and its descendants under `ExcludedByUserFilter`
    // (never `Delete`).
    let left = snap(vec![
        dir_entry("node_modules", 1000, Some("L1")),
        file_entry(
            "node_modules/pkg/index.js",
            20,
            1000,
            Some("L2"),
            Some(b3(1)),
        ),
    ]);
    let right = snap(vec![
        dir_entry("node_modules", 1000, Some("R1")),
        file_entry(
            "node_modules/pkg/index.js",
            20,
            1000,
            Some("R2"),
            Some(b3(1)),
        ),
    ]);
    let baseline = base_map(vec![
        base_dir("node_modules", 1000, Some("L1"), Some("R1")),
        base_file(
            "node_modules/pkg/index.js",
            20,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(1)),
        ),
    ]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/node_modules/**".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert!(
        res.actions.is_empty(),
        "excluded baseline dirs/files must never generate Delete, got {} actions",
        res.actions.len()
    );
    assert_eq!(
        decision_for(&res, "node_modules").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert_eq!(
        decision_for(&res, "node_modules/pkg/index.js").reason,
        DecisionReason::ExcludedByUserFilter
    );
}

#[test]
fn step0_cross_side_size_boundary_protection() {
    let left = snap(vec![
        // Grew past max_size = 1000 after being in baseline at 500
        file_entry("grew.bin", 2_000, 2000, Some("L1"), Some(b3(2))),
        // Both sides + baseline out of range -> clean ExcludedByUserFilter (no issue)
        file_entry("always_huge.bin", 5_000, 1000, Some("L2"), Some(b3(3))),
        // Shrank below min_size = 100 on Right while in range on Left
        file_entry("shrank.bin", 200, 1000, Some("L3"), Some(b3(4))),
    ]);
    let right = snap(vec![
        file_entry("grew.bin", 500, 1000, Some("R1"), Some(b3(1))),
        file_entry("always_huge.bin", 5_000, 1000, Some("R2"), Some(b3(3))),
        file_entry("shrank.bin", 50, 2000, Some("R3"), Some(b3(5))),
    ]);
    let baseline = base_map(vec![
        base_file("grew.bin", 500, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file(
            "always_huge.bin",
            5_000,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(3)),
        ),
    ]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        filters: FilterRules {
            min_size: Some(100),
            max_size: Some(1_000),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);
    assert_empty(&res.actions);

    assert_eq!(
        decision_for(&res, "always_huge.bin").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert_empty(&decision_for(&res, "always_huge.bin").issue_indices);

    let grew_dec = decision_for(&res, "grew.bin");
    assert_eq!(
        grew_dec.reason,
        DecisionReason::ExcludedBySizeBoundaryMismatch
    );
    assert_eq!(grew_dec.issue_indices.len(), 1);
    let grew_issue = &res.issues[grew_dec.issue_indices[0]];
    assert_eq!(grew_issue.scope, IssueScope::Path);
    assert!(!grew_issue.can_be_overridden);
    assert_eq!(
        grew_issue.kind,
        PlanIssueKind::SizeFilterBoundaryConflict {
            path: rp("grew.bin"),
            left_size: Some(2_000),
            right_size: Some(500),
        }
    );

    let shrank_dec = decision_for(&res, "shrank.bin");
    assert_eq!(
        shrank_dec.reason,
        DecisionReason::ExcludedBySizeBoundaryMismatch
    );
    assert_eq!(
        res.issues[shrank_dec.issue_indices[0]].kind,
        PlanIssueKind::SizeFilterBoundaryConflict {
            path: rp("shrank.bin"),
            left_size: Some(200),
            right_size: Some(50),
        }
    );
}

#[test]
fn step0_size_fails_on_all_file_sides_with_non_file_entry_is_plain_user_filter() {
    // §6.1.3: a file failing `min_size`/`max_size` on EVERY side where it is present as a
    // `File` is a benign `ExcludedByUserFilter` — a `Directory` occupying the path on the
    // other side must NOT force a blocking `SizeFilterBoundaryConflict` PlanIssue.
    let left = snap(vec![file_entry(
        "big.bin",
        5_000,
        1000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right = snap(vec![dir_entry("big.bin", 1000, Some("R1"))]);
    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        filters: FilterRules {
            max_size: Some(1_000),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &base_map(vec![]), &caps, &caps, &cfg);
    assert_empty(&res.actions);
    assert_empty(&res.issues);
    assert_eq!(
        decision_for(&res, "big.bin").reason,
        DecisionReason::ExcludedByUserFilter
    );
}

#[test]
fn step0_unreadable_directory_subtree_barrier_blocks_all_descendants_i10() {
    let mut left = snap(vec![
        dir_entry("Public", 1000, Some("Lpub")),
        file_entry("Public/ok.txt", 10, 1000, Some("L1"), Some(b3(1))),
    ]);
    left.issues.push(ScanIssue::PermissionDenied {
        path: rp("Private"),
        is_directory: true,
        message: "EACCES".to_owned(),
    });
    // Also test non-directory permission denied, normalization collision, and invalid local path.
    left.issues.push(ScanIssue::PermissionDenied {
        path: rp("locked.txt"),
        is_directory: false,
        message: "EACCES file".to_owned(),
    });
    left.issues.push(ScanIssue::NormalizationCollision {
        normalized_path: rp("Caf\u{00e9}"),
        raw_names: vec!["Caf\u{00e9}".to_owned(), "Cafe\u{0301}".to_owned()],
    });
    left.issues.push(ScanIssue::InvalidLocalPath {
        raw_path: "bad\u{fffd}name".to_owned(),
        reason: "non-UTF-8".to_owned(),
    });

    let right = snap(vec![
        dir_entry("Public", 1000, Some("Rpub")),
        file_entry("Public/ok.txt", 10, 1000, Some("R1"), Some(b3(1))),
        dir_entry("Private", 1000, Some("Rpriv")),
        file_entry("Private/secret.txt", 42, 1000, Some("R2"), Some(b3(2))),
        file_entry("Private/sub/deep.txt", 99, 1000, Some("R3"), Some(b3(3))),
        file_entry("locked.txt", 10, 1000, Some("R4"), Some(b3(4))),
        dir_entry("Caf\u{00e9}", 1000, Some("Rcafe")),
        file_entry("Caf\u{00e9}/menu.txt", 20, 1000, Some("R5"), Some(b3(5))),
    ]);

    let baseline = base_map(vec![
        base_dir("Public", 1000, Some("Lpub"), Some("Rpub")),
        base_file(
            "Public/ok.txt",
            10,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
        base_dir("Private", 1000, Some("Lpriv"), Some("Rpriv")),
        base_file(
            "Private/secret.txt",
            42,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(2)),
        ),
        base_file(
            "Private/sub/deep.txt",
            99,
            1000,
            Some("L3"),
            Some("R3"),
            Some(b3(3)),
        ),
        base_file("locked.txt", 10, 1000, Some("L4"), Some("R4"), Some(b3(4))),
        base_dir("Caf\u{00e9}", 1000, Some("Lcafe"), Some("Rcafe")),
        base_file(
            "Caf\u{00e9}/menu.txt",
            20,
            1000,
            Some("L5"),
            Some("R5"),
            Some(b3(5)),
        ),
    ]);

    let caps = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let res = run_plan(&left, &right, &baseline, &caps, &caps, &cfg);

    // ZERO deletes may be generated for Private/*, locked.txt, or Café/*!
    assert!(
        res.actions.is_empty(),
        "expected 0 actions, got {:?}",
        res.actions
    );

    for p in ["Private", "Private/secret.txt", "Private/sub/deep.txt"] {
        let dec = decision_for(&res, p);
        assert_eq!(dec.reason, DecisionReason::BlockedByUnreadableAncestor);
        assert_eq!(dec.issue_indices.len(), 1);
        let issue = &res.issues[dec.issue_indices[0]];
        assert_eq!(issue.scope, IssueScope::Subtree);
        assert!(!issue.can_be_overridden);
        assert!(matches!(
            &issue.kind,
            PlanIssueKind::SubtreeScanIncomplete {
                side: Side::Left,
                barrier_path,
                affected_path,
                ..
            } if barrier_path.as_str() == "Private" && affected_path.as_str() == p
        ));
    }

    assert_eq!(
        decision_for(&res, "locked.txt").reason,
        DecisionReason::BlockedByPlanIssue
    );
    assert_eq!(
        decision_for(&res, "Caf\u{00e9}").reason,
        DecisionReason::BlockedByPlanIssue
    );
    assert_eq!(
        decision_for(&res, "Caf\u{00e9}/menu.txt").reason,
        DecisionReason::BlockedByPlanIssue
    );
    assert!(res.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidLocalPath {
            side: Side::Left,
            ..
        }
    )));
}

#[test]
fn step0_symlink_policies_skip_and_preserve_if_supported() {
    let left = snap(vec![symlink_entry("link", "target.txt", 1000, Some("L1"))]);
    let right = EndpointSnapshot::default();
    let baseline = BaselineMap::new();
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();

    // Skip policy (default)
    let skip_plan = run_plan(
        &left,
        &right,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&skip_plan.actions);
    assert_empty(&skip_plan.issues);
    assert_eq!(
        decision_for(&skip_plan, "link").reason,
        DecisionReason::SymlinkSkippedByPolicy
    );

    // PreserveIfSupported when both sides support symlinks -> CreateSymlink
    let preserve_cfg = JobConfig {
        symlink_policy: SymlinkPolicy::PreserveIfSupported,
        ..JobConfig::default()
    };
    let ok_plan = run_plan(&left, &right, &baseline, &linux, &linux, &preserve_cfg);
    assert_eq!(ok_plan.actions.len(), 1);
    assert!(matches!(
        &ok_plan.actions[0],
        Action::CreateSymlink {
            side: Side::Right,
            path,
            target,
            ..
        } if path.as_str() == "link" && target == "target.txt"
    ));

    // PreserveIfSupported when Right does not support symlinks -> UnsupportedSymlink
    let blocked = run_plan(&left, &right, &baseline, &linux, &onedrive, &preserve_cfg);
    assert_empty(&blocked.actions);
    assert_eq!(blocked.issues.len(), 1);
    assert_eq!(
        blocked.issues[0].kind,
        PlanIssueKind::UnsupportedSymlink {
            target_side: Side::Right,
            path: rp("link"),
        }
    );
    assert!(!blocked.issues[0].can_be_overridden);

    // Stateful PreserveIfSupported against BaselineEntry.symlink_target:
    // - unchanged symlink -> unchanged_count
    // - retargeted symlink on Left -> CreateSymlink(Right, new_target)
    // - File -> Symlink type change -> PreReplaceDelete + CreateSymlink (grouped in Stage 1)
    let sym_base = base_map(vec![
        base_symlink("same_sym", "a.txt", 1000, Some("L1"), Some("R1")),
        base_symlink("retarget_sym", "old.txt", 1000, Some("L2"), Some("R2")),
        base_file("file_to_sym", 10, 1000, Some("L3"), Some("R3"), Some(b3(3))),
    ]);
    let sym_left = snap(vec![
        symlink_entry("same_sym", "a.txt", 1000, Some("L1")),
        symlink_entry("retarget_sym", "new.txt", 2000, Some("L2")),
        symlink_entry("file_to_sym", "pointed.txt", 2000, Some("L3s")),
    ]);
    let sym_right = snap(vec![
        symlink_entry("same_sym", "a.txt", 1000, Some("R1")),
        symlink_entry("retarget_sym", "old.txt", 1000, Some("R2")),
        file_entry("file_to_sym", 10, 1000, Some("R3"), None),
    ]);
    let sym_res = run_plan(
        &sym_left,
        &sym_right,
        &sym_base,
        &linux,
        &linux,
        &preserve_cfg,
    );
    assert_eq!(sym_res.unchanged_count, 1);
    assert!(sym_res.actions.iter().any(|a| matches!(
        a,
        Action::CreateSymlink { side: Side::Right, path, target, expected_target, action_group_id: None }
            if path.as_str() == "retarget_sym" && target == "new.txt" && expected_target.exists
    )));
    // File -> Symlink executes PreReplaceDelete immediately followed by CreateSymlink in Stage 1.
    let f2s_del = sym_res
        .actions
        .iter()
        .position(|a| matches!(
            a,
            Action::Delete { side: Side::Right, path, kind: EntryKind::File, pre_replace: true, .. }
                if path.as_str() == "file_to_sym"
        ))
        .expect("file_to_sym should have PreReplaceDelete");
    let f2s_gid = sym_res.actions[f2s_del]
        .action_group_id()
        .unwrap()
        .to_owned();
    assert!(matches!(
        &sym_res.actions[f2s_del + 1],
        Action::CreateSymlink { side: Side::Right, path, target, expected_target, action_group_id: Some(gid) }
            if path.as_str() == "file_to_sym" && target == "pointed.txt" && !expected_target.exists && gid == &f2s_gid
    ));
}

// ---------------------------------------------------------------------------
// 3. Step 1A — Strict CompareOutcome Semantics & Invariant I7
// ---------------------------------------------------------------------------

#[test]
fn compare_hash_if_available_fast_path_and_file_id_churn_two_pass() {
    let linux = EndpointCapabilities::linux_ext4();
    let base = base_map(vec![
        base_file("same.txt", 100, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file(
            "churned.txt",
            100,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(2)),
        ),
    ]);

    // Pass 1: local scan returns hash: None; `same.txt` matches baseline metadata fast-path,
    // while `churned.txt` changed file_id (editor atomic save) -> must request Blake3 hash ONLY for churned.txt.
    let left_p1 = snap(vec![
        file_entry("same.txt", 100, 1000, Some("L1"), None),
        file_entry("churned.txt", 100, 1000, Some("L2_new"), None),
    ]);
    let right_p1 = snap(vec![
        file_entry("same.txt", 100, 1000, Some("R1"), None),
        file_entry("churned.txt", 100, 1000, Some("R2"), None),
    ]);
    let cfg = JobConfig::default();

    let plan1 = run_plan(&left_p1, &right_p1, &base, &linux, &linux, &cfg);
    assert_eq!(plan1.unchanged_count, 1);
    assert_empty(&plan1.actions);
    assert_eq!(
        plan1.hash_requests,
        vec![(Side::Left, rp("churned.txt"), HashAlgorithm::Blake3)]
    );
    assert_eq!(
        decision_for(&plan1, "churned.txt").reason,
        DecisionReason::NeedsHashComparison
    );

    // Pass 2: runner populates Blake3 hash matching baseline -> RefreshFileIdOnly!
    let left_p2 = snap(vec![
        file_entry("same.txt", 100, 1000, Some("L1"), None),
        file_entry("churned.txt", 100, 1000, Some("L2_new"), Some(b3(2))),
    ]);
    let plan2 = run_plan(&left_p2, &right_p1, &base, &linux, &linux, &cfg);
    assert_empty(&plan2.hash_requests);
    assert_eq!(plan2.unchanged_count, 1);
    assert_eq!(
        plan2.actions,
        vec![Action::RefreshFileIdOnly {
            path: rp("churned.txt")
        }]
    );
    assert_eq!(
        decision_for(&plan2, "churned.txt").reason,
        DecisionReason::UnchangedFileIdRefreshed
    );
}

#[test]
fn compare_mismatched_hash_algorithms_never_silently_report_equal_i7() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();

    let a = file_entry("doc.bin", 100, 1000, Some("L1"), Some(b3(1)));
    let b = file_entry("doc.bin", 100, 1000, Some("R1"), Some(qx('A')));

    // Case 1: Local <-> OneDrive have common hash QuickXor -> NeedsCommonHash { QuickXor }.
    let ctx_common = CompareContext::new(&linux, &onedrive, CompareMethod::HashIfAvailable);
    assert_eq!(
        compare_entries(&a, &b, &ctx_common, false),
        CompareOutcome::NeedsCommonHash {
            target_alg: HashAlgorithm::QuickXor
        }
    );

    // Case 2: Disjoint supported hashes (no common algorithm) with mismatched pre-fetched hashes ->
    // MUST return UnknownHashUnavailable (NEVER silently fall back to mtime and return Equal!).
    let mut only_b3 = EndpointCapabilities::linux_ext4();
    only_b3.supported_hashes = vec![HashAlgorithm::Blake3];
    let mut only_qx = EndpointCapabilities::onedrive_business();
    only_qx.supported_hashes = vec![HashAlgorithm::QuickXor];
    let ctx_disjoint = CompareContext::new(&only_b3, &only_qx, CompareMethod::HashIfAvailable);
    assert_eq!(
        compare_entries(&a, &b, &ctx_disjoint, false),
        CompareOutcome::UnknownHashUnavailable
    );

    // Case 3: Genuine no-common-hash pair where one side has hash: None (SMB <-> OneDrive) ->
    // allowed to fall back to mtime under HashIfAvailable, but NEVER under ContentHashAlways!
    let smb = EndpointCapabilities::smb_nas();
    let a_no_hash = file_entry("doc.bin", 100, 1000, None, None);
    let ctx_smb_avail = CompareContext::new(&smb, &onedrive, CompareMethod::HashIfAvailable);
    assert_eq!(
        compare_entries(&a_no_hash, &b, &ctx_smb_avail, false),
        CompareOutcome::Equal
    );
    let ctx_smb_strict = CompareContext::new(&smb, &onedrive, CompareMethod::ContentHashAlways);
    assert_eq!(
        compare_entries(&a_no_hash, &b, &ctx_smb_strict, false),
        CompareOutcome::UnknownHashUnavailable
    );
}

#[test]
fn compare_fat32_2000ms_granularity_and_ctag_missing_rule_i7() {
    let linux = EndpointCapabilities::linux_ext4();
    let fat32 = EndpointCapabilities::fat32_usb();
    let ctx = CompareContext::new(&linux, &fat32, CompareMethod::TimeAndSize);

    let a = file_entry("photo.jpg", 500, 10_000, None, None);
    let b_within = file_entry("photo.jpg", 500, 12_000, None, None);
    let b_outside = file_entry("photo.jpg", 500, 12_001, None, None);
    assert_eq!(
        compare_entries(&a, &b_within, &ctx, false),
        CompareOutcome::Equal
    );
    assert_eq!(
        compare_entries(&a, &b_outside, &ctx, false),
        CompareOutcome::Different
    );

    // Same-side cTag rule: matching Some(ctag) -> Equal; None NEVER implies Equal!
    let mut base = base_file("od.bin", 500, 10_000, None, None, None);
    base.right_ctag = Some("ctag-1".to_owned());

    let mut r_same_ctag = file_entry("od.bin", 500, 99_999, None, None);
    r_same_ctag.ctag = Some("ctag-1".to_owned());
    assert_eq!(
        compare_with_baseline(Side::Right, &r_same_ctag, &base, &ctx),
        CompareOutcome::Equal
    );

    let r_missing_ctag = file_entry("od.bin", 500, 99_999, None, None); // ctag = None, mtime differs
    assert_eq!(
        compare_with_baseline(Side::Right, &r_missing_ctag, &base, &ctx),
        CompareOutcome::Different
    );

    // Extreme i64 mtime values never overflow.
    let min_e = file_entry("min.bin", 1, i64::MIN, None, None);
    let max_e = file_entry("min.bin", 1, i64::MAX, None, None);
    assert_eq!(
        compare_entries(&min_e, &max_e, &ctx, false),
        CompareOutcome::Different
    );
}

#[test]
fn compare_content_hash_always_never_fast_paths_against_baseline() {
    let linux = EndpointCapabilities::linux_ext4();
    let left = snap(vec![file_entry("a.txt", 10, 1000, Some("L1"), None)]);
    let right = snap(vec![file_entry("a.txt", 10, 1000, Some("R1"), None)]);
    let baseline = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let cfg = JobConfig {
        compare_method: CompareMethod::ContentHashAlways,
        ..JobConfig::default()
    };

    let p1 = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);
    assert_empty(&p1.actions);
    assert_eq!(p1.unchanged_count, 0);
    assert_eq!(
        p1.hash_requests,
        vec![
            (Side::Left, rp("a.txt"), HashAlgorithm::Blake3),
            (Side::Right, rp("a.txt"), HashAlgorithm::Blake3),
        ]
    );

    // If baseline.hash is None under ContentHashAlways, report HashUnavailable (never loop or fall back).
    let baseline_no_hash = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        None,
    )]);
    let p_err = run_plan(&left, &right, &baseline_no_hash, &linux, &linux, &cfg);
    assert_empty(&p_err.actions);
    assert_empty(&p_err.hash_requests);
    assert!(matches!(
        &p_err.issues[0].kind,
        PlanIssueKind::HashUnavailable { path, .. } if path.as_str() == "a.txt"
    ));
}

// ---------------------------------------------------------------------------
// 4. Exhaustive Table 6.3a, Table 6.3b, Table 6.3c & ConflictPolicy Tests
// ---------------------------------------------------------------------------

#[test]
fn table_6_3a_two_way_no_baseline_exhaustive() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let left = snap(vec![
        file_entry("only_left.txt", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("both_equal.txt", 10, 1000, Some("L2"), Some(b3(2))),
        file_entry("both_diff.txt", 10, 1000, Some("L3"), Some(b3(3))),
        file_entry("type_mismatch", 10, 1000, Some("L4"), Some(b3(4))),
        file_entry("need_hash.txt", 10, 1000, Some("L5"), None),
    ]);
    let right = snap(vec![
        file_entry("only_right.txt", 10, 1000, Some("R1"), Some(b3(9))),
        file_entry("both_equal.txt", 10, 1000, Some("R2"), Some(b3(2))),
        file_entry("both_diff.txt", 10, 2000, Some("R3"), Some(b3(8))),
        dir_entry("type_mismatch", 1000, Some("R4")),
        file_entry("need_hash.txt", 10, 1000, Some("R5"), None),
    ]);

    let res = run_plan(&left, &right, &BaselineMap::new(), &linux, &linux, &cfg);

    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, expected_target, .. }
            if path.as_str() == "only_left.txt" && !expected_target.exists
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, expected_target, .. }
            if path.as_str() == "only_right.txt" && !expected_target.exists
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::RecordBaselineOnly { path } if path.as_str() == "both_equal.txt"
    )));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "both_diff.txt" && c.kind == ConflictKind::BothCreatedDifferent
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "type_mismatch"
            && c.kind
                == ConflictKind::TypeMismatch {
                    left_kind: EntryKind::File,
                    right_kind: EntryKind::Directory,
                }
    }));
    assert_eq!(
        res.hash_requests,
        vec![
            (Side::Left, rp("need_hash.txt"), HashAlgorithm::Blake3),
            (Side::Right, rp("need_hash.txt"), HashAlgorithm::Blake3),
        ]
    );
}

#[test]
fn table_6_3b_two_way_with_baseline_exhaustive() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_file(
            "unchanged.txt",
            10,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
        base_file("mod_l.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(2))),
        base_file("mod_r.txt", 10, 1000, Some("L3"), Some("R3"), Some(b3(3))),
        base_file("del_l.txt", 10, 1000, Some("L4"), Some("R4"), Some(b3(4))),
        base_file("del_r.txt", 10, 1000, Some("L5"), Some("R5"), Some(b3(5))),
        base_file(
            "del_both.txt",
            10,
            1000,
            Some("L6"),
            Some("R6"),
            Some(b3(6)),
        ),
        base_file(
            "both_mod_eq.txt",
            10,
            1000,
            Some("L7"),
            Some("R7"),
            Some(b3(7)),
        ),
        base_file(
            "both_mod_diff.txt",
            10,
            1000,
            Some("L8"),
            Some("R8"),
            Some(b3(8)),
        ),
        base_file(
            "mod_l_del_r.txt",
            10,
            1000,
            Some("L9"),
            Some("R9"),
            Some(b3(9)),
        ),
        base_file(
            "del_l_mod_r.txt",
            10,
            1000,
            Some("L10"),
            Some("R10"),
            Some(b3(10)),
        ),
        base_file("f2d_l", 10, 1000, Some("L11"), Some("R11"), Some(b3(11))),
        base_dir("d2f_r", 1000, Some("L12"), Some("R12")),
        base_file(
            "tc_both_eq",
            10,
            1000,
            Some("L13"),
            Some("R13"),
            Some(b3(13)),
        ),
        base_file(
            "tc_l_mod_r",
            10,
            1000,
            Some("L14"),
            Some("R14"),
            Some(b3(14)),
        ),
        base_file(
            "tc_l_del_r",
            10,
            1000,
            Some("L15"),
            Some("R15"),
            Some(b3(15)),
        ),
    ]);

    let left = snap(vec![
        file_entry("unchanged.txt", 10, 1000, Some("L1"), None),
        file_entry("mod_l.txt", 12, 2000, Some("L2"), Some(b3(22))),
        file_entry("mod_r.txt", 10, 1000, Some("L3"), None),
        // del_l.txt absent on Left
        file_entry("del_r.txt", 10, 1000, Some("L5"), None),
        // del_both.txt absent on both
        file_entry("both_mod_eq.txt", 15, 2000, Some("L7"), Some(b3(77))),
        file_entry("both_mod_diff.txt", 15, 2000, Some("L8"), Some(b3(81))),
        file_entry("mod_l_del_r.txt", 15, 2000, Some("L9"), Some(b3(91))),
        // del_l_mod_r.txt absent on Left
        dir_entry("f2d_l", 2000, Some("L11_d")),
        dir_entry("d2f_r", 1000, Some("L12")),
        dir_entry("tc_both_eq", 2000, Some("L13_d")),
        dir_entry("tc_l_mod_r", 2000, Some("L14_d")),
        dir_entry("tc_l_del_r", 2000, Some("L15_d")),
    ]);

    let right = snap(vec![
        file_entry("unchanged.txt", 10, 1000, Some("R1"), None),
        file_entry("mod_l.txt", 10, 1000, Some("R2"), None),
        file_entry("mod_r.txt", 12, 2000, Some("R3"), Some(b3(33))),
        file_entry("del_l.txt", 10, 1000, Some("R4"), None),
        // del_r.txt absent on Right
        // del_both.txt absent on both
        file_entry("both_mod_eq.txt", 15, 2100, Some("R7"), Some(b3(77))),
        file_entry("both_mod_diff.txt", 16, 2100, Some("R8"), Some(b3(82))),
        // mod_l_del_r.txt absent on Right
        file_entry("del_l_mod_r.txt", 15, 2000, Some("R10"), Some(b3(101))),
        file_entry("f2d_l", 10, 1000, Some("R11"), None),
        file_entry("d2f_r", 30, 2000, Some("R12_f"), Some(b3(120))),
        dir_entry("tc_both_eq", 2100, Some("R13_d")),
        file_entry("tc_l_mod_r", 18, 2100, Some("R14"), Some(b3(141))),
        // tc_l_del_r absent on Right
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);

    // UnchangedBothSides summarized via unchanged_count, omitted from decisions by default.
    assert_eq!(res.unchanged_count, 1);
    assert!(
        res.decisions
            .iter()
            .all(|d| d.path.as_str() != "unchanged.txt")
    );

    // Modified -> Copy
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, expected_target, .. }
            if path.as_str() == "mod_l.txt" && expected_target.exists
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, expected_target, .. }
            if path.as_str() == "mod_r.txt" && expected_target.exists
    )));

    // Deleted -> Delete
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, pre_replace: false, .. }
            if path.as_str() == "del_l.txt"
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Left, path, pre_replace: false, .. }
            if path.as_str() == "del_r.txt"
    )));

    // Deleted on both -> ForgetBaseline
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::ForgetBaseline { path } if path.as_str() == "del_both.txt"
    )));

    // Both modified/type-changed identically -> RecordBaselineOnly
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::RecordBaselineOnly { path } if path.as_str() == "both_mod_eq.txt"
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::RecordBaselineOnly { path } if path.as_str() == "tc_both_eq"
    )));

    // File -> Dir uses PreReplaceDelete + CreateDir sharing action_group_id
    let f2d_del = res.actions.iter().find_map(|a| match a {
        Action::Delete {
            side: Side::Right,
            path,
            pre_replace: true,
            action_group_id: Some(gid),
            ..
        } if path.as_str() == "f2d_l" => Some(gid.clone()),
        _ => None,
    });
    let f2d_gid = f2d_del.expect("f2d_l should have PreReplaceDelete");
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { side: Side::Right, path, action_group_id: Some(gid) }
            if path.as_str() == "f2d_l" && gid == &f2d_gid
    )));

    // Dir -> File uses ReplaceSubtree + Copy sharing action_group_id consecutively
    let d2f_idx = res
        .actions
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::ReplaceSubtree { target_side: Side::Left, path, .. }
                    if path.as_str() == "d2f_r"
            )
        })
        .expect("d2f_r should have ReplaceSubtree");
    let d2f_gid = res.actions[d2f_idx].action_group_id().unwrap().to_owned();
    assert!(matches!(
        &res.actions[d2f_idx + 1],
        Action::Copy {
            from: Side::Right,
            to: Side::Left,
            path,
            expected_target,
            action_group_id: Some(gid),
        } if path.as_str() == "d2f_r" && !expected_target.exists && gid == &d2f_gid
    ));

    // Conflicts
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "both_mod_diff.txt" && c.kind == ConflictKind::BothModified
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "mod_l_del_r.txt"
            && c.kind
                == ConflictKind::ModifyDelete {
                    modified_side: Side::Left,
                }
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "del_l_mod_r.txt"
            && c.kind
                == ConflictKind::ModifyDelete {
                    modified_side: Side::Right,
                }
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "tc_l_mod_r"
            && c.kind
                == ConflictKind::TypeMismatch {
                    left_kind: EntryKind::Directory,
                    right_kind: EntryKind::File,
                }
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "tc_l_del_r"
            && c.kind
                == ConflictKind::ModifyDelete {
                    modified_side: Side::Left,
                }
    }));
}

#[test]
fn table_6_3c_mirror_and_update_modes_exhaustive() {
    let linux = EndpointCapabilities::linux_ext4();

    // --- Mirror mode ---
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        ..JobConfig::default()
    };
    let left_m = snap(vec![
        file_entry("create.txt", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("equal_no_base.txt", 10, 1000, Some("L2"), Some(b3(2))),
        file_entry("equal_with_base.txt", 10, 1000, Some("L3"), None),
        file_entry("diff.txt", 10, 1000, Some("L4"), Some(b3(4))),
        file_entry("type_swap", 10, 1000, Some("L5"), Some(b3(5))),
    ]);
    let right_m = snap(vec![
        file_entry("equal_no_base.txt", 10, 1000, Some("R2"), Some(b3(2))),
        file_entry("equal_with_base.txt", 10, 1000, Some("R3"), None),
        file_entry("diff.txt", 20, 5000, Some("R4"), Some(b3(40))), // newer on Right, still overwritten in Mirror!
        dir_entry("type_swap", 1000, Some("R5")),
        file_entry("type_swap/child.txt", 5, 1000, Some("R5c"), Some(b3(55))),
        file_entry("extra.txt", 30, 1000, Some("R6"), Some(b3(6))),
    ]);
    let base_m = base_map(vec![base_file(
        "equal_with_base.txt",
        10,
        1000,
        Some("L3"),
        Some("R3"),
        Some(b3(3)),
    )]);

    let res_m = run_plan(&left_m, &right_m, &base_m, &linux, &linux, &mirror_cfg);
    assert_eq!(res_m.unchanged_count, 1); // equal_with_base fast-pathed!
    assert!(res_m.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, expected_target, .. }
            if path.as_str() == "create.txt" && !expected_target.exists
    )));
    assert!(res_m.actions.iter().any(|a| matches!(
        a,
        Action::RecordBaselineOnly { path } if path.as_str() == "equal_no_base.txt"
    )));
    assert!(res_m.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, expected_target, .. }
            if path.as_str() == "diff.txt" && expected_target.exists
    )));
    assert!(res_m.actions.iter().any(|a| matches!(
        a,
        Action::ReplaceSubtree {
            target_side: Side::Right,
            path,
            descendants_deepest_first,
            ..
        } if path.as_str() == "type_swap" && descendants_deepest_first.len() == 1
    )));
    assert!(res_m.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, .. } if path.as_str() == "extra.txt"
    )));

    // --- Update mode ---
    let fat32 = EndpointCapabilities::fat32_usb(); // tol = 2000ms
    let update_cfg = JobConfig {
        mode: SyncMode::Update,
        ..JobConfig::default()
    };
    let left_u = snap(vec![
        file_entry("new.txt", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("equal.txt", 10, 1000, Some("L2"), Some(b3(2))),
        file_entry("left_newer.txt", 10, 5000, Some("L3"), Some(b3(3))),
        file_entry("ambiguous_tol.txt", 10, 3000, Some("L4"), Some(b3(4))), // only 2000ms > Right (within tol!)
        file_entry("right_newer.txt", 10, 1000, Some("L5"), Some(b3(5))),
        dir_entry("type_conflict", 5000, Some("L6")),
        file_entry(
            "type_conflict/child.txt",
            10,
            5000,
            Some("L6c"),
            Some(b3(6)),
        ),
    ]);
    let right_u = snap(vec![
        file_entry("equal.txt", 10, 1000, Some("R2"), Some(b3(2))),
        file_entry("left_newer.txt", 20, 1000, Some("R3"), Some(b3(30))),
        file_entry("ambiguous_tol.txt", 20, 1000, Some("R4"), Some(b3(40))),
        file_entry("right_newer.txt", 20, 5000, Some("R5"), Some(b3(50))),
        file_entry("type_conflict", 20, 1000, Some("R6"), Some(b3(60))),
        file_entry("only_right.txt", 30, 1000, Some("R7"), Some(b3(7))),
    ]);

    let res_u = run_plan(
        &left_u,
        &right_u,
        &BaselineMap::new(),
        &linux,
        &fat32,
        &update_cfg,
    );
    // NEVER emits Delete or ReplaceSubtree in Update mode!
    assert!(
        !res_u
            .actions
            .iter()
            .any(|a| matches!(a, Action::Delete { .. } | Action::ReplaceSubtree { .. }))
    );
    assert!(res_u.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. } if path.as_str() == "new.txt"
    )));
    assert!(res_u.actions.iter().any(|a| matches!(
        a,
        Action::RecordBaselineOnly { path } if path.as_str() == "equal.txt"
    )));
    assert!(res_u.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "left_newer.txt"
    )));
    // Ambiguous within tolerance & right newer & right-only must all be UpdateSkippedDestructive!
    assert_eq!(
        decision_for(&res_u, "ambiguous_tol.txt").reason,
        DecisionReason::UpdateSkippedDestructive
    );
    assert_eq!(
        decision_for(&res_u, "right_newer.txt").reason,
        DecisionReason::UpdateSkippedDestructive
    );
    assert_eq!(
        decision_for(&res_u, "only_right.txt").reason,
        DecisionReason::UpdateSkippedDestructive
    );
    // Type mismatch emits UpdateTypeConflict AND blocks child Copy into Right's File!
    assert!(res_u.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::UpdateTypeConflict {
            path,
            left_kind: EntryKind::Directory,
            right_kind: EntryKind::File,
        } if path.as_str() == "type_conflict"
    )));
    assert!(
        !res_u
            .actions
            .iter()
            .any(|a| a.primary_path().as_str() == "type_conflict/child.txt")
    );
    assert_eq!(
        decision_for(&res_u, "type_conflict/child.txt").reason,
        DecisionReason::BlockedByPlanIssue
    );
}

#[test]
fn conflict_policy_prefer_left_right_and_newer_mtime() {
    let linux = EndpointCapabilities::linux_ext4();
    let fat32 = EndpointCapabilities::fat32_usb(); // tol = 2000ms

    let baseline = base_map(vec![
        base_file("tie.txt", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file("clear.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(2))),
        base_file("mod_del.txt", 10, 1000, Some("L3"), Some("R3"), Some(b3(3))),
    ]);
    let left = snap(vec![
        file_entry("tie.txt", 12, 3000, Some("L1"), Some(b3(11))),
        file_entry("clear.txt", 12, 8000, Some("L2"), Some(b3(21))),
        file_entry("mod_del.txt", 12, 5000, Some("L3"), Some(b3(31))),
    ]);
    let right = snap(vec![
        file_entry("tie.txt", 14, 4500, Some("R1"), Some(b3(12))), // within 2000ms tol -> tie!
        file_entry("clear.txt", 14, 3000, Some("R2"), Some(b3(22))),
        // mod_del.txt deleted on Right
    ]);

    // PreferNewerMtime: clear.txt -> Left wins; tie.txt & mod_del.txt -> MarkForReview!
    let newer_cfg = JobConfig {
        conflict_policy: ConflictPolicy::PreferNewerMtime,
        ..JobConfig::default()
    };
    let res_newer = run_plan(&left, &right, &baseline, &linux, &fat32, &newer_cfg);
    assert!(res_newer.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. } if path.as_str() == "clear.txt"
    )));
    assert_eq!(
        decision_for(&res_newer, "clear.txt").reason,
        DecisionReason::ConflictResolvedByPolicy(ConflictPolicy::PreferNewerMtime)
    );
    assert!(
        res_newer
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "tie.txt")
    );
    assert!(
        res_newer
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "mod_del.txt")
    );

    // PreferRight on ModifyDelete (Right deleted, Left modified) -> Delete Left!
    let pref_right_cfg = JobConfig {
        conflict_policy: ConflictPolicy::PreferRight,
        ..JobConfig::default()
    };
    let res_pr = run_plan(&left, &right, &baseline, &linux, &linux, &pref_right_cfg);
    assert_empty(&res_pr.conflicts);
    assert!(res_pr.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Left, path, .. } if path.as_str() == "mod_del.txt"
    )));
}

#[test]
fn conflict_policy_keep_both_rename_dotfiles_ties_collisions_truncation_and_dirs() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    // 1. Tie selects Right as loser; dotfile keeps full name as stem (no leading space);
    //    existing conflict path disambiguates with -2; ModifyDelete re-propagates without rename.
    let baseline = base_map(vec![base_file(
        "mod_del.txt",
        10,
        1000,
        Some("Lmd"),
        Some("Rmd"),
        Some(b3(9)),
    )]);
    let left = snap(vec![
        file_entry(".gitignore", 10, 5000, Some("L1"), Some(b3(1))),
        file_entry("doc.txt", 10, 5000, Some("L2"), Some(b3(2))),
        // Pre-occupy the first generated conflict name to test -2 disambiguation!
        file_entry(
            "doc (conflict 2026-12-03 15-44-42 right).txt",
            5,
            1000,
            Some("L3"),
            Some(b3(3)),
        ),
        // Left strictly older -> Left is loser!
        file_entry("older_left.txt", 10, 1000, Some("L4"), Some(b3(4))),
        file_entry("mod_del.txt", 20, 6000, Some("Lmd"), Some(b3(99))),
    ]);
    let right = snap(vec![
        file_entry(".gitignore", 15, 5000, Some("R1"), Some(b3(11))), // tie -> right loses
        file_entry("doc.txt", 15, 5000, Some("R2"), Some(b3(22))),    // tie -> right loses
        file_entry(
            "doc (conflict 2026-12-03 15-44-42 right).txt",
            5,
            1000,
            Some("R3"),
            Some(b3(3)),
        ),
        file_entry("older_left.txt", 15, 9000, Some("R4"), Some(b3(44))), // right newer -> left loses
                                                                          // mod_del.txt deleted on Right
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &onedrive, &cfg);
    assert_empty(&res.conflicts);
    assert_empty(&res.issues);

    // Dotfile rename: ".gitignore (conflict 2026-12-03 15-44-42 right)" (no leading space!)
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == ".gitignore"
                && to.as_str() == ".gitignore (conflict 2026-12-03 15-44-42 right)"
    )));
    // Collision disambiguation: "-2"
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "doc.txt"
                && to.as_str() == "doc (conflict 2026-12-03 15-44-42 right)-2.txt"
    )));
    // Older Left loses -> moved on Left and copied Left -> Right
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Left, from, to, .. }
            if from.as_str() == "older_left.txt"
                && to.as_str() == "older_left (conflict 2026-12-03 15-44-42 left).txt"
    )));
    // ModifyDelete re-propagates without renaming
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "mod_del.txt"
    )));

    // 2. Truncation of long stem to fit max_component_len (255) on OneDrive
    let long_name = format!("{}.txt", "a".repeat(240));
    let left_long = snap(vec![file_entry(
        &long_name,
        10,
        5000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right_long = snap(vec![file_entry(
        &long_name,
        15,
        1000,
        Some("R1"),
        Some(b3(2)),
    )]);
    let res_long = run_plan(
        &left_long,
        &right_long,
        &BaselineMap::new(),
        &linux,
        &onedrive,
        &cfg,
    );
    assert_empty(&res_long.conflicts);
    assert_empty(&res_long.issues);
    let moved_to = res_long
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Move { to, .. } => Some(to.clone()),
            _ => None,
        })
        .expect("long stem should truncate cleanly");
    assert!(moved_to.file_name().len() <= 255);
    assert_eq!(moved_to.stem_and_extension().1, Some("txt"));

    // 3. Impossible truncation (parent path already 380 chars on OneDrive 400-char limit)
    //    -> fall back to MarkForReview + InvalidRemoteName!
    let deep_parent = format!("{}/{}", "d".repeat(190), "e".repeat(189)); // 380 chars
    let too_deep_file = format!("{deep_parent}/f.txt");
    let left_deep = snap(vec![file_entry(
        &too_deep_file,
        10,
        5000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right_deep = snap(vec![file_entry(
        &too_deep_file,
        15,
        1000,
        Some("R1"),
        Some(b3(2)),
    )]);
    let res_deep = run_plan(
        &left_deep,
        &right_deep,
        &BaselineMap::new(),
        &linux,
        &onedrive,
        &cfg,
    );
    assert_eq!(res_deep.conflicts.len(), 1);
    assert_empty(&res_deep.actions);
    assert!(res_deep.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidRemoteName {
            target_side: Side::Right,
            ..
        }
    )));

    // 4. TypeMismatch where loser is Directory:
    //    - supports_dir_move == false -> fallback to MarkForReview
    //    - supports_dir_move == true  -> renames loser dir & remaps children to conflict_path!
    let left_tm = snap(vec![file_entry("proj", 10, 5000, Some("L1"), Some(b3(1)))]);
    let right_tm = snap(vec![
        dir_entry("proj", 1000, Some("R1")),
        file_entry("proj/child.txt", 20, 1000, Some("R2"), Some(b3(2))),
    ]);
    let mut no_dir_move = EndpointCapabilities::linux_ext4();
    no_dir_move.supports_dir_move = false;
    let res_no_dm = run_plan(
        &left_tm,
        &right_tm,
        &BaselineMap::new(),
        &linux,
        &no_dir_move,
        &cfg,
    );
    assert!(res_no_dm.conflicts.iter().any(|c| {
        c.path.as_str() == "proj"
            && c.kind
                == ConflictKind::TypeMismatch {
                    left_kind: EntryKind::File,
                    right_kind: EntryKind::Directory,
                }
    }));
    assert_empty(&res_no_dm.actions);

    let res_dm = run_plan(
        &left_tm,
        &right_tm,
        &BaselineMap::new(),
        &linux,
        &linux,
        &cfg,
    );
    assert_empty(&res_dm.conflicts);
    assert!(res_dm.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, .. }
            if from.as_str() == "proj"
                && to.as_str() == "proj (conflict 2026-12-03 15-44-42 right)"
    )));
    assert!(res_dm.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, .. }
            if path.as_str() == "proj (conflict 2026-12-03 15-44-42 right)/child.txt"
    )));
    assert!(!res_dm.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, .. }
            if path.as_str() == "proj/child.txt"
    )));
}

// ---------------------------------------------------------------------------
// 5. Step 2 — Ancestor/Descendant & ReplaceSubtree Safety (I10, I11)
// ---------------------------------------------------------------------------

#[test]
fn step2_dir_delete_vs_child_create_preserves_ancestors_and_recreates_on_deleting_side_i10() {
    let linux = EndpointCapabilities::linux_ext4();
    let baseline = base_map(vec![
        base_dir("dir", 1000, Some("Ld"), Some("Rd")),
        base_dir("dir/sub", 1000, Some("Ls"), Some("Rs")),
        base_file(
            "dir/sub/old.txt",
            10,
            1000,
            Some("Lo"),
            Some("Ro"),
            Some(b3(1)),
        ),
    ]);
    // Left deleted `dir/` completely; Right created `dir/sub/new.txt`.
    let left = EndpointSnapshot::default();
    let right = snap(vec![
        dir_entry("dir", 1000, Some("Rd")),
        dir_entry("dir/sub", 1000, Some("Rs")),
        file_entry("dir/sub/old.txt", 10, 1000, Some("Ro"), None),
        file_entry("dir/sub/new.txt", 25, 2000, Some("Rn"), Some(b3(2))),
    ]);

    let cfg = JobConfig {
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);

    // Neither `dir` nor `dir/sub` may be deleted on Right!
    assert!(!res.actions.iter().any(|a| matches!(
        a,
        Action::Delete {
            side: Side::Right,
            kind: EntryKind::Directory,
            ..
        }
    )));
    assert_eq!(
        decision_for(&res, "dir").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
    assert_eq!(
        decision_for(&res, "dir/sub").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );

    // Left gets CreateDir("dir") -> CreateDir("dir/sub") -> Copy("dir/sub/new.txt");
    // Right deletes only "dir/sub/old.txt".
    let pos_dir = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { side: Side::Left, path, .. } if path.as_str() == "dir"))
        .unwrap();
    let pos_sub = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { side: Side::Left, path, .. } if path.as_str() == "dir/sub"))
        .unwrap();
    let pos_copy = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Copy { from: Side::Right, to: Side::Left, path, .. } if path.as_str() == "dir/sub/new.txt"))
        .unwrap();
    let pos_del = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { side: Side::Right, path, .. } if path.as_str() == "dir/sub/old.txt"))
        .unwrap();
    assert!(pos_dir < pos_sub && pos_sub < pos_copy && pos_copy < pos_del);
}

#[test]
fn step2_replace_subtree_groups_clean_descendants_and_vetoes_on_target_edit_i11() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_dir("proj", 1000, Some("Lp"), Some("Rp")),
        base_dir("proj/sub", 1000, Some("Ls"), Some("Rs")),
        base_file(
            "proj/sub/a.txt",
            10,
            1000,
            Some("La"),
            Some("Ra"),
            Some(b3(1)),
        ),
    ]);

    // Case 1: Clean Dir -> File on Left, Right unchanged -> grouped ReplaceSubtree + Copy.
    let left_clean = snap(vec![file_entry("proj", 50, 2000, Some("Lpf"), Some(b3(9)))]);
    let right_clean = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        dir_entry("proj/sub", 1000, Some("Rs")),
        file_entry("proj/sub/a.txt", 10, 1000, Some("Ra"), None),
    ]);
    let res_clean = run_plan(&left_clean, &right_clean, &baseline, &linux, &linux, &cfg);
    assert_eq!(res_clean.actions.len(), 2);
    match &res_clean.actions[0] {
        Action::ReplaceSubtree {
            target_side: Side::Right,
            path,
            descendants_deepest_first,
            replacement_kind: EntryKind::File,
            action_group_id,
        } => {
            assert_eq!(path.as_str(), "proj");
            assert_eq!(
                descendants_deepest_first,
                &vec![
                    (rp("proj/sub/a.txt"), EntryKind::File),
                    (rp("proj/sub"), EntryKind::Directory),
                ]
            );
            assert_eq!(
                res_clean.actions[1].action_group_id(),
                Some(action_group_id.as_str())
            );
        }
        other => panic!("expected ReplaceSubtree, got {other:?}"),
    }

    // Case 2: Right modified `proj/sub/a.txt` -> VETO ReplaceSubtree -> DeleteModifySubtree!
    let right_edited = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        dir_entry("proj/sub", 1000, Some("Rs")),
        file_entry("proj/sub/a.txt", 99, 2500, Some("Ra"), Some(b3(88))),
    ]);
    let res_veto = run_plan(&left_clean, &right_edited, &baseline, &linux, &linux, &cfg);
    assert!(
        res_veto.actions.is_empty(),
        "vetoed subtree replacement must emit 0 actions"
    );
    assert!(res_veto.conflicts.iter().any(|c| {
        c.path.as_str() == "proj"
            && c.kind
                == ConflictKind::DeleteModifySubtree {
                    deleted_side: Side::Left,
                }
    }));
    assert_eq!(
        decision_for(&res_veto, "proj/sub").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
}

// ---------------------------------------------------------------------------
// 6. Step 3 — Strict File, Directory, Case-Only Rename & Replaced-Subtree Exclusion (I5, I11)
// ---------------------------------------------------------------------------

#[test]
fn step3_file_rename_unchanged_promotes_but_rename_plus_edit_never_loses_edits_i5() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_file(
            "clean_old.txt",
            100,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
        base_file(
            "edited_old.txt",
            100,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(2)),
        ),
    ]);
    let left = snap(vec![
        // Clean rename (same file_id, same size & mtime)
        file_entry("clean_new.txt", 100, 1000, Some("L1"), None),
        // Renamed AND modified (different size!) -> MUST NOT promote to standalone Move
        file_entry("edited_new.txt", 150, 2000, Some("L2"), Some(b3(22))),
    ]);
    let right = snap(vec![
        file_entry("clean_old.txt", 100, 1000, Some("R1"), None),
        file_entry("edited_old.txt", 100, 1000, Some("R2"), None),
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);

    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, case_only: false, .. }
            if from.as_str() == "clean_old.txt" && to.as_str() == "clean_new.txt"
    )));
    assert_eq!(
        decision_for(&res, "clean_new.txt").reason,
        DecisionReason::PromotedToFileMove
    );

    // `edited_old.txt` -> `edited_new.txt` degrades to Copy + Delete so edits are NEVER lost!
    assert!(!res.actions.iter().any(|a| matches!(
        a,
        Action::Move { from, .. } if from.as_str() == "edited_old.txt"
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "edited_new.txt"
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, .. } if path.as_str() == "edited_old.txt"
    )));
}

#[test]
fn step3_secondary_hash_fallback_strict_uniqueness_and_nonzero_size_i5() {
    let fat32 = EndpointCapabilities::fat32_usb(); // file_id: None
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_file("unique_old.bin", 50, 1000, None, None, Some(b3(1))),
        base_file("empty_old.bin", 0, 1000, None, None, Some(b3(2))),
        base_file("dup_old_1.bin", 50, 1000, None, None, Some(b3(3))),
        base_file("dup_old_2.bin", 50, 1000, None, None, Some(b3(3))),
    ]);
    let left = snap(vec![
        file_entry("unique_new.bin", 50, 1000, None, Some(b3(1))),
        file_entry("empty_new.bin", 0, 1000, None, Some(b3(2))),
        file_entry("dup_new_1.bin", 50, 1000, None, Some(b3(3))),
        file_entry("dup_new_2.bin", 50, 1000, None, Some(b3(3))),
    ]);
    let right = snap(vec![
        file_entry("unique_old.bin", 50, 1000, None, Some(b3(1))),
        file_entry("empty_old.bin", 0, 1000, None, Some(b3(2))),
        file_entry("dup_old_1.bin", 50, 1000, None, Some(b3(3))),
        file_entry("dup_old_2.bin", 50, 1000, None, Some(b3(3))),
    ]);

    let res = run_plan(&left, &right, &baseline, &fat32, &fat32, &cfg);

    // Unique non-empty hash match promotes to Move!
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "unique_old.bin" && to.as_str() == "unique_new.bin"
    )));

    // 0-byte files and ambiguous duplicates MUST NOT promote to Move!
    assert!(!res.actions.iter().any(|a| matches!(
        a,
        Action::Move { from, .. }
            if from.as_str() == "empty_old.bin"
                || from.as_str() == "dup_old_1.bin"
                || from.as_str() == "dup_old_2.bin"
    )));
}

#[test]
fn step3_directory_move_clean_vs_independent_target_edit_veto_i5() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_dir("old_dir", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "old_dir/a.txt",
            10,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
        base_file(
            "old_dir/b.txt",
            20,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(2)),
        ),
    ]);
    let left = snap(vec![
        dir_entry("new_dir", 1000, Some("Ld")),
        file_entry("new_dir/a.txt", 10, 1000, Some("L1"), None),
        file_entry("new_dir/b.txt", 20, 1000, Some("L2"), None),
    ]);

    // Clean target -> single zero-byte Directory Move!
    let right_clean = snap(vec![
        dir_entry("old_dir", 1000, Some("Rd")),
        file_entry("old_dir/a.txt", 10, 1000, Some("R1"), None),
        file_entry("old_dir/b.txt", 20, 1000, Some("R2"), None),
    ]);
    let res_clean = run_plan(&left, &right_clean, &baseline, &linux, &linux, &cfg);
    assert_eq!(res_clean.actions.len(), 1);
    assert!(matches!(
        &res_clean.actions[0],
        Action::Move {
            side: Side::Right,
            from,
            to,
            kind: EntryKind::Directory,
            case_only: false,
            ..
        } if from.as_str() == "old_dir" && to.as_str() == "new_dir"
    ));

    // Target independently modified `old_dir/b.txt` -> VETO dir move, degrade to
    // CreateDir("new_dir") + per-file Move("old_dir/a.txt" -> "new_dir/a.txt") + Copy("new_dir/b.txt")
    // while preserving `old_dir` and flagging `old_dir/b.txt` as ModifyDelete conflict!
    let right_edited = snap(vec![
        dir_entry("old_dir", 1000, Some("Rd")),
        file_entry("old_dir/a.txt", 10, 1000, Some("R1"), None),
        file_entry("old_dir/b.txt", 99, 2500, Some("R2"), Some(b3(99))),
    ]);
    let res_veto = run_plan(&left, &right_edited, &baseline, &linux, &linux, &cfg);
    assert!(!res_veto.actions.iter().any(|a| matches!(
        a,
        Action::Move {
            kind: EntryKind::Directory,
            ..
        }
    )));
    assert!(res_veto.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { side: Side::Right, path, .. } if path.as_str() == "new_dir"
    )));
    assert!(res_veto.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::File, .. }
            if from.as_str() == "old_dir/a.txt" && to.as_str() == "new_dir/a.txt"
    )));
    assert!(
        res_veto
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "old_dir/b.txt")
    );
    assert_eq!(
        decision_for(&res_veto, "old_dir").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
}

#[test]
fn step3_case_only_renames_file_dir_fat32_and_eszett_on_ntfs_i6_i11() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let fat32 = EndpointCapabilities::fat32_usb();
    let cfg = JobConfig::default();

    // 1. Linux -> NTFS: case-only file rename, case-only dir rename, case-only rename+edit,
    //    AND German `Straße.txt -> STRASSE.txt` (normal move, NOT case_only on UnicodeSimple!).
    let baseline = base_map(vec![
        base_file("readme.md", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_dir("docs", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "docs/guide.md",
            20,
            1000,
            Some("Lg"),
            Some("Rg"),
            Some(b3(2)),
        ),
        base_file("edit.txt", 10, 1000, Some("Le"), Some("Re"), Some(b3(3))),
        base_file(
            "Stra\u{00df}e.txt",
            10,
            1000,
            Some("Ls"),
            Some("Rs"),
            Some(b3(4)),
        ),
    ]);
    let left = snap(vec![
        file_entry("Readme.md", 10, 1000, Some("L1"), None),
        dir_entry("Docs", 1000, Some("Ld")),
        file_entry("Docs/guide.md", 20, 1000, Some("Lg"), None),
        file_entry("Edit.txt", 50, 2000, Some("Le"), Some(b3(33))), // case-only rename + edit!
        file_entry("STRASSE.txt", 10, 1000, Some("Ls"), None),
    ]);
    let right = snap(vec![
        file_entry("readme.md", 10, 1000, Some("R1"), None),
        dir_entry("docs", 1000, Some("Rd")),
        file_entry("docs/guide.md", 20, 1000, Some("Rg"), None),
        file_entry("edit.txt", 10, 1000, Some("Re"), None),
        file_entry("Stra\u{00df}e.txt", 10, 1000, Some("Rs"), None),
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &ntfs, &cfg);
    assert!(
        res.issues.is_empty(),
        "case-only renames must be exempt from false CaseCollision, got {:?}",
        res.issues
    );

    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::File, case_only: true, action_group_id: None, .. }
            if from.as_str() == "readme.md" && to.as_str() == "Readme.md"
    )));
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, case_only: true, .. }
            if from.as_str() == "docs" && to.as_str() == "Docs"
    )));
    // Case-only rename + edit -> grouped Move(case_only: true) + Copy under same action_group_id!
    let edit_move_gid = res
        .actions
        .iter()
        .find_map(|a| match a {
            Action::Move {
                side: Side::Right,
                from,
                to,
                case_only: true,
                action_group_id: Some(gid),
                ..
            } if from.as_str() == "edit.txt" && to.as_str() == "Edit.txt" => Some(gid.clone()),
            _ => None,
        })
        .expect("case-only rename+edit should emit grouped Move");
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, action_group_id: Some(gid), .. }
            if path.as_str() == "Edit.txt" && gid == &edit_move_gid
    )));

    // Straße.txt -> STRASSE.txt is NOT case_only on NTFS UnicodeSimple!
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, case_only: false, .. }
            if from.as_str() == "Stra\u{00df}e.txt" && to.as_str() == "STRASSE.txt"
    )));

    // 2. FAT32 (file_id: None, case-insensitive) -> NTFS: still detects case-only rename!
    let fat_base = base_map(vec![base_file(
        "notes.txt",
        10,
        1000,
        None,
        Some("R1"),
        Some(b3(1)),
    )]);
    let fat_left = snap(vec![file_entry("Notes.txt", 10, 1000, None, Some(b3(1)))]);
    let fat_right = snap(vec![file_entry(
        "notes.txt",
        10,
        1000,
        Some("R1"),
        Some(b3(1)),
    )]);
    let res_fat = run_plan(&fat_left, &fat_right, &fat_base, &fat32, &ntfs, &cfg);
    assert_empty(&res_fat.issues);
    assert!(res_fat.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, case_only: true, .. }
            if from.as_str() == "notes.txt" && to.as_str() == "Notes.txt"
    )));
}

#[test]
fn step3_replaced_subtree_excludes_moves_out_of_replaced_directory() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        base_dir("proj", 1000, Some("Lp"), Some("Rp")),
        base_file(
            "proj/saved.txt",
            10,
            1000,
            Some("Ls"),
            Some("Rs"),
            Some(b3(1)),
        ),
    ]);
    // Left replaced `proj/` with File("proj") AND moved `proj/saved.txt` (same file_id!) out to `saved.txt`.
    let left = snap(vec![
        file_entry("proj", 50, 2000, Some("Lpf"), Some(b3(9))),
        file_entry("saved.txt", 10, 1000, Some("Ls"), None),
    ]);
    let right = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        file_entry("proj/saved.txt", 10, 1000, Some("Rs"), None),
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);
    // MUST NOT emit Move out of `proj/saved.txt` (because `proj` is ReplaceSubtree in Stage 1)!
    assert!(!res.actions.iter().any(|a| matches!(a, Action::Move { .. })));
    assert!(matches!(
        &res.actions[0],
        Action::ReplaceSubtree { path, .. } if path.as_str() == "proj"
    ));
    assert!(matches!(
        &res.actions[1],
        Action::Copy { path, .. } if path.as_str() == "proj"
    ));
    assert!(matches!(
        &res.actions[2],
        Action::Copy { path, .. } if path.as_str() == "saved.txt"
    ));
}

// ---------------------------------------------------------------------------
// 7. Step 4 — Case Collisions, OneDrive/Cross-OS Validation, Non-Atomic & Safety Guards (I6, I8)
// ---------------------------------------------------------------------------

#[test]
fn step4_case_collisions_respect_endpoint_case_folding_mode_i6() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let onedrive = EndpointCapabilities::onedrive_business();
    let smb = EndpointCapabilities::smb_nas();
    let cfg = JobConfig::default();

    // Readme.md + readme.md + Café.txt + CAFÉ.txt + Straße.txt + STRASSE.txt on Linux
    let left = snap(vec![
        file_entry("Readme.md", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("readme.md", 20, 1000, Some("L2"), Some(b3(2))),
        file_entry("Caf\u{00e9}.txt", 10, 1000, Some("L3"), Some(b3(3))),
        file_entry("CAF\u{00c9}.txt", 20, 1000, Some("L4"), Some(b3(4))),
        file_entry("Stra\u{00df}e.txt", 10, 1000, Some("L5"), Some(b3(5))),
        file_entry("STRASSE.txt", 20, 1000, Some("L6"), Some(b3(6))),
    ]);
    let right = EndpointSnapshot::default();

    // Targeting NTFS & OneDrive (UnicodeSimple):
    // - Readme/readme and Café/CAFÉ collide and are blocked!
    // - Straße.txt + STRASSE.txt do NOT collide and copy cleanly!
    for target_caps in [&ntfs, &onedrive] {
        let res = run_plan(
            &left,
            &right,
            &BaselineMap::new(),
            &linux,
            target_caps,
            &cfg,
        );
        let collided_keys: BTreeSet<String> = res
            .issues
            .iter()
            .filter_map(|i| match &i.kind {
                PlanIssueKind::CaseCollision {
                    case_folded_key, ..
                } => Some(case_folded_key.clone()),
                _ => None,
            })
            .collect();
        assert!(collided_keys.contains("readme.md"));
        assert!(collided_keys.contains("caf\u{00e9}.txt"));
        assert!(!collided_keys.contains("strasse.txt"));

        // Only Straße.txt and STRASSE.txt should have Copy actions!
        let copied: BTreeSet<String> = res
            .actions
            .iter()
            .filter_map(|a| match a {
                Action::Copy { path, .. } => Some(path.as_str().to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(
            copied,
            BTreeSet::from(["Stra\u{00df}e.txt".to_owned(), "STRASSE.txt".to_owned()])
        );
    }

    // Targeting SMB NAS (UnicodeFull): Straße.txt + STRASSE.txt ALSO collide!
    let res_smb = run_plan(&left, &right, &BaselineMap::new(), &linux, &smb, &cfg);
    assert_empty(&res_smb.actions);
    assert!(res_smb.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { case_folded_key, .. } if case_folded_key == "strasse.txt"
    )));
}

#[test]
fn step4_cross_os_and_onedrive_filename_and_utf16_400_char_rules() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let mut od = EndpointCapabilities::onedrive_business();

    // Forbidden characters & control chars
    assert!(validate_remote_path(&rp(r"a\b.txt"), EntryKind::File, &ntfs).is_some());
    assert!(validate_remote_path(&rp("a:b.txt"), EntryKind::File, &od).is_some());
    assert!(validate_remote_path(&rp("a\x07b.txt"), EntryKind::File, &ntfs).is_some());
    assert!(validate_remote_path(&rp(r"a\b.txt"), EntryKind::File, &linux).is_none());

    // Leading space (forbidden on OneDrive, allowed on NTFS)
    assert!(validate_remote_path(&rp(" leading.txt"), EntryKind::File, &od).is_some());
    assert!(validate_remote_path(&rp(" leading.txt"), EntryKind::File, &ntfs).is_none());

    // Trailing space / trailing dot
    assert!(validate_remote_path(&rp("trailing "), EntryKind::File, &ntfs).is_some());
    assert!(validate_remote_path(&rp("trailing."), EntryKind::File, &od).is_some());

    // Windows reserved device names (exact or stem before first '.')
    for bad in [
        "CON",
        "con.txt",
        "Nul.tar.gz",
        "PRN",
        "AUX",
        "COM1",
        "LPT9.log",
        "COM3 .txt",
    ] {
        assert!(
            validate_remote_path(&rp(bad), EntryKind::File, &ntfs).is_some(),
            "expected '{bad}' to be rejected on NTFS"
        );
        assert!(
            validate_remote_path(&rp(bad), EntryKind::File, &od).is_some(),
            "expected '{bad}' to be rejected on OneDrive"
        );
    }
    assert!(validate_remote_path(&rp("console.txt"), EntryKind::File, &ntfs).is_none());
    assert!(validate_remote_path(&rp("COM10.txt"), EntryKind::File, &ntfs).is_none());

    // OneDrive-specific reserved rules: ~$ prefix, _vti_ substring, .lock, desktop.ini, COM0/LPT0, root forms folder
    for bad in [
        "~$Budget.xlsx",
        "dir/foo_vti_bar.txt",
        "my_VTI_dir/ok.txt",
        ".lock",
        "sub/desktop.ini",
        "COM0.txt",
        "LPT0",
        "Forms/doc.txt",
    ] {
        assert!(
            validate_remote_path(&rp(bad), EntryKind::File, &od).is_some(),
            "expected '{bad}' to be rejected on OneDrive"
        );
    }
    assert!(validate_remote_path(&rp("forms"), EntryKind::Directory, &od).is_some());
    assert!(validate_remote_path(&rp("forms"), EntryKind::File, &od).is_none());
    assert!(validate_remote_path(&rp("sub/forms"), EntryKind::Directory, &od).is_none());

    // Exact 400 UTF-16 code units boundary without off-by-one when root_prefix_len == 0
    // 199 chars + '/' + 198 chars + '🚀' (2 UTF-16 units) = 400 UTF-16 units -> VALID!
    let exact_400 = format!("{}/{}\u{1f680}", "a".repeat(199), "b".repeat(198));
    assert_eq!(od.full_remote_utf16_len(&rp(&exact_400)), 400);
    assert!(validate_remote_path(&rp(&exact_400), EntryKind::File, &od).is_none());

    let over_401 = format!("{}/{}\u{1f680}x", "a".repeat(199), "b".repeat(198));
    assert_eq!(od.full_remote_utf16_len(&rp(&over_401)), 401);
    assert!(validate_remote_path(&rp(&over_401), EntryKind::File, &od).is_some());

    // With root_prefix_len = 10: 10 + 1 + 389 = 400 OK, 10 + 1 + 390 = 401 FAIL!
    od.root_prefix_len = 10;
    let rel_389 = format!("{}/{}", "a".repeat(194), "b".repeat(194)); // 194+1+194 = 389
    assert_eq!(od.full_remote_utf16_len(&rp(&rel_389)), 400);
    assert!(validate_remote_path(&rp(&rel_389), EntryKind::File, &od).is_none());
    let rel_390 = format!("{}/{}", "a".repeat(195), "b".repeat(194));
    assert_eq!(od.full_remote_utf16_len(&rp(&rel_390)), 401);
    assert!(validate_remote_path(&rp(&rel_390), EntryKind::File, &od).is_some());
}

#[test]
fn step4_non_atomic_overwrite_guard() {
    let linux = EndpointCapabilities::linux_ext4();
    let webdav = EndpointCapabilities::non_atomic_webdav(); // supports_atomic_rename: false

    let baseline = base_map(vec![base_file(
        "existing.txt",
        10,
        1000,
        Some("L1"),
        None,
        None,
    )]);
    let left = snap(vec![
        file_entry("existing.txt", 20, 5000, Some("L1"), None),
        file_entry("brand_new.txt", 15, 5000, Some("L2"), None),
    ]);
    let right = snap(vec![file_entry("existing.txt", 10, 1000, None, None)]);

    // PermanentDelete + allow_non_atomic_overwrite == false -> blocks existing.txt overwrite,
    // allows brand_new.txt creation!
    let blocked_cfg = JobConfig {
        versioning: VersioningPolicy::PermanentDelete,
        safety: SafetyPolicy {
            allow_non_atomic_overwrite: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res_blocked = run_plan(&left, &right, &baseline, &linux, &webdav, &blocked_cfg);
    assert_eq!(res_blocked.actions.len(), 1);
    assert!(matches!(
        &res_blocked.actions[0],
        Action::Copy { path, .. } if path.as_str() == "brand_new.txt"
    ));
    assert_eq!(res_blocked.issues.len(), 1);
    let issue = &res_blocked.issues[0];
    assert_eq!(issue.severity, IssueSeverity::Error);
    assert_eq!(issue.scope, IssueScope::Path);
    assert!(issue.can_be_overridden);
    assert_eq!(
        issue.override_requirement,
        OverrideRequirement::ExplicitPolicyConfig {
            field: "safety.allow_non_atomic_overwrite".to_owned()
        }
    );
    assert_eq!(
        issue.kind,
        PlanIssueKind::NonAtomicOverwriteBlocked {
            target_side: Side::Right,
            path: rp("existing.txt"),
        }
    );

    // Allowed when MoveToTrashFolder is active!
    let trash_cfg = JobConfig {
        versioning: VersioningPolicy::default(),
        ..blocked_cfg.clone()
    };
    let res_trash = run_plan(&left, &right, &baseline, &linux, &webdav, &trash_cfg);
    assert_empty(&res_trash.issues);
    assert_eq!(res_trash.actions.len(), 2);

    // Allowed when allow_non_atomic_overwrite == true!
    let optin_cfg = JobConfig {
        safety: SafetyPolicy {
            allow_non_atomic_overwrite: true,
            ..SafetyPolicy::default()
        },
        ..blocked_cfg
    };
    let res_optin = run_plan(&left, &right, &baseline, &linux, &webdav, &optin_cfg);
    assert_empty(&res_optin.issues);
    assert_eq!(res_optin.actions.len(), 2);
}

#[test]
fn step4_safety_circuit_breakers_empty_root_delete_threshold_and_unattended_i8() {
    let linux = EndpointCapabilities::linux_ext4();

    // Build 25 baselined files on both sides.
    let mut base_entries = Vec::new();
    let mut right_entries = Vec::new();
    for i in 0..25 {
        let name = format!("f{i:02}.txt");
        base_entries.push(base_file(
            &name,
            10,
            1000,
            Some(&format!("L{i}")),
            Some(&format!("R{i}")),
            Some(b3(1)),
        ));
        right_entries.push(file_entry(&name, 10, 1000, Some(&format!("R{i}")), None));
    }
    let baseline = base_map(base_entries);
    let right = snap(right_entries);

    // 1. Empty Left (unmounted NAS/USB) -> PossibleUnmountedRoot + DeleteThresholdExceeded (100% > 25%) + UnattendedDeletesDisabled!
    let empty_left = EndpointSnapshot::default();
    let res_empty = plan(&PlanInput {
        left: &empty_left,
        right: &right,
        baseline: &baseline,
        left_caps: &linux,
        right_caps: &linux,
        config: &JobConfig::default(),
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions {
            unattended: true,
            verbose_decisions: false,
        },
    })
    .unwrap();

    assert!(res_empty.safety_violations.iter().any(|v| matches!(
        v,
        SafetyViolation::PossibleUnmountedRoot {
            empty_side: Side::Left,
            baseline_count: 25,
        }
    )));
    assert!(res_empty.safety_violations.iter().any(|v| matches!(
        v,
        SafetyViolation::DeleteThresholdExceeded {
            planned_deletes: 25,
            baseline_count: 25,
            ..
        }
    )));
    assert!(res_empty.safety_violations.iter().any(|v| matches!(
        v,
        SafetyViolation::UnattendedDeletesDisabled {
            planned_deletes: 25
        }
    )));

    // 2. Delete 6 of 25 (24% <= 25%) in interactive mode -> ZERO safety violations!
    let left_19 = snap(
        (6..25)
            .map(|i| {
                file_entry(
                    &format!("f{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    None,
                )
            })
            .collect(),
    );
    let res_ok = run_plan(
        &left_19,
        &right,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_ok.safety_violations);
    assert_eq!(res_ok.unchanged_count, 19);

    // 3. Delete 7 of 25 (28% > 25%) -> triggers DeleteThresholdExceeded!
    let left_18 = snap(
        (7..25)
            .map(|i| {
                file_entry(
                    &format!("f{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    None,
                )
            })
            .collect(),
    );
    let res_pct = run_plan(
        &left_18,
        &right,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert!(matches!(
        res_pct.safety_violations.as_slice(),
        [SafetyViolation::DeleteThresholdExceeded {
            planned_deletes: 7,
            baseline_count: 25,
            ..
        }]
    ));

    // 4. Below 20 baseline entries (e.g., 5 entries, delete 3 = 60%): percent breaker MUST NOT fire!
    let small_base = base_map(
        (0..5)
            .map(|i| {
                base_file(
                    &format!("s{i}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    Some(&format!("R{i}")),
                    Some(b3(1)),
                )
            })
            .collect(),
    );
    let small_right = snap(
        (0..5)
            .map(|i| file_entry(&format!("s{i}.txt"), 10, 1000, Some(&format!("R{i}")), None))
            .collect(),
    );
    let small_left = snap(
        (3..5)
            .map(|i| file_entry(&format!("s{i}.txt"), 10, 1000, Some(&format!("L{i}")), None))
            .collect(),
    );
    let res_small = run_plan(
        &small_left,
        &small_right,
        &small_base,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_small.safety_violations);

    // 5. Verbose decisions mode materializes UnchangedBothSides rows!
    let res_verbose = plan(&PlanInput {
        left: &small_left,
        right: &small_right,
        baseline: &small_base,
        left_caps: &linux,
        right_caps: &linux,
        config: &JobConfig::default(),
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions {
            unattended: false,
            verbose_decisions: true,
        },
    })
    .unwrap();
    assert_eq!(res_verbose.unchanged_count, 2);
    assert_eq!(
        res_verbose
            .decisions
            .iter()
            .filter(|d| d.reason == DecisionReason::UnchangedBothSides)
            .count(),
        2
    );
}

#[test]
fn step4_safety_percent_breaker_baseline_floor_19_vs_20_i8() {
    let linux = EndpointCapabilities::linux_ext4();

    // Case A: 19-entry baseline, 5 left-side deletions (5/19 = 26.3% > 25% default):
    // baseline_count < 20 suppresses the percent breaker and the count breaker
    // (5 <= 500) stays quiet -> ZERO safety violations!
    let base_19 = base_map(
        (0..19)
            .map(|i| {
                base_file(
                    &format!("f{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    Some(&format!("R{i}")),
                    Some(b3(1)),
                )
            })
            .collect(),
    );
    let right_19 = snap(
        (0..19)
            .map(|i| {
                file_entry(
                    &format!("f{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("R{i}")),
                    None,
                )
            })
            .collect(),
    );
    let left_19 = snap(
        (5..19)
            .map(|i| {
                file_entry(
                    &format!("f{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    None,
                )
            })
            .collect(),
    );
    let res_19 = run_plan(
        &left_19,
        &right_19,
        &base_19,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_eq!(
        res_19
            .actions
            .iter()
            .filter(|a| matches!(a, Action::Delete { .. }))
            .count(),
        5,
        "the 5 left-deleted files must still be planned as deletes (breaker just stays quiet)"
    );
    assert_empty(&res_19.safety_violations);

    // Case B: same shape with exactly 20 baseline entries, 6 left-side deletions
    // (6/20 = 30% > 25%): the floor is met, so the percent breaker MUST fire
    // DeleteThresholdExceeded!
    let base_20 = base_map(
        (0..20)
            .map(|i| {
                base_file(
                    &format!("g{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    Some(&format!("R{i}")),
                    Some(b3(1)),
                )
            })
            .collect(),
    );
    let right_20 = snap(
        (0..20)
            .map(|i| {
                file_entry(
                    &format!("g{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("R{i}")),
                    None,
                )
            })
            .collect(),
    );
    let left_20 = snap(
        (6..20)
            .map(|i| {
                file_entry(
                    &format!("g{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    None,
                )
            })
            .collect(),
    );
    let res_20 = run_plan(
        &left_20,
        &right_20,
        &base_20,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert!(matches!(
        res_20.safety_violations.as_slice(),
        [SafetyViolation::DeleteThresholdExceeded {
            planned_deletes: 6,
            baseline_count: 20,
            delete_percent: 30.0,
            max_count: Some(500),
            max_percent: Some(25.0),
        }]
    ));

    // Case C: exactly 25.0% (5/20) is NOT greater than the 25.0 default -> the
    // breaker stays quiet (strict inequality at the threshold boundary).
    let left_20_ok = snap(
        (5..20)
            .map(|i| {
                file_entry(
                    &format!("g{i:02}.txt"),
                    10,
                    1000,
                    Some(&format!("L{i}")),
                    None,
                )
            })
            .collect(),
    );
    let res_20_ok = run_plan(
        &left_20_ok,
        &right_20,
        &base_20,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_20_ok.safety_violations);
}

// ---------------------------------------------------------------------------
// 8. Step 5 — Mandatory 5-Stage Dependency-Safe Ordering
// ---------------------------------------------------------------------------

#[test]
fn step5_mandatory_five_stage_ordering_and_stage2_topological_dependencies() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    let baseline = base_map(vec![
        // Stage 1: File -> Dir (`f2d`) AND Dir -> File (`d2f` + `d2f/child.txt`)
        base_file("f2d", 10, 1000, Some("Lf2d"), Some("Rf2d"), Some(b3(1))),
        base_dir("d2f", 1000, Some("Ld2f"), Some("Rd2f")),
        base_file(
            "d2f/child.txt",
            10,
            1000,
            Some("Ld2fc"),
            Some("Rd2fc"),
            Some(b3(2)),
        ),
        // Stage 2: Move `moving.txt` into newly created `archive/2026/moving.txt`
        base_file(
            "moving.txt",
            10,
            1000,
            Some("Lmv"),
            Some("Rmv"),
            Some(b3(3)),
        ),
        // Stage 4 + Stage 5: Delete nested directory tree `old/sub/leaf.txt`
        base_dir("old", 1000, Some("Lo1"), Some("Ro1")),
        base_dir("old/sub", 1000, Some("Lo2"), Some("Ro2")),
        base_file(
            "old/sub/leaf.txt",
            10,
            1000,
            Some("Lo3"),
            Some("Ro3"),
            Some(b3(4)),
        ),
        // Baseline-only: deleted on both sides
        base_file(
            "gone_both.txt",
            10,
            1000,
            Some("Lg"),
            Some("Rg"),
            Some(b3(5)),
        ),
    ]);

    let left = snap(vec![
        dir_entry("f2d", 2000, Some("Lf2d_new")),
        file_entry("d2f", 40, 2000, Some("Ld2f_new"), Some(b3(20))),
        dir_entry("archive", 2000, Some("La1")),
        dir_entry("archive/2026", 2000, Some("La2")),
        file_entry("archive/2026/moving.txt", 10, 1000, Some("Lmv"), None),
        file_entry(
            "archive/2026/brand_new.txt",
            30,
            2000,
            Some("Lbn"),
            Some(b3(30)),
        ),
    ]);

    let right = snap(vec![
        file_entry("f2d", 10, 1000, Some("Rf2d"), None),
        dir_entry("d2f", 1000, Some("Rd2f")),
        file_entry("d2f/child.txt", 10, 1000, Some("Rd2fc"), None),
        file_entry("moving.txt", 10, 1000, Some("Rmv"), None),
        dir_entry("old", 1000, Some("Ro1")),
        dir_entry("old/sub", 1000, Some("Ro2")),
        file_entry("old/sub/leaf.txt", 10, 1000, Some("Ro3"), None),
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);

    let stage_of = |a: &Action| -> u8 {
        match a {
            Action::ReplaceSubtree { .. }
            | Action::Delete {
                pre_replace: true, ..
            }
            | Action::Copy {
                action_group_id: Some(_),
                ..
            } => 1,
            Action::CreateDir { .. } | Action::Move { .. } => 2,
            Action::Copy { .. } | Action::CreateSymlink { .. } => 3,
            Action::Delete {
                kind: EntryKind::File | EntryKind::Symlink,
                pre_replace: false,
                ..
            } => 4,
            Action::Delete {
                kind: EntryKind::Directory,
                pre_replace: false,
                ..
            } => 5,
            Action::RecordBaselineOnly { .. }
            | Action::RefreshFileIdOnly { .. }
            | Action::ForgetBaseline { .. } => 6,
        }
    };

    // Monotonic stage progression 1 <= 2 <= 3 <= 4 <= 5 <= 6!
    for pair in res.actions.windows(2) {
        assert!(
            stage_of(&pair[0]) <= stage_of(&pair[1]),
            "out-of-order stages: {:?} before {:?}",
            pair[0],
            pair[1]
        );
    }

    // ReplaceSubtree("d2f") immediately followed by Copy("d2f")!
    let pos_rs = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::ReplaceSubtree { path, .. } if path.as_str() == "d2f"))
        .unwrap();
    assert!(matches!(
        &res.actions[pos_rs + 1],
        Action::Copy { path, .. } if path.as_str() == "d2f"
    ));

    // Stage 2: CreateDir("archive") < CreateDir("archive/2026") < Move("moving.txt" -> "archive/2026/moving.txt")!
    let pos_arc = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { path, .. } if path.as_str() == "archive"))
        .unwrap();
    let pos_2026 = res
        .actions
        .iter()
        .position(
            |a| matches!(a, Action::CreateDir { path, .. } if path.as_str() == "archive/2026"),
        )
        .unwrap();
    let pos_mv = res
        .actions
        .iter()
        .position(
            |a| matches!(a, Action::Move { to, .. } if to.as_str() == "archive/2026/moving.txt"),
        )
        .unwrap();
    assert!(pos_arc < pos_2026 && pos_2026 < pos_mv);

    // Stage 5: Delete("old/sub") strictly BEFORE Delete("old") (deepest-first)!
    let pos_del_sub = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { path, kind: EntryKind::Directory, .. } if path.as_str() == "old/sub"))
        .unwrap();
    let pos_del_old = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { path, kind: EntryKind::Directory, .. } if path.as_str() == "old"))
        .unwrap();
    assert!(pos_del_sub < pos_del_old);

    // Every PathDecision.action_indices is in-bounds!
    for dec in &res.decisions {
        for &idx in &dec.action_indices {
            assert!(
                idx < res.actions.len(),
                "stale action index {idx} on {}",
                dec.path
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 9. Proptest End-to-End Pure Simulator (Invariants I1, I2, Ordering, Two-Pass Hash)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SimNode {
    kind: EntryKind,
    content: Vec<u8>,
    mtime_ms: i64,
    file_id: String,
}

#[derive(Debug, Clone)]
struct SimFs {
    nodes: BTreeMap<RelPath, SimNode>,
    versions: Vec<(RelPath, Vec<u8>)>,
    next_id: u64,
}

impl SimFs {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            versions: Vec::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = format!("{prefix}{}", self.next_id);
        self.next_id += 1;
        id
    }

    fn hash_bytes(bytes: &[u8]) -> ContentHash {
        // Simple deterministic test-only digest formatted as 64 lowercase hex chars.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let hex = format!(
            "{h:016x}{:016x}{:016x}{:016x}",
            h.rotate_left(13),
            h ^ 0x5555_5555_5555_5555,
            bytes.len() as u64
        );
        ContentHash::new(HashAlgorithm::Blake3, hex).unwrap()
    }

    fn snapshot(&self, include_hashes: &BTreeSet<RelPath>) -> EndpointSnapshot {
        let mut entries = BTreeMap::new();
        for (path, node) in &self.nodes {
            let hash = if node.kind == EntryKind::File && include_hashes.contains(path) {
                Some(Self::hash_bytes(&node.content))
            } else {
                None
            };
            entries.insert(
                path.clone(),
                FileEntry {
                    path: path.clone(),
                    kind: node.kind,
                    size: if node.kind == EntryKind::File {
                        node.content.len() as u64
                    } else {
                        0
                    },
                    mtime_ms: node.mtime_ms,
                    file_id: Some(node.file_id.clone()),
                    etag: None,
                    ctag: None,
                    hash,
                    symlink_target: None,
                    unix_mode: None,
                },
            );
        }
        EndpointSnapshot {
            entries,
            issues: Vec::new(),
            ..EndpointSnapshot::default()
        }
    }

    fn verify_expected(&self, path: &RelPath, expected: &ExpectedEntryState) {
        match self.nodes.get(path) {
            None => assert!(!expected.exists, "expected '{path}' to exist, but absent"),
            Some(node) => {
                assert!(
                    expected.exists,
                    "expected '{path}' to be absent, but exists"
                );
                assert_eq!(expected.kind, Some(node.kind), "kind mismatch on '{path}'");
                if node.kind == EntryKind::File {
                    assert_eq!(expected.size, Some(node.content.len() as u64));
                    assert_eq!(expected.mtime_ms, Some(node.mtime_ms));
                } else {
                    assert_eq!(expected.size, None);
                    assert_eq!(expected.mtime_ms, None);
                }
            }
        }
    }
}

fn execute_simulated_plan(
    left: &mut SimFs,
    right: &mut SimFs,
    baseline: &mut BaselineMap,
    diff: &DiffPlan,
) {
    // Track compound action groups so baseline updates commit atomically on group completion.
    let mut deferred_group_paths: BTreeMap<String, Vec<RelPath>> = BTreeMap::new();
    let mut group_counts: BTreeMap<String, usize> = BTreeMap::new();
    for action in &diff.actions {
        if let Some(gid) = action.action_group_id() {
            *group_counts.entry(gid.to_owned()).or_insert(0) += 1;
        }
    }
    let mut group_seen: BTreeMap<String, usize> = BTreeMap::new();

    for action in &diff.actions {
        let mut touched_paths: Vec<RelPath> = Vec::new();
        match action {
            Action::CreateDir { side, path, .. } => {
                if let Some(parent) = path.parent() {
                    let target = match side {
                        Side::Left => &left.nodes,
                        Side::Right => &right.nodes,
                    };
                    assert!(
                        target
                            .get(&parent)
                            .is_some_and(|n| n.kind == EntryKind::Directory),
                        "CreateDir '{path}' missing parent dir '{parent}' on {side:?}"
                    );
                }
                let (fs, pfx) = match side {
                    Side::Left => (&mut *left, "L"),
                    Side::Right => (&mut *right, "R"),
                };
                assert!(
                    !fs.nodes.contains_key(path),
                    "CreateDir target '{path}' already exists"
                );
                let id = fs.alloc_id(pfx);
                fs.nodes.insert(
                    path.clone(),
                    SimNode {
                        kind: EntryKind::Directory,
                        content: Vec::new(),
                        mtime_ms: 1000,
                        file_id: id,
                    },
                );
                touched_paths.push(path.clone());
            }
            Action::Copy {
                from,
                to,
                path,
                expected_target,
                ..
            } => {
                let src_node = match from {
                    Side::Left => left.nodes.get(path).cloned(),
                    Side::Right => right.nodes.get(path).cloned(),
                }
                .unwrap_or_else(|| panic!("Copy source '{path}' missing on {from:?}"));
                let (dst_fs, pfx) = match to {
                    Side::Left => (&mut *left, "L"),
                    Side::Right => (&mut *right, "R"),
                };
                if let Some(parent) = path.parent() {
                    assert!(
                        dst_fs
                            .nodes
                            .get(&parent)
                            .is_some_and(|n| n.kind == EntryKind::Directory),
                        "Copy '{path}' missing parent dir '{parent}' on {to:?}"
                    );
                }
                dst_fs.verify_expected(path, expected_target);
                if let Some(old) = dst_fs.nodes.get(path)
                    && old.kind == EntryKind::File
                {
                    dst_fs.versions.push((path.clone(), old.content.clone()));
                }
                let id = dst_fs.alloc_id(pfx);
                dst_fs.nodes.insert(
                    path.clone(),
                    SimNode {
                        kind: EntryKind::File,
                        content: src_node.content,
                        mtime_ms: src_node.mtime_ms,
                        file_id: id,
                    },
                );
                touched_paths.push(path.clone());
            }
            Action::Move {
                side,
                from,
                to,
                kind,
                expected_source,
                expected_target,
                ..
            } => {
                let fs = match side {
                    Side::Left => &mut *left,
                    Side::Right => &mut *right,
                };
                fs.verify_expected(from, expected_source);
                fs.verify_expected(to, expected_target);
                if let Some(parent) = to.parent() {
                    assert!(
                        fs.nodes
                            .get(&parent)
                            .is_some_and(|n| n.kind == EntryKind::Directory),
                        "Move '{from} -> {to}' missing parent dir '{parent}'"
                    );
                }
                let moved = fs.nodes.remove(from).unwrap();
                assert_eq!(moved.kind, *kind);
                fs.nodes.insert(to.clone(), moved);
                touched_paths.push(from.clone());
                touched_paths.push(to.clone());

                if *kind == EntryKind::Directory {
                    let children: Vec<(RelPath, SimNode)> = fs
                        .nodes
                        .iter()
                        .filter(|(p, _)| p.is_descendant_of(from))
                        .map(|(p, n)| (p.clone(), n.clone()))
                        .collect();
                    for (old_c, node) in children {
                        fs.nodes.remove(&old_c);
                        let rel = old_c.strip_prefix(from).unwrap();
                        let new_c = to.join_path(&rel);
                        fs.nodes.insert(new_c.clone(), node);
                        touched_paths.push(old_c);
                        touched_paths.push(new_c);
                    }
                }
            }
            Action::Delete {
                side,
                path,
                kind,
                expected_target,
                ..
            } => {
                let fs = match side {
                    Side::Left => &mut *left,
                    Side::Right => &mut *right,
                };
                fs.verify_expected(path, expected_target);
                if *kind == EntryKind::Directory {
                    let has_child = fs.nodes.keys().any(|p| p.is_descendant_of(path));
                    assert!(
                        !has_child,
                        "rmdir on non-empty directory '{path}' on {side:?}"
                    );
                }
                let removed = fs.nodes.remove(path).unwrap();
                if removed.kind == EntryKind::File {
                    fs.versions.push((path.clone(), removed.content));
                }
                touched_paths.push(path.clone());
            }
            Action::ReplaceSubtree {
                target_side,
                path,
                descendants_deepest_first,
                ..
            } => {
                let fs = match target_side {
                    Side::Left => &mut *left,
                    Side::Right => &mut *right,
                };
                for (d, kind) in descendants_deepest_first {
                    let removed = fs.nodes.remove(d).unwrap_or_else(|| {
                        panic!("ReplaceSubtree missing descendant '{d}' on {target_side:?}")
                    });
                    assert_eq!(removed.kind, *kind);
                    if removed.kind == EntryKind::File {
                        fs.versions.push((d.clone(), removed.content));
                    }
                    touched_paths.push(d.clone());
                }
                let has_remaining = fs.nodes.keys().any(|p| p.is_descendant_of(path));
                assert!(
                    !has_remaining,
                    "ReplaceSubtree left stray children under '{path}'"
                );
                fs.nodes.remove(path).unwrap();
                touched_paths.push(path.clone());
            }
            Action::RecordBaselineOnly { path } | Action::RefreshFileIdOnly { path } => {
                touched_paths.push(path.clone());
            }
            Action::ForgetBaseline { path } => {
                baseline.remove(path);
            }
            Action::CreateSymlink { .. } => {}
        }

        if let Some(gid) = action.action_group_id() {
            let entry = deferred_group_paths.entry(gid.to_owned()).or_default();
            entry.extend(touched_paths);
            let seen = group_seen.entry(gid.to_owned()).or_insert(0);
            *seen += 1;
            if *seen == group_counts[gid]
                && let Some(paths) = deferred_group_paths.remove(gid)
            {
                sync_baseline_for_paths(left, right, baseline, &paths);
            }
        } else {
            sync_baseline_for_paths(left, right, baseline, &touched_paths);
        }
    }
}

fn sync_baseline_for_paths(
    left: &SimFs,
    right: &SimFs,
    baseline: &mut BaselineMap,
    paths: &[RelPath],
) {
    for p in paths {
        match (left.nodes.get(p), right.nodes.get(p)) {
            (Some(l), Some(r)) if l.kind == r.kind => {
                let hash = if l.kind == EntryKind::File {
                    Some(SimFs::hash_bytes(&l.content))
                } else {
                    None
                };
                baseline.insert(
                    p.clone(),
                    BaselineEntry {
                        path: p.clone(),
                        kind: l.kind,
                        size: if l.kind == EntryKind::File {
                            l.content.len() as u64
                        } else {
                            0
                        },
                        left_file_id: Some(l.file_id.clone()),
                        right_file_id: Some(r.file_id.clone()),
                        left_mtime_ms: l.mtime_ms,
                        right_mtime_ms: r.mtime_ms,
                        left_etag: None,
                        right_etag: None,
                        left_ctag: None,
                        right_ctag: None,
                        hash,
                        symlink_target: None,
                        synced_at_ms: DEFAULT_NOW_MS,
                    },
                );
            }
            (None, None) => {
                baseline.remove(p);
            }
            _ => {}
        }
    }
}

fn plan_two_pass(
    left: &SimFs,
    right: &SimFs,
    baseline: &BaselineMap,
    caps: &EndpointCapabilities,
    config: &JobConfig,
) -> DiffPlan {
    let mut left_hashed = BTreeSet::new();
    let mut right_hashed = BTreeSet::new();

    let ls1 = left.snapshot(&left_hashed);
    let rs1 = right.snapshot(&right_hashed);
    let p1 = run_plan(&ls1, &rs1, baseline, caps, caps, config);

    if p1.hash_requests.is_empty() {
        return p1;
    }

    for (side, path, _) in &p1.hash_requests {
        match side {
            Side::Left => {
                left_hashed.insert(path.clone());
            }
            Side::Right => {
                right_hashed.insert(path.clone());
            }
        }
    }

    let ls2 = left.snapshot(&left_hashed);
    let rs2 = right.snapshot(&right_hashed);
    let p2 = run_plan(&ls2, &rs2, baseline, caps, caps, config);
    assert!(
        p2.hash_requests.is_empty(),
        "two-pass hashing must converge in 1 pass, remaining: {:?}",
        p2.hash_requests
    );
    p2
}

#[derive(Debug, Clone)]
enum SimMutation {
    Create(usize, Vec<u8>, i64),
    Modify(usize, Vec<u8>, i64),
    Delete(usize),
    DeleteDir,
    Rename(usize, usize),
    ReplaceDirWithFile(Vec<u8>, i64),
    ReplaceFileWithDir(bool, Vec<u8>, i64),
}

fn arb_mutation() -> impl Strategy<Value = SimMutation> {
    prop_oneof![
        (
            0usize..5,
            prop::collection::vec(any::<u8>(), 1..12),
            2000i64..9000
        )
            .prop_map(|(i, b, t)| SimMutation::Create(i, b, t)),
        (
            0usize..5,
            prop::collection::vec(any::<u8>(), 1..12),
            2000i64..9000
        )
            .prop_map(|(i, b, t)| SimMutation::Modify(i, b, t)),
        (0usize..5).prop_map(SimMutation::Delete),
        Just(SimMutation::DeleteDir),
        (0usize..5, 0usize..5).prop_map(|(a, b)| SimMutation::Rename(a, b)),
        (prop::collection::vec(any::<u8>(), 1..12), 2000i64..9000)
            .prop_map(|(b, t)| SimMutation::ReplaceDirWithFile(b, t)),
        (
            any::<bool>(),
            prop::collection::vec(any::<u8>(), 1..12),
            2000i64..9000
        )
            .prop_map(|(on_a, b, t)| SimMutation::ReplaceFileWithDir(on_a, b, t)),
    ]
}

fn apply_sim_mutation(fs: &mut SimFs, prefix: &str, m: &SimMutation) -> Vec<Vec<u8>> {
    let slot_paths = [
        rp("a.txt"),
        rp("b.txt"),
        rp("dir/c.txt"),
        rp("dir/d.txt"),
        rp("e.txt"),
    ];
    let dir_path = rp("dir");
    let mut written_bytes = Vec::new();

    match m {
        SimMutation::Create(slot, bytes, mtime) => {
            let p = &slot_paths[*slot];
            if p.is_descendant_of(&dir_path) {
                match fs.nodes.get(&dir_path) {
                    Some(n) if n.kind != EntryKind::Directory => return written_bytes,
                    None => {
                        let id = fs.alloc_id(prefix);
                        fs.nodes.insert(
                            dir_path.clone(),
                            SimNode {
                                kind: EntryKind::Directory,
                                content: Vec::new(),
                                mtime_ms: *mtime,
                                file_id: id,
                            },
                        );
                    }
                    _ => {}
                }
            }
            if !fs.nodes.contains_key(p) {
                let id = fs.alloc_id(prefix);
                fs.nodes.insert(
                    p.clone(),
                    SimNode {
                        kind: EntryKind::File,
                        content: bytes.clone(),
                        mtime_ms: *mtime,
                        file_id: id,
                    },
                );
                written_bytes.push(bytes.clone());
            }
        }
        SimMutation::Modify(slot, bytes, mtime) => {
            let p = &slot_paths[*slot];
            if let Some(node) = fs.nodes.get_mut(p)
                && node.kind == EntryKind::File
            {
                node.content.clone_from(bytes);
                node.mtime_ms = *mtime;
                written_bytes.push(bytes.clone());
            }
        }
        SimMutation::Delete(slot) => {
            let p = &slot_paths[*slot];
            if fs
                .nodes
                .get(p)
                .is_some_and(|n| n.kind == EntryKind::Directory)
            {
                fs.nodes.retain(|k, _| k != p && !k.is_descendant_of(p));
            } else {
                fs.nodes.remove(p);
            }
        }
        SimMutation::DeleteDir => {
            fs.nodes
                .retain(|p, _| p != &dir_path && !p.is_descendant_of(&dir_path));
        }
        SimMutation::Rename(from_slot, to_slot) => {
            if from_slot == to_slot {
                return written_bytes;
            }
            let from = &slot_paths[*from_slot];
            let to = &slot_paths[*to_slot];
            if to.is_descendant_of(&dir_path)
                && !fs
                    .nodes
                    .get(&dir_path)
                    .is_some_and(|n| n.kind == EntryKind::Directory)
            {
                return written_bytes;
            }
            if fs
                .nodes
                .get(from)
                .is_some_and(|n| n.kind == EntryKind::File)
                && !fs.nodes.contains_key(to)
            {
                let node = fs.nodes.remove(from).unwrap();
                fs.nodes.insert(to.clone(), node);
            }
        }
        SimMutation::ReplaceDirWithFile(bytes, mtime) => {
            fs.nodes
                .retain(|p, _| p != &dir_path && !p.is_descendant_of(&dir_path));
            let id = fs.alloc_id(prefix);
            fs.nodes.insert(
                dir_path,
                SimNode {
                    kind: EntryKind::File,
                    content: bytes.clone(),
                    mtime_ms: *mtime,
                    file_id: id,
                },
            );
            written_bytes.push(bytes.clone());
        }
        SimMutation::ReplaceFileWithDir(on_a, bytes, mtime) => {
            let (target_dir, child_path) = if *on_a {
                (rp("a.txt"), rp("a.txt/inside.txt"))
            } else {
                (dir_path, rp("dir/c.txt"))
            };
            if fs
                .nodes
                .get(&target_dir)
                .is_none_or(|n| n.kind == EntryKind::File)
            {
                fs.nodes
                    .retain(|p, _| p != &target_dir && !p.is_descendant_of(&target_dir));
                let dir_id = fs.alloc_id(prefix);
                let file_id = fs.alloc_id(prefix);
                fs.nodes.insert(
                    target_dir,
                    SimNode {
                        kind: EntryKind::Directory,
                        content: Vec::new(),
                        mtime_ms: *mtime,
                        file_id: dir_id,
                    },
                );
                fs.nodes.insert(
                    child_path,
                    SimNode {
                        kind: EntryKind::File,
                        content: bytes.clone(),
                        mtime_ms: *mtime,
                        file_id,
                    },
                );
                written_bytes.push(bytes.clone());
            }
        }
    }

    written_bytes
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_two_way_idempotency_i1_no_data_loss_i2_and_valid_ordering(
        left_muts in prop::collection::vec(arb_mutation(), 1..=5),
        right_muts in prop::collection::vec(arb_mutation(), 1..=5),
        policy_idx in 0usize..5,
        use_ntfs in any::<bool>(),
    ) {
        let policies = [
            ConflictPolicy::MarkForReview,
            ConflictPolicy::KeepBothRename,
            ConflictPolicy::PreferLeft,
            ConflictPolicy::PreferRight,
            ConflictPolicy::PreferNewerMtime,
        ];
        let policy = policies[policy_idx];
        let caps = if use_ntfs {
            EndpointCapabilities::windows_ntfs()
        } else {
            EndpointCapabilities::linux_ext4()
        };
        let cfg = JobConfig {
            mode: SyncMode::TwoWay,
            conflict_policy: policy,
            safety: SafetyPolicy {
                block_if_root_empty: false,
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };

        // Seed an identical synced baseline with a root file + directory + child file.
        let mut left = SimFs::new();
        let mut right = SimFs::new();
        let mut baseline = BaselineMap::new();

        for (p, kind, content) in [
            (rp("a.txt"), EntryKind::File, b"init-a".to_vec()),
            (rp("dir"), EntryKind::Directory, Vec::new()),
            (rp("dir/c.txt"), EntryKind::File, b"init-c".to_vec()),
        ] {
            let lid = left.alloc_id("L");
            let rid = right.alloc_id("R");
            left.nodes.insert(p.clone(), SimNode { kind, content: content.clone(), mtime_ms: 1000, file_id: lid });
            right.nodes.insert(p.clone(), SimNode { kind, content, mtime_ms: 1000, file_id: rid });
            sync_baseline_for_paths(&left, &right, &mut baseline, &[p]);
        }

        // Apply random mutations on Left & Right, recording every modified/created file payload
        // that still exists on either side immediately before sync (for Invariant I2).
        for m in &left_muts {
            apply_sim_mutation(&mut left, "L", m);
        }
        for m in &right_muts {
            apply_sim_mutation(&mut right, "R", m);
        }

        let mut modified_payloads: Vec<Vec<u8>> = Vec::new();
        for (p, node) in &left.nodes {
            if node.kind == EntryKind::File {
                let changed = baseline
                    .get(p)
                    .is_none_or(|b| b.kind != EntryKind::File || b.hash.as_ref() != Some(&SimFs::hash_bytes(&node.content)));
                if changed {
                    modified_payloads.push(node.content.clone());
                }
            }
        }
        for (p, node) in &right.nodes {
            if node.kind == EntryKind::File {
                let changed = baseline
                    .get(p)
                    .is_none_or(|b| b.kind != EntryKind::File || b.hash.as_ref() != Some(&SimFs::hash_bytes(&node.content)));
                if changed {
                    modified_payloads.push(node.content.clone());
                }
            }
        }

        // Pass 1 (+ Pass 2 if hash requests emitted) and execute planned actions!
        let plan_run1 = plan_two_pass(&left, &right, &baseline, &caps, &cfg);
        execute_simulated_plan(&mut left, &mut right, &mut baseline, &plan_run1);

        // Invariant I2: Every modified file's exact bytes MUST still exist on Left, Right, or in `.sumsync-versions`!
        let all_preserved_bytes: BTreeSet<Vec<u8>> = left
            .nodes
            .values()
            .chain(right.nodes.values())
            .filter(|n| n.kind == EntryKind::File)
            .map(|n| n.content.clone())
            .chain(left.versions.iter().map(|(_, b)| b.clone()))
            .chain(right.versions.iter().map(|(_, b)| b.clone()))
            .collect();

        for expected_bytes in &modified_payloads {
            prop_assert!(
                all_preserved_bytes.contains(expected_bytes),
                "Invariant I2 violated: modified payload {:?} vanished under policy {:?}",
                expected_bytes,
                policy
            );
        }

        // Invariant I1 (Idempotency): When zero unresolved conflicts and zero blocking issues,
        // immediately planning a second sync MUST produce 0 actions and 0 hash requests!
        if plan_run1.conflicts.is_empty() && plan_run1.issues.is_empty() {
            let plan_run2 = plan_two_pass(&left, &right, &baseline, &caps, &cfg);
            prop_assert!(
                plan_run2.actions.is_empty(),
                "Invariant I1 violated under {:?}: second plan produced actions: {:?}",
                policy,
                plan_run2.actions
            );
        }
    }

    #[test]
    fn proptest_mirror_and_update_idempotency_and_safety(
        left_muts in prop::collection::vec(arb_mutation(), 1..=5),
        right_muts in prop::collection::vec(arb_mutation(), 1..=5),
        is_mirror in any::<bool>(),
    ) {
        let caps = EndpointCapabilities::linux_ext4();
        let cfg = JobConfig {
            mode: if is_mirror { SyncMode::Mirror } else { SyncMode::Update },
            safety: SafetyPolicy {
                block_if_root_empty: false,
                ..SafetyPolicy::default()
            },
            ..JobConfig::default()
        };

        let mut left = SimFs::new();
        let mut right = SimFs::new();
        let mut baseline = BaselineMap::new();

        for (p, kind, content) in [
            (rp("a.txt"), EntryKind::File, b"init-a".to_vec()),
            (rp("dir"), EntryKind::Directory, Vec::new()),
            (rp("dir/c.txt"), EntryKind::File, b"init-c".to_vec()),
        ] {
            let lid = left.alloc_id("L");
            let rid = right.alloc_id("R");
            left.nodes.insert(p.clone(), SimNode { kind, content: content.clone(), mtime_ms: 1000, file_id: lid });
            right.nodes.insert(p.clone(), SimNode { kind, content, mtime_ms: 1000, file_id: rid });
            sync_baseline_for_paths(&left, &right, &mut baseline, &[p]);
        }

        for m in &left_muts {
            apply_sim_mutation(&mut left, "L", m);
        }
        for m in &right_muts {
            apply_sim_mutation(&mut right, "R", m);
        }

        let plan1 = plan_two_pass(&left, &right, &baseline, &caps, &cfg);

        if !is_mirror {
            // Update mode MUST NEVER emit Delete or ReplaceSubtree!
            let has_destructive = plan1.actions.iter().any(|a| {
                matches!(a, Action::Delete { .. } | Action::ReplaceSubtree { .. })
            });
            prop_assert!(
                !has_destructive,
                "Update mode emitted destructive action: {:?}",
                plan1.actions
            );
        }

        execute_simulated_plan(&mut left, &mut right, &mut baseline, &plan1);

        if plan1.conflicts.is_empty() && plan1.issues.is_empty() {
            let plan2 = plan_two_pass(&left, &right, &baseline, &caps, &cfg);
            prop_assert!(
                plan2.actions.is_empty(),
                "I1 violated in {:?} mode: second plan produced {:?}",
                cfg.mode,
                plan2.actions
            );
        }
    }
}

#[test]
fn stage2_move_evacuates_createdir_and_unpromoted_case_delete_runs_in_stage1() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();

    // 1. KeepBothRename where Left is Directory("proj") (winner) and Right is File("proj") (loser):
    //    Stage 2 MUST execute Move(Right, "proj" -> "proj (conflict ... right)") BEFORE CreateDir(Right, "proj")!
    let left = snap(vec![dir_entry("proj", 5000, Some("L1"))]);
    let right = snap(vec![file_entry("proj", 20, 1000, Some("R1"), Some(b3(1)))]);
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };
    let res = run_plan(&left, &right, &BaselineMap::new(), &linux, &linux, &cfg);
    let pos_mv = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Move { side: Side::Right, from, .. } if from.as_str() == "proj"))
        .expect("Move should evacuate proj");
    let pos_cd = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { side: Side::Right, path, .. } if path.as_str() == "proj"))
        .expect("CreateDir should create proj");
    assert!(
        pos_mv < pos_cd,
        "Move evacuating 'proj' MUST precede CreateDir('proj')"
    );

    // 2. Unpromoted case-colliding Delete vs Copy on NTFS (different file_id + different content):
    //    Linux ran `rm a.txt && echo brand_new > A.txt`. Delete("a.txt") MUST be promoted to
    //    Stage 1 (`pre_replace: true`) BEFORE Stage 3 Copy("A.txt")!
    let base_ci = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_ci = snap(vec![file_entry(
        "A.txt",
        99,
        2000,
        Some("L2_diff"),
        Some(b3(9)),
    )]);
    let right_ci = snap(vec![file_entry("a.txt", 10, 1000, Some("R1"), None)]);
    let res_ci = run_plan(
        &left_ci,
        &right_ci,
        &base_ci,
        &linux,
        &ntfs,
        &JobConfig::default(),
    );
    assert_empty(&res_ci.issues);
    let pos_del = res_ci
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { side: Side::Right, path, pre_replace: true, .. } if path.as_str() == "a.txt"))
        .expect("case-colliding unpromoted Delete should run in Stage 1 with pre_replace=true");
    let pos_copy = res_ci
        .actions
        .iter()
        .position(
            |a| matches!(a, Action::Copy { to: Side::Right, path, .. } if path.as_str() == "A.txt"),
        )
        .expect("Copy for A.txt expected");
    assert!(pos_del < pos_copy);

    // 3. Implicit directory case collision (`Dir/a.txt` + `dir/b.txt` without explicit dir entries)
    //    is caught cleanly on NTFS!
    let left_imp = snap(vec![
        file_entry("Dir/a.txt", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("dir/b.txt", 10, 1000, Some("L2"), Some(b3(2))),
    ]);
    let res_imp = run_plan(
        &left_imp,
        &EndpointSnapshot::default(),
        &BaselineMap::new(),
        &linux,
        &ntfs,
        &JobConfig::default(),
    );
    assert_empty(&res_imp.actions);
    assert!(res_imp.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { case_folded_key, paths, .. }
            if case_folded_key == "dir" && paths == &vec![rp("Dir"), rp("dir")]
    )));
}

#[test]
fn keep_both_rename_utc_timestamp_handles_epoch_and_leap_years() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };
    let left = snap(vec![file_entry("x.txt", 10, 2000, Some("L1"), Some(b3(1)))]);
    let right = snap(vec![file_entry("x.txt", 20, 1000, Some("R1"), Some(b3(2)))]);

    // 1970-01-01 00-00-00 UTC
    let p_epoch = plan(&PlanInput {
        left: &left,
        right: &right,
        baseline: &BaselineMap::new(),
        left_caps: &linux,
        right_caps: &linux,
        config: &cfg,
        plan_now_ms: 0,
        options: PlanOptions::default(),
    })
    .unwrap();
    assert!(p_epoch.actions.iter().any(|a| matches!(
        a,
        Action::Move { to, .. } if to.as_str() == "x (conflict 1970-01-01 00-00-00 right).txt"
    )));

    // 2024-02-29 23-59-59 UTC = 1_709_251_199_000 ms
    let p_leap = plan(&PlanInput {
        left: &left,
        right: &right,
        baseline: &BaselineMap::new(),
        left_caps: &linux,
        right_caps: &linux,
        config: &cfg,
        plan_now_ms: 1_709_251_199_000,
        options: PlanOptions::default(),
    })
    .unwrap();
    assert!(p_leap.actions.iter().any(|a| matches!(
        a,
        Action::Move { to, .. } if to.as_str() == "x (conflict 2024-02-29 23-59-59 right).txt"
    )));
}

#[test]
fn large_plan_summarizes_unchanged_without_materializing_decisions() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    let mut left_entries = Vec::with_capacity(2_000);
    let mut right_entries = Vec::with_capacity(2_000);
    let mut base_entries = Vec::with_capacity(2_000);

    for i in 0..2_000 {
        let name = format!("dir_{}/file_{i:04}.txt", i / 100);
        let lid = format!("L{i}");
        let rid = format!("R{i}");
        base_entries.push(base_file(
            &name,
            128,
            1000,
            Some(&lid),
            Some(&rid),
            Some(b3(1)),
        ));
        right_entries.push(file_entry(&name, 128, 1000, Some(&rid), None));
        if i % 200 == 0 {
            left_entries.push(file_entry(&name, 256, 5000, Some(&lid), Some(b3(2))));
        } else {
            left_entries.push(file_entry(&name, 128, 1000, Some(&lid), None));
        }
    }

    let res = run_plan(
        &snap(left_entries),
        &snap(right_entries),
        &base_map(base_entries),
        &linux,
        &ntfs,
        &cfg,
    );
    assert_eq!(res.unchanged_count, 1_990);
    assert_eq!(res.actions.len(), 10);
    assert_eq!(res.decisions.len(), 10);
    assert_empty(&res.issues);
    assert_empty(&res.safety_violations);
}

// ---------------------------------------------------------------------------
// 10. Regression & Edge-Case Coverage (Cross-Pass Interactions & Full Tables)
// ---------------------------------------------------------------------------

#[test]
fn regression_nested_dir_rename_and_child_case_rename_inside_moved_dir() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // 1. Nested directory rename: `outer -> Outer2` AND `outer/inner -> Outer2/Inner2`.
    //    MUST NOT emit circular Stage 2 Moves (`outer -> Outer2` + `outer/inner -> Outer2/Inner2`)!
    let base1 = base_map(vec![
        base_dir("outer", 1000, Some("L1"), Some("R1")),
        base_dir("outer/inner", 1000, Some("L2"), Some("R2")),
        base_file(
            "outer/inner/a.txt",
            10,
            1000,
            Some("L3"),
            Some("R3"),
            Some(b3(1)),
        ),
    ]);
    let left1 = snap(vec![
        dir_entry("Outer2", 1000, Some("L1")),
        dir_entry("Outer2/Inner2", 1000, Some("L2")),
        file_entry("Outer2/Inner2/a.txt", 10, 1000, Some("L3"), None),
    ]);
    let right1 = snap(vec![
        dir_entry("outer", 1000, Some("R1")),
        dir_entry("outer/inner", 1000, Some("R2")),
        file_entry("outer/inner/a.txt", 10, 1000, Some("R3"), None),
    ]);
    let res1 = run_plan(&left1, &right1, &base1, &linux, &linux, &cfg);
    assert_empty(&res1.issues);
    // Outer move vetoed; degrades cleanly to CreateDir("Outer2") -> Move("outer/inner" -> "Outer2/Inner2") -> Delete("outer")!
    let pos_cd = res1
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { side: Side::Right, path, .. } if path.as_str() == "Outer2"))
        .expect("CreateDir(Outer2) expected");
    let pos_mv = res1
        .actions
        .iter()
        .position(|a| matches!(a, Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, .. } if from.as_str() == "outer/inner" && to.as_str() == "Outer2/Inner2"))
        .expect("inner dir Move expected");
    let pos_del = res1
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { side: Side::Right, path, kind: EntryKind::Directory, .. } if path.as_str() == "outer"))
        .expect("Delete(outer) expected");
    assert!(pos_cd < pos_mv && pos_mv < pos_del);
    assert!(!res1.actions.iter().any(|a| matches!(
        a,
        Action::Move { from, .. } if from.as_str() == "outer"
    )));

    // 2. Case-only dir rename + case-only child file rename on NTFS:
    //    `docs -> Docs` AND `docs/old.txt -> Docs/OLD.txt`.
    //    MUST run Move("docs" -> "Docs") BEFORE Move("Docs/old.txt" -> "Docs/OLD.txt") in Stage 2
    //    with ZERO Stage 1 inversion and ZERO false CaseCollision!
    let base2 = base_map(vec![
        base_dir("docs", 1000, Some("L1"), Some("R1")),
        base_file(
            "docs/old.txt",
            10,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(2)),
        ),
    ]);
    let left2 = snap(vec![
        dir_entry("Docs", 1000, Some("L1")),
        file_entry("Docs/OLD.txt", 10, 1000, Some("L2"), None),
    ]);
    let right2 = snap(vec![
        dir_entry("docs", 1000, Some("R1")),
        file_entry("docs/old.txt", 10, 1000, Some("R2"), None),
    ]);
    let res2 = run_plan(&left2, &right2, &base2, &linux, &ntfs, &cfg);
    assert_empty(&res2.issues);
    assert_eq!(res2.actions.len(), 2);
    assert!(matches!(
        &res2.actions[0],
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, case_only: true, .. }
            if from.as_str() == "docs" && to.as_str() == "Docs"
    ));
    assert!(matches!(
        &res2.actions[1],
        Action::Move { side: Side::Right, from, to, kind: EntryKind::File, case_only: true, .. }
            if from.as_str() == "Docs/old.txt" && to.as_str() == "Docs/OLD.txt"
    ));

    // 3. Moved directory with deleted child (`RewriteDelete`): NO phantom survivor on NTFS!
    //    `outer -> Outer2`, `outer/dead.txt` deleted on Left, and brand-new `Outer2/DEAD.txt` created
    //    with a different file_id -> post-move Delete("Outer2/dead.txt") MUST NOT be promoted to Stage 1!
    let base3 = base_map(vec![
        base_dir("outer", 1000, Some("L1"), Some("R1")),
        base_file(
            "outer/keep.txt",
            10,
            1000,
            Some("L2"),
            Some("R2"),
            Some(b3(1)),
        ),
        base_file(
            "outer/dead.txt",
            10,
            1000,
            Some("L3"),
            Some("R3"),
            Some(b3(2)),
        ),
    ]);
    let left3 = snap(vec![
        dir_entry("Outer2", 1000, Some("L1")),
        file_entry("Outer2/keep.txt", 10, 1000, Some("L2"), None),
    ]);
    let right3 = snap(vec![
        dir_entry("outer", 1000, Some("R1")),
        file_entry("outer/keep.txt", 10, 1000, Some("R2"), None),
        file_entry("outer/dead.txt", 10, 1000, Some("R3"), None),
    ]);
    let res3 = run_plan(&left3, &right3, &base3, &linux, &ntfs, &cfg);
    assert_empty(&res3.issues);
    assert_eq!(res3.actions.len(), 2);
    assert!(matches!(
        &res3.actions[0],
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, .. }
            if from.as_str() == "outer" && to.as_str() == "Outer2"
    ));
    assert!(matches!(
        &res3.actions[1],
        Action::Delete { side: Side::Right, path, pre_replace: false, .. }
            if path.as_str() == "Outer2/dead.txt"
    ));
}

#[test]
fn regression_dir_move_and_conflict_dir_rename_validate_remapped_descendant_lengths() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();

    // 1. Step 3 dir Move pushing a child path past OneDrive's 400 UTF-16 char limit:
    //    `a/<200 chars>/<190 chars>.txt` = 1+1+200+1+194 = 397 (valid);
    //    renaming `a -> very_long_folder_name` pushes child to 417 (> 400) -> MUST emit InvalidRemoteName & cancel Move!
    let seg1 = "x".repeat(200);
    let seg2 = format!("{}.txt", "y".repeat(190));
    let old_sub = format!("a/{seg1}");
    let old_leaf = format!("a/{seg1}/{seg2}");
    let new_sub = format!("very_long_folder_name/{seg1}");
    let new_leaf = format!("very_long_folder_name/{seg1}/{seg2}");

    let base = base_map(vec![
        base_dir("a", 1000, Some("L1"), Some("R1")),
        base_dir(&old_sub, 1000, Some("L2"), Some("R2")),
        base_file(&old_leaf, 10, 1000, Some("L3"), Some("R3"), Some(b3(1))),
    ]);
    let left = snap(vec![
        dir_entry("very_long_folder_name", 1000, Some("L1")),
        dir_entry(&new_sub, 1000, Some("L2")),
        file_entry(&new_leaf, 10, 1000, Some("L3"), None),
    ]);
    let right = snap(vec![
        dir_entry("a", 1000, Some("R1")),
        dir_entry(&old_sub, 1000, Some("R2")),
        file_entry(&old_leaf, 10, 1000, Some("R3"), None),
    ]);
    let res = run_plan(
        &left,
        &right,
        &base,
        &linux,
        &onedrive,
        &JobConfig::default(),
    );
    assert_empty(&res.actions);
    assert!(res.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidRemoteName { target_side: Side::Right, path, .. }
            if path.as_str() == new_leaf
    )));

    // 2. KeepBothRename loser Directory on OneDrive pushing a child path past 400 UTF-16 chars:
    //    MUST fall back to MarkForReview + InvalidRemoteName!
    let long_sub = format!("p/{seg1}");
    let long_leaf = format!("p/{seg1}/{seg2}"); // 397 chars; renaming `p` -> `p (conflict ...)` = 433 > 400!
    let left_kb = snap(vec![file_entry("p", 10, 5000, Some("L1"), Some(b3(1)))]);
    let right_kb = snap(vec![
        dir_entry("p", 1000, Some("R1")),
        dir_entry(&long_sub, 1000, Some("R2")),
        file_entry(&long_leaf, 10, 1000, Some("R3"), Some(b3(2))),
    ]);
    let kb_cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };
    let res_kb = run_plan(
        &left_kb,
        &right_kb,
        &BaselineMap::new(),
        &linux,
        &onedrive,
        &kb_cfg,
    );
    assert_empty(&res_kb.actions);
    assert!(res_kb.conflicts.iter().any(|c| c.path.as_str() == "p"));
    assert!(res_kb.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidRemoteName {
            target_side: Side::Right,
            ..
        }
    )));

    // 3. KeepBothRename on a dotted Directory name (`release-v1.0`): MUST NOT split `.0` as extension!
    let left_dot = snap(vec![file_entry(
        "release-v1.0",
        10,
        5000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right_dot = snap(vec![dir_entry("release-v1.0", 1000, Some("R1"))]);
    let res_dot = run_plan(
        &left_dot,
        &right_dot,
        &BaselineMap::new(),
        &linux,
        &linux,
        &kb_cfg,
    );
    assert!(res_dot.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, .. }
            if from.as_str() == "release-v1.0"
                && to.as_str() == "release-v1.0 (conflict 2026-12-03 15-44-42 right)"
    )));
}

#[test]
fn regression_unpromoted_case_delete_directory_and_implicit_parent_cancels_child_writes() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // Scenario A: Explicit `Delete("dir", Directory)` vs `CreateDir("DIR") + Copy("DIR/new.txt")` (different file_id).
    let base_a = base_map(vec![
        base_dir("dir", 1000, Some("L1"), Some("R1")),
        base_file("dir/old.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(1))),
    ]);
    let left_a = snap(vec![
        dir_entry("DIR", 2000, Some("L_new_dir")),
        file_entry("DIR/new.txt", 20, 2000, Some("L_new_file"), Some(b3(9))),
    ]);
    let right_a = snap(vec![
        dir_entry("dir", 1000, Some("R1")),
        file_entry("dir/old.txt", 10, 1000, Some("R2"), None),
    ]);
    let res_a = run_plan(&left_a, &right_a, &base_a, &linux, &ntfs, &cfg);
    assert!(res_a.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "dir"
    )));
    assert!(!res_a.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { path, .. } | Action::Copy { path, .. }
            if path.as_str() == "DIR" || path.as_str() == "DIR/new.txt"
    )));
    assert!(!res_a.actions.iter().any(|a| matches!(
        a,
        Action::Delete { path, kind: EntryKind::Directory, .. } if path.as_str() == "dir"
    )));

    // Scenario B: Implicit parent dir (`File("DIR/new.txt")` without explicit `dir_entry("DIR")`)
    // vs `Delete("dir", Directory)` -> STILL caught and cancelled!
    let left_b = snap(vec![file_entry(
        "DIR/new.txt",
        20,
        2000,
        Some("L_new_file"),
        Some(b3(9)),
    )]);
    let res_b = run_plan(&left_b, &right_a, &base_a, &linux, &ntfs, &cfg);
    assert!(res_b.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "dir"
    )));
    assert!(!res_b.actions.iter().any(|a| matches!(
        a,
        Action::Copy { path, .. } if path.as_str() == "DIR/new.txt"
    )));

    // Scenario C: `Delete("foo", File)` vs `Copy("FOO/child.txt")` -> promotes `Delete("foo")` to Stage 1!
    let base_c = base_map(vec![base_file(
        "foo",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_c = snap(vec![file_entry(
        "FOO/child.txt",
        20,
        2000,
        Some("L2"),
        Some(b3(2)),
    )]);
    let right_c = snap(vec![file_entry("foo", 10, 1000, Some("R1"), None)]);
    let res_c = run_plan(&left_c, &right_c, &base_c, &linux, &ntfs, &cfg);
    assert_empty(&res_c.issues);
    let pos_del = res_c
        .actions
        .iter()
        .position(|a| matches!(a, Action::Delete { side: Side::Right, path, pre_replace: true, .. } if path.as_str() == "foo"))
        .expect("Delete(foo) must be promoted to Stage 1 pre_replace=true");
    let pos_cp = res_c
        .actions
        .iter()
        .position(|a| matches!(a, Action::Copy { to: Side::Right, path, .. } if path.as_str() == "FOO/child.txt"))
        .expect("Copy(FOO/child.txt) expected");
    assert!(pos_del < pos_cp);
}

#[test]
fn regression_cascading_case_collision_when_move_cancellation_resurrects_from() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // Right has baselined `a.txt` and newly created `b.txt`.
    // Left renamed `a.txt -> B.txt` (same file_id) and created `A.txt`.
    // Pass 1 collision: `B.txt` vs `b.txt` cancels Move(`a.txt -> B.txt`), resurrecting `a.txt`.
    // Pass 2 fixed-point collision MUST catch `A.txt` vs resurrected `a.txt` and cancel Copy(`A.txt`)!
    let base = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left = snap(vec![
        file_entry("B.txt", 10, 1000, Some("L1"), None),
        file_entry("A.txt", 20, 2000, Some("L3"), Some(b3(3))),
    ]);
    let right = snap(vec![
        file_entry("a.txt", 10, 1000, Some("R1"), None),
        file_entry("b.txt", 30, 2000, Some("R2"), Some(b3(2))),
    ]);

    let res = run_plan(&left, &right, &base, &linux, &ntfs, &cfg);
    let keys: BTreeSet<String> = res
        .issues
        .iter()
        .filter_map(|i| match &i.kind {
            PlanIssueKind::CaseCollision {
                case_folded_key, ..
            } => Some(case_folded_key.clone()),
            _ => None,
        })
        .collect();
    assert!(
        keys.contains("b.txt"),
        "expected collision on b.txt, got {keys:?}"
    );
    assert!(
        keys.contains("a.txt"),
        "expected cascading collision on resurrected a.txt, got {keys:?}"
    );
    assert_empty(&res.actions);
}

#[test]
fn regression_keep_both_rename_cross_endpoint_case_folded_occupancy() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    // Left (case-sensitive Linux) already has `DOC (conflict 2026-12-03 15-44-42 right).txt`.
    // KeepBothRename on `doc.txt` MUST recognize the case-folded collision on Right (NTFS)
    // and jump straight to `-2` so no self-inflicted CaseCollision occurs!
    let left = snap(vec![
        file_entry("doc.txt", 10, 5000, Some("L1"), Some(b3(1))),
        file_entry(
            "DOC (conflict 2026-12-03 15-44-42 right).txt",
            5,
            1000,
            Some("L2"),
            Some(b3(2)),
        ),
    ]);
    let right = snap(vec![file_entry(
        "doc.txt",
        20,
        1000,
        Some("R1"),
        Some(b3(9)),
    )]);

    let res = run_plan(&left, &right, &BaselineMap::new(), &linux, &ntfs, &cfg);
    assert_empty(&res.issues);
    assert_empty(&res.conflicts);
    assert!(res.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "doc.txt"
                && to.as_str() == "doc (conflict 2026-12-03 15-44-42 right)-2.txt"
    )));
}

#[test]
fn regression_mirror_update_parent_kind_consistency_always_emits_plan_issue() {
    let linux = EndpointCapabilities::linux_ext4();

    // Mirror mode: Left has `Dir("foo")` + `File("foo/main.rs")`, while Right has `Symlink("foo")`
    // skipped by `SymlinkPolicy::Skip`. `foo/main.rs` MUST NOT be silently dropped with empty `issues`!
    let left = snap(vec![
        dir_entry("foo", 1000, Some("L1")),
        file_entry("foo/main.rs", 10, 1000, Some("L2"), Some(b3(1))),
    ]);
    let right = snap(vec![symlink_entry("foo", "other", 1000, Some("R1"))]);

    for mode in [SyncMode::Mirror, SyncMode::Update] {
        let cfg = JobConfig {
            mode,
            symlink_policy: SymlinkPolicy::Skip,
            ..JobConfig::default()
        };
        let res = run_plan(&left, &right, &BaselineMap::new(), &linux, &linux, &cfg);
        assert_empty(&res.actions);
        assert!(
            !res.issues.is_empty(),
            "mode {mode:?}: BlockedByPlanIssue must always have an associated PlanIssue"
        );
        let dec = decision_for(&res, "foo/main.rs");
        assert_eq!(dec.reason, DecisionReason::BlockedByPlanIssue);
        assert!(
            !dec.issue_indices.is_empty(),
            "expected issue_indices for BlockedByPlanIssue on foo/main.rs"
        );
    }
}

#[test]
fn regression_group_cancellation_updates_siblings_and_case_collision_blocks_both_sides() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let webdav = EndpointCapabilities::non_atomic_webdav();

    // 1. Grouped case-only rename + edit blocked by NonAtomicOverwriteBlocked on WebDAV:
    //    BOTH `edit.txt` and `Edit.txt` records MUST be `BlockedByPlanIssue` with non-empty `issue_indices`!
    let base = base_map(vec![base_file(
        "edit.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        None,
    )]);
    let left = snap(vec![file_entry("Edit.txt", 50, 2000, Some("L1"), None)]);
    let right = snap(vec![file_entry("edit.txt", 10, 1000, Some("R1"), None)]);
    let cfg = JobConfig {
        versioning: VersioningPolicy::PermanentDelete,
        safety: SafetyPolicy {
            allow_non_atomic_overwrite: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res = run_plan(&left, &right, &base, &linux, &webdav, &cfg);
    assert_empty(&res.actions);
    assert_eq!(res.issues.len(), 1);
    for p in ["edit.txt", "Edit.txt"] {
        let dec = decision_for(&res, p);
        assert_eq!(dec.reason, DecisionReason::BlockedByPlanIssue);
        assert_eq!(dec.issue_indices, vec![0]);
        assert_empty(&dec.action_indices);
    }

    // 2. Linux has `Readme.md`, NTFS has `readme.md` (empty baseline):
    //    CaseCollision on Right MUST cancel BOTH `Copy(Left -> Right, "Readme.md")` AND
    //    `Copy(Right -> Left, "readme.md")` so neither `BlockedByPlanIssue` path has a live action!
    let left_cc = snap(vec![file_entry(
        "Readme.md",
        10,
        1000,
        Some("L1"),
        Some(b3(1)),
    )]);
    let right_cc = snap(vec![file_entry(
        "readme.md",
        20,
        1000,
        Some("R1"),
        Some(b3(2)),
    )]);
    let res_cc = run_plan(
        &left_cc,
        &right_cc,
        &BaselineMap::new(),
        &linux,
        &ntfs,
        &JobConfig::default(),
    );
    assert_empty(&res_cc.actions);
    assert_eq!(res_cc.issues.len(), 1);
    for p in ["Readme.md", "readme.md"] {
        let dec = decision_for(&res_cc, p);
        assert_eq!(dec.reason, DecisionReason::BlockedByPlanIssue);
        assert_empty(&dec.action_indices);
        assert_eq!(dec.issue_indices, vec![0]);
    }
}

#[test]
fn table_6_3b_remaining_type_changed_and_both_modified_hash_rows() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig {
        symlink_policy: SymlinkPolicy::PreserveIfSupported,
        ..JobConfig::default()
    };

    let baseline = base_map(vec![
        // TypeChanged vs TypeChanged (different kinds: Dir vs Symlink) -> TypeMismatch
        base_file(
            "tc_diff_kind",
            10,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
        // TypeChanged vs TypeChanged (same kind File, different content) -> BothModified
        base_dir("tc_same_diff", 1000, Some("L2"), Some("R2")),
        // Modified vs TypeChanged -> TypeMismatch
        base_file("mod_l_tc_r", 10, 1000, Some("L3"), Some("R3"), Some(b3(3))),
        // Deleted vs TypeChanged -> ModifyDelete { Right }
        base_file("del_l_tc_r", 10, 1000, Some("L4"), Some("R4"), Some(b3(4))),
        // Modified vs Modified returning NeedsCommonHash (both changed size to 25, hashes missing)
        base_file(
            "both_mod_hash",
            10,
            1000,
            Some("L5"),
            Some("R5"),
            Some(b3(5)),
        ),
    ]);

    let left = snap(vec![
        dir_entry("tc_diff_kind", 2000, Some("L1d")),
        file_entry("tc_same_diff", 20, 2000, Some("L2f"), Some(b3(21))),
        file_entry("mod_l_tc_r", 20, 2000, Some("L3"), Some(b3(31))),
        // del_l_tc_r absent on Left
        file_entry("both_mod_hash", 25, 2000, Some("L5"), None),
    ]);
    let right = snap(vec![
        symlink_entry("tc_diff_kind", "target", 2000, Some("R1s")),
        file_entry("tc_same_diff", 30, 2000, Some("R2f"), Some(b3(22))),
        dir_entry("mod_l_tc_r", 2000, Some("R3d")),
        dir_entry("del_l_tc_r", 2000, Some("R4d")),
        file_entry("both_mod_hash", 25, 2500, Some("R5"), None),
    ]);

    let res = run_plan(&left, &right, &baseline, &linux, &linux, &cfg);
    assert_empty(&res.actions);
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "tc_diff_kind"
            && c.kind
                == ConflictKind::TypeMismatch {
                    left_kind: EntryKind::Directory,
                    right_kind: EntryKind::Symlink,
                }
    }));
    assert!(
        res.conflicts
            .iter()
            .any(|c| { c.path.as_str() == "tc_same_diff" && c.kind == ConflictKind::BothModified })
    );
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "mod_l_tc_r"
            && c.kind
                == ConflictKind::TypeMismatch {
                    left_kind: EntryKind::File,
                    right_kind: EntryKind::Directory,
                }
    }));
    assert!(res.conflicts.iter().any(|c| {
        c.path.as_str() == "del_l_tc_r"
            && c.kind
                == ConflictKind::ModifyDelete {
                    modified_side: Side::Right,
                }
    }));
    assert_eq!(
        res.hash_requests,
        vec![
            (Side::Left, rp("both_mod_hash"), HashAlgorithm::Blake3),
            (Side::Right, rp("both_mod_hash"), HashAlgorithm::Blake3),
        ]
    );

    // Same `both_mod_hash` under ContentHashAlways with SMB (no common hash) -> HashUnavailable!
    let smb = EndpointCapabilities::smb_nas();
    let strict_cfg = JobConfig {
        compare_method: CompareMethod::ContentHashAlways,
        ..JobConfig::default()
    };
    let left_m = snap(vec![file_entry(
        "both_mod_hash",
        25,
        2000,
        Some("L5"),
        Some(b3(51)),
    )]);
    let right_m = snap(vec![file_entry("both_mod_hash", 25, 2500, None, None)]);
    let base_m = base_map(vec![base_file(
        "both_mod_hash",
        10,
        1000,
        Some("L5"),
        None,
        Some(b3(5)),
    )]);
    let res_unavail = run_plan(&left_m, &right_m, &base_m, &linux, &smb, &strict_cfg);
    assert_empty(&res_unavail.actions);
    assert!(matches!(
        &res_unavail.issues[0].kind,
        PlanIssueKind::HashUnavailable { path, .. } if path.as_str() == "both_mod_hash"
    ));
}

#[test]
fn step3_step4_step5_additional_contract_coverage() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let fat32 = EndpointCapabilities::fat32_usb();

    // 1. DeleteThresholdExceeded via `max_delete_count` on Mirror (empty baseline) AND ReplaceSubtree!
    let mirror_limit_cfg = JobConfig {
        mode: SyncMode::Mirror,
        safety: SafetyPolicy {
            max_delete_count: Some(2),
            max_delete_percent: None,
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let left_rs = snap(vec![file_entry("bigdir", 5, 2000, Some("L1"), Some(b3(1)))]);
    let right_rs = snap(vec![
        dir_entry("bigdir", 1000, Some("R1")),
        file_entry("bigdir/f1.txt", 10, 1000, Some("R2"), Some(b3(2))),
        file_entry("bigdir/f2.txt", 10, 1000, Some("R3"), Some(b3(3))),
    ]);
    // ReplaceSubtree deletes bigdir + 2 descendants = 3 > max_delete_count (2)!
    let res_rs = run_plan(
        &left_rs,
        &right_rs,
        &BaselineMap::new(),
        &linux,
        &linux,
        &mirror_limit_cfg,
    );
    assert!(matches!(
        res_rs.safety_violations.as_slice(),
        [SafetyViolation::DeleteThresholdExceeded {
            planned_deletes: 3,
            baseline_count: 0,
            max_count: Some(2),
            ..
        }]
    ));

    // 2. Directory move veto on: (a) independent target delete, (b) excluded sibling, (c) unreadable sibling.
    let base_veto = base_map(vec![
        base_dir("d", 1000, Some("Ld"), Some("Rd")),
        base_file("d/a.txt", 10, 1000, Some("La"), Some("Ra"), Some(b3(1))),
        base_file("d/b.txt", 10, 1000, Some("Lb"), Some("Rb"), Some(b3(2))),
    ]);
    let left_veto = snap(vec![
        dir_entry("d2", 1000, Some("Ld")),
        file_entry("d2/a.txt", 10, 1000, Some("La"), None),
        file_entry("d2/b.txt", 10, 1000, Some("Lb"), None),
    ]);
    // (a) Right independently deleted `d/b.txt`
    let right_del_child = snap(vec![
        dir_entry("d", 1000, Some("Rd")),
        file_entry("d/a.txt", 10, 1000, Some("Ra"), None),
    ]);
    let res_del_child = run_plan(
        &left_veto,
        &right_del_child,
        &base_veto,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert!(!res_del_child.actions.iter().any(|a| matches!(
        a,
        Action::Move {
            kind: EntryKind::Directory,
            ..
        }
    )));
    // Still degrades to CreateDir("d2") + per-file Move("d/a.txt" -> "d2/a.txt")!
    assert!(res_del_child.actions.iter().any(|a| matches!(
        a,
        Action::Move { from, to, kind: EntryKind::File, .. }
            if from.as_str() == "d/a.txt" && to.as_str() == "d2/a.txt"
    )));

    // (b) Excluded sibling `d/ignored.log` on Right vetoes atomic dir move and preserves `d`!
    let right_excl = snap(vec![
        dir_entry("d", 1000, Some("Rd")),
        file_entry("d/a.txt", 10, 1000, Some("Ra"), None),
        file_entry("d/b.txt", 10, 1000, Some("Rb"), None),
        file_entry("d/ignored.log", 10, 1000, Some("Ri"), None),
    ]);
    let excl_cfg = JobConfig {
        filters: FilterRules {
            exclude_globs: vec!["**/*.log".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let res_excl = run_plan(
        &left_veto,
        &right_excl,
        &base_veto,
        &linux,
        &linux,
        &excl_cfg,
    );
    assert!(!res_excl.actions.iter().any(|a| matches!(
        a,
        Action::Move {
            kind: EntryKind::Directory,
            ..
        }
    )));
    assert_eq!(
        decision_for(&res_excl, "d").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );

    // 3. Stage 2 Move chain (`b.txt -> c.txt`, `a.txt -> B.txt` on NTFS):
    //    Move(`b.txt -> c.txt`) MUST precede Move(`a.txt -> B.txt`)!
    let base_chain = base_map(vec![
        base_file("a.txt", 10, 1000, Some("La"), Some("Ra"), Some(b3(1))),
        base_file("b.txt", 20, 1000, Some("Lb"), Some("Rb"), Some(b3(2))),
    ]);
    let left_chain = snap(vec![
        file_entry("B.txt", 10, 1000, Some("La"), None),
        file_entry("c.txt", 20, 1000, Some("Lb"), None),
    ]);
    let right_chain = snap(vec![
        file_entry("a.txt", 10, 1000, Some("Ra"), None),
        file_entry("b.txt", 20, 1000, Some("Rb"), None),
    ]);
    let res_chain = run_plan(
        &left_chain,
        &right_chain,
        &base_chain,
        &linux,
        &ntfs,
        &JobConfig::default(),
    );
    assert_empty(&res_chain.issues);
    assert_eq!(res_chain.actions.len(), 2);
    assert!(matches!(
        &res_chain.actions[0],
        Action::Move { from, to, .. } if from.as_str() == "b.txt" && to.as_str() == "c.txt"
    ));
    assert!(matches!(
        &res_chain.actions[1],
        Action::Move { from, to, .. } if from.as_str() == "a.txt" && to.as_str() == "B.txt"
    ));

    // 4. SizeFilterBoundaryConflict when Baseline passed, Left is deleted, and Right grew past max_size:
    //    MUST NOT delete Right!
    let base_sz = base_map(vec![base_file(
        "grow.bin",
        500,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let right_sz = snap(vec![file_entry(
        "grow.bin",
        5_000,
        2000,
        Some("R1"),
        Some(b3(2)),
    )]);
    let sz_cfg = JobConfig {
        filters: FilterRules {
            max_size: Some(1_000),
            ..FilterRules::default()
        },
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res_sz = run_plan(
        &EndpointSnapshot::default(),
        &right_sz,
        &base_sz,
        &linux,
        &linux,
        &sz_cfg,
    );
    assert_empty(&res_sz.actions);
    assert_eq!(
        decision_for(&res_sz, "grow.bin").reason,
        DecisionReason::ExcludedBySizeBoundaryMismatch
    );
    assert_eq!(
        res_sz.issues[0].kind,
        PlanIssueKind::SizeFilterBoundaryConflict {
            path: rp("grow.bin"),
            left_size: None,
            right_size: Some(5_000),
        }
    );

    // 5. ScanIssue on system-excluded temp path MUST NOT leak blocking PlanIssue!
    let mut left_sys_issue = snap(vec![file_entry(
        "ok.txt",
        10,
        1000,
        Some("L1"),
        Some(b3(1)),
    )]);
    left_sys_issue.issues.push(ScanIssue::PermissionDenied {
        path: rp(".sumsync.tmp.12345678.op1"),
        is_directory: false,
        message: "temp locked".to_owned(),
    });
    let res_sys = run_plan(
        &left_sys_issue,
        &EndpointSnapshot::default(),
        &BaselineMap::new(),
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_sys.issues);
    assert_eq!(res_sys.actions.len(), 1);

    // 6. FAT32 (CI, file_id: None) -> Linux ext4 (CS): case-only rename on FAT32 promotes to Move(case_only: false)!
    let fat_base = base_map(vec![base_file(
        "readme.md",
        10,
        1000,
        None,
        Some("R1"),
        Some(b3(1)),
    )]);
    let fat_left = snap(vec![file_entry("Readme.md", 10, 1000, None, Some(b3(1)))]);
    let linux_right = snap(vec![file_entry(
        "readme.md",
        10,
        1000,
        Some("R1"),
        Some(b3(1)),
    )]);
    let res_fat_linux = run_plan(
        &fat_left,
        &linux_right,
        &fat_base,
        &fat32,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_fat_linux.issues);
    assert!(matches!(
        res_fat_linux.actions.as_slice(),
        [Action::Move {
            side: Side::Right,
            from,
            to,
            case_only: false,
            ..
        }] if from.as_str() == "readme.md" && to.as_str() == "Readme.md"
    ));
}

#[test]
fn regression_cycle2_parent_kind_consistency_and_file_permission_barrier() {
    let linux = EndpointCapabilities::linux_ext4();

    // (a) Baseline = File("proj"), Left = Dir("proj") + File("proj/a.txt"), Right = Absent
    //     under TwoWay + MarkForReview -> `proj` is ModifyDelete conflict AND `proj/a.txt`
    //     MUST NOT emit an orphan Copy!
    let base_a = base_map(vec![base_file(
        "proj",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_a = snap(vec![
        dir_entry("proj", 2000, Some("Ld")),
        file_entry("proj/a.txt", 20, 2000, Some("La"), Some(b3(2))),
    ]);
    let cfg_a = JobConfig {
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res_a = run_plan(
        &left_a,
        &EndpointSnapshot::default(),
        &base_a,
        &linux,
        &linux,
        &cfg_a,
    );
    assert_empty(&res_a.actions);
    assert!(res_a.conflicts.iter().any(|c| {
        c.path.as_str() == "proj"
            && c.kind
                == ConflictKind::ModifyDelete {
                    modified_side: Side::Left,
                }
    }));
    assert_eq!(
        decision_for(&res_a, "proj/a.txt").reason,
        DecisionReason::ConflictDetected(ConflictKind::DeleteModifySubtree {
            deleted_side: Side::Right,
        })
    );

    // (b) File PermissionDenied on Left at "foo", Right has Dir("foo") + File("foo/bar.txt")
    //     -> BOTH "foo" and "foo/bar.txt" are blocked (no orphan Copy("foo/bar.txt"))!
    let mut left_b = EndpointSnapshot::default();
    left_b.issues.push(ScanIssue::PermissionDenied {
        path: rp("foo"),
        is_directory: false,
        message: "access denied".to_owned(),
    });
    let right_b = snap(vec![
        dir_entry("foo", 1000, Some("Rd")),
        file_entry("foo/bar.txt", 10, 1000, Some("Rf"), Some(b3(3))),
    ]);
    let res_b = run_plan(
        &left_b,
        &right_b,
        &BaselineMap::new(),
        &linux,
        &linux,
        &cfg_a,
    );
    assert_empty(&res_b.actions);
    assert_eq!(
        decision_for(&res_b, "foo").reason,
        DecisionReason::BlockedByPlanIssue
    );
    assert_eq!(
        decision_for(&res_b, "foo/bar.txt").reason,
        DecisionReason::BlockedByPlanIssue
    );

    // (c) `include_globs = ["**/*.rs"]` where Baseline = File("src"), Left = Dir("src") + File("src/main.rs"),
    //     Right = Absent -> "src" is ExcludedByUserFilter (as baselined File), so "src/main.rs" MUST NOT
    //     emit an orphan Copy("src/main.rs") targeting nonexistent "src"!
    let base_c = base_map(vec![base_file(
        "src",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_c = snap(vec![
        dir_entry("src", 2000, Some("Ld")),
        file_entry("src/main.rs", 25, 2000, Some("Lm"), Some(b3(4))),
    ]);
    let cfg_c = JobConfig {
        filters: FilterRules {
            include_globs: vec!["**/*.rs".to_owned()],
            ..FilterRules::default()
        },
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res_c = run_plan(
        &left_c,
        &EndpointSnapshot::default(),
        &base_c,
        &linux,
        &linux,
        &cfg_c,
    );
    assert_empty(&res_c.actions);
    assert_eq!(
        decision_for(&res_c, "src").reason,
        DecisionReason::ExcludedByUserFilter
    );
    assert_eq!(
        decision_for(&res_c, "src/main.rs").reason,
        DecisionReason::ConflictDetected(ConflictKind::DeleteModifySubtree {
            deleted_side: Side::Right,
        })
    );
    assert!(
        res_c
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "src/main.rs"),
        "parent consistency block in TwoWay mode must surface conflict for src/main.rs"
    );
}

#[test]
fn regression_cycle2_vetoed_replace_subtree_cancels_all_descendant_ops() {
    let linux = EndpointCapabilities::linux_ext4();

    let baseline = base_map(vec![
        base_dir("d", 1000, Some("Ld"), Some("Rd")),
        base_file("d/keep.txt", 10, 1000, Some("Lk"), Some("Rk"), Some(b3(1))),
        base_file("d/mod.txt", 10, 1000, Some("Lm"), Some("Rm"), Some(b3(2))),
    ]);
    let left = snap(vec![file_entry("d", 50, 3000, Some("Ldf"), Some(b3(9)))]);
    let right_mod = snap(vec![
        dir_entry("d", 1000, Some("Rd")),
        file_entry("d/keep.txt", 10, 1000, Some("Rk"), None),
        file_entry("d/mod.txt", 99, 2500, Some("Rm"), Some(b3(99))),
    ]);

    // (a) TwoWay + MarkForReview: veto ReplaceSubtree -> ZERO deletes (d/keep.txt preserved)!
    let res_mfr = run_plan(
        &left,
        &right_mod,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_mfr.actions);
    assert!(res_mfr.conflicts.iter().any(|c| {
        c.path.as_str() == "d"
            && c.kind
                == ConflictKind::DeleteModifySubtree {
                    deleted_side: Side::Left,
                }
    }));

    // (b) TwoWay + PreferLeft + PermanentDelete: veto ReplaceSubtree -> ZERO deletes (Invariant I2)!
    let cfg_pl_perm = JobConfig {
        conflict_policy: ConflictPolicy::PreferLeft,
        versioning: VersioningPolicy::PermanentDelete,
        ..JobConfig::default()
    };
    let res_pl = run_plan(&left, &right_mod, &baseline, &linux, &linux, &cfg_pl_perm);
    assert_empty(&res_pl.actions);
    assert!(res_pl.conflicts.iter().any(|c| {
        c.path.as_str() == "d"
            && c.kind
                == ConflictKind::DeleteModifySubtree {
                    deleted_side: Side::Left,
                }
    }));

    // (c) Pass 1 WaitForHash on d/mod.txt (same size, newer mtime, missing hash):
    //     MUST emit hash_request and ZERO premature deletes on unchanged d/keep.txt!
    let right_hash_wait = snap(vec![
        dir_entry("d", 1000, Some("Rd")),
        file_entry("d/keep.txt", 10, 1000, Some("Rk"), None),
        file_entry("d/mod.txt", 10, 2500, Some("Rm"), None),
    ]);
    let res_wait = run_plan(
        &left,
        &right_hash_wait,
        &baseline,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert_empty(&res_wait.actions);
    assert_eq!(
        res_wait.hash_requests,
        vec![(Side::Right, rp("d/mod.txt"), HashAlgorithm::Blake3)]
    );
}

#[test]
fn regression_cycle2_cancelled_dir_move_cascades_to_rewritten_and_new_children() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // (a) OneDrive 400-char limit cancels `Move(Right, "a" -> "very_long_folder_name", Dir)`
    //     AND MUST cascade to RewriteOverwrite, RewriteDelete, newly created child,
    //     AND a file moved from outside into the directory!
    let seg1 = "x".repeat(200);
    let seg2 = format!("{}.txt", "y".repeat(190));
    let old_deep_sub = format!("a/{seg1}");
    let old_deep_leaf = format!("a/{seg1}/{seg2}");
    let new_deep_sub = format!("very_long_folder_name/{seg1}");
    let new_deep_leaf = format!("very_long_folder_name/{seg1}/{seg2}");

    let base_od = base_map(vec![
        base_dir("a", 1000, Some("Ld"), Some("Rd")),
        base_dir(&old_deep_sub, 1000, Some("Ls"), Some("Rs")),
        base_file(
            &old_deep_leaf,
            10,
            1000,
            Some("Ll"),
            Some("Rl"),
            Some(b3(1)),
        ),
        base_file("a/mod.txt", 10, 1000, Some("Lm"), Some("Rm"), Some(b3(2))),
        base_file("a/del.txt", 10, 1000, Some("Lx"), Some("Rx"), Some(b3(3))),
        base_file("outside.txt", 10, 1000, Some("Lo"), Some("Ro"), Some(b3(5))),
    ]);
    let left_od = snap(vec![
        dir_entry("very_long_folder_name", 1000, Some("Ld")),
        dir_entry(&new_deep_sub, 1000, Some("Ls")),
        file_entry(&new_deep_leaf, 10, 1000, Some("Ll"), None),
        file_entry(
            "very_long_folder_name/mod.txt",
            42,
            2000,
            Some("Lm"),
            Some(b3(22)),
        ),
        // a/del.txt deleted on Left
        file_entry(
            "very_long_folder_name/brand_new.txt",
            15,
            2000,
            Some("Lb"),
            Some(b3(6)),
        ),
        file_entry(
            "very_long_folder_name/moved_in.txt",
            10,
            1000,
            Some("Lo"),
            None,
        ),
    ]);
    let right_od = snap(vec![
        dir_entry("a", 1000, Some("Rd")),
        dir_entry(&old_deep_sub, 1000, Some("Rs")),
        file_entry(&old_deep_leaf, 10, 1000, Some("Rl"), None),
        file_entry("a/mod.txt", 10, 1000, Some("Rm"), None),
        file_entry("a/del.txt", 10, 1000, Some("Rx"), None),
        file_entry("outside.txt", 10, 1000, Some("Ro"), None),
    ]);
    let res_od = run_plan(&left_od, &right_od, &base_od, &linux, &onedrive, &cfg);
    assert_empty(&res_od.actions);
    assert!(res_od.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidRemoteName { target_side: Side::Right, path, .. }
            if path.as_str() == new_deep_leaf
    )));

    // (b) CaseCollision on NTFS cancels `Move(Right, "old_dir" -> "TargetDir", Dir)`
    //     because Right independently created `targetdir`, cascading to ALL child ops!
    let base_cc = base_map(vec![
        base_dir("old_dir", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "old_dir/mod.txt",
            10,
            1000,
            Some("Lm"),
            Some("Rm"),
            Some(b3(1)),
        ),
        base_file(
            "old_dir/del.txt",
            10,
            1000,
            Some("Lx"),
            Some("Rx"),
            Some(b3(2)),
        ),
    ]);
    let left_cc = snap(vec![
        dir_entry("TargetDir", 1000, Some("Ld")),
        file_entry("TargetDir/mod.txt", 50, 2000, Some("Lm"), Some(b3(11))),
        file_entry("TargetDir/added.txt", 20, 2000, Some("La"), Some(b3(4))),
    ]);
    let right_cc = snap(vec![
        dir_entry("old_dir", 1000, Some("Rd")),
        file_entry("old_dir/mod.txt", 10, 1000, Some("Rm"), None),
        file_entry("old_dir/del.txt", 10, 1000, Some("Rx"), None),
        dir_entry("targetdir", 2000, Some("Rt")),
    ]);
    let res_cc = run_plan(&left_cc, &right_cc, &base_cc, &linux, &ntfs, &cfg);
    assert_empty(&res_cc.actions);
    assert!(res_cc.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "targetdir"
    )));

    // (c) Case-only directory Move (`docs -> Docs`) with `RewriteLeafMove`
    //     (`Docs/old.txt -> Docs/OLD.txt`) cancelled by CaseCollision with sibling `DOCS`:
    //     MUST cascade to cancel the `RewriteLeafMove` too!
    let base_leaf = base_map(vec![
        base_dir("docs", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "docs/old.txt",
            10,
            1000,
            Some("Lf"),
            Some("Rf"),
            Some(b3(1)),
        ),
    ]);
    let left_leaf = snap(vec![
        dir_entry("Docs", 1000, Some("Ld")),
        file_entry("Docs/OLD.txt", 10, 1000, Some("Lf"), None),
        dir_entry("DOCS", 2000, Some("Ldup")),
    ]);
    let right_leaf = snap(vec![
        dir_entry("docs", 1000, Some("Rd")),
        file_entry("docs/old.txt", 10, 1000, Some("Rf"), None),
    ]);
    let res_leaf = run_plan(&left_leaf, &right_leaf, &base_leaf, &linux, &ntfs, &cfg);
    assert_empty(&res_leaf.actions);
    assert!(res_leaf.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "docs"
    )));
}

#[test]
fn regression_cycle2_stage2_swap_cycle_precedes_downstream_createdir() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // Swap cycle on NTFS: Left swapped `a` -> `B` and `b` -> `A`, AND created `B/sub`!
    // Both swap Moves MUST precede `CreateDir("B/sub")` in Stage 2!
    let base = base_map(vec![
        base_dir("a", 1000, Some("La"), Some("Ra")),
        base_dir("b", 1000, Some("Lb"), Some("Rb")),
    ]);
    let left = snap(vec![
        dir_entry("B", 1000, Some("La")),
        dir_entry("A", 1000, Some("Lb")),
        dir_entry("B/sub", 2000, Some("Ls")),
    ]);
    let right = snap(vec![
        dir_entry("a", 1000, Some("Ra")),
        dir_entry("b", 1000, Some("Rb")),
    ]);

    let res = run_plan(&left, &right, &base, &linux, &ntfs, &cfg);
    assert_empty(&res.issues);
    // The swap cycle `a -> B` / `b -> A` on a case-insensitive target MUST be evacuated
    // through unique `.sumsync.swap.*` temps (§6.7.2): 2 evacuation legs + 2 completion
    // legs (each pair sharing one `action_group_id`) + `CreateDir("B/sub")`.
    assert_eq!(res.actions.len(), 5);

    let pos_sub = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { path, .. } if path.as_str() == "B/sub"))
        .expect("CreateDir(B/sub) expected");

    let group_of = |a: &Action| match a {
        Action::Move {
            action_group_id, ..
        } => action_group_id.clone(),
        _ => None,
    };
    let find_leg = |pred: &dyn Fn(&Action) -> bool| {
        res.actions
            .iter()
            .position(pred)
            .expect("swap evacuation leg expected")
    };

    let pos_evac_a = find_leg(&|a| {
        matches!(a, Action::Move { from, to, .. }
            if from.as_str() == "a" && to.as_str().starts_with(".sumsync.swap."))
    });
    let pos_evac_b = find_leg(&|a| {
        matches!(a, Action::Move { from, to, .. }
            if from.as_str() == "b" && to.as_str().starts_with(".sumsync.swap."))
    });
    let pos_done_a = find_leg(&|a| {
        matches!(a, Action::Move { from, to, .. }
            if from.as_str().starts_with(".sumsync.swap.") && to.as_str() == "A")
    });
    let pos_done_b = find_leg(&|a| {
        matches!(a, Action::Move { from, to, .. }
            if from.as_str().starts_with(".sumsync.swap.") && to.as_str() == "B")
    });

    // Each evacuation leg is atomically grouped with its completion leg, and the group
    // pairing is correct (`a`-group completes into `B`, `b`-group into `A`).
    let group_a = group_of(&res.actions[pos_evac_a]);
    let group_b = group_of(&res.actions[pos_evac_b]);
    assert!(
        group_a.is_some() && group_b.is_some(),
        "swap legs share action_group_id"
    );
    assert_ne!(group_a, group_b, "the two swap groups are distinct");
    assert_eq!(
        group_of(&res.actions[pos_done_b]),
        group_a,
        "evacuation of `a` completes into `B` under one group"
    );
    assert_eq!(
        group_of(&res.actions[pos_done_a]),
        group_b,
        "evacuation of `b` completes into `A` under one group"
    );

    // Execution order: both sources evacuated first, then both completions (each
    // completion needs the other move's source vacated), then `CreateDir("B/sub")`.
    assert!(
        pos_evac_a < pos_done_a
            && pos_evac_b < pos_done_b
            && pos_evac_a < pos_done_b
            && pos_evac_b < pos_done_a
            && pos_done_a < pos_sub
            && pos_done_b < pos_sub,
        "CreateDir(B/sub) at {pos_sub} MUST follow the evacuated swap legs \
         (evacuate {pos_evac_a}/{pos_evac_b}, complete {pos_done_a}/{pos_done_b})"
    );
}

#[test]
fn step2_swap_cycle_moves_evacuate_via_sumsync_swap_temp_i11() {
    // Case-insensitive target (NTFS) holding `a` and `b`; case-sensitive source (ext4)
    // swapped the names: `a -> B`, `b -> A`. Each Move destination case-fold-collides
    // with the other Move's still-present source, so §6.7.2 mandates evacuation through
    // `.sumsync.swap.<scope>.<op>` — a plain topological order cannot execute the cycle.
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();
    let base = base_map(vec![
        base_file("a", 5, 1000, Some("La"), Some("Ra"), Some(b3(1))),
        base_file("b", 6, 1000, Some("Lb"), Some("Rb"), Some(b3(2))),
    ]);
    let left = snap(vec![
        file_entry("B", 5, 1000, Some("La"), Some(b3(1))),
        file_entry("A", 6, 1000, Some("Lb"), Some(b3(2))),
    ]);
    let right = snap(vec![
        file_entry("a", 5, 1000, Some("Ra"), Some(b3(1))),
        file_entry("b", 6, 1000, Some("Rb"), Some(b3(2))),
    ]);

    let res = run_plan(&left, &right, &base, &linux, &ntfs, &cfg);
    assert_empty(&res.issues);
    assert_eq!(
        res.actions.len(),
        4,
        "2 evacuation legs + 2 completion legs"
    );

    let moves: Vec<(usize, &Action)> = res
        .actions
        .iter()
        .enumerate()
        .filter(|(_, a)| matches!(a, Action::Move { .. }))
        .collect();
    assert_eq!(moves.len(), 4);

    let evac: Vec<(usize, &str, &str, Option<&String>, bool)> = moves
        .iter()
        .filter_map(|(idx, a)| match a {
            Action::Move {
                from,
                to,
                case_only,
                action_group_id,
                ..
            } if to.as_str().starts_with(".sumsync.swap.") => Some((
                *idx,
                from.as_str(),
                to.as_str(),
                action_group_id.as_ref(),
                *case_only,
            )),
            _ => None,
        })
        .collect();
    let done: Vec<(usize, &str, &str, Option<&String>)> = moves
        .iter()
        .filter_map(|(idx, a)| match a {
            Action::Move {
                from,
                to,
                action_group_id,
                ..
            } if from.as_str().starts_with(".sumsync.swap.") => {
                Some((*idx, from.as_str(), to.as_str(), action_group_id.as_ref()))
            }
            _ => None,
        })
        .collect();

    assert_eq!(
        evac.len(),
        2,
        "two evacuation legs into .sumsync.swap.* temps"
    );
    assert_eq!(
        done.len(),
        2,
        "two completion legs out of .sumsync.swap.* temps"
    );
    assert!(
        evac.iter().all(|(_, _, _, _, case_only)| !case_only),
        "evacuation legs are ordinary renames, never case-only two-steps"
    );
    let swap_temps: BTreeSet<&str> = evac.iter().map(|(_, _, to, _, _)| *to).collect();
    assert_eq!(
        swap_temps.len(),
        2,
        "each evacuation leg uses a UNIQUE swap temp path: {swap_temps:?}"
    );

    // Group pairing: `a`-evacuation completes into `B`, `b`-evacuation into `A`.
    for (evac_from, done_to) in [("a", "B"), ("b", "A")] {
        let (_, _, _, evac_gid, _) = evac
            .iter()
            .find(|(_, from, _, _, _)| *from == evac_from)
            .unwrap_or_else(|| panic!("evacuation leg from `{evac_from}` expected"));
        let (done_idx, _, _, done_gid) = done
            .iter()
            .find(|(_, _, to, _)| *to == done_to)
            .unwrap_or_else(|| panic!("completion leg into `{done_to}` expected"));
        assert_eq!(
            evac_gid, done_gid,
            "evacuation of `{evac_from}` and completion into `{done_to}` share one group"
        );
        // Every completion leg must execute only after BOTH sources were evacuated.
        for (evac_idx, _, _, _, _) in &evac {
            assert!(
                evac_idx < done_idx,
                "completion leg at {done_idx} must follow every evacuation leg"
            );
        }
    }
}

#[test]
fn regression_cycle2_keep_both_rename_avoids_baseline_scan_issue_and_user_excluded_children() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();
    let kb_cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    // (a) Baseline has a deleted-on-both-sides (`ForgetBaseline`) entry matching the first
    //     generated conflict path -> KeepBothRename MUST skip to `-2` and preserve I1 idempotency!
    let conflict_first = "doc (conflict 2026-12-03 15-44-42 right).txt";
    let mut left_sim = SimFs::new();
    let mut right_sim = SimFs::new();
    let mut baseline = base_map(vec![base_file(
        conflict_first,
        5,
        500,
        Some("Lold"),
        Some("Rold"),
        Some(b3(8)),
    )]);
    let lid = left_sim.alloc_id("L");
    let rid = right_sim.alloc_id("R");
    left_sim.nodes.insert(
        rp("doc.txt"),
        SimNode {
            kind: EntryKind::File,
            content: b"left-new".to_vec(),
            mtime_ms: 5000,
            file_id: lid,
        },
    );
    right_sim.nodes.insert(
        rp("doc.txt"),
        SimNode {
            kind: EntryKind::File,
            content: b"right-old".to_vec(),
            mtime_ms: 1000,
            file_id: rid,
        },
    );

    let p1 = plan_two_pass(&left_sim, &right_sim, &baseline, &linux, &kb_cfg);
    assert_empty(&p1.issues);
    assert_empty(&p1.conflicts);
    assert!(p1.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "doc.txt"
                && to.as_str() == "doc (conflict 2026-12-03 15-44-42 right)-2.txt"
    )));
    execute_simulated_plan(&mut left_sim, &mut right_sim, &mut baseline, &p1);
    let p2 = plan_two_pass(&left_sim, &right_sim, &baseline, &linux, &kb_cfg);
    assert_empty(&p2.actions);

    // (b) ScanIssue::PermissionDenied occupies the first conflict path -> skip to `-2`!
    let mut left_scan = snap(vec![file_entry(
        "doc.txt",
        10,
        5000,
        Some("L1"),
        Some(b3(1)),
    )]);
    left_scan.issues.push(ScanIssue::PermissionDenied {
        path: rp(conflict_first),
        is_directory: false,
        message: "unreadable".to_owned(),
    });
    let right_scan = snap(vec![file_entry(
        "doc.txt",
        20,
        1000,
        Some("R1"),
        Some(b3(2)),
    )]);
    let res_scan = run_plan(
        &left_scan,
        &right_scan,
        &BaselineMap::new(),
        &linux,
        &linux,
        &kb_cfg,
    );
    assert!(res_scan.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "doc.txt"
                && to.as_str() == "doc (conflict 2026-12-03 15-44-42 right)-2.txt"
    )));

    // (c) KeepBothRename loser Directory on Linux containing a user-excluded invalid-for-OneDrive
    //     file (`proj/bad:name.log` matched by `**/*.log`) MUST still resolve via KeepBothRename
    //     (not reject on winner_caps for an excluded descendant that won't be copied to OneDrive)!
    let left_dir_kb = snap(vec![
        dir_entry("proj", 1000, Some("L1")),
        file_entry("proj/good.txt", 10, 1000, Some("L2"), Some(b3(1))),
        file_entry("proj/bad:name.log", 10, 1000, Some("L3"), Some(b3(2))),
    ]);
    let right_dir_kb = snap(vec![file_entry("proj", 50, 5000, Some("R1"), Some(b3(9)))]);
    let kb_excl_cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        filters: FilterRules {
            exclude_globs: vec!["**/*.log".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let res_dir_kb = run_plan(
        &left_dir_kb,
        &right_dir_kb,
        &BaselineMap::new(),
        &linux,
        &onedrive,
        &kb_excl_cfg,
    );
    assert_empty(&res_dir_kb.issues);
    assert_empty(&res_dir_kb.conflicts);
    assert!(res_dir_kb.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Left, from, to, kind: EntryKind::Directory, .. }
            if from.as_str() == "proj"
                && to.as_str() == "proj (conflict 2026-12-03 15-44-42 left)"
    )));
    assert!(res_dir_kb.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "proj (conflict 2026-12-03 15-44-42 left)/good.txt"
    )));
    assert!(!res_dir_kb.actions.iter().any(|a| matches!(
        a,
        Action::Copy { path, .. } if path.as_str().contains("bad:name.log")
    )));
}

#[test]
fn regression_cycle2_cross_side_cascading_case_collision_and_baseline_only_cancel() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let apfs = EndpointCapabilities::macos_apfs();
    let cfg = JobConfig::default();

    // (a) Left = NTFS (UnicodeSimple), Right = APFS (UnicodeFull).
    //     Right renamed `x.txt -> STRASSE.txt` and created `X.txt`; Left created `Straße.txt`.
    //     Round 1: Left clean; Right collides `Straße.txt` vs `STRASSE.txt` and cancels
    //     Move(Left, "x.txt" -> "STRASSE.txt"), resurrecting `x.txt` on Left!
    //     Round 2: Cross-side fixed point MUST catch `x.txt` vs `X.txt` on Left and cancel Copy("X.txt")!
    let base = base_map(vec![base_file(
        "x.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left = snap(vec![
        file_entry("x.txt", 10, 1000, Some("L1"), None),
        file_entry("Stra\u{00df}e.txt", 20, 2000, Some("L2"), Some(b3(2))),
    ]);
    let right = snap(vec![
        file_entry("STRASSE.txt", 10, 1000, Some("R1"), None),
        file_entry("X.txt", 30, 2000, Some("R3"), Some(b3(3))),
    ]);

    let res = run_plan(&left, &right, &base, &ntfs, &apfs, &cfg);
    assert_empty(&res.actions);
    assert!(res.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "strasse.txt"
    )));
    assert!(res.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Left, case_folded_key, .. }
            if case_folded_key == "x.txt"
    )));

    // (b) CaseCollision on a path that had `Action::RecordBaselineOnly` MUST cancel
    //     `RecordBaselineOnly` too so blocked paths never advance `baseline_entries`!
    let left_rb = snap(vec![
        file_entry("Readme.md", 10, 1000, Some("L1"), Some(b3(1))),
        file_entry("readme.md", 20, 1000, Some("L2"), Some(b3(2))),
    ]);
    let right_rb = snap(vec![file_entry(
        "Readme.md",
        10,
        1000,
        Some("R1"),
        Some(b3(1)),
    )]);
    let res_rb = run_plan(
        &left_rb,
        &right_rb,
        &BaselineMap::new(),
        &linux,
        &ntfs,
        &cfg,
    );
    assert_empty(&res_rb.actions);
    assert_eq!(res_rb.issues.len(), 1);
    for p in ["Readme.md", "readme.md"] {
        let dec = decision_for(&res_rb, p);
        assert_eq!(dec.reason, DecisionReason::BlockedByPlanIssue);
        assert_empty(&dec.action_indices);
    }
}

#[test]
fn diff_plan_serde_json_roundtrip() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();

    let baseline = base_map(vec![
        base_file("keep.txt", 10, 1000, Some("L0"), Some("R0"), Some(b3(1))),
        base_file("del.txt", 10, 1000, Some("L1"), Some("R1"), Some(b3(2))),
    ]);
    let left = snap(vec![
        file_entry("keep.txt", 10, 1000, Some("L0"), None),
        file_entry("conflict.txt", 10, 2000, Some("L2"), Some(b3(3))),
        file_entry("bad:name.txt", 10, 2000, Some("L3"), Some(b3(4))),
        file_entry("need_hash.bin", 15, 2000, Some("L4"), None),
    ]);
    let right = snap(vec![
        file_entry("keep.txt", 10, 1000, Some("R0"), None),
        file_entry("del.txt", 10, 1000, Some("R1"), None),
        file_entry("conflict.txt", 20, 2000, Some("R2"), Some(b3(5))),
        file_entry("need_hash.bin", 15, 2500, Some("R4"), None),
    ]);
    let cfg = JobConfig {
        safety: SafetyPolicy {
            max_delete_count: Some(0),
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };

    let original = run_plan(&left, &right, &baseline, &linux, &ntfs, &cfg);
    assert!(
        !original.actions.is_empty(),
        "expected actions in sample plan"
    );
    assert!(
        !original.conflicts.is_empty(),
        "expected conflicts in sample plan"
    );
    assert!(
        !original.issues.is_empty(),
        "expected issues in sample plan"
    );
    assert!(
        !original.safety_violations.is_empty(),
        "expected safety_violations in sample plan"
    );
    assert!(
        !original.hash_requests.is_empty(),
        "expected hash_requests in sample plan"
    );
    assert_eq!(original.unchanged_count, 1);

    let json = serde_json::to_string(&original).expect("DiffPlan must serialize to JSON");
    let decoded: DiffPlan =
        serde_json::from_str(&json).expect("DiffPlan must deserialize from JSON");
    assert_eq!(original, decoded);
}

#[test]
fn regression_cycle3_step3_hash_deferral_preserves_non_empty_ancestors() {
    let linux = EndpointCapabilities::linux_ext4();
    let cfg = JobConfig::default();

    // (a) Leaf file move `old_dir/a.txt -> new_dir/a.txt` with updated mtime + missing hash:
    //     Pass 1 MUST cancel Delete("old_dir", Dir) so no invalid rmdir runs on non-empty dir!
    let base_leaf = base_map(vec![
        base_dir("old_dir", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "old_dir/a.txt",
            10,
            1000,
            Some("L1"),
            Some("R1"),
            Some(b3(1)),
        ),
    ]);
    let left_leaf_p1 = snap(vec![
        dir_entry("new_dir", 2000, Some("Ln")),
        file_entry("new_dir/a.txt", 10, 2000, Some("L1"), None),
    ]);
    let right_leaf = snap(vec![
        dir_entry("old_dir", 1000, Some("Rd")),
        file_entry("old_dir/a.txt", 10, 1000, Some("R1"), None),
    ]);
    let res_p1 = run_plan(&left_leaf_p1, &right_leaf, &base_leaf, &linux, &linux, &cfg);
    assert_eq!(
        res_p1.hash_requests,
        vec![(Side::Left, rp("new_dir/a.txt"), HashAlgorithm::Blake3)]
    );
    assert!(!res_p1.actions.iter().any(|a| matches!(
        a,
        Action::Delete { path, kind: EntryKind::Directory, .. } if path.as_str() == "old_dir"
    )));
    assert_eq!(
        decision_for(&res_p1, "old_dir").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );

    // Pass 2 with matching hash promotes cleanly to CreateDir -> Move -> Delete("old_dir")!
    let left_leaf_p2 = snap(vec![
        dir_entry("new_dir", 2000, Some("Ln")),
        file_entry("new_dir/a.txt", 10, 2000, Some("L1"), Some(b3(1))),
    ]);
    let res_p2 = run_plan(&left_leaf_p2, &right_leaf, &base_leaf, &linux, &linux, &cfg);
    assert_empty(&res_p2.hash_requests);
    assert!(res_p2.actions.iter().any(|a| matches!(
        a,
        Action::Move { from, to, kind: EntryKind::File, .. }
            if from.as_str() == "old_dir/a.txt" && to.as_str() == "new_dir/a.txt"
    )));
    assert!(res_p2.actions.iter().any(|a| matches!(
        a,
        Action::Delete { path, kind: EntryKind::Directory, .. } if path.as_str() == "old_dir"
    )));

    // (b) Nested directory move `outer/old_dir -> new_dir` deferred for child hash (`DeferForHashes`):
    //     Pass 1 MUST cancel Delete("outer", Dir) so no invalid rmdir runs on non-empty `outer`!
    let base_dir_def = base_map(vec![
        base_dir("outer", 1000, Some("Lo"), Some("Ro")),
        base_dir("outer/old_dir", 1000, Some("Ld"), Some("Rd")),
        base_file(
            "outer/old_dir/f.txt",
            10,
            1000,
            Some("Lf"),
            Some("Rf"),
            Some(b3(2)),
        ),
    ]);
    let left_dir_def = snap(vec![
        dir_entry("new_dir", 1000, Some("Ld")),
        file_entry("new_dir/f.txt", 10, 2000, Some("Lf"), None),
    ]);
    let right_dir_def = snap(vec![
        dir_entry("outer", 1000, Some("Ro")),
        dir_entry("outer/old_dir", 1000, Some("Rd")),
        file_entry("outer/old_dir/f.txt", 10, 1000, Some("Rf"), None),
    ]);
    let res_dir_p1 = run_plan(
        &left_dir_def,
        &right_dir_def,
        &base_dir_def,
        &linux,
        &linux,
        &cfg,
    );
    assert_empty(&res_dir_p1.actions);
    assert_eq!(
        res_dir_p1.hash_requests,
        vec![(Side::Left, rp("new_dir/f.txt"), HashAlgorithm::Blake3)]
    );
    assert_eq!(
        decision_for(&res_dir_p1, "outer").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );

    // (c) Case-only `Unknown` (`Mirror` + `ContentHashAlways` + SMB, no common hash) when
    //     `box/note.txt -> Box/note.txt`: Step 3 cancels `Delete("box/note.txt")` on `Unknown`,
    //     emits `HashUnavailable("Box/note.txt")`, AND MUST cancel `Delete("box", Dir)`!
    let smb = EndpointCapabilities::smb_nas();
    let strict_mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        compare_method: CompareMethod::ContentHashAlways,
        ..JobConfig::default()
    };
    let base_unk = base_map(vec![
        base_dir("box", 1000, Some("Lb"), None),
        base_file("box/note.txt", 10, 1000, Some("L1"), None, Some(b3(3))),
    ]);
    let left_unk = snap(vec![
        dir_entry("Box", 1000, Some("Lb")),
        file_entry("Box/note.txt", 10, 2000, Some("L1"), Some(b3(3))),
    ]);
    let right_unk = snap(vec![
        dir_entry("box", 1000, None),
        file_entry("box/note.txt", 10, 1000, None, None),
    ]);
    let res_unk = run_plan(
        &left_unk,
        &right_unk,
        &base_unk,
        &linux,
        &smb,
        &strict_mirror_cfg,
    );
    assert_empty(&res_unk.actions);
    assert!(res_unk.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::HashUnavailable { path, .. } if path.as_str() == "Box/note.txt"
    )));
    assert!(res_unk.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "box"
    )));
}

#[test]
fn regression_cycle3_keep_both_rename_reserves_implicit_ancestors_and_step4_parent_consistency() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let kb_cfg = JobConfig {
        conflict_policy: ConflictPolicy::KeepBothRename,
        ..JobConfig::default()
    };

    // (a) Linux <-> Linux: implicit parent dir matching first KeepBothRename candidate MUST
    //     force disambiguation to `-2.txt` (zero file-over-dir collision or spurious conflict)!
    let left_a = snap(vec![
        file_entry("doc.txt", 10, 5000, Some("L1"), Some(b3(1))),
        file_entry(
            "doc (conflict 2026-12-03 15-44-42 right).txt/child.txt",
            5,
            1000,
            Some("L2"),
            Some(b3(2)),
        ),
    ]);
    let right_a = snap(vec![file_entry(
        "doc.txt",
        20,
        1000,
        Some("R1"),
        Some(b3(3)),
    )]);
    let res_a = run_plan(
        &left_a,
        &right_a,
        &BaselineMap::new(),
        &linux,
        &linux,
        &kb_cfg,
    );
    assert_empty(&res_a.issues);
    assert_empty(&res_a.conflicts);
    assert!(res_a.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "doc.txt"
                && to.as_str() == "doc (conflict 2026-12-03 15-44-42 right)-2.txt"
    )));
    assert!(res_a.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "doc (conflict 2026-12-03 15-44-42 right).txt/child.txt"
    )));

    // (b) Linux <-> NTFS: case-folded implicit parent dir (`PROJ (conflict ... right)/existing.txt`)
    //     MUST force KeepBothRename on `proj` (Dir vs File) to skip to `-2`!
    let left_b = snap(vec![
        dir_entry("proj", 5000, Some("L1")),
        file_entry("proj/child.txt", 10, 5000, Some("L2"), Some(b3(1))),
        file_entry(
            "PROJ (conflict 2026-12-03 15-44-42 right)/existing.txt",
            5,
            1000,
            Some("L3"),
            Some(b3(2)),
        ),
    ]);
    let right_b = snap(vec![file_entry("proj", 20, 1000, Some("R1"), Some(b3(3)))]);
    let res_b = run_plan(
        &left_b,
        &right_b,
        &BaselineMap::new(),
        &linux,
        &ntfs,
        &kb_cfg,
    );
    assert_empty(&res_b.issues);
    assert_empty(&res_b.conflicts);
    assert!(res_b.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, .. }
            if from.as_str() == "proj"
                && to.as_str() == "proj (conflict 2026-12-03 15-44-42 right)-2"
    )));
    assert!(res_b.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. }
            if path.as_str() == "proj/child.txt"
    )));

    // (c) Step 4 defense-in-depth parent consistency: Left replaces File("proj") with
    //     Dir("proj") + File("proj/child.txt") AND creates colliding File("PROJ") targeting NTFS.
    //     Step 4 cancels PreReplaceDelete+CreateDir("proj") and Copy("PROJ"), AND MUST NOT leave
    //     an orphan Copy("proj/child.txt") while Right still has File("proj")!
    let base_c = base_map(vec![base_file(
        "proj",
        10,
        1000,
        Some("L0"),
        Some("R0"),
        Some(b3(1)),
    )]);
    let left_c = snap(vec![
        dir_entry("proj", 2000, Some("Ld")),
        file_entry("proj/child.txt", 15, 2000, Some("Lc"), Some(b3(2))),
        file_entry("PROJ", 20, 2000, Some("Lp"), Some(b3(3))),
    ]);
    let right_c = snap(vec![file_entry("proj", 10, 1000, Some("R0"), None)]);
    let res_c = run_plan(
        &left_c,
        &right_c,
        &base_c,
        &linux,
        &ntfs,
        &JobConfig::default(),
    );
    assert_empty(&res_c.actions);
    assert!(res_c.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { target_side: Side::Right, case_folded_key, .. }
            if case_folded_key == "proj"
    )));
    assert_eq!(
        decision_for(&res_c, "proj/child.txt").reason,
        DecisionReason::BlockedByPlanIssue
    );
}

#[test]
fn regression_cycle3_nested_unpromoted_case_delete_no_stale_writes_and_pre_replace_revert() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // (a) Nested unpromoted case delete (`dir/sub/f.txt` deleted, `DIR/sub/f.txt` newly created
    //     with different file_ids): ONLY top-level `CaseCollision("dir")` should fire;
    //     NO spurious `CaseCollision("dir/sub")` and NO false `pre_replace: true` on `dir/sub/f.txt`!
    let base_a = base_map(vec![
        base_dir("dir", 1000, Some("L1"), Some("R1")),
        base_dir("dir/sub", 1000, Some("L2"), Some("R2")),
        base_file(
            "dir/sub/f.txt",
            10,
            1000,
            Some("L3"),
            Some("R3"),
            Some(b3(1)),
        ),
    ]);
    let left_a = snap(vec![
        dir_entry("DIR", 2000, Some("Ln1")),
        dir_entry("DIR/sub", 2000, Some("Ln2")),
        file_entry("DIR/sub/f.txt", 20, 2000, Some("Ln3"), Some(b3(9))),
    ]);
    let right_a = snap(vec![
        dir_entry("dir", 1000, Some("R1")),
        dir_entry("dir/sub", 1000, Some("R2")),
        file_entry("dir/sub/f.txt", 10, 1000, Some("R3"), None),
    ]);
    let res_a = run_plan(&left_a, &right_a, &base_a, &linux, &ntfs, &cfg);
    let collision_keys: Vec<String> = res_a
        .issues
        .iter()
        .filter_map(|i| match &i.kind {
            PlanIssueKind::CaseCollision {
                case_folded_key, ..
            } => Some(case_folded_key.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(collision_keys, vec!["dir".to_owned()]);
    assert!(!res_a.actions.iter().any(|a| matches!(
        a,
        Action::Delete {
            pre_replace: true,
            ..
        }
    )));

    // (b) Standalone `pre_replace: true` promotion reverts to Stage 4 (`pre_replace: false`)
    //     when `validate_post_plan_case_collisions` cancels ALL colliding writes (`A.txt` + `A.TXT`)!
    let base_b = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_b = snap(vec![
        file_entry("A.txt", 20, 2000, Some("L2"), Some(b3(2))),
        file_entry("A.TXT", 30, 2000, Some("L3"), Some(b3(3))),
    ]);
    let right_b = snap(vec![file_entry("a.txt", 10, 1000, Some("R1"), None)]);
    let res_b = run_plan(&left_b, &right_b, &base_b, &linux, &ntfs, &cfg);
    assert!(res_b.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision { case_folded_key, .. } if case_folded_key == "a.txt"
    )));
    assert!(matches!(
        res_b.actions.as_slice(),
        [Action::Delete {
            side: Side::Right,
            path,
            pre_replace: false,
            ..
        }] if path.as_str() == "a.txt"
    ));
}

#[test]
fn regression_cycle3_symlink_policy_follow_and_mirror_inode_kind_check() {
    let linux = EndpointCapabilities::linux_ext4();

    // (a) `SymlinkPolicy::Follow`: residual broken raw symlink on Left is skipped safely,
    //     while a historical Baseline symlink now dereferenced as File on Left & Right is processed!
    let follow_cfg = JobConfig {
        symlink_policy: SymlinkPolicy::Follow,
        ..JobConfig::default()
    };
    let base_sym = base_map(vec![BaselineEntry {
        path: rp("deref.txt"),
        kind: EntryKind::Symlink,
        size: 0,
        left_file_id: Some("L0".to_owned()),
        right_file_id: Some("R0".to_owned()),
        left_mtime_ms: 1000,
        right_mtime_ms: 1000,
        left_etag: None,
        right_etag: None,
        left_ctag: None,
        right_ctag: None,
        hash: None,
        symlink_target: Some("real.txt".to_owned()),
        synced_at_ms: 1000,
    }]);
    let left_sym = snap(vec![
        symlink_entry("broken_link", "missing_target", 2000, Some("Lb")),
        file_entry("deref.txt", 15, 2000, Some("Ld"), Some(b3(5))),
    ]);
    let right_sym = snap(vec![file_entry(
        "deref.txt",
        15,
        2000,
        Some("Rd"),
        Some(b3(5)),
    )]);
    let res_sym = run_plan(
        &left_sym,
        &right_sym,
        &base_sym,
        &linux,
        &linux,
        &follow_cfg,
    );
    assert_empty(&res_sym.issues);
    assert_eq!(
        decision_for(&res_sym, "broken_link").reason,
        DecisionReason::SymlinkSkippedByPolicy
    );
    assert!(matches!(
        res_sym.actions.as_slice(),
        [Action::RecordBaselineOnly { path }] if path.as_str() == "deref.txt"
    ));

    // (b) Mirror mode cross-kind inode reuse (`Baseline = File("foo", left_file_id: "L1")`,
    //     `Left = Dir("bar", file_id: "L1")`, `Right = Dir("foo")`): MUST NOT match `foo -> bar`
    //     as a directory Move via a historical File's inode!
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let base_inode = base_map(vec![base_file(
        "foo",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        Some(b3(1)),
    )]);
    let left_inode = snap(vec![dir_entry("bar", 2000, Some("L1"))]);
    let right_inode = snap(vec![dir_entry("foo", 1000, Some("R2"))]);
    let res_inode = run_plan(
        &left_inode,
        &right_inode,
        &base_inode,
        &linux,
        &linux,
        &mirror_cfg,
    );
    assert!(
        !res_inode
            .actions
            .iter()
            .any(|a| matches!(a, Action::Move { .. }))
    );
    assert!(res_inode.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { side: Side::Right, path, .. } if path.as_str() == "bar"
    )));
    assert!(res_inode.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, kind: EntryKind::Directory, .. }
            if path.as_str() == "foo"
    )));
}

#[test]
fn regression_cycle4_baseline_without_hash_never_bypasses_live_hashes_i2_i7() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();

    let base_no_hash = base_map(vec![base_file(
        "a.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        None,
    )]);

    // (a) Mirror mode: baseline.hash == None, Left & Right have SAME size/mtime/file_id
    //     but DIFFERING pre-fetched Blake3 hashes -> MUST emit Copy(Left -> Right), NOT no-op!
    let left_diff = snap(vec![file_entry("a.txt", 10, 1000, Some("L1"), Some(b3(1)))]);
    let right_diff = snap(vec![file_entry("a.txt", 10, 1000, Some("R1"), Some(b3(2)))]);
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        ..JobConfig::default()
    };
    let res_mirror = run_plan(
        &left_diff,
        &right_diff,
        &base_no_hash,
        &linux,
        &linux,
        &mirror_cfg,
    );
    assert!(matches!(
        res_mirror.actions.as_slice(),
        [Action::Copy { from: Side::Left, to: Side::Right, path, .. }] if path.as_str() == "a.txt"
    ));

    // (b) Mirror mode with mismatched hash algorithms (Blake3 vs QuickXorHash) when baseline.hash == None:
    //     MUST request common QuickXorHash (Invariant I7), NEVER silently report UnchangedBothSides!
    let right_qx = snap(vec![file_entry(
        "a.txt",
        10,
        1000,
        Some("R1"),
        Some(qx('A')),
    )]);
    let res_i7 = run_plan(
        &left_diff,
        &right_qx,
        &base_no_hash,
        &linux,
        &onedrive,
        &mirror_cfg,
    );
    assert_empty(&res_i7.actions);
    assert_eq!(
        res_i7.hash_requests,
        vec![(Side::Left, rp("a.txt"), HashAlgorithm::QuickXor)]
    );

    // (c) Update mode when both sides have matching hashes and baseline.hash == None:
    //     MUST emit RecordBaselineOnly (consistent with baseline_matches_converged_pair)!
    let right_same = snap(vec![file_entry("a.txt", 10, 1000, Some("R1"), Some(b3(1)))]);
    let update_cfg = JobConfig {
        mode: SyncMode::Update,
        ..JobConfig::default()
    };
    let res_upd = run_plan(
        &left_diff,
        &right_same,
        &base_no_hash,
        &linux,
        &linux,
        &update_cfg,
    );
    assert!(matches!(
        res_upd.actions.as_slice(),
        [Action::RecordBaselineOnly { path }] if path.as_str() == "a.txt"
    ));

    // (d) TwoWay rename+edit preserving size & mtime when baseline.hash == None:
    //     Left renamed `old.txt -> new.txt` and edited bytes (`b3(2)` vs Right's `b3(1)`).
    //     MUST NOT promote to standalone Move (which would silently lose Left's edit, Invariant I2)!
    let base_mv = base_map(vec![base_file(
        "old.txt",
        10,
        1000,
        Some("L1"),
        Some("R1"),
        None,
    )]);
    let left_mv = snap(vec![file_entry(
        "new.txt",
        10,
        1000,
        Some("L1"),
        Some(b3(2)),
    )]);
    let right_mv = snap(vec![file_entry(
        "old.txt",
        10,
        1000,
        Some("R1"),
        Some(b3(1)),
    )]);
    let res_mv = run_plan(
        &left_mv,
        &right_mv,
        &base_mv,
        &linux,
        &linux,
        &JobConfig::default(),
    );
    assert!(
        !res_mv
            .actions
            .iter()
            .any(|a| matches!(a, Action::Move { .. })),
        "rename+edit with differing live hashes must degrade to Copy + Delete, got {:?}",
        res_mv.actions
    );
    assert!(res_mv.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. } if path.as_str() == "new.txt"
    )));
    assert!(res_mv.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, .. } if path.as_str() == "old.txt"
    )));
}

#[test]
fn regression_cycle4_case_only_dir_move_with_sibling_overwrite_never_emits_colliding_leaf_move() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // Variant A (differing content): Left case-only renamed `docs -> Docs`, deleted `docs/b.txt`,
    // and renamed `docs/a.txt` (L2, b3(1)) onto `Docs/b.txt`.
    // MUST emit Move("docs" -> "Docs") + Copy("Docs/b.txt", exists: true) + Delete("Docs/a.txt"),
    // NEVER Move("Docs/a.txt" -> "Docs/b.txt", expected_target: absent)!
    let base_diff = base_map(vec![
        base_dir("docs", 1000, Some("L1"), Some("R1")),
        base_file("docs/a.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(1))),
        base_file("docs/b.txt", 20, 1000, Some("L3"), Some("R3"), Some(b3(2))),
    ]);
    let left_diff = snap(vec![
        dir_entry("Docs", 1000, Some("L1")),
        file_entry("Docs/b.txt", 10, 1000, Some("L2"), Some(b3(1))),
    ]);
    let right_diff = snap(vec![
        dir_entry("docs", 1000, Some("R1")),
        file_entry("docs/a.txt", 10, 1000, Some("R2"), Some(b3(1))),
        file_entry("docs/b.txt", 20, 1000, Some("R3"), Some(b3(2))),
    ]);
    let res_diff = run_plan(&left_diff, &right_diff, &base_diff, &linux, &ntfs, &cfg);
    assert_empty(&res_diff.issues);
    assert_empty(&res_diff.conflicts);
    assert!(matches!(
        &res_diff.actions[0],
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, case_only: true, .. }
            if from.as_str() == "docs" && to.as_str() == "Docs"
    ));
    assert!(
        !res_diff.actions.iter().any(|a| matches!(
            a,
            Action::Move {
                kind: EntryKind::File,
                ..
            }
        )),
        "must not emit colliding leaf Move onto occupied sibling Docs/b.txt: {:?}",
        res_diff.actions
    );
    assert!(res_diff.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, expected_target: ExpectedEntryState { exists: true, .. }, .. }
            if path.as_str() == "Docs/b.txt"
    )));
    assert!(res_diff.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, kind: EntryKind::File, .. }
            if path.as_str() == "Docs/a.txt"
    )));

    // Variant B (identical content `b3(1)` on both `a.txt` and `b.txt`):
    // MUST still delete `Docs/a.txt` rather than leaving it orphaned on Right!
    let base_eq = base_map(vec![
        base_dir("docs", 1000, Some("L1"), Some("R1")),
        base_file("docs/a.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(1))),
        base_file("docs/b.txt", 10, 1000, Some("L3"), Some("R3"), Some(b3(1))),
    ]);
    let right_eq = snap(vec![
        dir_entry("docs", 1000, Some("R1")),
        file_entry("docs/a.txt", 10, 1000, Some("R2"), Some(b3(1))),
        file_entry("docs/b.txt", 10, 1000, Some("R3"), Some(b3(1))),
    ]);
    let res_eq = run_plan(&left_diff, &right_eq, &base_eq, &linux, &ntfs, &cfg);
    assert_empty(&res_eq.issues);
    assert_empty(&res_eq.conflicts);
    assert!(res_eq.actions.iter().any(|a| matches!(
        a,
        Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, case_only: true, .. }
            if from.as_str() == "docs" && to.as_str() == "Docs"
    )));
    assert!(res_eq.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Right, path, kind: EntryKind::File, .. }
            if path.as_str() == "Docs/a.txt"
    )));
}

#[test]
fn regression_cycle4_no_stray_synthesized_createdir_after_step2_or_step4_cancellation() {
    let linux = EndpointCapabilities::linux_ext4();
    let onedrive = EndpointCapabilities::onedrive_business();

    // (a) Step 2 MarkForReview: Baseline has Dir("outer") + File("outer/inner");
    //     Left deleted `outer/`; Right replaced `outer/inner` with Dir + `outer/inner/child.txt`.
    //     MUST NOT leave a stray `CreateDir(Left, "outer")`!
    let base_a = base_map(vec![
        base_dir("outer", 1000, Some("L1"), Some("R1")),
        base_file("outer/inner", 10, 1000, Some("L2"), Some("R2"), Some(b3(1))),
    ]);
    let right_a = snap(vec![
        dir_entry("outer", 1000, Some("R1")),
        dir_entry("outer/inner", 2000, Some("R2d")),
        file_entry("outer/inner/child.txt", 15, 2000, Some("R3"), Some(b3(2))),
    ]);
    let cfg_a = JobConfig {
        safety: SafetyPolicy {
            block_if_root_empty: false,
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    let res_a = run_plan(
        &EndpointSnapshot::default(),
        &right_a,
        &base_a,
        &linux,
        &linux,
        &cfg_a,
    );
    assert_empty(&res_a.actions);
    assert!(
        res_a
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "outer/inner")
    );

    // (b) Step 4 pruning before CaseCollision: Left (OneDrive) deleted `outer/` + `outer/a.txt`
    //     and created `File("OUTER")`; Right (Linux) kept `outer/` + `outer/a.txt` and added
    //     `outer/bad:name.txt` (invalid on OneDrive).
    //     After `validate_target_filenames` cancels `Copy("outer/bad:name.txt")`, synthesized
    //     `CreateDir(Left, "outer")` MUST be pruned so `Copy(Left -> Right, "OUTER")` succeeds
    //     with ZERO spurious `CaseCollision("outer")`!
    let base_b = base_map(vec![
        base_dir("outer", 1000, Some("L1"), Some("R1")),
        base_file("outer/a.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(1))),
    ]);
    let left_b = snap(vec![file_entry("OUTER", 25, 2000, Some("Lo"), Some(b3(9)))]);
    let right_b = snap(vec![
        dir_entry("outer", 1000, Some("R1")),
        file_entry("outer/a.txt", 10, 1000, Some("R2"), None),
        file_entry("outer/bad:name.txt", 30, 2000, Some("R3"), Some(b3(3))),
    ]);
    let res_b = run_plan(
        &left_b,
        &right_b,
        &base_b,
        &onedrive,
        &linux,
        &JobConfig::default(),
    );
    assert!(
        !res_b
            .issues
            .iter()
            .any(|i| matches!(i.kind, PlanIssueKind::CaseCollision { .. }))
    );
    assert!(res_b.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::InvalidRemoteName { target_side: Side::Left, path, .. }
            if path.as_str() == "outer/bad:name.txt"
    )));
    assert!(!res_b.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { side: Side::Left, path, .. } if path.as_str() == "outer"
    )));
    assert!(res_b.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Left, to: Side::Right, path, .. } if path.as_str() == "OUTER"
    )));
}

#[test]
fn regression_cycle4_stage2_ancestor_evacuation_for_implicit_parent_dirs() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let cfg = JobConfig::default();

    // Baseline has `File("foo")`. Left renamed `foo -> bar` AND created `Dir("FOO/sub")`
    // (without explicit `Dir("FOO")`) and moved `x.txt -> FOO/x.txt` (with `foo -> z/y/bar`).
    // On NTFS, `Move(Right, "foo" -> "z/y/bar")` MUST precede BOTH `CreateDir("FOO/sub")`
    // and `Move("x.txt" -> "FOO/x.txt")`!
    let base = base_map(vec![
        base_file("foo", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file("x.txt", 20, 1000, Some("L2"), Some("R2"), Some(b3(2))),
    ]);
    let left = snap(vec![
        dir_entry("z", 2000, Some("Lz1")),
        dir_entry("z/y", 2000, Some("Lz2")),
        file_entry("z/y/bar", 10, 1000, Some("L1"), None),
        dir_entry("FOO/sub", 2000, Some("Ls")),
        file_entry("FOO/x.txt", 20, 1000, Some("L2"), None),
    ]);
    let right = snap(vec![
        file_entry("foo", 10, 1000, Some("R1"), None),
        file_entry("x.txt", 20, 1000, Some("R2"), None),
    ]);
    let res = run_plan(&left, &right, &base, &linux, &ntfs, &cfg);
    assert_empty(&res.issues);

    let pos_evac = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Move { from, to, .. } if from.as_str() == "foo" && to.as_str() == "z/y/bar"))
        .expect("Move(foo -> z/y/bar) expected");
    let pos_sub = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::CreateDir { path, .. } if path.as_str() == "FOO/sub"))
        .expect("CreateDir(FOO/sub) expected");
    let pos_mv_x = res
        .actions
        .iter()
        .position(|a| matches!(a, Action::Move { from, to, .. } if from.as_str() == "x.txt" && to.as_str() == "FOO/x.txt"))
        .expect("Move(x.txt -> FOO/x.txt) expected");

    assert!(
        pos_evac < pos_sub && pos_evac < pos_mv_x,
        "ancestor evacuation Move ({pos_evac}) MUST precede CreateDir(FOO/sub) ({pos_sub}) and Move(FOO/x.txt) ({pos_mv_x})"
    );
}

#[test]
fn regression_cycle4_symlink_skip_before_size_boundary_and_mirror_case_dir_hash_defer() {
    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();

    // (a) NIT-2: SymlinkPolicy::Skip + max_size: Left = Symlink("x"), Right = File("x", size: 5000)
    //     -> SymlinkSkippedByPolicy (NOT SizeFilterBoundaryConflict)!
    let sym_sz_cfg = JobConfig {
        symlink_policy: SymlinkPolicy::Skip,
        filters: FilterRules {
            max_size: Some(1_000),
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let left_sym = snap(vec![symlink_entry("x", "target", 1000, Some("L1"))]);
    let right_big = snap(vec![file_entry("x", 5_000, 1000, Some("R1"), Some(b3(1)))]);
    let res_sym = run_plan(
        &left_sym,
        &right_big,
        &BaselineMap::new(),
        &linux,
        &linux,
        &sym_sz_cfg,
    );
    assert_empty(&res_sym.actions);
    assert_empty(&res_sym.issues);
    assert_eq!(
        decision_for(&res_sym, "x").reason,
        DecisionReason::SymlinkSkippedByPolicy
    );

    // (b) NIT-3: Mirror mode case-only dir rename `docs -> Docs` targeting NTFS when Right's
    //     `docs/a.txt` had its mtime touched (hash: None, content unchanged):
    //     Pass 1 MUST defer for hash (zero false CaseCollision); Pass 2 promotes cleanly!
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        ..JobConfig::default()
    };
    let base_m = base_map(vec![
        base_dir("docs", 1000, Some("Ld"), Some("Rd")),
        base_file("docs/a.txt", 10, 1000, Some("Lf"), Some("Rf"), Some(b3(1))),
    ]);
    let left_m = snap(vec![
        dir_entry("Docs", 1000, Some("Ld")),
        file_entry("Docs/a.txt", 10, 1000, Some("Lf"), Some(b3(1))),
    ]);
    let right_m_p1 = snap(vec![
        dir_entry("docs", 1000, Some("Rd")),
        file_entry("docs/a.txt", 10, 5000, Some("Rf"), None),
    ]);
    let res_m_p1 = run_plan(&left_m, &right_m_p1, &base_m, &linux, &ntfs, &mirror_cfg);
    assert_empty(&res_m_p1.issues);
    assert_empty(&res_m_p1.actions);
    assert_eq!(
        res_m_p1.hash_requests,
        vec![(Side::Right, rp("docs/a.txt"), HashAlgorithm::Blake3)]
    );

    let right_m_p2 = snap(vec![
        dir_entry("docs", 1000, Some("Rd")),
        file_entry("docs/a.txt", 10, 5000, Some("Rf"), Some(b3(1))),
    ]);
    let res_m_p2 = run_plan(&left_m, &right_m_p2, &base_m, &linux, &ntfs, &mirror_cfg);
    assert_empty(&res_m_p2.issues);
    assert!(matches!(
        res_m_p2.actions.as_slice(),
        [Action::Move { side: Side::Right, from, to, kind: EntryKind::Directory, case_only: true, .. }]
            if from.as_str() == "docs" && to.as_str() == "Docs"
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn plan_conflict_resolution_scopes_actions_preserves_siblings_ties_and_case_safety() {
    use std::collections::{BTreeMap, BTreeSet};
    use sumsync_engine::{ConflictResolutionSpec, plan_conflict_resolution};
    use sumsync_model::Conflict;

    const PLAN_NOW_MS: i64 = 1_796_312_682_000;

    let linux = EndpointCapabilities::linux_ext4();
    let ntfs = EndpointCapabilities::windows_ntfs();
    let fat32 = EndpointCapabilities::fat32_usb();
    let cfg = JobConfig::default();

    let run_resolve = |left: &EndpointSnapshot,
                       right: &EndpointSnapshot,
                       baseline: &BaselineMap,
                       left_caps: &EndpointCapabilities,
                       right_caps: &EndpointCapabilities,
                       job_cfg: &JobConfig,
                       selected: &[&str],
                       strategy: ConflictPolicy,
                       unattended: bool| {
        let mut detect_cfg = job_cfg.clone();
        detect_cfg.conflict_policy = ConflictPolicy::MarkForReview;
        let detected = plan(&PlanInput {
            left,
            right,
            baseline,
            left_caps,
            right_caps,
            config: &detect_cfg,
            plan_now_ms: PLAN_NOW_MS,
            options: PlanOptions {
                unattended,
                verbose_decisions: false,
            },
        })
        .unwrap();
        let detected_map: BTreeMap<RelPath, Conflict> = detected
            .conflicts
            .into_iter()
            .map(|c| (c.path.clone(), c))
            .collect();
        let spec = ConflictResolutionSpec {
            selected_roots: selected.iter().map(|s| rp(s)).collect::<BTreeSet<_>>(),
            strategy,
            detected_conflicts: detected_map,
        };
        plan_conflict_resolution(
            &PlanInput {
                left,
                right,
                baseline,
                left_caps,
                right_caps,
                config: job_cfg,
                plan_now_ms: PLAN_NOW_MS,
                options: PlanOptions {
                    unattended,
                    verbose_decisions: false,
                },
            },
            &spec,
        )
        .unwrap()
    };

    // (a) Single-path resolution ignores unrelated creates/deletes (no rename cross-pairing),
    //     preserves sibling conflict, and synthesizes ancestor CreateDir for ModifyDelete.
    let base = base_map(vec![
        base_file("a.txt", 10, 1000, Some("La"), Some("Ra"), Some(b3(1))),
        base_file("b.txt", 10, 1000, Some("Lb"), Some("Rb"), Some(b3(2))),
        base_file(
            "unrel_del.txt",
            10,
            1000,
            Some("Lu"),
            Some("Ru"),
            Some(b3(9)),
        ),
        base_dir("dir", 1000, Some("Ld"), Some("Rd")),
        base_file("dir/c.txt", 10, 1000, Some("Lc"), Some("Rc"), Some(b3(3))),
    ]);
    let left = snap(vec![
        file_entry("a.txt", 12, 2000, Some("La"), Some(b3(11))),
        file_entry("b.txt", 12, 2000, Some("Lb"), Some(b3(21))),
        file_entry("unrel_new.txt", 10, 2000, Some("Ln"), Some(b3(99))),
    ]);
    let right = snap(vec![
        file_entry("a.txt", 14, 2000, Some("Ra"), Some(b3(12))),
        file_entry("b.txt", 14, 3000, Some("Rb"), Some(b3(22))),
        file_entry("unrel_del.txt", 10, 1000, Some("Ru"), Some(b3(9))),
        dir_entry("dir", 1000, Some("Rd")),
        file_entry("dir/c.txt", 20, 2500, Some("Rc"), Some(b3(32))),
    ]);

    // Resolving ONLY `dir/c.txt` with PreferRight -> CreateDir(Left, "dir") + Copy(Right->Left, "dir/c.txt").
    let res_nested = run_resolve(
        &left,
        &right,
        &base,
        &linux,
        &linux,
        &cfg,
        &["dir/c.txt"],
        ConflictPolicy::PreferRight,
        true, // unattended: 0 deletes planned for dir/c.txt, so must NOT trip UnattendedDeletesDisabled!
    );
    assert_empty(&res_nested.safety_violations);
    assert_eq!(res_nested.actions.len(), 2);
    assert!(matches!(
        &res_nested.actions[0],
        Action::CreateDir { side: Side::Left, path, .. } if path.as_str() == "dir"
    ));
    assert!(matches!(
        &res_nested.actions[1],
        Action::Copy { from: Side::Right, to: Side::Left, path, .. } if path.as_str() == "dir/c.txt"
    ));
    let remaining_paths: Vec<&str> = res_nested
        .conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(remaining_paths, vec!["a.txt", "b.txt"]);

    // Equal-mtime tie on `a.txt` under PreferNewerMtime -> 0 actions, all 3 conflicts preserved.
    let res_tie = run_resolve(
        &left,
        &right,
        &base,
        &linux,
        &linux,
        &cfg,
        &["a.txt"],
        ConflictPolicy::PreferNewerMtime,
        false,
    );
    assert_empty(&res_tie.actions);
    assert_eq!(res_tie.conflicts.len(), 3);

    // FAT32 2000ms tolerance tie on `b.txt` (2000ms vs 3000ms -> diff 1000ms <= 2000ms).
    let res_fat_tie = run_resolve(
        &left,
        &right,
        &base,
        &linux,
        &fat32,
        &cfg,
        &["b.txt"],
        ConflictPolicy::PreferNewerMtime,
        false,
    );
    assert_empty(&res_fat_tie.actions);
    assert!(
        res_fat_tie
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "b.txt")
    );

    // (b) DeleteModifySubtree resolution on `proj` (Left replaced dir with File, Right modified proj/a.txt).
    let dms_base = base_map(vec![
        base_dir("proj", 1000, Some("Lp"), Some("Rp")),
        base_file("proj/a.txt", 10, 1000, Some("La"), Some("Ra"), Some(b3(1))),
        base_file(
            "proj/same.txt",
            10,
            1000,
            Some("Ls"),
            Some("Rs"),
            Some(b3(2)),
        ),
    ]);
    let dms_left = snap(vec![file_entry("proj", 5, 2000, Some("Lf"), Some(b3(77)))]);
    let dms_right = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        file_entry("proj/a.txt", 15, 2500, Some("Ra"), Some(b3(88))),
        file_entry("proj/same.txt", 10, 1000, Some("Rs"), Some(b3(2))),
    ]);
    // Choose Left -> ReplaceSubtree + Copy under one action_group_id.
    let res_dms_l = run_resolve(
        &dms_left,
        &dms_right,
        &dms_base,
        &linux,
        &linux,
        &cfg,
        &["proj"],
        ConflictPolicy::PreferLeft,
        false,
    );
    assert_empty(&res_dms_l.conflicts);
    assert_eq!(res_dms_l.actions.len(), 2);
    assert!(matches!(
        &res_dms_l.actions[0],
        Action::ReplaceSubtree { target_side: Side::Right, path, descendants_deepest_first, .. }
            if path.as_str() == "proj" && descendants_deepest_first.len() == 2
    ));
    assert!(matches!(
        &res_dms_l.actions[1],
        Action::Copy { from: Side::Left, to: Side::Right, path, action_group_id: Some(_), .. }
            if path.as_str() == "proj"
    ));

    // Choose Right -> PreReplaceDelete + CreateDir + Copy for both proj/a.txt and proj/same.txt.
    let res_dms_r = run_resolve(
        &dms_left,
        &dms_right,
        &dms_base,
        &linux,
        &linux,
        &cfg,
        &["proj"],
        ConflictPolicy::PreferRight,
        false,
    );
    assert_empty(&res_dms_r.conflicts);
    assert!(res_dms_r.actions.iter().any(|a| matches!(
        a,
        Action::Delete { side: Side::Left, path, pre_replace: true, .. } if path.as_str() == "proj"
    )));
    assert!(res_dms_r.actions.iter().any(|a| matches!(
        a,
        Action::CreateDir { side: Side::Left, path, .. } if path.as_str() == "proj"
    )));
    assert!(res_dms_r.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, .. } if path.as_str() == "proj/a.txt"
    )));
    assert!(res_dms_r.actions.iter().any(|a| matches!(
        a,
        Action::Copy { from: Side::Right, to: Side::Left, path, .. } if path.as_str() == "proj/same.txt"
    )));

    // (c) Case-collision protection against an UNSELECTED sibling conflict on NTFS (Invariant I6):
    //     Right (NTFS) has modified `report.txt` (unselected conflict), Left (Linux) has modified
    //     `Report.txt` (selected conflict). Resolving `Report.txt --choose left` MUST emit
    //     CaseCollision and emit 0 actions rather than clobbering `report.txt`!
    let cc_base = base_map(vec![
        base_file("Report.txt", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file("report.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(2))),
    ]);
    let cc_left = snap(vec![file_entry(
        "Report.txt",
        20,
        2000,
        Some("L1"),
        Some(b3(11)),
    )]);
    let cc_right = snap(vec![file_entry(
        "report.txt",
        20,
        2000,
        Some("R2"),
        Some(b3(22)),
    )]);
    let res_cc = run_resolve(
        &cc_left,
        &cc_right,
        &cc_base,
        &linux,
        &ntfs,
        &cfg,
        &["Report.txt"],
        ConflictPolicy::PreferLeft,
        false,
    );
    assert_empty(&res_cc.actions);
    assert!(res_cc.issues.iter().any(|i| matches!(
        &i.kind,
        PlanIssueKind::CaseCollision {
            target_side: Side::Right,
            ..
        }
    )));
    assert!(
        res_cc
            .conflicts
            .iter()
            .any(|c| c.path.as_str() == "report.txt")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn regression_r1_conflict_resolution_modify_delete_dir_and_nested_dms_fallback() {
    use std::collections::{BTreeMap, BTreeSet};
    use sumsync_engine::{ConflictResolutionSpec, plan_conflict_resolution};
    use sumsync_model::Conflict;

    const PLAN_NOW_MS: i64 = 1_796_312_682_000;
    let linux = EndpointCapabilities::linux_ext4();
    let no_dir_move = EndpointCapabilities {
        supports_dir_move: false,
        ..EndpointCapabilities::linux_ext4()
    };

    let run_resolve = |left: &EndpointSnapshot,
                       right: &EndpointSnapshot,
                       baseline: &BaselineMap,
                       left_caps: &EndpointCapabilities,
                       right_caps: &EndpointCapabilities,
                       job_cfg: &JobConfig,
                       selected: Option<&[&str]>,
                       strategy: ConflictPolicy,
                       unattended: bool| {
        let mut detect_cfg = job_cfg.clone();
        detect_cfg.conflict_policy = ConflictPolicy::MarkForReview;
        let detected = plan(&PlanInput {
            left,
            right,
            baseline,
            left_caps,
            right_caps,
            config: &detect_cfg,
            plan_now_ms: PLAN_NOW_MS,
            options: PlanOptions {
                unattended,
                verbose_decisions: false,
            },
        })
        .unwrap();
        let detected_map: BTreeMap<RelPath, Conflict> = detected
            .conflicts
            .into_iter()
            .map(|c| (c.path.clone(), c))
            .collect();
        let selected_roots: BTreeSet<RelPath> = match selected {
            Some(paths) => paths.iter().map(|s| rp(s)).collect(),
            None => detected_map.keys().cloned().collect(),
        };
        let spec = ConflictResolutionSpec {
            selected_roots,
            strategy,
            detected_conflicts: detected_map,
        };
        plan_conflict_resolution(
            &PlanInput {
                left,
                right,
                baseline,
                left_caps,
                right_caps,
                config: job_cfg,
                plan_now_ms: PLAN_NOW_MS,
                options: PlanOptions {
                    unattended,
                    verbose_decisions: false,
                },
            },
            &spec,
        )
        .unwrap()
    };

    // 1. Baseline FILE `item` deleted on Left, replaced by non-empty Dir `item/sub/child.txt` on Right.
    //    Resolving `item --choose left` (and `--all --choose left`) MUST delete `item/sub/child.txt`,
    //    `item/sub`, and `item` on Right (and trigger delete safety guards), NEVER copy to Left!
    let md_base = base_map(vec![
        base_file("item", 10, 1000, Some("L1"), Some("R1"), Some(b3(1))),
        base_file("anchor.txt", 10, 1000, Some("L2"), Some("R2"), Some(b3(2))),
    ]);
    let md_left = snap(vec![file_entry(
        "anchor.txt",
        10,
        1000,
        Some("L2"),
        Some(b3(2)),
    )]);
    let md_right = snap(vec![
        file_entry("anchor.txt", 10, 1000, Some("R2"), Some(b3(2))),
        dir_entry("item", 2000, Some("Rd")),
        dir_entry("item/sub", 2000, Some("Rs")),
        file_entry("item/sub/child.txt", 12, 2000, Some("Rc"), Some(b3(9))),
    ]);

    let safe_cfg = JobConfig {
        safety: SafetyPolicy {
            max_delete_count: Some(2),
            ..SafetyPolicy::default()
        },
        ..JobConfig::default()
    };
    for selection in [Some(&["item"][..]), None] {
        let res = run_resolve(
            &md_left,
            &md_right,
            &md_base,
            &linux,
            &linux,
            &safe_cfg,
            selection,
            ConflictPolicy::PreferLeft,
            true,
        );
        assert_empty(&res.conflicts);
        assert_eq!(res.actions.len(), 3);
        assert!(matches!(
            &res.actions[0],
            Action::Delete { side: Side::Right, path, kind: EntryKind::File, .. }
                if path.as_str() == "item/sub/child.txt"
        ));
        assert!(matches!(
            &res.actions[1],
            Action::Delete { side: Side::Right, path, kind: EntryKind::Directory, .. }
                if path.as_str() == "item/sub"
        ));
        assert!(matches!(
            &res.actions[2],
            Action::Delete { side: Side::Right, path, kind: EntryKind::Directory, .. }
                if path.as_str() == "item"
        ));
        assert!(res.safety_violations.iter().any(|v| matches!(
            v,
            SafetyViolation::DeleteThresholdExceeded {
                planned_deletes: 3,
                ..
            }
        )));
        assert!(res.safety_violations.iter().any(|v| matches!(
            v,
            SafetyViolation::UnattendedDeletesDisabled { planned_deletes: 3 }
        )));
    }

    // Targeted deletion of nested `DeleteModifySubtree` subdirectory `item/sub --choose left`
    // MUST delete `item/sub/child.txt` and `item/sub` while keeping parent `item` in conflict!
    let res_sub = run_resolve(
        &md_left,
        &md_right,
        &md_base,
        &linux,
        &linux,
        &JobConfig::default(),
        Some(&["item/sub"]),
        ConflictPolicy::PreferLeft,
        false,
    );
    assert_eq!(res_sub.actions.len(), 2);
    assert!(matches!(
        &res_sub.actions[0],
        Action::Delete { side: Side::Right, path, kind: EntryKind::File, .. }
            if path.as_str() == "item/sub/child.txt"
    ));
    assert!(matches!(
        &res_sub.actions[1],
        Action::Delete { side: Side::Right, path, kind: EntryKind::Directory, .. }
            if path.as_str() == "item/sub"
    ));
    let sub_remaining: Vec<&str> = res_sub.conflicts.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(sub_remaining, vec!["item"]);

    // 2. Baselined nested subdirectory under a `DeleteModifySubtree` root (`proj/sub/a.txt`):
    //    Resolving `proj` with `PreferNewerMtime` OR `KeepBothRename` when `!supports_dir_move`
    //    MUST NOT synthesize a phantom conflict on `proj/sub`!
    let dms_base = base_map(vec![
        base_dir("proj", 1000, Some("Lp"), Some("Rp")),
        base_dir("proj/sub", 1000, Some("Ls"), Some("Rs")),
        base_file(
            "proj/sub/a.txt",
            10,
            1000,
            Some("La"),
            Some("Ra"),
            Some(b3(1)),
        ),
        base_file(
            "proj/sub/same.txt",
            10,
            1000,
            Some("Lb"),
            Some("Rb"),
            Some(b3(2)),
        ),
    ]);
    let dms_left = snap(vec![file_entry("proj", 5, 2000, Some("Lf"), Some(b3(77)))]);
    let dms_right = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        dir_entry("proj/sub", 1000, Some("Rs")),
        file_entry("proj/sub/a.txt", 15, 2500, Some("Ra"), Some(b3(88))),
        file_entry("proj/sub/same.txt", 10, 1000, Some("Rb"), Some(b3(2))),
    ]);

    let res_newer = run_resolve(
        &dms_left,
        &dms_right,
        &dms_base,
        &linux,
        &linux,
        &JobConfig::default(),
        Some(&["proj"]),
        ConflictPolicy::PreferNewerMtime,
        false,
    );
    assert_empty(&res_newer.actions);
    let newer_conflicts: Vec<&str> = res_newer
        .conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        newer_conflicts,
        vec!["proj", "proj/sub/a.txt", "proj/sub/same.txt"]
    );
    assert_eq!(
        decision_for(&res_newer, "proj/sub").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
    assert!(decision_for(&res_newer, "proj/sub").conflict.is_none());

    let res_kb_fallback = run_resolve(
        &dms_left,
        &dms_right,
        &dms_base,
        &linux,
        &no_dir_move,
        &JobConfig::default(),
        Some(&["proj"]),
        ConflictPolicy::KeepBothRename,
        false,
    );
    assert_empty(&res_kb_fallback.actions);
    let kb_conflicts: Vec<&str> = res_kb_fallback
        .conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(
        kb_conflicts,
        vec!["proj", "proj/sub/a.txt", "proj/sub/same.txt"]
    );
    assert_eq!(
        decision_for(&res_kb_fallback, "proj/sub").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
    assert!(
        decision_for(&res_kb_fallback, "proj/sub")
            .conflict
            .is_none()
    );

    // 3. `Mirror` mode `DeleteModifySubtree` (Left File `mproj`, Right Dir `mproj` containing
    //    excluded `mproj/secret.log`, normal `mproj/a.txt`, and empty subdir `mproj/empty_sub`):
    //    Resolving root OR child under `PreferRight`, `KeepBothRename`, or `PreferNewerMtime`
    //    MUST emit 0 actions (never deleting `mproj/a.txt` or `mproj/empty_sub` on Right, and
    //    never emitting a phantom conflict on `mproj/empty_sub`), while `PreferLeft` on standalone
    //    `mproj/a.txt` deletes ONLY `mproj/a.txt` on Right!
    let mirror_cfg = JobConfig {
        mode: SyncMode::Mirror,
        filters: FilterRules {
            exclude_globs: vec!["**/*.log".to_owned()],
            ..FilterRules::default()
        },
        ..JobConfig::default()
    };
    let mirror_left = snap(vec![file_entry("mproj", 8, 2000, Some("Lm"), Some(b3(55)))]);
    let mirror_right = snap(vec![
        dir_entry("mproj", 1000, Some("Rm")),
        dir_entry("mproj/empty_sub", 1000, Some("Re")),
        file_entry("mproj/a.txt", 12, 1000, Some("Ra"), Some(b3(56))),
        file_entry("mproj/secret.log", 20, 1000, Some("Rs"), Some(b3(57))),
    ]);

    for policy in [
        ConflictPolicy::PreferRight,
        ConflictPolicy::KeepBothRename,
        ConflictPolicy::PreferNewerMtime,
    ] {
        for selection in [Some(&["mproj"][..]), Some(&["mproj/a.txt"][..]), None] {
            let res = run_resolve(
                &mirror_left,
                &mirror_right,
                &BaselineMap::new(),
                &linux,
                &linux,
                &mirror_cfg,
                selection,
                policy,
                false,
            );
            assert_empty(&res.actions);
            let paths: Vec<&str> = res.conflicts.iter().map(|c| c.path.as_str()).collect();
            assert_eq!(paths, vec!["mproj", "mproj/a.txt"]);
            assert!(
                !paths.contains(&"mproj/empty_sub"),
                "must not synthesize phantom conflict on Mirror empty subdir"
            );
        }
    }

    // `PreferLeft` on root `mproj` still respects the excluded-file ReplaceSubtree veto (0 actions).
    let res_m_root_left = run_resolve(
        &mirror_left,
        &mirror_right,
        &BaselineMap::new(),
        &linux,
        &linux,
        &mirror_cfg,
        Some(&["mproj"]),
        ConflictPolicy::PreferLeft,
        false,
    );
    assert_empty(&res_m_root_left.actions);
    assert_eq!(res_m_root_left.conflicts.len(), 2);

    // `PreferLeft` on standalone child `mproj/a.txt` deletes ONLY `mproj/a.txt` on Right.
    let res_m_child_left = run_resolve(
        &mirror_left,
        &mirror_right,
        &BaselineMap::new(),
        &linux,
        &linux,
        &mirror_cfg,
        Some(&["mproj/a.txt"]),
        ConflictPolicy::PreferLeft,
        false,
    );
    assert_eq!(res_m_child_left.actions.len(), 1);
    assert!(matches!(
        &res_m_child_left.actions[0],
        Action::Delete { side: Side::Right, path, kind: EntryKind::File, .. }
            if path.as_str() == "mproj/a.txt"
    ));
    let left_child_remaining: Vec<&str> = res_m_child_left
        .conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(left_child_remaining, vec!["mproj"]);

    // 4. Unbaselined nested directory (`proj/newsub`) under a `TwoWay` `DeleteModifySubtree` root:
    //    Resolving `proj` with `PreferNewerMtime`, fallback `KeepBothRename` (`!supports_dir_move`),
    //    or hard-blocker-vetoed `KeepBothRename` MUST NOT synthesize a phantom conflict on `proj/newsub`!
    let unb_base = base_map(vec![base_dir("proj", 1000, Some("Lp"), Some("Rp"))]);
    let unb_left = snap(vec![file_entry("proj", 5, 2000, Some("Lf"), Some(b3(91)))]);
    let unb_right = snap(vec![
        dir_entry("proj", 1000, Some("Rp")),
        dir_entry("proj/newsub", 2000, Some("Rns")),
        file_entry("proj/newsub/f.txt", 12, 2000, Some("Rf"), Some(b3(92))),
    ]);

    for (policy, right_caps) in [
        (ConflictPolicy::PreferNewerMtime, &linux),
        (ConflictPolicy::KeepBothRename, &no_dir_move),
    ] {
        let res = run_resolve(
            &unb_left,
            &unb_right,
            &unb_base,
            &linux,
            right_caps,
            &JobConfig::default(),
            Some(&["proj"]),
            policy,
            false,
        );
        assert_empty(&res.actions);
        let paths: Vec<&str> = res.conflicts.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, vec!["proj", "proj/newsub/f.txt"]);
        assert_eq!(
            decision_for(&res, "proj/newsub").reason,
            DecisionReason::PreservedNonEmptyAncestor
        );
        assert!(decision_for(&res, "proj/newsub").conflict.is_none());
    }

    // Hard-blocker-vetoed `KeepBothRename` (`PermissionDenied` sibling inside `proj`):
    // `veto_conflict_dir_rename` MUST also revert unbaselined `proj/newsub` cleanly!
    let mut unb_right_blocked = unb_right.clone();
    unb_right_blocked.issues.push(ScanIssue::PermissionDenied {
        path: rp("proj/unreadable.txt"),
        is_directory: false,
        message: "permission denied".to_owned(),
    });
    let res_vetoed_kb = run_resolve(
        &unb_left,
        &unb_right_blocked,
        &unb_base,
        &linux,
        &linux,
        &JobConfig::default(),
        Some(&["proj"]),
        ConflictPolicy::KeepBothRename,
        false,
    );
    assert_empty(&res_vetoed_kb.actions);
    let vetoed_paths: Vec<&str> = res_vetoed_kb
        .conflicts
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    assert_eq!(vetoed_paths, vec!["proj", "proj/newsub/f.txt"]);
    assert_eq!(
        decision_for(&res_vetoed_kb, "proj/newsub").reason,
        DecisionReason::PreservedNonEmptyAncestor
    );
    assert!(
        decision_for(&res_vetoed_kb, "proj/newsub")
            .conflict
            .is_none()
    );
}

#[test]
fn planner_ignores_nonce_tagged_crash_probe_residue() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let probe_lower = format!(".sumsync.tmp.deadbeef.caseprobe-{nonce}-a");
    let probe_upper = format!(".sumsync.tmp.deadbeef.caseprobe-{nonce}-A");

    let left = snap(vec![
        file_entry("keep.txt", 10, 1000, Some("l1"), Some(b3(1))),
        file_entry(&probe_lower, 34, 2000, Some("lp1"), Some(b3(2))),
        file_entry(&probe_upper, 34, 2000, Some("lp2"), Some(b3(3))),
    ]);
    let right = snap(vec![file_entry(
        "keep.txt",
        10,
        1000,
        Some("r1"),
        Some(b3(1)),
    )]);
    let baseline = base_map(vec![base_file(
        "keep.txt",
        10,
        1000,
        Some("l1"),
        Some("r1"),
        Some(b3(1)),
    )]);

    let result = plan(&PlanInput {
        left: &left,
        right: &right,
        baseline: &baseline,
        left_caps: &EndpointCapabilities::linux_ext4(),
        right_caps: &EndpointCapabilities::linux_ext4(),
        config: &JobConfig::default(),
        plan_now_ms: DEFAULT_NOW_MS,
        options: PlanOptions::default(),
    })
    .expect("plan succeeds");

    assert!(
        result.actions.is_empty(),
        "crash probe residue must never schedule sync actions: {:?}",
        result.actions
    );
    assert!(
        result.conflicts.is_empty(),
        "crash probe residue must never trigger conflicts: {:?}",
        result.conflicts
    );
}
